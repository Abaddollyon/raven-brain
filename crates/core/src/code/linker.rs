use crate::code::extract::{ExtractedImport, extract_code_file};
use crate::code::lang::{Lang, normalize_rel_path};
use crate::db::Db;
use crate::error::Result;
use crate::types::EdgeConfidence;
use rusqlite::params;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;

#[derive(Debug, Clone)]
pub struct PendingEdgeMeta {
    pub edge_id: i64,
    pub file_id: i64,
    pub caller_symbol_id: Option<i64>,
    pub callee_name: String,
    pub qualifier: Option<String>,
    pub kind: String,
    pub line: i64,
}

#[derive(Debug, Clone)]
struct SymInfo {
    id: i64,
    file_id: i64,
    name: String,
    qualified_name: String,
    kind: String,
    is_exported: bool,
}

struct RepoSymbolIndex {
    file_rel: HashMap<i64, String>,
    file_lang: HashMap<i64, String>,
    file_id_by_rel: HashMap<String, i64>,
    files_by_dir: HashMap<String, Vec<i64>>,
    symbols_by_file: HashMap<i64, Vec<SymInfo>>,
    sym_by_id: HashMap<i64, SymInfo>,
    exported_by_name: HashMap<String, Vec<SymInfo>>,
}

impl RepoSymbolIndex {
    fn load(conn: &rusqlite::Connection, source_id: i64) -> Result<Self> {
        let mut file_rel = HashMap::new();
        let mut file_lang = HashMap::new();
        let mut file_id_by_rel = HashMap::new();
        let mut files_by_dir: HashMap<String, Vec<i64>> = HashMap::new();

        {
            let mut stmt =
                conn.prepare("SELECT id, rel_path, lang FROM files WHERE source_id = ?1")?;
            let rows = stmt.query_map(params![source_id], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                ))
            })?;
            for r in rows {
                let (fid, rel, lang) = r?;
                let norm = normalize_rel_path(&rel);
                let dir = parent_dir(&norm);
                files_by_dir.entry(dir).or_default().push(fid);
                file_id_by_rel.insert(norm.clone(), fid);
                file_rel.insert(fid, norm);
                file_lang.insert(fid, lang);
            }
        }

        let mut symbols_by_file: HashMap<i64, Vec<SymInfo>> = HashMap::new();
        let mut sym_by_id: HashMap<i64, SymInfo> = HashMap::new();
        let mut exported_by_name: HashMap<String, Vec<SymInfo>> = HashMap::new();

        {
            let mut stmt = conn.prepare(
                "SELECT id, file_id, name, qualified_name, kind, is_exported
                 FROM symbols WHERE source_id = ?1",
            )?;
            let rows = stmt.query_map(params![source_id], |row| {
                Ok(SymInfo {
                    id: row.get(0)?,
                    file_id: row.get(1)?,
                    name: row.get(2)?,
                    qualified_name: row.get(3)?,
                    kind: row.get(4)?,
                    is_exported: row.get::<_, i64>(5)? != 0,
                })
            })?;
            for r in rows {
                let sym = r?;
                if sym.is_exported {
                    exported_by_name
                        .entry(sym.name.clone())
                        .or_default()
                        .push(sym.clone());
                }
                symbols_by_file
                    .entry(sym.file_id)
                    .or_default()
                    .push(sym.clone());
                sym_by_id.insert(sym.id, sym);
            }
        }

        Ok(Self {
            file_rel,
            file_lang,
            file_id_by_rel,
            files_by_dir,
            symbols_by_file,
            sym_by_id,
            exported_by_name,
        })
    }

    fn caller_container(&self, caller_symbol_id: Option<i64>) -> Option<String> {
        let cid = caller_symbol_id?;
        let sym = self.sym_by_id.get(&cid)?;
        // qualified_name is `rel_path::Container::method` or `rel_path::fn`
        let parts: Vec<&str> = sym.qualified_name.split("::").collect();
        if parts.len() >= 3 {
            Some(parts[parts.len() - 2].to_string())
        } else if matches!(
            sym.kind.as_str(),
            "class" | "struct" | "trait" | "interface" | "mod"
        ) {
            Some(sym.name.clone())
        } else {
            None
        }
    }
}

/// Resolve `symbol_edges.callee_symbol_id` and `confidence` for newly indexed edges
/// and any affected existing files in `source_id`.
///
/// Resolution priority:
/// 1. Same-file lexical match (`exact`)
/// 2. Explicit import path / alias resolution (`import`)
/// 3. Unique exported symbol in the same repo (`unique_export`)
/// 4. Unresolved fallback (`callee_symbol_id = NULL`, `confidence = 'name_match'`)
pub fn resolve_source_edges(
    db: &Db,
    source_id: i64,
    root_path: &Path,
    new_edges: Vec<PendingEdgeMeta>,
    mut imports_by_file: HashMap<i64, Vec<ExtractedImport>>,
    mut affected_file_ids: HashSet<i64>,
    newly_added_symbol_names: &HashSet<String>,
) -> Result<usize> {
    let conn = db.connect()?;
    let index = RepoSymbolIndex::load(&conn, source_id)?;

    let new_edge_files: HashSet<i64> = new_edges.iter().map(|e| e.file_id).collect();

    // Also pick up any previously-unresolved files referencing one of the newly added symbol names.
    if !newly_added_symbol_names.is_empty() {
        let mut stmt = conn.prepare(
            "SELECT DISTINCT file_id, callee_name FROM symbol_edges
             WHERE source_id = ?1 AND callee_symbol_id IS NULL",
        )?;
        let rows = stmt.query_map(params![source_id], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
        })?;
        for r in rows {
            let (fid, callee) = r?;
            if newly_added_symbol_names.contains(&callee) && !new_edge_files.contains(&fid) {
                affected_file_ids.insert(fid);
            }
        }
    }

    let mut all_edges = new_edges;

    // For affected untouched files, reload their edges from SQLite and recover imports/qualifiers from disk.
    let extra_files: Vec<i64> = affected_file_ids
        .into_iter()
        .filter(|fid| !new_edge_files.contains(fid) && index.file_rel.contains_key(fid))
        .collect();

    if !extra_files.is_empty() {
        let mut edge_stmt = conn.prepare(
            "SELECT id, caller_symbol_id, callee_name, kind, line
             FROM symbol_edges WHERE file_id = ?1",
        )?;
        for fid in extra_files {
            let Some(rel_path) = index.file_rel.get(&fid) else {
                continue;
            };
            let lang = index
                .file_lang
                .get(&fid)
                .and_then(|l| Lang::from_str_name(l));

            let mut qual_lookup: HashMap<(i64, String, String), Option<String>> = HashMap::new();
            if let Some(code_lang) = lang {
                let abs = root_path.join(rel_path);
                if let Ok(content) = fs::read_to_string(&abs) {
                    let extracted =
                        extract_code_file(rel_path, code_lang, &content, String::new(), 0, 0);
                    imports_by_file.insert(fid, extracted.imports);
                    for ex_edge in extracted.edges {
                        qual_lookup.insert(
                            (
                                ex_edge.line,
                                ex_edge.callee_name,
                                ex_edge.kind.to_string(),
                            ),
                            ex_edge.qualifier,
                        );
                    }
                }
            }

            let rows = edge_stmt.query_map(params![fid], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, Option<i64>>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, i64>(4)?,
                ))
            })?;
            for r in rows {
                let (edge_id, caller_symbol_id, callee_name, kind, line) = r?;
                let qualifier = qual_lookup
                    .get(&(line, callee_name.clone(), kind.clone()))
                    .cloned()
                    .flatten();
                all_edges.push(PendingEdgeMeta {
                    edge_id,
                    file_id: fid,
                    caller_symbol_id,
                    callee_name,
                    qualifier,
                    kind,
                    line,
                });
            }
        }
    }

    drop(conn);

    if all_edges.is_empty() {
        return Ok(0);
    }

    let mut updates: Vec<(i64, Option<i64>, EdgeConfidence)> = Vec::with_capacity(all_edges.len());
    let mut resolved_count = 0usize;

    for edge in &all_edges {
        let (target_id, confidence) = resolve_one_edge(
            edge,
            &index,
            &mut imports_by_file,
            root_path,
        );
        if target_id.is_some() {
            resolved_count += 1;
        }
        updates.push((edge.edge_id, target_id, confidence));
    }

    // Batch update SQLite inside short write transactions.
    for batch in updates.chunks(2000) {
        db.with_write_tx(|tx| {
            let mut stmt = tx.prepare_cached(
                "UPDATE symbol_edges SET callee_symbol_id = ?1, confidence = ?2 WHERE id = ?3",
            )?;
            for (edge_id, target_id, conf) in batch {
                stmt.execute(params![target_id, conf.as_str(), edge_id])?;
            }
            Ok(())
        })?;
    }

    Ok(resolved_count)
}

fn resolve_one_edge(
    edge: &PendingEdgeMeta,
    index: &RepoSymbolIndex,
    imports_by_file: &mut HashMap<i64, Vec<ExtractedImport>>,
    root_path: &Path,
) -> (Option<i64>, EdgeConfidence) {
    let Some(importer_rel) = index.file_rel.get(&edge.file_id).cloned() else {
        return (None, EdgeConfidence::NameMatch);
    };
    let importer_lang = index
        .file_lang
        .get(&edge.file_id)
        .map(String::as_str)
        .unwrap_or("");
    let file_imports: Vec<ExtractedImport> = imports_by_file
        .get(&edge.file_id)
        .cloned()
        .unwrap_or_default();

    // Special case: `import` edge itself
    if edge.kind == "import" {
        if let Some(ref spec) = edge.qualifier {
            let targets = resolve_import_target_files(&importer_rel, importer_lang, spec, index);
            if let Some(sym_id) =
                find_symbol_in_files(&targets, &edge.callee_name, None, index, imports_by_file, root_path, 0)
            {
                return (Some(sym_id), EdgeConfidence::Import);
            }
            // Check default/module import pointing to a single exported symbol or `mod`
            if let Some(imp) = file_imports
                .iter()
                .find(|i| i.module_spec == *spec && i.line == edge.line)
            {
                if let Some(ref orig) = imp.imported_name
                    && let Some(sym_id) = find_symbol_in_files(
                        &targets,
                        orig,
                        None,
                        index,
                        imports_by_file,
                        root_path,
                        0,
                    )
                {
                    return (Some(sym_id), EdgeConfidence::Import);
                }
                if imp.is_default
                    && let Some(sym_id) = find_default_export_in_files(&targets, index)
                {
                    return (Some(sym_id), EdgeConfidence::Import);
                }
            }
        }
        return (None, EdgeConfidence::NameMatch);
    }

    let caller_container = index.caller_container(edge.caller_symbol_id);
    let forbid_self = matches!(edge.kind.as_str(), "implements" | "type_ref");

    // -----------------------------------------------------------------------
    // Priority 1: Same-file lexical match (`exact`)
    // -----------------------------------------------------------------------
    match edge.qualifier.as_deref() {
        None => {
            if let Some(sym_id) = find_in_same_file(
                edge.file_id,
                &edge.callee_name,
                caller_container.as_deref(),
                edge.caller_symbol_id,
                forbid_self,
                index,
            ) {
                return (Some(sym_id), EdgeConfidence::Exact);
            }
        }
        Some(q) => {
            let is_self_like = matches!(q, "this" | "self" | "Self");
            if is_self_like {
                if let Some(sym_id) = find_in_same_file(
                    edge.file_id,
                    &edge.callee_name,
                    caller_container.as_deref(),
                    edge.caller_symbol_id,
                    forbid_self,
                    index,
                ) {
                    return (Some(sym_id), EdgeConfidence::Exact);
                }
            } else {
                // Check same-file explicit container match (e.g. `AuthService::new`, `inner::helper`, Go receiver type)
                if let Some(sym_id) = find_in_same_file_container(
                    edge.file_id,
                    q,
                    &edge.callee_name,
                    edge.caller_symbol_id,
                    forbid_self,
                    index,
                ) {
                    return (Some(sym_id), EdgeConfidence::Exact);
                }
            }
        }
    }

    // -----------------------------------------------------------------------
    // Priority 2: Explicit import path / alias resolution (`import`)
    // -----------------------------------------------------------------------
    if let Some(sym_id) = resolve_via_imports(
        edge,
        &importer_rel,
        importer_lang,
        &file_imports,
        index,
        imports_by_file,
        root_path,
    ) {
        return (Some(sym_id), EdgeConfidence::Import);
    }

    // Go same-package sibling `.go` files share package scope without explicit import
    if importer_lang == "go"
        && (edge.qualifier.is_none()
            || !file_imports
                .iter()
                .any(|i| i.local_name.as_deref() == edge.qualifier.as_deref()))
    {
        let dir = parent_dir(&importer_rel);
        if let Some(siblings) = index.files_by_dir.get(&dir) {
            let sibling_go: Vec<i64> = siblings
                .iter()
                .copied()
                .filter(|&fid| {
                    fid != edge.file_id
                        && index
                            .file_lang
                            .get(&fid)
                            .is_some_and(|l| l == "go")
                })
                .collect();
            if !sibling_go.is_empty()
                && let Some(sym_id) = find_symbol_in_files(
                    &sibling_go,
                    &edge.callee_name,
                    edge.qualifier.as_deref(),
                    index,
                    imports_by_file,
                    root_path,
                    0,
                )
            {
                return (Some(sym_id), EdgeConfidence::Import);
            }
        }
    }

    // Secondary same-file fallback for instance member calls (e.g. `svc.verify()` on local var in same file)
    if let Some(q) = edge.qualifier.as_deref()
        && !matches!(q, "this" | "self" | "Self")
        && !q.starts_with("crate::")
        && !q.starts_with("super::")
        && !file_imports
            .iter()
            .any(|i| i.local_name.as_deref() == Some(q))
        && let Some(sym_id) = find_in_same_file(
            edge.file_id,
            &edge.callee_name,
            None,
            edge.caller_symbol_id,
            forbid_self,
            index,
        )
    {
        return (Some(sym_id), EdgeConfidence::Exact);
    }

    // -----------------------------------------------------------------------
    // Priority 3: Unique exported symbol in the same repo (`unique_export`)
    // -----------------------------------------------------------------------
    if let Some(cands) = index.exported_by_name.get(&edge.callee_name)
        && cands.len() == 1
    {
        let cand = &cands[0];
        if !(forbid_self && Some(cand.id) == edge.caller_symbol_id) {
            return (Some(cand.id), EdgeConfidence::UniqueExport);
        }
    }

    // -----------------------------------------------------------------------
    // Priority 4: Unresolved fallback (`name_match`)
    // -----------------------------------------------------------------------
    (None, EdgeConfidence::NameMatch)
}

fn find_in_same_file(
    file_id: i64,
    callee_name: &str,
    preferred_container: Option<&str>,
    caller_symbol_id: Option<i64>,
    forbid_self: bool,
    index: &RepoSymbolIndex,
) -> Option<i64> {
    let syms = index.symbols_by_file.get(&file_id)?;
    let matches: Vec<&SymInfo> = syms
        .iter()
        .filter(|s| s.name == callee_name && !(forbid_self && Some(s.id) == caller_symbol_id))
        .collect();
    if matches.is_empty() {
        return None;
    }
    if let Some(container) = preferred_container {
        let suffix = format!("::{container}::{callee_name}");
        if let Some(s) = matches.iter().find(|s| s.qualified_name.ends_with(&suffix)) {
            return Some(s.id);
        }
    }
    // Prefer top-level symbol in same file (`rel_path::name`, only one `::`)
    if let Some(s) = matches
        .iter()
        .find(|s| s.qualified_name.matches("::").count() == 1)
    {
        return Some(s.id);
    }
    Some(matches[0].id)
}

fn find_in_same_file_container(
    file_id: i64,
    qualifier: &str,
    callee_name: &str,
    caller_symbol_id: Option<i64>,
    forbid_self: bool,
    index: &RepoSymbolIndex,
) -> Option<i64> {
    let syms = index.symbols_by_file.get(&file_id)?;
    let q_leaf = qualifier.rsplit([ '.', ':' ]).next().unwrap_or(qualifier);
    let suffix = format!("::{q_leaf}::{callee_name}");
    syms.iter()
        .find(|s| {
            s.name == callee_name
                && s.qualified_name.ends_with(&suffix)
                && !(forbid_self && Some(s.id) == caller_symbol_id)
        })
        .map(|s| s.id)
}

fn resolve_via_imports(
    edge: &PendingEdgeMeta,
    importer_rel: &str,
    importer_lang: &str,
    file_imports: &[ExtractedImport],
    index: &RepoSymbolIndex,
    imports_by_file: &mut HashMap<i64, Vec<ExtractedImport>>,
    root_path: &Path,
) -> Option<i64> {
    match edge.qualifier.as_deref() {
        None => {
            // 2a) Direct named import or alias: `import { verifyToken as vt } from './auth'; vt()`
            for imp in file_imports {
                if imp.local_name.as_deref() == Some(edge.callee_name.as_str()) {
                    let targets = resolve_import_target_files(
                        importer_rel,
                        importer_lang,
                        &imp.module_spec,
                        index,
                    );
                    if let Some(ref orig) = imp.imported_name {
                        if let Some(id) = find_symbol_in_files(
                            &targets,
                            orig,
                            None,
                            index,
                            imports_by_file,
                            root_path,
                            0,
                        ) {
                            return Some(id);
                        }
                    } else if imp.is_default
                        && let Some(id) = find_symbol_in_files(
                            &targets,
                            &edge.callee_name,
                            None,
                            index,
                            imports_by_file,
                            root_path,
                            0,
                        )
                        .or_else(|| find_default_export_in_files(&targets, index))
                    {
                        return Some(id);
                    }
                }
            }
            // 2b) Wildcard imports (`use crate::auth::*`, `from .auth import *`, `source ./lib.sh`)
            for imp in file_imports {
                if imp.is_wildcard {
                    let targets = resolve_import_target_files(
                        importer_rel,
                        importer_lang,
                        &imp.module_spec,
                        index,
                    );
                    if let Some(id) = find_symbol_in_files(
                        &targets,
                        &edge.callee_name,
                        None,
                        index,
                        imports_by_file,
                        root_path,
                        0,
                    ) {
                        return Some(id);
                    }
                }
            }
            None
        }
        Some(q) => {
            // Rust direct fully-qualified path call without `use`: `crate::auth::verify_token()`
            if importer_lang == "rust"
                && (q.starts_with("crate::")
                    || q.starts_with("super::")
                    || q.starts_with("self::")
                    || q == "crate"
                    || q == "super"
                    || q == "self")
            {
                let targets = resolve_import_target_files(importer_rel, importer_lang, q, index);
                if let Some(id) = find_symbol_in_files(
                    &targets,
                    &edge.callee_name,
                    None,
                    index,
                    imports_by_file,
                    root_path,
                    0,
                ) {
                    return Some(id);
                }
                // `crate::auth::AuthService::new()` -> module `crate::auth`, container `AuthService`, method `new`
                if let Some((mod_part, container)) = q.rsplit_once("::") {
                    let mod_targets =
                        resolve_import_target_files(importer_rel, importer_lang, mod_part, index);
                    if let Some(id) = find_symbol_in_files(
                        &mod_targets,
                        &edge.callee_name,
                        Some(container),
                        index,
                        imports_by_file,
                        root_path,
                        0,
                    ) {
                        return Some(id);
                    }
                }
            }

            let q_first = q.split(['.', ':']).next().unwrap_or(q);
            let q_last = q.rsplit(['.', ':']).next().unwrap_or(q);

            // 2c) Qualifier matches an imported module, namespace, or class/struct alias
            for imp in file_imports {
                let local_matches = imp.local_name.as_deref() == Some(q)
                    || imp.local_name.as_deref() == Some(q_first)
                    || imp.local_name.as_deref() == Some(q_last);
                if !local_matches {
                    continue;
                }

                // Case 1: Imported symbol is a class/struct/type (e.g. `AuthService::new()`, `TokenStore.save()`)
                if let Some(ref orig_container) = imp.imported_name {
                    let targets = resolve_import_target_files(
                        importer_rel,
                        importer_lang,
                        &imp.module_spec,
                        index,
                    );
                    if let Some(id) = find_symbol_in_files(
                        &targets,
                        &edge.callee_name,
                        Some(orig_container),
                        index,
                        imports_by_file,
                        root_path,
                        0,
                    ) {
                        return Some(id);
                    }
                    // Case 2: Rust/Python submodule import `use crate::auth::token; token::verify()`
                    // or `from pkg import auth; auth.verify()`
                    let sub_spec = if importer_lang == "rust" {
                        format!("{}::{}", imp.module_spec, orig_container)
                    } else if importer_lang == "python" {
                        if imp.module_spec.ends_with('.') {
                            format!("{}{}", imp.module_spec, orig_container)
                        } else if imp.module_spec.is_empty() {
                            orig_container.clone()
                        } else {
                            format!("{}.{}", imp.module_spec, orig_container)
                        }
                    } else {
                        format!("{}/{}", imp.module_spec, orig_container)
                    };
                    let sub_targets =
                        resolve_import_target_files(importer_rel, importer_lang, &sub_spec, index);
                    if let Some(id) = find_symbol_in_files(
                        &sub_targets,
                        &edge.callee_name,
                        None,
                        index,
                        imports_by_file,
                        root_path,
                        0,
                    ) {
                        return Some(id);
                    }
                } else {
                    // Module / namespace / Go package / default class import
                    // Handle multi-segment qualifier like `auth::AuthService::new` where `auth` is imported module
                    let extra_container = if q != q_first && q_last != q_first {
                        Some(q_last)
                    } else {
                        None
                    };
                    let targets = resolve_import_target_files(
                        importer_rel,
                        importer_lang,
                        &imp.module_spec,
                        index,
                    );
                    if let Some(id) = find_symbol_in_files(
                        &targets,
                        &edge.callee_name,
                        extra_container,
                        index,
                        imports_by_file,
                        root_path,
                        0,
                    ) {
                        return Some(id);
                    }
                }
            }

            // 2d) Member call on instance of an imported class/struct/module (e.g. `this.store.save()`, `svc.verify()`):
            // Check methods on explicitly imported types or files if unique across this file's imports.
            let mut imported_method_hits: Vec<i64> = Vec::new();
            let mut seen_ids: HashSet<i64> = HashSet::new();
            for imp in file_imports {
                let targets = resolve_import_target_files(
                    importer_rel,
                    importer_lang,
                    &imp.module_spec,
                    index,
                );
                if let Some(ref orig_container) = imp.imported_name {
                    if let Some(id) = find_symbol_in_files(
                        &targets,
                        &edge.callee_name,
                        Some(orig_container),
                        index,
                        imports_by_file,
                        root_path,
                        0,
                    ) && seen_ids.insert(id)
                    {
                        imported_method_hits.push(id);
                    }
                } else if (imp.is_default || imp.is_wildcard)
                    && let Some(id) = find_symbol_in_files(
                        &targets,
                        &edge.callee_name,
                        None,
                        index,
                        imports_by_file,
                        root_path,
                        0,
                    )
                    && seen_ids.insert(id)
                {
                    imported_method_hits.push(id);
                }
            }
            if imported_method_hits.len() == 1 {
                return Some(imported_method_hits[0]);
            }

            None
        }
    }
}

fn find_symbol_in_files(
    target_files: &[i64],
    sym_name: &str,
    container: Option<&str>,
    index: &RepoSymbolIndex,
    imports_by_file: &mut HashMap<i64, Vec<ExtractedImport>>,
    root_path: &Path,
    reexport_depth: usize,
) -> Option<i64> {
    if target_files.is_empty() {
        return None;
    }

    // 1) Direct symbol match in target files (prefer container match, then exported, then top-level)
    let mut best: Option<(u8, i64)> = None;
    for &fid in target_files {
        if let Some(syms) = index.symbols_by_file.get(&fid) {
            for s in syms {
                if s.name != sym_name {
                    continue;
                }
                if let Some(cont) = container {
                    let suffix = format!("::{cont}::{sym_name}");
                    if !s.qualified_name.ends_with(&suffix) {
                        continue;
                    }
                }
                let rank = if s.is_exported && s.qualified_name.matches("::").count() == 1 {
                    0
                } else if s.is_exported {
                    1
                } else if s.qualified_name.matches("::").count() == 1 {
                    2
                } else {
                    3
                };
                if best.is_none_or(|(b_rank, _)| rank < b_rank) {
                    best = Some((rank, s.id));
                }
            }
        }
    }
    if let Some((_, id)) = best {
        return Some(id);
    }

    // 2) Follow barrel re-exports up to depth 2 (e.g. `index.ts` -> `export { foo } from './auth'`, `pub use auth::foo;`)
    if reexport_depth >= 2 {
        return None;
    }
    for &fid in target_files {
        let reexports = get_or_load_file_imports(fid, index, imports_by_file, root_path);
        let Some(t_rel) = index.file_rel.get(&fid).cloned() else {
            continue;
        };
        let t_lang = index
            .file_lang
            .get(&fid)
            .map(String::as_str)
            .unwrap_or("");
        for imp in reexports {
            if !imp.is_reexport {
                continue;
            }
            let matches_reexport = imp.is_wildcard
                || imp.local_name.as_deref() == Some(sym_name)
                || imp.imported_name.as_deref() == Some(sym_name);
            if !matches_reexport {
                continue;
            }
            let next_name = if imp.local_name.as_deref() == Some(sym_name) {
                imp.imported_name.as_deref().unwrap_or(sym_name)
            } else {
                sym_name
            };
            let next_targets = resolve_import_target_files(&t_rel, t_lang, &imp.module_spec, index);
            if let Some(id) = find_symbol_in_files(
                &next_targets,
                next_name,
                container,
                index,
                imports_by_file,
                root_path,
                reexport_depth + 1,
            ) {
                return Some(id);
            }
        }
    }

    None
}

fn find_default_export_in_files(target_files: &[i64], index: &RepoSymbolIndex) -> Option<i64> {
    for &fid in target_files {
        if let Some(syms) = index.symbols_by_file.get(&fid) {
            let exported: Vec<&SymInfo> = syms
                .iter()
                .filter(|s| s.is_exported && s.qualified_name.matches("::").count() == 1)
                .collect();
            if exported.len() == 1 {
                return Some(exported[0].id);
            }
            if let Some(first_class_or_fn) = exported
                .iter()
                .find(|s| matches!(s.kind.as_str(), "class" | "fn" | "struct"))
            {
                return Some(first_class_or_fn.id);
            }
        }
    }
    None
}

fn get_or_load_file_imports(
    file_id: i64,
    index: &RepoSymbolIndex,
    imports_by_file: &mut HashMap<i64, Vec<ExtractedImport>>,
    root_path: &Path,
) -> Vec<ExtractedImport> {
    if let Some(existing) = imports_by_file.get(&file_id) {
        return existing.clone();
    }
    let Some(rel_path) = index.file_rel.get(&file_id) else {
        return Vec::new();
    };
    let Some(lang) = index
        .file_lang
        .get(&file_id)
        .and_then(|l| Lang::from_str_name(l))
    else {
        return Vec::new();
    };
    let abs = root_path.join(rel_path);
    let imports = match fs::read_to_string(&abs) {
        Ok(content) => extract_code_file(rel_path, lang, &content, String::new(), 0, 0).imports,
        Err(_) => Vec::new(),
    };
    imports_by_file.insert(file_id, imports.clone());
    imports
}

/// Resolve an import module specifier to matching indexed `file_id`(s) in the same repository.
fn resolve_import_target_files(
    importer_rel: &str,
    lang: &str,
    spec: &str,
    index: &RepoSymbolIndex,
) -> Vec<i64> {
    let spec = spec.trim();
    if spec.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();

    match lang {
        "typescript" | "tsx" | "javascript" => {
            let base = if spec.starts_with("./") || spec.starts_with("../") {
                join_rel_path(&parent_dir(importer_rel), spec)
            } else if let Some(rest) = spec.strip_prefix("@/").or_else(|| spec.strip_prefix("~/"))
            {
                let c1 = format!("src/{rest}");
                probe_ts_js(&c1, index, &mut out);
                if !out.is_empty() {
                    return out;
                }
                rest.to_string()
            } else {
                spec.to_string()
            };
            probe_ts_js(&base, index, &mut out);
        }
        "rust" => {
            resolve_rust_module_files(importer_rel, spec, index, &mut out);
        }
        "python" => {
            resolve_python_module_files(importer_rel, spec, index, &mut out);
        }
        "go" => {
            resolve_go_package_files(spec, index, &mut out);
        }
        "bash" => {
            let rel_joined = join_rel_path(&parent_dir(importer_rel), spec);
            if let Some(&fid) = index.file_id_by_rel.get(&rel_joined) {
                out.push(fid);
                return out;
            }
            let direct = normalize_rel_path(spec);
            if let Some(&fid) = index.file_id_by_rel.get(&direct) {
                out.push(fid);
                return out;
            }
            // Unique basename match fallback for sourced scripts (e.g. `$SCRIPT_DIR/lib.sh`)
            let file_name = direct.rsplit('/').next().unwrap_or(&direct);
            let matches: Vec<i64> = index
                .file_id_by_rel
                .iter()
                .filter(|(rel, _)| rel.rsplit('/').next() == Some(file_name))
                .map(|(_, &fid)| fid)
                .collect();
            if matches.len() == 1 {
                out.push(matches[0]);
            }
        }
        _ => {}
    }

    out
}

fn probe_ts_js(base: &str, index: &RepoSymbolIndex, out: &mut Vec<i64>) {
    let base_norm = normalize_rel_path(base);
    if let Some(&fid) = index.file_id_by_rel.get(&base_norm) {
        out.push(fid);
        return;
    }
    // ESM TypeScript imports often end in `.js` / `.mjs` / `.cjs` while source is `.ts` / `.tsx`
    let stripped = base_norm
        .strip_suffix(".js")
        .or_else(|| base_norm.strip_suffix(".jsx"))
        .or_else(|| base_norm.strip_suffix(".mjs"))
        .or_else(|| base_norm.strip_suffix(".cjs"))
        .unwrap_or(&base_norm);

    for ext in [
        ".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs",
    ] {
        let cand = format!("{stripped}{ext}");
        if let Some(&fid) = index.file_id_by_rel.get(&cand) {
            out.push(fid);
            return;
        }
    }
    for idx_file in [
        "/index.ts",
        "/index.tsx",
        "/index.js",
        "/index.jsx",
        "/index.mts",
        "/index.mjs",
    ] {
        let cand = format!("{stripped}{idx_file}");
        if let Some(&fid) = index.file_id_by_rel.get(&cand) {
            out.push(fid);
            return;
        }
    }
}

fn resolve_rust_module_files(
    importer_rel: &str,
    spec: &str,
    index: &RepoSymbolIndex,
    out: &mut Vec<i64>,
) {
    let crate_src = find_rust_crate_src(importer_rel);

    if spec == "crate" {
        for cand in [
            join_dir(&crate_src, "lib.rs"),
            join_dir(&crate_src, "main.rs"),
        ] {
            if let Some(&fid) = index.file_id_by_rel.get(&cand) {
                out.push(fid);
            }
        }
        return;
    }

    if let Some(rest) = spec.strip_prefix("crate::") {
        let path = rest.replace("::", "/");
        probe_rust_path(&join_dir(&crate_src, &path), index, out);
        return;
    }

    if spec == "super" || spec.starts_with("super::") {
        let mut up_count = 0usize;
        let mut remainder = spec;
        while remainder == "super" || remainder.starts_with("super::") {
            up_count += 1;
            remainder = remainder
                .strip_prefix("super::")
                .or_else(|| remainder.strip_prefix("super"))
                .unwrap_or("");
        }
        let mut cur_dir = rust_module_dir(importer_rel);
        // For `foo/bar.rs`, `cur_dir` is `foo/bar` (submodule dir), so 1st `super` goes to `foo`.
        // For `foo/mod.rs`, `cur_dir` is `foo`, so 1st `super` goes to parent of `foo`.
        for _ in 0..up_count {
            cur_dir = parent_dir(&cur_dir);
        }
        if remainder.is_empty() {
            probe_rust_path(&cur_dir, index, out);
            for cand in [join_dir(&cur_dir, "lib.rs"), join_dir(&cur_dir, "main.rs")] {
                if let Some(&fid) = index.file_id_by_rel.get(&cand)
                    && !out.contains(&fid)
                {
                    out.push(fid);
                }
            }
        } else {
            let path = remainder.replace("::", "/");
            probe_rust_path(&join_dir(&cur_dir, &path), index, out);
        }
        return;
    }

    if let Some(rest) = spec.strip_prefix("self::") {
        let path = rest.replace("::", "/");
        let cur_dir = rust_module_dir(importer_rel);
        probe_rust_path(&join_dir(&cur_dir, &path), index, out);
        if out.is_empty() {
            let p_dir = parent_dir(importer_rel);
            probe_rust_path(&join_dir(&p_dir, &path), index, out);
        }
        return;
    }

    // Bare path like `auth` or `my_crate::auth`
    let path = spec.replace("::", "/");
    probe_rust_path(&join_dir(&crate_src, &path), index, out);
    if !out.is_empty() {
        return;
    }
    let p_dir = parent_dir(importer_rel);
    probe_rust_path(&join_dir(&p_dir, &path), index, out);
    if !out.is_empty() {
        return;
    }
    // Strip leading crate name (e.g. `my_crate::auth::token` -> `auth/token`)
    if let Some((_, after_crate)) = spec.split_once("::") {
        let sub = after_crate.replace("::", "/");
        let suffix_rs = format!("/src/{sub}.rs");
        let suffix_mod = format!("/src/{sub}/mod.rs");
        for (rel, &fid) in &index.file_id_by_rel {
            if rel.ends_with(&suffix_rs)
                || rel.ends_with(&suffix_mod)
                || rel == &format!("src/{sub}.rs")
                || rel == &format!("src/{sub}/mod.rs")
            {
                out.push(fid);
            }
        }
    }
}

fn probe_rust_path(base: &str, index: &RepoSymbolIndex, out: &mut Vec<i64>) {
    let base = normalize_rel_path(base);
    if base.is_empty() {
        return;
    }
    for cand in [format!("{base}.rs"), format!("{base}/mod.rs")] {
        if let Some(&fid) = index.file_id_by_rel.get(&cand)
            && !out.contains(&fid)
        {
            out.push(fid);
        }
    }
}

fn find_rust_crate_src(rel_path: &str) -> String {
    if let Some(pos) = rel_path.rfind("/src/") {
        return format!("{}/src", &rel_path[..pos]);
    }
    if rel_path.starts_with("src/") {
        return "src".to_string();
    }
    String::new()
}

fn rust_module_dir(rel_path: &str) -> String {
    let norm = normalize_rel_path(rel_path);
    let file_name = norm.rsplit('/').next().unwrap_or(&norm);
    if matches!(file_name, "mod.rs" | "lib.rs" | "main.rs") {
        parent_dir(&norm)
    } else if let Some(stem) = norm.strip_suffix(".rs") {
        stem.to_string()
    } else {
        parent_dir(&norm)
    }
}

fn resolve_python_module_files(
    importer_rel: &str,
    spec: &str,
    index: &RepoSymbolIndex,
    out: &mut Vec<i64>,
) {
    let dots = spec.bytes().take_while(|&b| b == b'.').count();
    let rest = &spec[dots..];

    if dots > 0 {
        let mut dir = parent_dir(importer_rel);
        for _ in 1..dots {
            dir = parent_dir(&dir);
        }
        let sub = rest.replace('.', "/");
        let base = if sub.is_empty() {
            dir
        } else {
            join_dir(&dir, &sub)
        };
        probe_python_path(&base, index, out);
        return;
    }

    let path = spec.replace('.', "/");
    probe_python_path(&path, index, out);
    if !out.is_empty() {
        return;
    }
    probe_python_path(&format!("src/{path}"), index, out);
    if !out.is_empty() {
        return;
    }
    let dir = parent_dir(importer_rel);
    if !dir.is_empty() {
        probe_python_path(&join_dir(&dir, &path), index, out);
        if !out.is_empty() {
            return;
        }
    }
    // Unique suffix fallback
    let suffix_py = format!("/{path}.py");
    let suffix_init = format!("/{path}/__init__.py");
    let matches: Vec<i64> = index
        .file_id_by_rel
        .iter()
        .filter(|(rel, _)| rel.ends_with(&suffix_py) || rel.ends_with(&suffix_init))
        .map(|(_, &fid)| fid)
        .collect();
    if matches.len() == 1 {
        out.push(matches[0]);
    }
}

fn probe_python_path(base: &str, index: &RepoSymbolIndex, out: &mut Vec<i64>) {
    let base = normalize_rel_path(base);
    if base.is_empty() {
        if let Some(&fid) = index.file_id_by_rel.get("__init__.py") {
            out.push(fid);
        }
        return;
    }
    for cand in [
        format!("{base}.py"),
        format!("{base}.pyi"),
        format!("{base}/__init__.py"),
    ] {
        if let Some(&fid) = index.file_id_by_rel.get(&cand)
            && !out.contains(&fid)
        {
            out.push(fid);
        }
    }
}

fn resolve_go_package_files(spec: &str, index: &RepoSymbolIndex, out: &mut Vec<i64>) {
    let norm = normalize_rel_path(spec);
    let segments: Vec<&str> = norm.split('/').filter(|s| !s.is_empty()).collect();
    // Try longest suffix first (e.g. `example.com/app/internal/auth` -> `internal/auth`, then `auth`)
    for start in 0..segments.len() {
        let candidate_dir = segments[start..].join("/");
        if let Some(fids) = index.files_by_dir.get(&candidate_dir) {
            let mut matched_non_test = Vec::new();
            let mut matched_all = Vec::new();
            for &fid in fids {
                if index.file_lang.get(&fid).is_some_and(|l| l == "go") {
                    matched_all.push(fid);
                    if index
                        .file_rel
                        .get(&fid)
                        .is_some_and(|r| !r.ends_with("_test.go"))
                    {
                        matched_non_test.push(fid);
                    }
                }
            }
            if !matched_non_test.is_empty() {
                out.extend(matched_non_test);
                return;
            }
            if !matched_all.is_empty() {
                out.extend(matched_all);
                return;
            }
        }
    }
}

fn parent_dir(rel_path: &str) -> String {
    match rel_path.rsplit_once('/') {
        Some((dir, _)) => dir.to_string(),
        None => String::new(),
    }
}

fn join_dir(dir: &str, sub: &str) -> String {
    let d = dir.trim_matches('/');
    let s = sub.trim_matches('/');
    if d.is_empty() {
        s.to_string()
    } else if s.is_empty() {
        d.to_string()
    } else {
        format!("{d}/{s}")
    }
}

fn join_rel_path(base_dir: &str, rel_spec: &str) -> String {
    let mut parts: Vec<&str> = base_dir.split('/').filter(|s| !s.is_empty()).collect();
    let normalized_spec = rel_spec.replace('\\', "/");
    for seg in normalized_spec.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    parts.join("/")
}
