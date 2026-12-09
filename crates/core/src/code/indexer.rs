use crate::code::extract::{
    ExtractedFile, ExtractedImport, extract_code_file, extract_repo_markdown,
};
use crate::code::lang::{Lang, is_repo_doc_markdown, is_skipped_dir_name, normalize_rel_path};
use crate::code::linker::{PendingEdgeMeta, resolve_source_edges};
use crate::db::Db;
use crate::error::{BrainError, Result};
use crate::text::{
    escape_like, join_rel_path, now_unix, strip_verbatim_prefix, validate_source_segment,
};
use crate::types::{IndexRepoParams, IndexReport, SourceKind};
use ignore::WalkBuilder;
use rayon::prelude::*;
use rusqlite::{Connection, OptionalExtension, params, params_from_iter, types::Value};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Instant, UNIX_EPOCH};

pub const MAX_FILE_BYTES: u64 = 1_048_576; // 1 MB
const BINARY_CHECK_BYTES: usize = 8192;
const WRITE_BATCH_SIZE: usize = 200;

#[derive(Debug, Clone)]
struct ExistingFileRow {
    id: i64,
    blake3: String,
    mtime_ns: i64,
    size_bytes: i64,
}

#[derive(Debug, Clone)]
enum DiscoveredKind {
    Code(Lang),
    DocMarkdown,
}

#[derive(Debug, Clone)]
struct CandidateFile {
    rel_path: String,
    abs_path: PathBuf,
    mtime_ns: i64,
    size_bytes: i64,
    kind: DiscoveredKind,
    existing_hash: Option<String>,
    is_existing_file: bool,
}

enum ParseOutcome {
    Parsed {
        file: Box<ExtractedFile>,
        is_existing_file: bool,
    },
    UnchangedContent {
        rel_path: String,
        mtime_ns: i64,
        size_bytes: i64,
    },
    SkippedBinaryOrInvalid,
}

#[derive(Default)]
struct DeleteTouchOut {
    affected_file_ids: HashSet<i64>,
    removed_symbol_names: HashSet<String>,
    files_removed: usize,
}

#[derive(Default)]
struct BatchWriteOut {
    affected_file_ids: HashSet<i64>,
    new_edges_meta: Vec<PendingEdgeMeta>,
    imports_by_file: Vec<(i64, Vec<ExtractedImport>)>,
    changed_symbol_names: HashSet<String>,
    files_indexed: usize,
    symbols_indexed: usize,
    edges_indexed: usize,
    chunks_indexed: usize,
    any_doc_indexed: bool,
}

/// Validate a repo source name (explicit or derived from directory basename).
/// Rejects reserved names `"vault"` and `"global"` (case-insensitive) and invalid path segments.
pub(crate) fn validate_repo_source_name(raw: &str) -> Result<String> {
    let valid = validate_source_segment(raw)?;
    if valid.eq_ignore_ascii_case("vault") || valid.eq_ignore_ascii_case("global") {
        return Err(BrainError::InvalidArgument(format!(
            "cannot register a code repository with reserved source name `{valid}`"
        )));
    }
    Ok(valid)
}

/// Index (or incrementally re-index) a repository directory.
pub fn index_repo(db: &Db, params: IndexRepoParams) -> Result<IndexReport> {
    let started = Instant::now();
    let raw_path = PathBuf::from(&params.path);
    let canon = fs::canonicalize(&raw_path).map_err(|e| {
        BrainError::InvalidPath(raw_path.clone(), format!("cannot access repo root: {e}"))
    })?;
    let root_path = strip_verbatim_prefix(&canon);
    if !root_path.is_dir() {
        return Err(BrainError::InvalidPath(
            root_path,
            "path is not a directory".into(),
        ));
    }

    let raw_source_name = params
        .name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| {
            root_path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("repo")
                .to_string()
        });
    let source_name = validate_repo_source_name(&raw_source_name)?;
    let root_str = root_path.to_string_lossy().to_string();

    let source_id = db.with_write_tx(|tx| {
        Db::ensure_named_source(tx, &source_name, SourceKind::Repo, &root_str)
    })?;

    // Load existing file records for 2-stage incremental skip & deleted-file pruning.
    let existing = load_existing_files(db, source_id)?;

    let mut report = IndexReport {
        source: source_name.clone(),
        root_path: root_str.clone(),
        ..Default::default()
    };

    let mut seen_rel_paths: HashSet<String> = HashSet::new();
    let mut candidates: Vec<CandidateFile> = Vec::new();

    let mut builder = WalkBuilder::new(&root_path);
    builder
        .hidden(true)
        .git_ignore(true)
        .git_global(true)
        .git_exclude(true)
        .ignore(true)
        .parents(true)
        .require_git(false)
        .filter_entry(|entry| {
            if entry.depth() == 0 {
                return true;
            }
            if entry.file_type().is_some_and(|ft| ft.is_dir())
                && let Some(name) = entry.file_name().to_str()
                && is_skipped_dir_name(name)
            {
                return false;
            }
            true
        });

    for entry_res in builder.build() {
        let Ok(entry) = entry_res else {
            continue;
        };
        if !entry.file_type().is_some_and(|ft| ft.is_file()) {
            continue;
        }
        let abs_path = entry.path().to_path_buf();
        let Ok(rel_os) = abs_path.strip_prefix(&root_path) else {
            continue;
        };
        let rel_path = normalize_rel_path(&rel_os.to_string_lossy());
        if rel_path.is_empty() {
            continue;
        }

        let kind = if let Some(lang) = Lang::from_path(&abs_path) {
            DiscoveredKind::Code(lang)
        } else if is_repo_doc_markdown(&rel_path) {
            DiscoveredKind::DocMarkdown
        } else {
            continue;
        };

        report.files_scanned += 1;

        let Ok(meta) = fs::metadata(&abs_path) else {
            continue;
        };
        let size_u64 = meta.len();
        if size_u64 > MAX_FILE_BYTES {
            report.files_skipped_ignored_or_large += 1;
            continue;
        }
        let size_bytes = size_u64 as i64;
        let mtime_ns = metadata_mtime_ns(&meta);

        seen_rel_paths.insert(rel_path.clone());

        let prev_row = existing.get(&rel_path);

        // Stage 1 skip: unchanged `(mtime_ns, size_bytes)` when not doing `--full`.
        if !params.full
            && let Some(prev) = prev_row
            && prev.mtime_ns == mtime_ns
            && prev.size_bytes == size_bytes
        {
            report.files_skipped_unchanged += 1;
            continue;
        }

        let existing_hash = if params.full {
            None
        } else {
            prev_row.map(|e| e.blake3.clone())
        };

        candidates.push(CandidateFile {
            rel_path,
            abs_path,
            mtime_ns,
            size_bytes,
            kind,
            existing_hash,
            is_existing_file: prev_row.is_some(),
        });
    }

    // Deleted files: present in DB for this source, no longer on disk (or now ignored/oversized).
    let deleted_file_ids: Vec<i64> = existing
        .iter()
        .filter(|(rel, _)| !seen_rel_paths.contains(*rel))
        .map(|(_, row)| row.id)
        .collect();

    apply_index_batch(
        db,
        source_id,
        &source_name,
        &root_path,
        candidates,
        deleted_file_ids,
        &mut report,
    )?;

    // Record current git HEAD commit + last_indexed_at.
    let head_commit = git_head_commit(&root_path).unwrap_or_default();
    let now = now_unix();
    db.with_write_tx(|tx| {
        tx.execute(
            "UPDATE sources SET head_commit = ?2, last_indexed_at = ?3 WHERE id = ?1",
            params![source_id, head_commit, now],
        )?;
        Ok(())
    })?;

    report.elapsed_ms = started.elapsed().as_millis() as u64;
    Ok(report)
}

/// Incrementally re-index (or prune) a specific subset of repository-relative paths.
/// Used by lazy `ensure_fresh` and the `notify` file watcher.
/// Queries ONLY the requested paths from `files`, skips re-hashing when `(mtime_ns, size_bytes)`
/// is unchanged, skips empty write txns, and updates `head_commit` when it has moved.
pub fn index_specific_paths(
    db: &Db,
    source_id: i64,
    source_name: &str,
    root_path: &Path,
    rel_paths: &[String],
) -> Result<IndexReport> {
    let started = Instant::now();
    let clean_root = strip_verbatim_prefix(root_path);
    let mut report = IndexReport {
        source: source_name.to_string(),
        root_path: clean_root.to_string_lossy().to_string(),
        ..Default::default()
    };

    let mut unique_paths: Vec<String> = Vec::new();
    let mut dedup: HashSet<String> = HashSet::new();
    for raw in rel_paths {
        let norm = normalize_rel_path(raw);
        if !norm.is_empty() && dedup.insert(norm.clone()) {
            unique_paths.push(norm);
        }
    }

    // Load ONLY the requested paths from `files` (instead of scanning all rows for this source).
    let existing = load_existing_files_subset(db, source_id, &unique_paths)?;

    let mut candidates = Vec::new();
    let mut deleted_file_ids = Vec::new();

    for rel_path in unique_paths {
        // Never index paths inside skipped directories.
        if rel_path.split('/').any(is_skipped_dir_name) {
            continue;
        }
        let abs_path = join_rel_path(&clean_root, &rel_path);
        let prev_row = existing.get(&rel_path);

        if !abs_path.exists() || !abs_path.is_file() {
            if let Some(prev) = prev_row {
                deleted_file_ids.push(prev.id);
            }
            continue;
        }

        let kind = if let Some(lang) = Lang::from_path(&abs_path) {
            DiscoveredKind::Code(lang)
        } else if is_repo_doc_markdown(&rel_path) {
            DiscoveredKind::DocMarkdown
        } else {
            continue;
        };

        report.files_scanned += 1;

        let Ok(meta) = fs::metadata(&abs_path) else {
            continue;
        };
        let size_u64 = meta.len();
        if size_u64 > MAX_FILE_BYTES {
            report.files_skipped_ignored_or_large += 1;
            if let Some(prev) = prev_row {
                deleted_file_ids.push(prev.id);
            }
            continue;
        }

        let mtime_ns = metadata_mtime_ns(&meta);
        let size_bytes = size_u64 as i64;

        // Stage 1 skip: unchanged `(mtime_ns, size_bytes)` avoids re-hashing persistently dirty files.
        if let Some(prev) = prev_row
            && prev.mtime_ns == mtime_ns
            && prev.size_bytes == size_bytes
        {
            report.files_skipped_unchanged += 1;
            continue;
        }

        candidates.push(CandidateFile {
            rel_path,
            abs_path,
            mtime_ns,
            size_bytes,
            kind,
            existing_hash: prev_row.map(|e| e.blake3.clone()),
            is_existing_file: prev_row.is_some(),
        });
    }

    let did_work = if !candidates.is_empty() || !deleted_file_ids.is_empty() {
        apply_index_batch(
            db,
            source_id,
            source_name,
            &clean_root,
            candidates,
            deleted_file_ids,
            &mut report,
        )?;
        report.files_indexed > 0 || report.files_removed > 0
    } else {
        false
    };

    // Update `head_commit` only if work was done OR `head_commit` actually changed (skip empty write txns).
    let current_head = git_head_commit(&clean_root).unwrap_or_default();
    let stored_head = load_source_head_commit(db, source_id)?;
    if did_work || (!current_head.is_empty() && current_head != stored_head) {
        let now = now_unix();
        db.with_write_tx(|tx| {
            tx.execute(
                "UPDATE sources SET head_commit = ?2, last_indexed_at = ?3 WHERE id = ?1",
                params![source_id, current_head, now],
            )?;
            Ok(())
        })?;
    }

    report.elapsed_ms = started.elapsed().as_millis() as u64;
    Ok(report)
}

fn apply_index_batch(
    db: &Db,
    source_id: i64,
    source_name: &str,
    root_path: &Path,
    candidates: Vec<CandidateFile>,
    deleted_file_ids: Vec<i64>,
    report: &mut IndexReport,
) -> Result<()> {
    // -----------------------------------------------------------------------
    // Phase 1: Parallel read + binary check + blake3 + AST/Markdown extraction
    // Zero SQLite locks held during this phase!
    // -----------------------------------------------------------------------
    let outcomes: Vec<ParseOutcome> = candidates
        .into_par_iter()
        .map(|cand| parse_candidate(source_name, cand))
        .collect();

    let mut parsed_files: Vec<(ExtractedFile, bool)> = Vec::new();
    let mut mtime_touch_only: Vec<(String, i64, i64)> = Vec::new();

    for outcome in outcomes {
        match outcome {
            ParseOutcome::Parsed {
                file,
                is_existing_file,
            } => parsed_files.push((*file, is_existing_file)),
            ParseOutcome::UnchangedContent {
                rel_path,
                mtime_ns,
                size_bytes,
            } => {
                report.files_skipped_unchanged += 1;
                mtime_touch_only.push((rel_path, mtime_ns, size_bytes));
            }
            ParseOutcome::SkippedBinaryOrInvalid => {
                report.files_skipped_ignored_or_large += 1;
            }
        }
    }

    // -----------------------------------------------------------------------
    // Phase 2: Batched SQLite writes (~200 files/batch)
    // Pure retry-safe closures: accumulate into local structs and merge ONLY
    // after `with_write_tx` commits cleanly.
    // -----------------------------------------------------------------------
    let mut affected_file_ids: HashSet<i64> = HashSet::new();
    let mut new_edges_meta: Vec<PendingEdgeMeta> = Vec::new();
    let mut imports_by_file: HashMap<i64, Vec<ExtractedImport>> = HashMap::new();
    let mut changed_symbol_names: HashSet<String> = HashSet::new();
    let mut any_doc_indexed = false;
    let now = now_unix();

    // 2a) Prune deleted files (+ their stale embeddings) & touch mtime-only files
    if !deleted_file_ids.is_empty() || !mtime_touch_only.is_empty() {
        let del_out = db.with_write_tx(|tx| {
            let mut local = DeleteTouchOut::default();
            for &fid in &deleted_file_ids {
                record_incoming_edge_files(tx, source_id, fid, &mut local.affected_file_ids)?;
                // Collect removed symbol names so unique_export resolution can re-evaluate.
                {
                    let mut sym_stmt = tx.prepare_cached(
                        "SELECT DISTINCT name FROM symbols WHERE file_id = ?1",
                    )?;
                    let rows = sym_stmt.query_map(params![fid], |r| r.get::<_, String>(0))?;
                    for r in rows {
                        local.removed_symbol_names.insert(r?);
                    }
                }
                delete_file_embeddings(tx, fid)?;
                tx.execute("DELETE FROM files WHERE id = ?1", params![fid])?;
                local.files_removed += 1;
            }
            let mut touch_stmt = tx.prepare_cached(
                "UPDATE files SET mtime_ns = ?1, size_bytes = ?2, indexed_at = ?3
                 WHERE source_id = ?4 AND rel_path = ?5",
            )?;
            for (rel, mtime_ns, size_bytes) in &mtime_touch_only {
                touch_stmt.execute(params![mtime_ns, size_bytes, now, source_id, rel])?;
            }
            Ok(local)
        })?;
        affected_file_ids.extend(del_out.affected_file_ids);
        changed_symbol_names.extend(del_out.removed_symbol_names);
        report.files_removed += del_out.files_removed;
    }

    // 2b) Upsert parsed files in batches of WRITE_BATCH_SIZE
    for batch in parsed_files.chunks(WRITE_BATCH_SIZE) {
        let batch_out = db.with_write_tx(|tx| {
            let mut local = BatchWriteOut::default();
            for (ef, is_existing_file) in batch {
                let file_id = upsert_file_row(tx, source_id, ef, now)?;

                // Track prior symbols for existing files to compute minimal `changed_symbol_names`
                // and skip `record_incoming_edge_files` + embedding deletion for brand-new files.
                let mut old_sym_sigs: HashSet<(String, bool)> = HashSet::new();
                if *is_existing_file {
                    record_incoming_edge_files(tx, source_id, file_id, &mut local.affected_file_ids)?;
                    {
                        let mut old_stmt = tx.prepare_cached(
                            "SELECT name, is_exported FROM symbols WHERE file_id = ?1",
                        )?;
                        let rows = old_stmt.query_map(params![file_id], |r| {
                            Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)? != 0))
                        })?;
                        for r in rows {
                            old_sym_sigs.insert(r?);
                        }
                    }
                    delete_file_embeddings(tx, file_id)?;
                    tx.execute("DELETE FROM symbol_edges WHERE file_id = ?1", params![file_id])?;
                    tx.execute("DELETE FROM symbols WHERE file_id = ?1", params![file_id])?;
                }

                // Insert symbols
                let mut local_to_db_id: Vec<i64> = Vec::with_capacity(ef.symbols.len());
                let mut new_sym_sigs: HashSet<(String, bool)> = HashSet::with_capacity(ef.symbols.len());
                {
                    let mut sym_stmt = tx.prepare_cached(
                        "INSERT INTO symbols(
                            file_id, source_id, name, qualified_name, kind,
                            signature, doc_comment, ident_tokens, start_line, end_line, is_exported
                         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                    )?;
                    for sym in &ef.symbols {
                        sym_stmt.execute(params![
                            file_id,
                            source_id,
                            sym.name,
                            sym.qualified_name,
                            sym.kind,
                            sym.signature,
                            sym.doc_comment,
                            sym.ident_tokens,
                            sym.start_line,
                            sym.end_line,
                            if sym.is_exported { 1i64 } else { 0i64 },
                        ])?;
                        let sym_id = tx.last_insert_rowid();
                        local_to_db_id.push(sym_id);
                        let sig = (sym.name.clone(), sym.is_exported);
                        if !old_sym_sigs.contains(&sig) {
                            local.changed_symbol_names.insert(sym.name.clone());
                        }
                        new_sym_sigs.insert(sig);
                    }
                }
                for (old_name, old_exp) in old_sym_sigs {
                    if !new_sym_sigs.contains(&(old_name.clone(), old_exp)) {
                        local.changed_symbol_names.insert(old_name);
                    }
                }
                local.symbols_indexed += ef.symbols.len();

                // Insert edges (unresolved initially; resolved in Phase 3)
                {
                    let mut edge_stmt = tx.prepare_cached(
                        "INSERT INTO symbol_edges(
                            source_id, caller_symbol_id, callee_name, callee_symbol_id,
                            file_id, line, kind, confidence
                         ) VALUES (?1, ?2, ?3, NULL, ?4, ?5, ?6, 'name_match')",
                    )?;
                    for edge in &ef.edges {
                        let caller_symbol_id = edge
                            .caller_local_idx
                            .and_then(|idx| local_to_db_id.get(idx).copied());
                        edge_stmt.execute(params![
                            source_id,
                            caller_symbol_id,
                            edge.callee_name,
                            file_id,
                            edge.line,
                            edge.kind,
                        ])?;
                        let edge_id = tx.last_insert_rowid();
                        local.new_edges_meta.push(PendingEdgeMeta {
                            edge_id,
                            file_id,
                            caller_symbol_id,
                            callee_name: edge.callee_name.clone(),
                            qualifier: edge.qualifier.clone(),
                            kind: edge.kind.to_string(),
                            line: edge.line,
                        });
                    }
                }
                local.edges_indexed += ef.edges.len();

                if !ef.imports.is_empty() {
                    local.imports_by_file.push((file_id, ef.imports.clone()));
                }

                // Upsert repo doc page preserving `pages.id` across edits!
                if let Some(ref doc) = ef.doc_page {
                    local.any_doc_indexed = true;
                    tx.execute(
                        "INSERT INTO pages(
                            slug, source_id, file_id, title, kind,
                            tags_json, frontmatter_json, summary, updated_at
                         ) VALUES (?1, ?2, ?3, ?4, 'doc', '[]', '{}', ?5, ?6)
                         ON CONFLICT(slug) DO UPDATE SET
                            source_id = excluded.source_id,
                            file_id = excluded.file_id,
                            title = excluded.title,
                            kind = 'doc',
                            summary = excluded.summary,
                            updated_at = excluded.updated_at",
                        params![doc.slug, source_id, file_id, doc.title, doc.summary, now],
                    )?;
                    let page_id: i64 = tx.query_row(
                        "SELECT id FROM pages WHERE slug = ?1",
                        params![doc.slug],
                        |r| r.get(0),
                    )?;

                    // Delete stale chunk embeddings for this page (in case page_id matched by slug),
                    // then replace chunks & outgoing links without deleting `pages` row itself.
                    tx.execute(
                        "DELETE FROM embeddings
                         WHERE target_kind = 'chunk'
                           AND target_id IN (SELECT id FROM chunks WHERE page_id = ?1 OR file_id = ?2)",
                        params![page_id, file_id],
                    )?;
                    tx.execute(
                        "DELETE FROM chunks WHERE page_id = ?1 OR file_id = ?2",
                        params![page_id, file_id],
                    )?;
                    tx.execute("DELETE FROM links WHERE src_page_id = ?1", params![page_id])?;

                    // Backfill incoming links targeting this doc page's slug.
                    tx.execute(
                        "UPDATE links SET dst_page_id = ?1
                         WHERE dst_slug = ?2 AND dst_page_id IS NULL",
                        params![page_id, doc.slug],
                    )?;

                    {
                        let mut chunk_stmt = tx.prepare_cached(
                            "INSERT INTO chunks(
                                page_id, file_id, source_id, title, heading_path,
                                start_line, end_line, content, ident_tokens, token_count, blake3
                             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                        )?;
                        for ch in &doc.chunks {
                            chunk_stmt.execute(params![
                                page_id,
                                file_id,
                                source_id,
                                ch.title,
                                ch.heading_path,
                                ch.start_line,
                                ch.end_line,
                                ch.content,
                                ch.ident_tokens,
                                ch.token_count,
                                ch.blake3,
                            ])?;
                        }
                    }
                    local.chunks_indexed += doc.chunks.len();

                    if !doc.code_refs.is_empty() {
                        let mut link_stmt = tx.prepare_cached(
                            "INSERT INTO links(src_page_id, dst_slug, dst_page_id, dst_symbol, dst_symbol_id, kind, context)
                             VALUES (?1, NULL, NULL, ?2, NULL, 'code_ref', ?3)",
                        )?;
                        for (sym_ref, ctx) in &doc.code_refs {
                            link_stmt.execute(params![page_id, sym_ref, ctx])?;
                        }
                    }
                } else if *is_existing_file {
                    tx.execute("DELETE FROM chunks WHERE file_id = ?1", params![file_id])?;
                    tx.execute("DELETE FROM pages WHERE file_id = ?1", params![file_id])?;
                }

                local.files_indexed += 1;
            }
            Ok(local)
        })?;

        // Merge batch output ONLY after transaction committed!
        affected_file_ids.extend(batch_out.affected_file_ids);
        new_edges_meta.extend(batch_out.new_edges_meta);
        for (fid, imps) in batch_out.imports_by_file {
            imports_by_file.insert(fid, imps);
        }
        changed_symbol_names.extend(batch_out.changed_symbol_names);
        report.files_indexed += batch_out.files_indexed;
        report.symbols_indexed += batch_out.symbols_indexed;
        report.edges_indexed += batch_out.edges_indexed;
        report.chunks_indexed += batch_out.chunks_indexed;
        any_doc_indexed |= batch_out.any_doc_indexed;
    }

    // -----------------------------------------------------------------------
    // Phase 3: Cross-file Linker + Vault/Doc `links.dst_symbol_id` Backfill
    // -----------------------------------------------------------------------
    let need_link = !new_edges_meta.is_empty()
        || !affected_file_ids.is_empty()
        || !changed_symbol_names.is_empty();
    if need_link {
        report.edges_resolved = resolve_source_edges(
            db,
            source_id,
            root_path,
            new_edges_meta,
            imports_by_file,
            affected_file_ids,
            &changed_symbol_names,
        )?;
    }
    if need_link || any_doc_indexed {
        backfill_link_symbols(db, source_id)?;
    }

    Ok(())
}

fn delete_file_embeddings(tx: &rusqlite::Transaction<'_>, file_id: i64) -> Result<()> {
    tx.execute(
        "DELETE FROM embeddings
         WHERE target_kind = 'symbol'
           AND target_id IN (SELECT id FROM symbols WHERE file_id = ?1)",
        params![file_id],
    )?;
    tx.execute(
        "DELETE FROM embeddings
         WHERE target_kind = 'chunk'
           AND target_id IN (SELECT id FROM chunks WHERE file_id = ?1)",
        params![file_id],
    )?;
    Ok(())
}

fn parse_candidate(source_name: &str, cand: CandidateFile) -> ParseOutcome {
    let Ok(bytes) = fs::read(&cand.abs_path) else {
        return ParseOutcome::SkippedBinaryOrInvalid;
    };
    if bytes.len() as u64 > MAX_FILE_BYTES {
        return ParseOutcome::SkippedBinaryOrInvalid;
    }
    // Binary file guard: reject files with NUL bytes in first 8 KB.
    let probe_len = bytes.len().min(BINARY_CHECK_BYTES);
    if bytes[..probe_len].contains(&0u8) {
        return ParseOutcome::SkippedBinaryOrInvalid;
    }

    let blake3_hex = blake3::hash(&bytes).to_hex().to_string();

    // Stage 2 skip: content hash unchanged.
    if cand
        .existing_hash
        .as_deref()
        .is_some_and(|prev| prev == blake3_hex)
    {
        return ParseOutcome::UnchangedContent {
            rel_path: cand.rel_path,
            mtime_ns: cand.mtime_ns,
            size_bytes: cand.size_bytes,
        };
    }

    let text = String::from_utf8_lossy(&bytes);
    let extracted = match cand.kind {
        DiscoveredKind::Code(lang) => extract_code_file(
            &cand.rel_path,
            lang,
            &text,
            blake3_hex,
            cand.mtime_ns,
            cand.size_bytes,
        ),
        DiscoveredKind::DocMarkdown => extract_repo_markdown(
            source_name,
            &cand.rel_path,
            &text,
            blake3_hex,
            cand.mtime_ns,
            cand.size_bytes,
        ),
    };
    ParseOutcome::Parsed {
        file: Box::new(extracted),
        is_existing_file: cand.is_existing_file,
    }
}

fn load_existing_files(db: &Db, source_id: i64) -> Result<HashMap<String, ExistingFileRow>> {
    let conn = db.connect()?;
    let mut stmt = conn.prepare(
        "SELECT id, rel_path, blake3, mtime_ns, size_bytes FROM files WHERE source_id = ?1",
    )?;
    let rows = stmt.query_map(params![source_id], |row| {
        Ok((
            row.get::<_, String>(1)?,
            ExistingFileRow {
                id: row.get(0)?,
                blake3: row.get(2)?,
                mtime_ns: row.get(3)?,
                size_bytes: row.get(4)?,
            },
        ))
    })?;
    let mut map = HashMap::new();
    for r in rows {
        let (rel, info) = r?;
        map.insert(normalize_rel_path(&rel), info);
    }
    Ok(map)
}

fn load_existing_files_subset(
    db: &Db,
    source_id: i64,
    rel_paths: &[String],
) -> Result<HashMap<String, ExistingFileRow>> {
    let mut map = HashMap::new();
    if rel_paths.is_empty() {
        return Ok(map);
    }
    let conn = db.connect()?;
    for chunk in rel_paths.chunks(400) {
        let placeholders = vec!["?"; chunk.len()].join(", ");
        let sql = format!(
            "SELECT id, rel_path, blake3, mtime_ns, size_bytes
             FROM files
             WHERE source_id = ? AND rel_path IN ({placeholders})"
        );
        let mut vals = Vec::with_capacity(chunk.len() + 1);
        vals.push(Value::Integer(source_id));
        for p in chunk {
            vals.push(Value::Text(p.clone()));
        }
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(params_from_iter(vals), |row| {
            Ok((
                row.get::<_, String>(1)?,
                ExistingFileRow {
                    id: row.get(0)?,
                    blake3: row.get(2)?,
                    mtime_ns: row.get(3)?,
                    size_bytes: row.get(4)?,
                },
            ))
        })?;
        for r in rows {
            let (rel, info) = r?;
            map.insert(normalize_rel_path(&rel), info);
        }
    }
    Ok(map)
}

fn load_source_head_commit(db: &Db, source_id: i64) -> Result<String> {
    let conn = db.connect()?;
    let head: Option<String> = conn
        .query_row(
            "SELECT head_commit FROM sources WHERE id = ?1",
            params![source_id],
            |r| r.get(0),
        )
        .optional()?;
    Ok(head.unwrap_or_default())
}

fn upsert_file_row(
    tx: &rusqlite::Transaction<'_>,
    source_id: i64,
    ef: &ExtractedFile,
    now: i64,
) -> Result<i64> {
    tx.execute(
        "INSERT INTO files(source_id, rel_path, blake3, mtime_ns, size_bytes, lang, indexed_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
         ON CONFLICT(source_id, rel_path) DO UPDATE SET
            blake3 = excluded.blake3,
            mtime_ns = excluded.mtime_ns,
            size_bytes = excluded.size_bytes,
            lang = excluded.lang,
            indexed_at = excluded.indexed_at",
        params![
            source_id,
            ef.rel_path,
            ef.blake3,
            ef.mtime_ns,
            ef.size_bytes,
            ef.lang,
            now
        ],
    )?;
    let id: i64 = tx.query_row(
        "SELECT id FROM files WHERE source_id = ?1 AND rel_path = ?2",
        params![source_id, ef.rel_path],
        |r| r.get(0),
    )?;
    Ok(id)
}

fn record_incoming_edge_files(
    tx: &rusqlite::Transaction<'_>,
    source_id: i64,
    target_file_id: i64,
    affected: &mut HashSet<i64>,
) -> Result<()> {
    let mut stmt = tx.prepare_cached(
        "SELECT DISTINCT e.file_id
         FROM symbols s
         CROSS JOIN symbol_edges e ON e.callee_symbol_id = s.id
         WHERE s.file_id = ?2 AND e.source_id = ?1 AND e.file_id != ?2",
    )?;
    let rows = stmt.query_map(params![source_id, target_file_id], |r| r.get::<_, i64>(0))?;
    for r in rows {
        affected.insert(r?);
    }
    Ok(())
}

/// Backfill `links.dst_symbol_id` across vault & doc pages wherever `links.dst_symbol`
/// is unresolved (`dst_symbol_id IS NULL`). Resolves on a read connection first and opens
/// a short write transaction only when there are concrete updates to apply.
pub fn backfill_link_symbols(db: &Db, preferred_source_id: i64) -> Result<()> {
    let updates: Vec<(i64, i64)> = {
        let conn = db.connect()?;
        let mut pending: Vec<(i64, i64, String)> = Vec::new();
        {
            let mut stmt = conn.prepare(
                "SELECT l.id, p.source_id, l.dst_symbol
                 FROM links l
                 JOIN pages p ON p.id = l.src_page_id
                 WHERE l.dst_symbol IS NOT NULL
                   AND l.dst_symbol != ''
                   AND l.dst_symbol_id IS NULL",
            )?;
            let rows = stmt.query_map([], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, String>(2)?,
                ))
            })?;
            for r in rows {
                pending.push(r?);
            }
        }

        if pending.is_empty() {
            return Ok(());
        }

        let mut resolved = Vec::new();
        for (link_id, page_source_id, dst_symbol) in pending {
            if let Some(matched_id) =
                resolve_link_symbol(&conn, &dst_symbol, page_source_id, preferred_source_id)?
            {
                resolved.push((link_id, matched_id));
            }
        }
        resolved
    };

    if updates.is_empty() {
        return Ok(());
    }

    for batch in updates.chunks(1000) {
        db.with_write_tx(|tx| {
            let mut upd = tx.prepare_cached(
                "UPDATE links SET dst_symbol_id = ?1 WHERE id = ?2 AND dst_symbol_id IS NULL",
            )?;
            for &(link_id, matched_id) in batch {
                upd.execute(params![matched_id, link_id])?;
            }
            Ok(())
        })?;
    }
    Ok(())
}

fn resolve_link_symbol(
    conn: &Connection,
    dst_symbol: &str,
    page_source_id: i64,
    preferred_source_id: i64,
) -> Result<Option<i64>> {
    // Normalize dotted references like `AuthService.verify` -> `AuthService::verify`
    let normalized = if !dst_symbol.contains('/') && dst_symbol.contains('.') {
        dst_symbol.replace('.', "::")
    } else {
        dst_symbol.to_string()
    };

    // 1. Exact qualified_name match
    for cand in [dst_symbol, normalized.as_str()] {
        if let Some(id) = conn
            .query_row(
                "SELECT id FROM symbols
                 WHERE qualified_name = ?1
                 ORDER BY (source_id = ?2) DESC, (source_id = ?3) DESC, is_exported DESC, id ASC
                 LIMIT 1",
                params![cand, page_source_id, preferred_source_id],
                |r| r.get::<_, i64>(0),
            )
            .optional()?
        {
            return Ok(Some(id));
        }
    }

    // 2. Suffix qualified_name match when `::` is present (e.g. `AuthService::verify` or `AuthService.verify`)
    if normalized.contains("::") {
        let pattern = format!("%::{}", escape_like(&normalized));
        if let Some(id) = conn
            .query_row(
                "SELECT id FROM symbols
                 WHERE qualified_name LIKE ?1 ESCAPE '\\'
                 ORDER BY (source_id = ?2) DESC, (source_id = ?3) DESC, is_exported DESC, id ASC
                 LIMIT 1",
                params![pattern, page_source_id, preferred_source_id],
                |r| r.get::<_, i64>(0),
            )
            .optional()?
        {
            return Ok(Some(id));
        }
    }

    // 3. Exact symbol name match
    if let Some(id) = conn
        .query_row(
            "SELECT id FROM symbols
             WHERE name = ?1
             ORDER BY (source_id = ?2) DESC, (source_id = ?3) DESC, is_exported DESC, id ASC
             LIMIT 1",
            params![dst_symbol, page_source_id, preferred_source_id],
            |r| r.get::<_, i64>(0),
        )
        .optional()?
    {
        return Ok(Some(id));
    }

    Ok(None)
}

fn metadata_mtime_ns(meta: &fs::Metadata) -> i64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos().min(i64::MAX as u128) as i64)
        .unwrap_or(0)
}

pub(crate) fn git_head_commit(root_path: &Path) -> Option<String> {
    let clean_root = strip_verbatim_prefix(root_path);
    let output = Command::new("git")
        .arg("-C")
        .arg(&clean_root)
        .args(["rev-parse", "HEAD"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let s = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if s.is_empty() { None } else { Some(s) }
}
