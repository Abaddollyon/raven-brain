pub mod chunker;
pub mod frontmatter;
pub mod links;

use crate::db::{Db, VAULT_SOURCE_NAME};
use crate::error::{BrainError, Result};
use crate::text::{estimate_tokens, normalize_slug, now_unix, split_identifiers};
use crate::types::*;
use crate::vault::chunker::{MarkdownChunk, chunk_markdown};
use crate::vault::frontmatter::{Frontmatter, parse_frontmatter, render_markdown};
use crate::vault::links::{ExtractedLink, extract_links};
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Instant, UNIX_EPOCH};

const GLOBAL_DIR: &str = "global";
const FACTS_JSONL_NAME: &str = "facts.jsonl";

static TMP_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Normalize and validate an optional source name for vault storage.
/// Returns `(db_source_name, vault_subdir_name)`.
fn resolve_source_folder(source: Option<&str>) -> Result<(String, String)> {
    let Some(raw) = source.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok((VAULT_SOURCE_NAME.to_string(), GLOBAL_DIR.to_string()));
    };
    if raw.eq_ignore_ascii_case(VAULT_SOURCE_NAME) || raw.eq_ignore_ascii_case(GLOBAL_DIR) {
        return Ok((VAULT_SOURCE_NAME.to_string(), GLOBAL_DIR.to_string()));
    }
    validate_source_segment(raw)?;
    Ok((raw.to_string(), raw.to_string()))
}

fn validate_source_segment(seg: &str) -> Result<()> {
    if seg.is_empty()
        || seg.len() > 80
        || seg == "."
        || seg == ".."
        || seg.starts_with('.')
        || seg.contains("..")
        || seg.contains('/')
        || seg.contains('\\')
        || seg.contains('\0')
        || !seg
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err(BrainError::InvalidArgument(format!(
            "invalid source name `{seg}`"
        )));
    }
    Ok(())
}

/// Resolve and verify that `vault_dir.join(rel_path)` stays strictly inside canonical `vault_dir`.
/// Creates parent directories if `create_parents` is true.
fn safe_vault_path(vault_dir: &Path, rel_path: &str, create_parents: bool) -> Result<PathBuf> {
    fs::create_dir_all(vault_dir)?;
    let canon_vault = fs::canonicalize(vault_dir)?;

    let rel = Path::new(rel_path);
    if rel.is_absolute() {
        return Err(BrainError::InvalidPath(
            rel.to_path_buf(),
            "vault path must be relative".into(),
        ));
    }
    for comp in rel.components() {
        match comp {
            Component::Normal(_) => {}
            _ => {
                return Err(BrainError::InvalidPath(
                    rel.to_path_buf(),
                    "vault path cannot contain traversal or root components".into(),
                ));
            }
        }
    }

    let target = vault_dir.join(rel);
    let Some(parent) = target.parent() else {
        return Err(BrainError::InvalidPath(
            target,
            "missing parent directory".into(),
        ));
    };

    if create_parents {
        fs::create_dir_all(parent)?;
    }

    if parent.exists() {
        let canon_parent = fs::canonicalize(parent)?;
        if !canon_parent.starts_with(&canon_vault) {
            return Err(BrainError::InvalidPath(
                target,
                "canonical parent path escapes vault directory".into(),
            ));
        }
        // If target already exists (e.g. symlink), ensure its canonical path also stays in vault.
        if (target.exists() || target.symlink_metadata().is_ok())
            && target
                .symlink_metadata()
                .map(|m| m.file_type().is_symlink())
                .unwrap_or(false)
        {
            let canon_target = fs::canonicalize(&target).map_err(|_| {
                BrainError::InvalidPath(target.clone(), "broken or escaping symlink".into())
            })?;
            if !canon_target.starts_with(&canon_vault) {
                return Err(BrainError::InvalidPath(
                    target,
                    "symlink target escapes vault directory".into(),
                ));
            }
        }
        let file_name = target.file_name().ok_or_else(|| {
            BrainError::InvalidPath(target.clone(), "missing file name".into())
        })?;
        Ok(canon_parent.join(file_name))
    } else {
        Ok(target)
    }
}

/// Write `bytes` atomically (`tmp` + `sync_all` + `rename`) into `target`.
fn atomic_write(target: &Path, bytes: &[u8]) -> Result<()> {
    let parent = target.parent().ok_or_else(|| {
        BrainError::InvalidPath(target.to_path_buf(), "missing parent directory".into())
    })?;
    let fname = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("page.md");
    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".{fname}.{}.{seq}.tmp", std::process::id()));

    let write_res = (|| -> Result<()> {
        let mut f = File::create(&tmp_path)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    if let Err(err) = fs::rename(&tmp_path, target) {
        let _ = fs::remove_file(&tmp_path);
        return Err(BrainError::Io(err));
    }

    Ok(())
}

fn file_mtime_ns_and_size(path: &Path) -> Result<(i64, i64)> {
    let meta = fs::metadata(path)?;
    let size = meta.len() as i64;
    let mtime_ns = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos().min(i64::MAX as u128) as i64)
        .unwrap_or(0);
    Ok((mtime_ns, size))
}

fn derive_summary(explicit: Option<&str>, body: &str) -> String {
    if let Some(s) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        return s.to_string();
    }
    let mut in_fence = false;
    for raw_line in body.lines() {
        let line = raw_line.trim();
        if line.starts_with("```") || line.starts_with("~~~") {
            in_fence = !in_fence;
            continue;
        }
        if in_fence || line.is_empty() || line.starts_with('#') || line == "---" {
            continue;
        }
        let cleaned = line
            .trim_start_matches(['-', '*', '>', ' '])
            .trim();
        if !cleaned.is_empty() {
            if cleaned.chars().count() <= 200 {
                return cleaned.to_string();
            }
            let mut out: String = cleaned.chars().take(199).collect();
            out.push('…');
            return out;
        }
    }
    String::new()
}

fn derive_title_from_body_or_slug(body: &str, slug: &str) -> String {
    for line in body.lines() {
        let trimmed = line.trim();
        if let Some(h1) = trimmed.strip_prefix("# ") {
            let t = h1.trim();
            if !t.is_empty() {
                return t.to_string();
            }
        }
    }
    slug.rsplit('/').next().unwrap_or(slug).to_string()
}

fn ensure_vault_source_id(tx: &Transaction<'_>, vault_dir: &Path) -> Result<i64> {
    if let Some(id) = Db::resolve_source_id(tx, VAULT_SOURCE_NAME)? {
        return Ok(id);
    }
    Db::ensure_named_source(
        tx,
        VAULT_SOURCE_NAME,
        SourceKind::Vault,
        &vault_dir.to_string_lossy(),
    )
}

fn ensure_logical_source_id(
    tx: &Transaction<'_>,
    vault_dir: &Path,
    source_name: &str,
) -> Result<i64> {
    if let Some(id) = Db::resolve_source_id(tx, source_name)? {
        return Ok(id);
    }
    let root = if source_name == VAULT_SOURCE_NAME {
        vault_dir.to_path_buf()
    } else {
        vault_dir.join(source_name)
    };
    Db::ensure_named_source(tx, source_name, SourceKind::Vault, &root.to_string_lossy())
}

struct PageIndexInput {
    slug: String,
    source_name: String,
    rel_path: String,
    title: String,
    kind: PageKind,
    tags: Vec<String>,
    summary: String,
    frontmatter_json: String,
    blake3: String,
    mtime_ns: i64,
    size_bytes: i64,
    chunks: Vec<MarkdownChunk>,
    links: Vec<ExtractedLink>,
    updated_at: i64,
}

fn upsert_page_in_tx(
    tx: &Transaction<'_>,
    vault_dir: &Path,
    input: &PageIndexInput,
) -> Result<(PageSummary, Option<String>)> {
    let vault_source_id = ensure_vault_source_id(tx, vault_dir)?;
    let logical_source_id = ensure_logical_source_id(tx, vault_dir, &input.source_name)?;

    // Check if an existing page with this slug lives at a different file path.
    let existing_file: Option<(Option<i64>, Option<String>)> = tx
        .query_row(
            "SELECT p.file_id, f.rel_path
             FROM pages p
             LEFT JOIN files f ON f.id = p.file_id
             WHERE p.slug = ?1",
            params![input.slug],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;

    // Upsert `files` under `vault_source_id` so repo indexers never prune vault files.
    tx.execute(
        "INSERT INTO files(source_id, rel_path, blake3, mtime_ns, size_bytes, lang, indexed_at)
         VALUES (?1, ?2, ?3, ?4, ?5, 'markdown', ?6)
         ON CONFLICT(source_id, rel_path) DO UPDATE SET
             blake3 = excluded.blake3,
             mtime_ns = excluded.mtime_ns,
             size_bytes = excluded.size_bytes,
             lang = 'markdown',
             indexed_at = excluded.indexed_at",
        params![
            vault_source_id,
            input.rel_path,
            input.blake3,
            input.mtime_ns,
            input.size_bytes,
            input.updated_at
        ],
    )?;
    let file_id: i64 = tx.query_row(
        "SELECT id FROM files WHERE source_id = ?1 AND rel_path = ?2",
        params![vault_source_id, input.rel_path],
        |row| row.get(0),
    )?;

    let tags_json = serde_json::to_string(&input.tags)?;

    // Upsert `pages` preserving `pages.id` on conflict so facts and incoming links stay bound.
    tx.execute(
        "INSERT INTO pages(slug, source_id, file_id, title, kind, tags_json, frontmatter_json, summary, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
         ON CONFLICT(slug) DO UPDATE SET
             source_id = excluded.source_id,
             file_id = excluded.file_id,
             title = excluded.title,
             kind = excluded.kind,
             tags_json = excluded.tags_json,
             frontmatter_json = excluded.frontmatter_json,
             summary = excluded.summary,
             updated_at = excluded.updated_at",
        params![
            input.slug,
            logical_source_id,
            file_id,
            input.title,
            input.kind.as_str(),
            tags_json,
            input.frontmatter_json,
            input.summary,
            input.updated_at
        ],
    )?;
    let page_id: i64 = tx.query_row(
        "SELECT id FROM pages WHERE slug = ?1",
        params![input.slug],
        |row| row.get(0),
    )?;

    // Clean up old chunk embeddings and replace chunks atomically.
    tx.execute(
        "DELETE FROM embeddings
         WHERE target_kind = 'chunk'
           AND target_id IN (SELECT id FROM chunks WHERE page_id = ?1)",
        params![page_id],
    )?;
    tx.execute("DELETE FROM chunks WHERE page_id = ?1", params![page_id])?;

    {
        let mut stmt = tx.prepare(
            "INSERT INTO chunks(page_id, file_id, source_id, title, heading_path, start_line, end_line, content, ident_tokens, token_count, blake3)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        )?;
        if input.chunks.is_empty() {
            // Keep empty-body pages searchable by title & summary.
            let fallback_content = if input.summary.is_empty() {
                input.title.clone()
            } else {
                format!("{}\n\n{}", input.title, input.summary)
            };
            let ident_tokens = split_identifiers(&fallback_content);
            let hash = blake3::hash(fallback_content.as_bytes())
                .to_hex()
                .to_string();
            stmt.execute(params![
                page_id,
                file_id,
                logical_source_id,
                input.title,
                "",
                1i64,
                1i64,
                fallback_content,
                ident_tokens,
                estimate_tokens(&fallback_content),
                hash
            ])?;
        } else {
            for ch in &input.chunks {
                let combined_ident = if input.title.is_empty() {
                    ch.ident_tokens.clone()
                } else {
                    format!("{} {}", split_identifiers(&input.title), ch.ident_tokens)
                };
                stmt.execute(params![
                    page_id,
                    file_id,
                    logical_source_id,
                    input.title,
                    ch.heading_path,
                    ch.start_line,
                    ch.end_line,
                    ch.content,
                    combined_ident,
                    ch.token_count,
                    ch.blake3
                ])?;
            }
        }
    }

    // Replace outgoing links and resolve `dst_page_id` & `dst_symbol_id`.
    tx.execute(
        "DELETE FROM links WHERE src_page_id = ?1",
        params![page_id],
    )?;
    {
        let mut insert_link = tx.prepare(
            "INSERT INTO links(src_page_id, dst_slug, dst_page_id, dst_symbol, dst_symbol_id, kind, context)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        )?;
        for link in &input.links {
            let dst_page_id = match link.dst_slug.as_deref() {
                Some(slug) => tx
                    .query_row(
                        "SELECT id FROM pages WHERE slug = ?1",
                        params![slug],
                        |r| r.get::<_, i64>(0),
                    )
                    .optional()?,
                None => None,
            };
            let dst_symbol_id = match link.dst_symbol.as_deref() {
                Some(sym) => resolve_symbol_id(tx, sym, logical_source_id)?,
                None => None,
            };
            insert_link.execute(params![
                page_id,
                link.dst_slug,
                dst_page_id,
                link.dst_symbol,
                dst_symbol_id,
                link.kind,
                link.context
            ])?;
        }
    }

    // Backfill any previously unresolved incoming links pointing to this slug.
    tx.execute(
        "UPDATE links SET dst_page_id = ?1 WHERE dst_slug = ?2",
        params![page_id, input.slug],
    )?;

    // If the page moved from a previous file path, remove the obsolete `files` row now.
    let mut old_rel_path_to_remove = None;
    if let Some((Some(old_file_id), old_rel)) = existing_file
        && old_file_id != file_id
    {
        tx.execute("DELETE FROM files WHERE id = ?1", params![old_file_id])?;
        old_rel_path_to_remove = old_rel;
    }

    tx.execute(
        "UPDATE sources SET last_indexed_at = ?2 WHERE id = ?1",
        params![vault_source_id, input.updated_at],
    )?;

    Ok((
        PageSummary {
            id: page_id,
            slug: input.slug.clone(),
            source: input.source_name.clone(),
            title: input.title.clone(),
            kind: input.kind,
            tags: input.tags.clone(),
            summary: input.summary.clone(),
            rel_path: input.rel_path.clone(),
            updated_at: input.updated_at,
        },
        old_rel_path_to_remove,
    ))
}

fn resolve_symbol_id(
    conn: &Connection,
    symbol_ref: &str,
    preferred_source_id: i64,
) -> Result<Option<i64>> {
    // Priority: exact qualified_name in preferred source -> any source -> exact name -> suffix `::name`.
    if let Some(id) = conn
        .query_row(
            "SELECT id FROM symbols
             WHERE qualified_name = ?1
             ORDER BY CASE WHEN source_id = ?2 THEN 0 ELSE 1 END, is_exported DESC, id ASC
             LIMIT 1",
            params![symbol_ref, preferred_source_id],
            |r| r.get(0),
        )
        .optional()?
    {
        return Ok(Some(id));
    }

    if let Some(id) = conn
        .query_row(
            "SELECT id FROM symbols
             WHERE name = ?1
             ORDER BY CASE WHEN source_id = ?2 THEN 0 ELSE 1 END, is_exported DESC, id ASC
             LIMIT 1",
            params![symbol_ref, preferred_source_id],
            |r| r.get(0),
        )
        .optional()?
    {
        return Ok(Some(id));
    }

    let suffix_pattern = format!("%::{symbol_ref}");
    let id = conn
        .query_row(
            "SELECT id FROM symbols
             WHERE qualified_name LIKE ?1
             ORDER BY CASE WHEN source_id = ?2 THEN 0 ELSE 1 END, is_exported DESC, id ASC
             LIMIT 1",
            params![suffix_pattern, preferred_source_id],
            |r| r.get(0),
        )
        .optional()?;
    Ok(id)
}

/// Create or update a vault Markdown page atomically on disk and in SQLite.
pub fn put_page(db: &Db, vault_dir: &Path, params: PutPageParams) -> Result<PageSummary> {
    let slug = normalize_slug(&params.slug)?;
    let title = params.title.trim().to_string();
    if title.is_empty() {
        return Err(BrainError::InvalidArgument("title cannot be empty".into()));
    }

    let (source_name, folder_name) = resolve_source_folder(params.source.as_deref())?;
    let rel_path = format!("{folder_name}/{slug}.md");
    let target_path = safe_vault_path(vault_dir, &rel_path, true)?;

    // If caller passed a body with existing frontmatter, preserve extra keys and avoid double frontmatter.
    let (body_fm, clean_body, _) = parse_frontmatter(&params.body);
    let mut tags: Vec<String> = Vec::new();
    for t in params.tags {
        let clean = t.trim().to_string();
        if !clean.is_empty() && !tags.iter().any(|existing| existing == &clean) {
            tags.push(clean);
        }
    }
    let summary = derive_summary(params.summary.as_deref(), clean_body);

    let fm = Frontmatter {
        title: Some(title.clone()),
        kind: Some(params.kind),
        tags: tags.clone(),
        source: Some(source_name.clone()),
        summary: if summary.is_empty() {
            None
        } else {
            Some(summary.clone())
        },
        extra: body_fm.extra,
    };

    let full_markdown = render_markdown(&fm, clean_body);
    atomic_write(&target_path, full_markdown.as_bytes())?;

    let (mtime_ns, size_bytes) = file_mtime_ns_and_size(&target_path)?;
    let file_hash = blake3::hash(full_markdown.as_bytes()).to_hex().to_string();
    let (_, rendered_body, body_start_line) = parse_frontmatter(&full_markdown);
    let chunks = chunk_markdown(rendered_body, body_start_line);
    let extracted_links = extract_links(rendered_body);
    let frontmatter_json = serde_json::to_string(&fm.to_json_value())?;
    let now = now_unix();

    let input = PageIndexInput {
        slug,
        source_name,
        rel_path,
        title,
        kind: params.kind,
        tags,
        summary,
        frontmatter_json,
        blake3: file_hash,
        mtime_ns,
        size_bytes,
        chunks,
        links: extracted_links,
        updated_at: now,
    };

    let (summary_out, old_rel_path) =
        db.with_write_tx(|tx| upsert_page_in_tx(tx, vault_dir, &input))?;

    if let Some(old_rel) = old_rel_path
        && let Ok(old_path) = safe_vault_path(vault_dir, &old_rel, false)
    {
        let _ = fs::remove_file(old_path);
    }

    Ok(summary_out)
}

/// Retrieve full page details including body, frontmatter, outgoing links, backlinks, and linked active facts.
pub fn get_page(db: &Db, vault_dir: &Path, slug: &str) -> Result<PageDetail> {
    let norm_slug = normalize_slug(slug)?;
    let conn = db.connect()?;

    let row = conn
        .query_row(
            "SELECT
                p.id, p.slug, s.name, p.title, p.kind, p.tags_json, p.frontmatter_json,
                p.summary, p.updated_at,
                COALESCE(f.rel_path, ''),
                COALESCE(fs.kind, 'vault'),
                COALESCE(fs.root_path, '')
             FROM pages p
             JOIN sources s ON s.id = p.source_id
             LEFT JOIN files f ON f.id = p.file_id
             LEFT JOIN sources fs ON fs.id = f.source_id
             WHERE p.slug = ?1",
            params![norm_slug],
            |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, String>(7)?,
                    r.get::<_, i64>(8)?,
                    r.get::<_, String>(9)?,
                    r.get::<_, String>(10)?,
                    r.get::<_, String>(11)?,
                ))
            },
        )
        .optional()?
        .ok_or_else(|| BrainError::NotFound(format!("page `{norm_slug}`")))?;

    let (
        page_id,
        slug_val,
        source_name,
        title,
        kind_str,
        tags_json,
        frontmatter_json,
        summary,
        updated_at,
        rel_path,
        file_source_kind,
        file_source_root,
    ) = row;

    let tags: Vec<String> = serde_json::from_str(&tags_json).unwrap_or_default();
    let frontmatter: serde_json::Value =
        serde_json::from_str(&frontmatter_json).unwrap_or_else(|_| serde_json::json!({}));

    let body = read_page_body(
        &conn,
        vault_dir,
        page_id,
        &rel_path,
        &file_source_kind,
        &file_source_root,
    )?;

    let outgoing_links = load_outgoing_links(&conn, page_id)?;
    let backlinks = load_page_backlinks(&conn, page_id, &slug_val)?;
    let linked_facts = load_facts_for_page_ids(&conn, &[page_id])?;

    Ok(PageDetail {
        page: PageSummary {
            id: page_id,
            slug: slug_val,
            source: source_name,
            title,
            kind: PageKind::parse(&kind_str),
            tags,
            summary,
            rel_path,
            updated_at,
        },
        body,
        frontmatter,
        outgoing_links,
        backlinks,
        linked_facts,
        untrusted_note: UNTRUSTED_DATA_NOTE,
    })
}

fn read_page_body(
    conn: &Connection,
    vault_dir: &Path,
    page_id: i64,
    rel_path: &str,
    file_source_kind: &str,
    file_source_root: &str,
) -> Result<String> {
    if !rel_path.is_empty() {
        let candidate = if file_source_kind == "vault" {
            safe_vault_path(vault_dir, rel_path, false).ok()
        } else if !file_source_root.is_empty() {
            Some(Path::new(file_source_root).join(rel_path))
        } else {
            None
        };
        if let Some(path) = candidate
            && let Ok(raw) = fs::read_to_string(&path)
        {
            let (_, body, _) = parse_frontmatter(&raw);
            return Ok(body.to_string());
        }
    }

    // Fallback: reconstruct from indexed chunks.
    let mut stmt = conn.prepare(
        "SELECT content FROM chunks WHERE page_id = ?1 ORDER BY start_line ASC, id ASC",
    )?;
    let rows = stmt.query_map(params![page_id], |r| r.get::<_, String>(0))?;
    let mut parts = Vec::new();
    for r in rows {
        parts.push(r?);
    }
    Ok(parts.join("\n\n"))
}

fn load_outgoing_links(conn: &Connection, page_id: i64) -> Result<Vec<LinkRecord>> {
    let mut stmt = conn.prepare(
        "SELECT src.slug, src.title, l.dst_slug, l.dst_symbol, l.kind, l.context
         FROM links l
         JOIN pages src ON src.id = l.src_page_id
         WHERE l.src_page_id = ?1
         ORDER BY l.id ASC",
    )?;
    let rows = stmt.query_map(params![page_id], map_link_row)?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(out)
}

fn load_page_backlinks(conn: &Connection, page_id: i64, slug: &str) -> Result<Vec<LinkRecord>> {
    let mut stmt = conn.prepare(
        "SELECT src.slug, src.title, l.dst_slug, l.dst_symbol, l.kind, l.context
         FROM links l
         JOIN pages src ON src.id = l.src_page_id
         WHERE (l.dst_page_id = ?1 OR l.dst_slug = ?2) AND l.src_page_id != ?1
         ORDER BY src.updated_at DESC, l.id ASC",
    )?;
    let rows = stmt.query_map(params![page_id, slug], map_link_row)?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(out)
}

fn map_link_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<LinkRecord> {
    Ok(LinkRecord {
        src_slug: row.get(0)?,
        src_title: row.get(1)?,
        dst_slug: row.get(2)?,
        dst_symbol: row.get(3)?,
        kind: row.get(4)?,
        context: row.get(5)?,
    })
}

/// List pages filtered by optional `source`, `kind`, `tag`, and `limit`.
pub fn list_pages(db: &Db, params: ListPagesParams) -> Result<Vec<PageSummary>> {
    let conn = db.connect()?;
    let limit = params.limit.unwrap_or(50).clamp(1, 500);
    let tag_filter = params.tag.as_deref().map(|t| t.trim().to_ascii_lowercase());
    let source_filter = params
        .source
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| {
            if s.eq_ignore_ascii_case(GLOBAL_DIR) {
                VAULT_SOURCE_NAME
            } else {
                s
            }
        });

    let mut sql = String::from(
        "SELECT p.id, p.slug, s.name, p.title, p.kind, p.tags_json, p.summary, COALESCE(f.rel_path, ''), p.updated_at
         FROM pages p
         JOIN sources s ON s.id = p.source_id
         LEFT JOIN files f ON f.id = p.file_id
         WHERE 1=1",
    );
    let mut sql_params: Vec<rusqlite::types::Value> = Vec::new();

    if let Some(src) = source_filter {
        sql.push_str(" AND s.name = ?");
        sql_params.push(rusqlite::types::Value::Text(src.to_string()));
    }
    if let Some(kind) = params.kind {
        sql.push_str(" AND p.kind = ?");
        sql_params.push(rusqlite::types::Value::Text(kind.as_str().to_string()));
    }
    sql.push_str(" ORDER BY p.updated_at DESC, p.slug ASC");

    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(rusqlite::params_from_iter(sql_params), |r| {
        Ok((
            r.get::<_, i64>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, String>(3)?,
            r.get::<_, String>(4)?,
            r.get::<_, String>(5)?,
            r.get::<_, String>(6)?,
            r.get::<_, String>(7)?,
            r.get::<_, i64>(8)?,
        ))
    })?;

    let mut out = Vec::new();
    for r in rows {
        let (id, slug, source, title, kind_str, tags_json, summary, rel_path, updated_at) = r?;
        let tags: Vec<String> = serde_json::from_str(&tags_json).unwrap_or_default();
        if let Some(ref want_tag) = tag_filter
            && !tags.iter().any(|t| t.eq_ignore_ascii_case(want_tag))
        {
            continue;
        }
        out.push(PageSummary {
            id,
            slug,
            source,
            title,
            kind: PageKind::parse(&kind_str),
            tags,
            summary,
            rel_path,
            updated_at,
        });
        if out.len() >= limit {
            break;
        }
    }

    Ok(out)
}

/// Find incoming links matching either a vault page slug OR a code symbol name/qualified name,
/// along with linked active facts.
pub fn backlinks(db: &Db, target: &str) -> Result<BacklinksResponse> {
    let trimmed = target.trim();
    if trimmed.is_empty() {
        return Ok(BacklinksResponse {
            target: String::new(),
            backlinks: Vec::new(),
            linked_facts: Vec::new(),
            untrusted_note: UNTRUSTED_DATA_NOTE,
        });
    }

    let conn = db.connect()?;
    let norm_slug = normalize_slug(trimmed).ok();

    let target_page_id: Option<i64> = match norm_slug.as_deref() {
        Some(slug) => conn
            .query_row(
                "SELECT id FROM pages WHERE slug = ?1",
                params![slug],
                |r| r.get(0),
            )
            .optional()?,
        None => None,
    };

    // Match code symbols by exact name, qualified_name, or `::name` suffix.
    let suffix_pattern = format!("%::{trimmed}");
    let mut sym_stmt = conn.prepare(
        "SELECT id, name, qualified_name
         FROM symbols
         WHERE name = ?1 OR qualified_name = ?1 OR qualified_name LIKE ?2",
    )?;
    let sym_rows = sym_stmt.query_map(params![trimmed, suffix_pattern], |r| {
        Ok((
            r.get::<_, i64>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
        ))
    })?;

    let mut matched_symbol_ids: HashSet<i64> = HashSet::new();
    let mut matched_symbol_names: HashSet<String> = HashSet::new();
    matched_symbol_names.insert(trimmed.to_string());
    if let Some(short) = trimmed.rsplit("::").next()
        && !short.is_empty()
    {
        matched_symbol_names.insert(short.to_string());
    }
    for sr in sym_rows {
        let (id, name, qname) = sr?;
        matched_symbol_ids.insert(id);
        matched_symbol_names.insert(name);
        matched_symbol_names.insert(qname);
    }

    // Collect candidate links from `links` table.
    let mut stmt = conn.prepare(
        "SELECT l.src_page_id, src.slug, src.title, l.dst_slug, l.dst_page_id,
                l.dst_symbol, l.dst_symbol_id, l.kind, l.context
         FROM links l
         JOIN pages src ON src.id = l.src_page_id
         ORDER BY src.updated_at DESC, l.id ASC",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok((
            r.get::<_, i64>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, Option<String>>(3)?,
            r.get::<_, Option<i64>>(4)?,
            r.get::<_, Option<String>>(5)?,
            r.get::<_, Option<i64>>(6)?,
            r.get::<_, String>(7)?,
            r.get::<_, String>(8)?,
        ))
    })?;

    let mut backlinks_out = Vec::new();
    let mut seen_links: HashSet<(String, Option<String>, Option<String>, String)> = HashSet::new();
    let mut related_page_ids: Vec<i64> = Vec::new();
    if let Some(pid) = target_page_id {
        related_page_ids.push(pid);
    }

    for r in rows {
        let (
            src_page_id,
            src_slug,
            src_title,
            dst_slug,
            dst_page_id,
            dst_symbol,
            dst_symbol_id,
            kind,
            context,
        ) = r?;

        let matches_page = target_page_id.is_some_and(|pid| dst_page_id == Some(pid))
            || norm_slug
                .as_deref()
                .is_some_and(|ns| dst_slug.as_deref() == Some(ns))
            || dst_slug.as_deref() == Some(trimmed);

        let matches_symbol = dst_symbol_id.is_some_and(|sid| matched_symbol_ids.contains(&sid))
            || dst_symbol.as_deref().is_some_and(|ds| {
                ds == trimmed
                    || ds.ends_with(&format!("::{trimmed}"))
                    || matched_symbol_names.contains(ds)
            });

        if matches_page || matches_symbol {
            if target_page_id.is_some_and(|pid| pid == src_page_id) && matches_page {
                continue;
            }
            let dedup_key = (
                src_slug.clone(),
                dst_slug.clone(),
                dst_symbol.clone(),
                kind.clone(),
            );
            if seen_links.insert(dedup_key) {
                related_page_ids.push(src_page_id);
                backlinks_out.push(LinkRecord {
                    src_slug,
                    src_title,
                    dst_slug,
                    dst_symbol,
                    kind,
                    context,
                });
            }
        }
    }

    let linked_facts = load_linked_facts_for_target(
        &conn,
        &related_page_ids,
        trimmed,
        norm_slug.as_deref(),
    )?;

    Ok(BacklinksResponse {
        target: trimmed.to_string(),
        backlinks: backlinks_out,
        linked_facts,
        untrusted_note: UNTRUSTED_DATA_NOTE,
    })
}

fn load_facts_for_page_ids(conn: &Connection, page_ids: &[i64]) -> Result<Vec<FactRecord>> {
    if page_ids.is_empty() {
        return Ok(Vec::new());
    }
    let placeholders: Vec<&str> = page_ids.iter().map(|_| "?").collect();
    let sql = format!(
        "SELECT f.id, s.name, p.slug, f.subject, f.predicate, f.object, f.rationale,
                f.confidence, f.status, f.created_at, f.updated_at, f.access_count
         FROM facts f
         JOIN sources s ON s.id = f.source_id
         LEFT JOIN pages p ON p.id = f.page_id
         WHERE f.status = 'active' AND f.page_id IN ({})
         ORDER BY f.confidence DESC, f.updated_at DESC, f.id DESC",
        placeholders.join(", ")
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(rusqlite::params_from_iter(page_ids.iter().copied()), map_fact_row)?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(out)
}

fn load_linked_facts_for_target(
    conn: &Connection,
    page_ids: &[i64],
    target: &str,
    norm_slug: Option<&str>,
) -> Result<Vec<FactRecord>> {
    let mut by_id: HashMap<i64, FactRecord> = HashMap::new();

    for f in load_facts_for_page_ids(conn, page_ids)? {
        by_id.insert(f.id, f);
    }

    let target_lower = target.to_ascii_lowercase();
    let slug_lower = norm_slug.map(|s| s.to_ascii_lowercase());
    let like_pattern = format!("%{target_lower}%");

    let mut stmt = conn.prepare(
        "SELECT f.id, s.name, p.slug, f.subject, f.predicate, f.object, f.rationale,
                f.confidence, f.status, f.created_at, f.updated_at, f.access_count
         FROM facts f
         JOIN sources s ON s.id = f.source_id
         LEFT JOIN pages p ON p.id = f.page_id
         WHERE f.status = 'active'
           AND (
               lower(f.subject) = ?1
               OR (?2 IS NOT NULL AND lower(f.subject) = ?2)
               OR (length(?1) >= 3 AND (lower(f.subject) LIKE ?3 OR lower(f.object) LIKE ?3))
           )
         ORDER BY f.confidence DESC, f.updated_at DESC
         LIMIT 50",
    )?;
    let rows = stmt.query_map(params![target_lower, slug_lower, like_pattern], map_fact_row)?;
    for r in rows {
        let f = r?;
        by_id.entry(f.id).or_insert(f);
    }

    let mut out: Vec<FactRecord> = by_id.into_values().collect();
    out.sort_by(|a, b| {
        b.confidence
            .total_cmp(&a.confidence)
            .then_with(|| b.updated_at.cmp(&a.updated_at))
            .then_with(|| b.id.cmp(&a.id))
    });
    out.truncate(50);
    Ok(out)
}

pub(crate) fn map_fact_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<FactRecord> {
    let status_str: String = row.get(8)?;
    Ok(FactRecord {
        id: row.get(0)?,
        source: row.get(1)?,
        page_slug: row.get(2)?,
        subject: row.get(3)?,
        predicate: row.get(4)?,
        object: row.get(5)?,
        rationale: row.get(6)?,
        confidence: row.get(7)?,
        status: FactStatus::parse(&status_str),
        created_at: row.get(9)?,
        updated_at: row.get(10)?,
        access_count: row.get(11)?,
    })
}

/// Delete a vault page from SQLite and (if stored in the vault) from disk.
pub fn delete_page(db: &Db, vault_dir: &Path, slug: &str) -> Result<bool> {
    let norm_slug = normalize_slug(slug)?;

    let deleted_file_rel: Option<Option<String>> = db.with_write_tx(|tx| {
        struct ExistingPageDelete {
            page_id: i64,
            file_id: Option<i64>,
            rel_path: Option<String>,
            file_src_kind: Option<String>,
        }
        let existing: Option<ExistingPageDelete> = tx
            .query_row(
                "SELECT p.id, p.file_id, f.rel_path, fs.kind
                 FROM pages p
                 LEFT JOIN files f ON f.id = p.file_id
                 LEFT JOIN sources fs ON fs.id = f.source_id
                 WHERE p.slug = ?1",
                params![norm_slug],
                |r| {
                    Ok(ExistingPageDelete {
                        page_id: r.get(0)?,
                        file_id: r.get(1)?,
                        rel_path: r.get(2)?,
                        file_src_kind: r.get(3)?,
                    })
                },
            )
            .optional()?;

        let Some(ExistingPageDelete {
            page_id,
            file_id,
            rel_path,
            file_src_kind,
        }) = existing
        else {
            return Ok(None);
        };

        tx.execute(
            "DELETE FROM embeddings
             WHERE target_kind = 'chunk'
               AND target_id IN (SELECT id FROM chunks WHERE page_id = ?1)",
            params![page_id],
        )?;
        tx.execute("DELETE FROM pages WHERE id = ?1", params![page_id])?;

        let is_vault_file = file_src_kind.as_deref() == Some("vault");
        if is_vault_file && let Some(fid) = file_id {
            tx.execute("DELETE FROM files WHERE id = ?1", params![fid])?;
        }

        Ok(Some(if is_vault_file { rel_path } else { None }))
    })?;

    let Some(maybe_rel) = deleted_file_rel else {
        return Ok(false);
    };

    if let Some(rel) = maybe_rel
        && let Ok(path) = safe_vault_path(vault_dir, &rel, false)
    {
        match fs::remove_file(&path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(BrainError::Io(e)),
        }
    }

    Ok(true)
}

struct DiscoveredVaultFile {
    rel_path: String,
    abs_path: PathBuf,
    mtime_ns: i64,
    size_bytes: i64,
}

/// Walk `vault/**/*.md` (skipping `facts.jsonl` and hidden/temp files), incrementally indexing
/// modified pages and pruning deleted vault files.
pub fn index_vault(db: &Db, vault_dir: &Path, full: bool) -> Result<IndexReport> {
    let started = Instant::now();
    fs::create_dir_all(vault_dir)?;
    let canon_vault = fs::canonicalize(vault_dir)?;

    let mut discovered = Vec::new();
    collect_vault_markdown(&canon_vault, &canon_vault, &mut discovered)?;
    discovered.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));

    let mut report = IndexReport {
        source: VAULT_SOURCE_NAME.to_string(),
        root_path: canon_vault.to_string_lossy().to_string(),
        ..Default::default()
    };

    // Load existing vault file fingerprints from DB.
    let existing_files: HashMap<String, (i64, i64, i64, String)> = {
        let conn = db.connect()?;
        let mut map = HashMap::new();
        if let Some(vault_src_id) = Db::resolve_source_id(&conn, VAULT_SOURCE_NAME)? {
            let mut stmt = conn.prepare(
                "SELECT id, rel_path, mtime_ns, size_bytes, blake3
                 FROM files
                 WHERE source_id = ?1",
            )?;
            let rows = stmt.query_map(params![vault_src_id], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, String>(4)?,
                ))
            })?;
            for r in rows {
                let (id, rel, mtime, size, hash) = r?;
                map.insert(rel, (id, mtime, size, hash));
            }
        }
        map
    };

    let mut present_rel_paths: HashSet<String> = HashSet::new();
    let mut pending_pages: Vec<PageIndexInput> = Vec::new();
    let mut mtime_touch_updates: Vec<(i64, i64, i64)> = Vec::new();
    let now = now_unix();

    for file in discovered {
        report.files_scanned += 1;
        present_rel_paths.insert(file.rel_path.clone());

        if !full
            && let Some((_, old_mtime, old_size, _)) = existing_files.get(&file.rel_path)
            && *old_mtime == file.mtime_ns
            && *old_size == file.size_bytes
        {
            report.files_skipped_unchanged += 1;
            continue;
        }

        let raw_bytes = match fs::read(&file.abs_path) {
            Ok(b) => b,
            Err(_) => {
                report.files_skipped_ignored_or_large += 1;
                continue;
            }
        };
        let hash = blake3::hash(&raw_bytes).to_hex().to_string();

        if !full
            && let Some((file_id, _, _, old_hash)) = existing_files.get(&file.rel_path)
            && old_hash == &hash
        {
            mtime_touch_updates.push((*file_id, file.mtime_ns, file.size_bytes));
            report.files_skipped_unchanged += 1;
            continue;
        }

        let raw_text = String::from_utf8_lossy(&raw_bytes);
        let (fm, body, body_start_line) = parse_frontmatter(&raw_text);

        let Some((derived_slug, folder_source)) = derive_slug_and_folder(&file.rel_path) else {
            report.files_skipped_ignored_or_large += 1;
            continue;
        };

        let source_name = match fm.source.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(s) if s.eq_ignore_ascii_case(GLOBAL_DIR) || s.eq_ignore_ascii_case(VAULT_SOURCE_NAME) => {
                VAULT_SOURCE_NAME.to_string()
            }
            Some(s) if validate_source_segment(s).is_ok() => s.to_string(),
            _ => folder_source,
        };

        let title = fm
            .title
            .clone()
            .filter(|t| !t.trim().is_empty())
            .unwrap_or_else(|| derive_title_from_body_or_slug(body, &derived_slug));
        let kind = fm.kind.unwrap_or(PageKind::Note);
        let tags = fm.tags.clone();
        let summary = derive_summary(fm.summary.as_deref(), body);
        let chunks = chunk_markdown(body, body_start_line);
        let extracted_links = extract_links(body);
        let frontmatter_json = serde_json::to_string(&fm.to_json_value())?;

        report.chunks_indexed += chunks.len().max(1);
        pending_pages.push(PageIndexInput {
            slug: derived_slug,
            source_name,
            rel_path: file.rel_path,
            title,
            kind,
            tags,
            summary,
            frontmatter_json,
            blake3: hash,
            mtime_ns: file.mtime_ns,
            size_bytes: file.size_bytes,
            chunks,
            links: extracted_links,
            updated_at: now,
        });
    }

    // Identify deleted vault files to prune.
    let to_prune: Vec<i64> = existing_files
        .iter()
        .filter(|(rel, _)| !present_rel_paths.contains(*rel))
        .map(|(_, (id, _, _, _))| *id)
        .collect();

    // Apply page upserts in batches so SQLite WAL write locks stay brief.
    for batch in pending_pages.chunks(100) {
        db.with_write_tx(|tx| {
            for item in batch {
                upsert_page_in_tx(tx, vault_dir, item)?;
            }
            Ok(())
        })?;
        report.files_indexed += batch.len();
    }

    // Apply mtime/size touch updates, prune deleted files, and backfill unresolved links.
    let need_cleanup_tx =
        !mtime_touch_updates.is_empty() || !to_prune.is_empty() || report.files_indexed > 0;
    if need_cleanup_tx {
        db.with_write_tx(|tx| {
            for &(file_id, mtime_ns, size_bytes) in &mtime_touch_updates {
                tx.execute(
                    "UPDATE files SET mtime_ns = ?2, size_bytes = ?3 WHERE id = ?1",
                    params![file_id, mtime_ns, size_bytes],
                )?;
            }

            for &file_id in &to_prune {
                tx.execute(
                    "DELETE FROM embeddings
                     WHERE target_kind = 'chunk'
                       AND target_id IN (SELECT id FROM chunks WHERE file_id = ?1)",
                    params![file_id],
                )?;
                tx.execute("DELETE FROM files WHERE id = ?1", params![file_id])?;
            }

            // Backfill unresolved page & symbol link targets across the vault.
            tx.execute(
                "UPDATE links
                 SET dst_page_id = (SELECT p.id FROM pages p WHERE p.slug = links.dst_slug)
                 WHERE dst_slug IS NOT NULL AND dst_page_id IS NULL",
                [],
            )?;
            let unresolved_sym_links: Vec<(i64, String, i64)> = {
                let mut stmt = tx.prepare(
                    "SELECT l.id, l.dst_symbol, p.source_id
                     FROM links l
                     JOIN pages p ON p.id = l.src_page_id
                     WHERE l.dst_symbol IS NOT NULL AND l.dst_symbol_id IS NULL",
                )?;
                let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
                let mut v = Vec::new();
                for r in rows {
                    v.push(r?);
                }
                v
            };
            for (link_id, sym_ref, src_id) in unresolved_sym_links {
                if let Some(sym_id) = resolve_symbol_id(tx, &sym_ref, src_id)? {
                    tx.execute(
                        "UPDATE links SET dst_symbol_id = ?2 WHERE id = ?1",
                        params![link_id, sym_id],
                    )?;
                }
            }

            let vault_src_id = ensure_vault_source_id(tx, vault_dir)?;
            tx.execute(
                "UPDATE sources SET last_indexed_at = ?2 WHERE id = ?1",
                params![vault_src_id, now],
            )?;
            Ok(())
        })?;
    }

    report.files_removed = to_prune.len();
    report.elapsed_ms = started.elapsed().as_millis() as u64;
    Ok(report)
}

fn collect_vault_markdown(
    canon_vault: &Path,
    dir: &Path,
    out: &mut Vec<DiscoveredVaultFile>,
) -> Result<()> {
    let entries = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(BrainError::Io(e)),
    };

    for entry in entries {
        let entry = entry?;
        let path = entry.path();
        let file_name = entry.file_name();
        let name_str = file_name.to_string_lossy();

        // Skip hidden files/dirs (including `.tmp` staging files) and `facts.jsonl`.
        if name_str.starts_with('.') || name_str == FACTS_JSONL_NAME {
            continue;
        }

        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(_) => continue,
        };
        if meta.file_type().is_symlink() {
            let Ok(canon) = fs::canonicalize(&path) else {
                continue;
            };
            if !canon.starts_with(canon_vault) {
                continue;
            }
        }

        if path.is_dir() {
            collect_vault_markdown(canon_vault, &path, out)?;
        } else if path.is_file() {
            let is_md = path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("md"));
            if !is_md {
                continue;
            }
            let Ok(canon_file) = fs::canonicalize(&path) else {
                continue;
            };
            if !canon_file.starts_with(canon_vault) {
                continue;
            }
            let Ok(rel) = canon_file.strip_prefix(canon_vault) else {
                continue;
            };
            let rel_path = rel
                .components()
                .map(|c| c.as_os_str().to_string_lossy().to_string())
                .collect::<Vec<_>>()
                .join("/");
            let (mtime_ns, size_bytes) = file_mtime_ns_and_size(&canon_file)?;
            out.push(DiscoveredVaultFile {
                rel_path,
                abs_path: canon_file,
                mtime_ns,
                size_bytes,
            });
        }
    }
    Ok(())
}

fn derive_slug_and_folder(rel_path: &str) -> Option<(String, String)> {
    let without_ext = rel_path.strip_suffix(".md")?;
    if let Some((first, rest)) = without_ext.split_once('/') {
        let slug = normalize_slug(rest).ok()?;
        let source = if first.eq_ignore_ascii_case(GLOBAL_DIR)
            || first.eq_ignore_ascii_case(VAULT_SOURCE_NAME)
        {
            VAULT_SOURCE_NAME.to_string()
        } else if validate_source_segment(first).is_ok() {
            first.to_string()
        } else {
            VAULT_SOURCE_NAME.to_string()
        };
        Some((slug, source))
    } else {
        let slug = normalize_slug(without_ext).ok()?;
        Some((slug, VAULT_SOURCE_NAME.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::facts::remember;
    use tempfile::TempDir;

    fn test_db() -> (TempDir, Db, PathBuf) {
        let tmp = TempDir::new().unwrap();
        let db_path = tmp.path().join("brain.db");
        let vault_dir = tmp.path().join("vault");
        let db = Db::open(db_path, &vault_dir).unwrap();
        (tmp, db, vault_dir)
    }

    #[test]
    fn rejects_path_traversal_and_invalid_sources() {
        let (_tmp, db, vault_dir) = test_db();
        let err = put_page(
            &db,
            &vault_dir,
            PutPageParams {
                slug: "../../etc/passwd".into(),
                title: "Bad".into(),
                body: "nope".into(),
                kind: PageKind::Note,
                tags: vec![],
                source: None,
                summary: None,
            },
        );
        assert!(matches!(err, Err(BrainError::InvalidSlug(_, _))));

        let err2 = put_page(
            &db,
            &vault_dir,
            PutPageParams {
                slug: "ok-slug".into(),
                title: "Bad Source".into(),
                body: "nope".into(),
                kind: PageKind::Note,
                tags: vec![],
                source: Some("../escape".into()),
                summary: None,
            },
        );
        assert!(matches!(err2, Err(BrainError::InvalidArgument(_))));

        #[cfg(unix)]
        {
            // Verify symlink escaping vault is blocked by canonical containment guard.
            let outside = TempDir::new().unwrap();
            let escape_dir = vault_dir.join("global").join("escape");
            fs::create_dir_all(vault_dir.join("global")).unwrap();
            std::os::unix::fs::symlink(outside.path(), &escape_dir).unwrap();
            let sym_err = put_page(
                &db,
                &vault_dir,
                PutPageParams {
                    slug: "escape/pwn".into(),
                    title: "Symlink Escape".into(),
                    body: "blocked".into(),
                    kind: PageKind::Note,
                    tags: vec![],
                    source: None,
                    summary: None,
                },
            );
            assert!(matches!(sym_err, Err(BrainError::InvalidPath(_, _))));
        }
    }

    #[test]
    fn put_get_list_backlinks_and_delete_round_trip() {
        let (_tmp, db, vault_dir) = test_db();

        // Seed a code symbol so `code_ref` backlinks resolve against real symbols too.
        db.with_write_tx(|tx| {
            let repo_id = Db::ensure_named_source(tx, "my-repo", SourceKind::Repo, "/tmp/repo")?;
            tx.execute(
                "INSERT INTO files(source_id, rel_path, blake3, mtime_ns, size_bytes, lang, indexed_at)
                 VALUES (?1, 'src/auth.rs', 'abc', 1, 10, 'rust', 1)",
                params![repo_id],
            )?;
            let fid = tx.last_insert_rowid();
            tx.execute(
                "INSERT INTO symbols(file_id, source_id, name, qualified_name, kind, signature, doc_comment, ident_tokens, start_line, end_line, is_exported)
                 VALUES (?1, ?2, 'handleAuth', 'src/auth.rs::handleAuth', 'fn', 'pub fn handleAuth()', 'Handles auth', 'handleauth handle auth', 1, 10, 1)",
                params![fid, repo_id],
            )?;
            Ok(())
        })
        .unwrap();

        // Create page A linking to not-yet-created page B + symbol `handleAuth`.
        let p_a = put_page(
            &db,
            &vault_dir,
            PutPageParams {
                slug: "arch/auth-flow".into(),
                title: "Auth Flow".into(),
                body: "# Auth\n\nSee [[arch/sqlite-wal|WAL]] and `handleAuth`.\n".into(),
                kind: PageKind::Decision,
                tags: vec!["auth".into(), "security".into()],
                source: Some("my-repo".into()),
                summary: Some("Auth flow architecture".into()),
            },
        )
        .unwrap();
        assert_eq!(p_a.slug, "arch/auth-flow");
        assert_eq!(p_a.source, "my-repo");
        assert!(vault_dir.join("my-repo/arch/auth-flow.md").exists());

        // Now create page B -> incoming link from page A must be backfilled!
        let _p_b = put_page(
            &db,
            &vault_dir,
            PutPageParams {
                slug: "arch/sqlite-wal".into(),
                title: "SQLite WAL".into(),
                body: "# WAL\n\nWAL mode details.\n".into(),
                kind: PageKind::Doc,
                tags: vec!["sqlite".into()],
                source: None,
                summary: None,
            },
        )
        .unwrap();

        // Add an active fact tied to `arch/auth-flow`.
        remember(
            &db,
            &vault_dir,
            RememberParams {
                subject: "handleAuth".into(),
                predicate: "requires".into(),
                object: "bearer token from env".into(),
                rationale: Some("No plaintext secrets".into()),
                source: Some("my-repo".into()),
                page_slug: Some("arch/auth-flow".into()),
                confidence: Some(0.95),
            },
        )
        .unwrap();

        // Check page detail & backlinks for slug `arch/sqlite-wal`.
        let detail_b = get_page(&db, &vault_dir, "arch/sqlite-wal").unwrap();
        assert_eq!(detail_b.backlinks.len(), 1);
        assert_eq!(detail_b.backlinks[0].src_slug, "arch/auth-flow");

        let bl_page = backlinks(&db, "arch/sqlite-wal").unwrap();
        assert_eq!(bl_page.backlinks.len(), 1);
        assert_eq!(bl_page.linked_facts.len(), 1);

        // Check backlinks for code symbol `handleAuth` AND qualified name `src/auth.rs::handleAuth`.
        let bl_sym = backlinks(&db, "handleAuth").unwrap();
        assert_eq!(bl_sym.backlinks.len(), 1);
        assert_eq!(bl_sym.backlinks[0].kind, "code_ref");
        assert_eq!(bl_sym.linked_facts.len(), 1);

        let bl_qsym = backlinks(&db, "src/auth.rs::handleAuth").unwrap();
        assert_eq!(bl_qsym.backlinks.len(), 1);

        // List pages with filters.
        let decisions = list_pages(
            &db,
            ListPagesParams {
                kind: Some(PageKind::Decision),
                tag: Some("AUTH".into()),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(decisions.len(), 1);
        assert_eq!(decisions[0].slug, "arch/auth-flow");

        // Delete page removes DB row & disk file.
        assert!(delete_page(&db, &vault_dir, "arch/auth-flow").unwrap());
        assert!(!vault_dir.join("my-repo/arch/auth-flow.md").exists());
        assert!(matches!(
            get_page(&db, &vault_dir, "arch/auth-flow"),
            Err(BrainError::NotFound(_))
        ));
        assert!(!delete_page(&db, &vault_dir, "arch/auth-flow").unwrap());
    }

    #[test]
    fn index_vault_skips_unchanged_and_prunes_deleted_and_ignores_facts_jsonl() {
        let (_tmp, db, vault_dir) = test_db();
        put_page(
            &db,
            &vault_dir,
            PutPageParams {
                slug: "notes/one".into(),
                title: "One".into(),
                body: "# One\n\nContent one.\n".into(),
                kind: PageKind::Note,
                tags: vec![],
                source: None,
                summary: None,
            },
        )
        .unwrap();
        // Write facts.jsonl so index_vault must ignore it.
        fs::write(vault_dir.join("facts.jsonl"), "{\"op\":\"remember\"}\n").unwrap();

        // Incremental index skips unchanged file.
        let rep1 = index_vault(&db, &vault_dir, false).unwrap();
        assert_eq!(rep1.files_scanned, 1);
        assert_eq!(rep1.files_indexed, 0);
        assert_eq!(rep1.files_skipped_unchanged, 1);
        assert_eq!(rep1.files_removed, 0);

        // Full reindex indexes it again.
        let rep2 = index_vault(&db, &vault_dir, true).unwrap();
        assert_eq!(rep2.files_indexed, 1);

        // Delete file externally -> index_vault prunes it from DB.
        fs::remove_file(vault_dir.join("global/notes/one.md")).unwrap();
        let rep3 = index_vault(&db, &vault_dir, false).unwrap();
        assert_eq!(rep3.files_removed, 1);
        assert!(list_pages(&db, ListPagesParams::default()).unwrap().is_empty());
    }

    #[test]
    fn updating_page_preserves_page_id_and_linked_facts_and_cleans_moved_file() {
        let (_tmp, db, vault_dir) = test_db();
        let p1 = put_page(
            &db,
            &vault_dir,
            PutPageParams {
                slug: "arch/design".into(),
                title: "Design v1".into(),
                body: "# v1\n\nInitial version.\n".into(),
                kind: PageKind::Note,
                tags: vec!["v1".into()],
                source: None,
                summary: None,
            },
        )
        .unwrap();
        assert!(vault_dir.join("global/arch/design.md").exists());

        remember(
            &db,
            &vault_dir,
            RememberParams {
                subject: "design".into(),
                predicate: "version".into(),
                object: "1".into(),
                rationale: None,
                source: None,
                page_slug: Some("arch/design".into()),
                confidence: Some(1.0),
            },
        )
        .unwrap();

        // Update same slug under a project source -> moves disk file and keeps page_id & linked facts!
        let p2 = put_page(
            &db,
            &vault_dir,
            PutPageParams {
                slug: "arch/design".into(),
                title: "Design v2".into(),
                body: "# v2\n\nUpdated architecture.\n".into(),
                kind: PageKind::Decision,
                tags: vec!["v2".into()],
                source: Some("proj-x".into()),
                summary: None,
            },
        )
        .unwrap();
        assert_eq!(p2.id, p1.id);
        assert!(!vault_dir.join("global/arch/design.md").exists());
        assert!(vault_dir.join("proj-x/arch/design.md").exists());

        let detail = get_page(&db, &vault_dir, "arch/design").unwrap();
        assert_eq!(detail.page.title, "Design v2");
        assert_eq!(detail.linked_facts.len(), 1);
        assert_eq!(detail.linked_facts[0].subject, "design");
    }

    #[test]
    fn index_vault_skips_blake3_matching_file_when_mtime_changes() {
        let (_tmp, db, vault_dir) = test_db();
        put_page(
            &db,
            &vault_dir,
            PutPageParams {
                slug: "notes/hash-skip".into(),
                title: "Hash Skip".into(),
                body: "# Hash\n\nStable body.\n".into(),
                kind: PageKind::Note,
                tags: vec![],
                source: None,
                summary: None,
            },
        )
        .unwrap();

        // Force DB mtime_ns to differ while disk content & blake3 stay identical.
        db.with_write_tx(|tx| {
            tx.execute("UPDATE files SET mtime_ns = 1", [])?;
            Ok(())
        })
        .unwrap();

        let rep = index_vault(&db, &vault_dir, false).unwrap();
        assert_eq!(rep.files_scanned, 1);
        assert_eq!(rep.files_indexed, 0);
        assert_eq!(rep.files_skipped_unchanged, 1);
    }
}
