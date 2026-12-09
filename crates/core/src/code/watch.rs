use crate::code::indexer::{git_head_commit, index_specific_paths};
use crate::code::lang::{is_skipped_dir_name, normalize_rel_path};
use crate::db::Db;
use crate::error::{BrainError, Result};
use crate::text::{now_unix, strip_verbatim_prefix};
use crate::types::SourceKind;
use notify::{Event, RecursiveMode, Watcher};
use rusqlite::params;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

const FRESHNESS_DEBOUNCE: Duration = Duration::from_secs(5);
const WATCH_DEBOUNCE: Duration = Duration::from_millis(300);
const WATCH_MAX_WAIT: Duration = Duration::from_millis(1500);

#[derive(Debug, Clone)]
struct RepoSourceRow {
    id: i64,
    name: String,
    kind: SourceKind,
    root_path: PathBuf,
    head_commit: String,
}

/// Debounced (`5s` per `source_id`) lazy freshness check using `git status --porcelain -uall`
/// to incrementally re-index only dirty/deleted files in git repositories before `code_*` queries.
/// Transient errors log a warning and never fail the caller's `code_*` query.
pub fn ensure_fresh(
    db: &Db,
    source: Option<&str>,
    debounce: &Mutex<HashMap<i64, Instant>>,
) -> Result<()> {
    let repos = match load_repo_sources(db, source) {
        Ok(list) => list,
        Err(err) => {
            tracing::warn!(error = %err, "ensure_fresh failed to load repo sources; skipping");
            return Ok(());
        }
    };
    if repos.is_empty() {
        return Ok(());
    }

    for repo in repos {
        // Check & update 5s per-source debounce window.
        {
            let mut guard = debounce
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(last) = guard.get(&repo.id)
                && last.elapsed() < FRESHNESS_DEBOUNCE
            {
                continue;
            }
            guard.insert(repo.id, Instant::now());
        }

        let clean_root = strip_verbatim_prefix(&repo.root_path);
        if !clean_root.is_dir() {
            continue;
        }

        let Some(mut dirty_paths) = git_dirty_paths(&clean_root) else {
            // Not a git repo or `git` unavailable — skip gracefully.
            continue;
        };

        // Also catch files changed by commits since the last recorded `head_commit`.
        let current_head = git_head_commit(&clean_root).unwrap_or_default();
        let head_changed = !current_head.is_empty() && current_head != repo.head_commit;
        if head_changed
            && !repo.head_commit.is_empty()
            && let Some(committed_diff) =
                git_diff_between_commits(&clean_root, &repo.head_commit, &current_head)
        {
            dirty_paths.extend(committed_diff);
        }

        if !dirty_paths.is_empty() {
            tracing::debug!(
                source = %repo.name,
                dirty_count = dirty_paths.len(),
                "ensure_fresh re-indexing dirty git paths"
            );
            if let Err(err) =
                index_specific_paths(db, repo.id, &repo.name, &clean_root, &dirty_paths)
            {
                tracing::warn!(
                    source = %repo.name,
                    error = %err,
                    "ensure_fresh failed to re-index dirty paths; continuing query"
                );
            }
        } else if head_changed {
            let now = now_unix();
            if let Err(err) = db.with_write_tx(|tx| {
                tx.execute(
                    "UPDATE sources SET head_commit = ?2, last_indexed_at = ?3 WHERE id = ?1",
                    params![repo.id, current_head, now],
                )?;
                Ok(())
            }) {
                tracing::warn!(
                    source = %repo.name,
                    error = %err,
                    "ensure_fresh failed to update head_commit; continuing query"
                );
            }
        }
    }

    Ok(())
}

/// Watch registered sources (`notify` with `300ms` debounce) and incrementally re-index changed
/// repository files (and vault files if changed).
pub fn watch_sources(db: &Db, vault_dir: &Path, sources: Vec<String>) -> Result<()> {
    let never_stop = Arc::new(AtomicBool::new(false));
    watch_sources_until(db, vault_dir, sources, never_stop)
}

pub(crate) fn watch_sources_until(
    db: &Db,
    vault_dir: &Path,
    sources: Vec<String>,
    stop: Arc<AtomicBool>,
) -> Result<()> {
    let watched = resolve_watched_sources(db, vault_dir, &sources)?;
    if watched.is_empty() {
        return Err(BrainError::NotFound(
            "no sources available to watch (index a repo or vault first)".into(),
        ));
    }

    let (tx, rx) = mpsc::channel::<notify::Result<Event>>();
    let mut watcher = notify::recommended_watcher(move |res| {
        let _ = tx.send(res);
    })
    .map_err(|e| BrainError::Watcher(format!("failed to create file watcher: {e}")))?;

    let mut canonical_sources: Vec<RepoSourceRow> = Vec::new();
    for mut src in watched {
        if !src.root_path.exists() {
            tracing::warn!(source = %src.name, path = %src.root_path.display(), "watch path missing, skipping");
            continue;
        }
        let canon = std::fs::canonicalize(&src.root_path)
            .map(|p| strip_verbatim_prefix(&p))
            .unwrap_or_else(|_| strip_verbatim_prefix(&src.root_path));
        watcher
            .watch(&canon, RecursiveMode::Recursive)
            .map_err(|e| {
                BrainError::Watcher(format!(
                    "failed to watch source `{}` at `{}`: {e}",
                    src.name,
                    canon.display()
                ))
            })?;
        src.root_path = canon;
        canonical_sources.push(src);
    }

    if canonical_sources.is_empty() {
        return Err(BrainError::Watcher(
            "no existing source directories could be watched".into(),
        ));
    }

    let mut pending_paths: HashSet<PathBuf> = HashSet::new();
    let mut last_event_at: Option<Instant> = None;
    let mut batch_started_at: Option<Instant> = None;

    while !stop.load(Ordering::Relaxed) {
        let poll_timeout = if last_event_at.is_some() {
            Duration::from_millis(50)
        } else {
            Duration::from_millis(150)
        };

        match rx.recv_timeout(poll_timeout) {
            Ok(Ok(event)) => {
                let mut added_any = false;
                for p in event.paths {
                    let clean_p = strip_verbatim_prefix(&p);
                    if !should_ignore_watch_path(&clean_p) {
                        pending_paths.insert(clean_p);
                        added_any = true;
                    }
                }
                if added_any {
                    let now = Instant::now();
                    last_event_at = Some(now);
                    if batch_started_at.is_none() {
                        batch_started_at = Some(now);
                    }
                }
            }
            Ok(Err(err)) => {
                tracing::warn!(error = %err, "notify watcher error");
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }

        let should_flush = !pending_paths.is_empty()
            && (last_event_at.is_some_and(|t| t.elapsed() >= WATCH_DEBOUNCE)
                || batch_started_at.is_some_and(|t| t.elapsed() >= WATCH_MAX_WAIT));

        if should_flush {
            let batch: Vec<PathBuf> = pending_paths.drain().collect();
            last_event_at = None;
            batch_started_at = None;
            flush_watch_batch(db, vault_dir, &canonical_sources, &batch);
        }
    }

    // Final flush if anything was pending when stop was signaled.
    if !pending_paths.is_empty() {
        let batch: Vec<PathBuf> = pending_paths.drain().collect();
        flush_watch_batch(db, vault_dir, &canonical_sources, &batch);
    }

    Ok(())
}

fn flush_watch_batch(
    db: &Db,
    vault_dir: &Path,
    sources: &[RepoSourceRow],
    changed_paths: &[PathBuf],
) {
    let mut vault_dirty = false;
    let mut per_repo: HashMap<i64, Vec<String>> = HashMap::new();

    for abs_path in changed_paths {
        // Match longest matching source root (in case a vault/repo nests inside another).
        let mut best_match: Option<&RepoSourceRow> = None;
        for src in sources {
            if abs_path.starts_with(&src.root_path)
                && best_match.is_none_or(|b| {
                    src.root_path.as_os_str().len() > b.root_path.as_os_str().len()
                })
            {
                best_match = Some(src);
            }
        }
        let Some(src) = best_match else {
            continue;
        };
        let Ok(rel) = abs_path.strip_prefix(&src.root_path) else {
            continue;
        };
        let rel_str = normalize_rel_path(&rel.to_string_lossy());
        if rel_str.is_empty() || rel_str.split('/').any(is_skipped_dir_name) {
            continue;
        }

        match src.kind {
            SourceKind::Vault => {
                if Path::new(&rel_str)
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("md"))
                {
                    vault_dirty = true;
                }
            }
            SourceKind::Repo => {
                per_repo.entry(src.id).or_default().push(rel_str);
            }
        }
    }

    if vault_dirty
        && let Err(err) = crate::vault::index_vault(db, vault_dir, false)
    {
        tracing::warn!(error = %err, "watcher failed to re-index vault");
    }

    for (source_id, rel_paths) in per_repo {
        if let Some(src) = sources.iter().find(|s| s.id == source_id)
            && let Err(err) =
                index_specific_paths(db, src.id, &src.name, &src.root_path, &rel_paths)
        {
            tracing::warn!(source = %src.name, error = %err, "watcher failed to re-index repo files");
        }
    }
}

fn load_repo_sources(db: &Db, filter_name: Option<&str>) -> Result<Vec<RepoSourceRow>> {
    let conn = db.connect()?;
    let mut out = Vec::new();
    if let Some(name) = filter_name {
        let mut stmt = conn.prepare(
            "SELECT id, name, kind, root_path, head_commit
             FROM sources WHERE kind = 'repo' AND name = ?1",
        )?;
        let rows = stmt.query_map(params![name], map_source_row)?;
        for r in rows {
            out.push(r?);
        }
    } else {
        let mut stmt = conn.prepare(
            "SELECT id, name, kind, root_path, head_commit
             FROM sources WHERE kind = 'repo' ORDER BY name ASC",
        )?;
        let rows = stmt.query_map([], map_source_row)?;
        for r in rows {
            out.push(r?);
        }
    }
    Ok(out)
}

fn resolve_watched_sources(
    db: &Db,
    vault_dir: &Path,
    requested: &[String],
) -> Result<Vec<RepoSourceRow>> {
    let conn = db.connect()?;
    let mut stmt = conn.prepare(
        "SELECT id, name, kind, root_path, head_commit FROM sources ORDER BY kind DESC, name ASC",
    )?;
    let all: Vec<RepoSourceRow> = stmt
        .query_map([], map_source_row)?
        .collect::<rusqlite::Result<Vec<_>>>()?;

    if requested.is_empty() {
        return Ok(all);
    }

    let mut selected = Vec::new();
    for req in requested {
        if let Some(found) = all.iter().find(|s| s.name == *req) {
            selected.push(found.clone());
        } else if req == crate::db::VAULT_SOURCE_NAME {
            selected.push(RepoSourceRow {
                id: 0,
                name: crate::db::VAULT_SOURCE_NAME.to_string(),
                kind: SourceKind::Vault,
                root_path: strip_verbatim_prefix(vault_dir),
                head_commit: String::new(),
            });
        } else {
            return Err(BrainError::NotFound(format!("unknown source `{req}`")));
        }
    }
    Ok(selected)
}

fn map_source_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<RepoSourceRow> {
    let kind_str: String = row.get(2)?;
    let root: String = row.get(3)?;
    Ok(RepoSourceRow {
        id: row.get(0)?,
        name: row.get(1)?,
        kind: SourceKind::parse(&kind_str),
        root_path: strip_verbatim_prefix(Path::new(&root)),
        head_commit: row.get(4)?,
    })
}

/// Run `git status --porcelain -uall -z` and return all dirty/untracked/deleted/renamed relative paths.
/// Returns `None` if `root_path` is not a git repository or `git` cannot be executed.
pub(crate) fn git_dirty_paths(root_path: &Path) -> Option<Vec<String>> {
    let clean_root = strip_verbatim_prefix(root_path);
    let output = Command::new("git")
        .arg("-C")
        .arg(&clean_root)
        .args(["status", "--porcelain", "-uall", "-z"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }

    let bytes = &output.stdout;
    let mut paths = Vec::new();
    let mut parts = bytes.split(|&b| b == 0);
    while let Some(entry) = parts.next() {
        if entry.len() < 4 {
            continue;
        }
        let status_x = entry[0];
        let status_y = entry[1];
        let path_bytes = &entry[3..];
        let path_str = String::from_utf8_lossy(path_bytes);
        let norm = normalize_rel_path(&path_str);
        if !norm.is_empty() {
            paths.push(norm);
        }
        // For renames (`R`) or copies (`C`), porcelain `-z` appends the original path as the next NUL token.
        if (matches!(status_x, b'R' | b'C') || matches!(status_y, b'R' | b'C'))
            && let Some(orig_bytes) = parts.next()
        {
            let orig_str = String::from_utf8_lossy(orig_bytes);
            let orig_norm = normalize_rel_path(&orig_str);
            if !orig_norm.is_empty() {
                paths.push(orig_norm);
            }
        }
    }

    Some(paths)
}

fn git_diff_between_commits(
    root_path: &Path,
    old_head: &str,
    new_head: &str,
) -> Option<Vec<String>> {
    let clean_root = strip_verbatim_prefix(root_path);
    let output = Command::new("git")
        .arg("-C")
        .arg(&clean_root)
        .args(["diff", "--name-only", "-z", old_head, new_head])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let mut out = Vec::new();
    for tok in output.stdout.split(|&b| b == 0) {
        if tok.is_empty() {
            continue;
        }
        let norm = normalize_rel_path(&String::from_utf8_lossy(tok));
        if !norm.is_empty() {
            out.push(norm);
        }
    }
    Some(out)
}

fn should_ignore_watch_path(path: &Path) -> bool {
    if let Some(file_name) = path.file_name().and_then(|n| n.to_str())
        && (file_name.starts_with("brain.db")
            || file_name.ends_with(".tmp")
            || file_name.ends_with(".swp")
            || file_name.ends_with('~')
            || file_name == "facts.jsonl")
    {
        return true;
    }
    for comp in path.components() {
        if let Some(name) = comp.as_os_str().to_str()
            && is_skipped_dir_name(name)
        {
            return true;
        }
    }
    false
}
