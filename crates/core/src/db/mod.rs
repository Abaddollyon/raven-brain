pub mod schema;

use crate::error::{BrainError, Result};
use crate::text::now_unix;
use crate::types::{SourceKind, SourceStatus};
use rusqlite::{
    Connection, ErrorCode, OpenFlags, OptionalExtension, Transaction, TransactionBehavior, params,
};
use std::fs;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

pub const VAULT_SOURCE_NAME: &str = "vault";

#[derive(Debug, Clone)]
pub struct Db {
    path: PathBuf,
}

impl Db {
    pub fn open(path: PathBuf, vault_dir: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::create_dir_all(vault_dir)?;
        let db = Self { path };
        let mut conn = db.connect()?;
        db.enable_wal(&conn)?;
        db.migrate(&mut conn)?;
        db.ensure_vault_source(&mut conn, vault_dir)?;
        Ok(db)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn connect(&self) -> Result<Connection> {
        let conn = Connection::open_with_flags(
            &self.path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE,
        )?;
        conn.busy_timeout(Duration::from_millis(5_000))?;
        // Note: journal_mode=WAL is set once in Db::open to avoid unnecessary write-lock
        // contention on every read-only connection open.
        conn.execute_batch(
            "PRAGMA synchronous = NORMAL;
             PRAGMA foreign_keys = ON;
             PRAGMA temp_store = MEMORY;
             PRAGMA cache_size = -32000;",
        )?;
        Ok(conn)
    }

    fn enable_wal(&self, conn: &Connection) -> Result<()> {
        let max_attempts = 10;
        for attempt in 0..max_attempts {
            match conn.pragma_update(None, "journal_mode", "WAL") {
                Ok(()) => return Ok(()),
                Err(e) if is_busy(&e) && attempt + 1 < max_attempts => {
                    sleep_backoff(attempt);
                }
                Err(e) if is_busy(&e) => return Err(BrainError::Busy(e.to_string())),
                Err(e) => return Err(BrainError::Sqlite(e)),
            }
        }
        Ok(())
    }

    /// Execute a write closure inside a `BEGIN IMMEDIATE` transaction with bounded
    /// retry/backoff on `SQLITE_BUSY` or `SQLITE_LOCKED`.
    /// Callers MUST NOT rely on mutations to outer state persisting cleanly across retries;
    /// return outputs from the closure instead.
    pub fn with_write_tx<T, F>(&self, mut f: F) -> Result<T>
    where
        F: FnMut(&Transaction<'_>) -> Result<T>,
    {
        let mut conn = self.connect()?;
        let max_attempts = 12usize;
        for attempt in 0..max_attempts {
            match conn.transaction_with_behavior(TransactionBehavior::Immediate) {
                Ok(tx) => match f(&tx) {
                    Ok(val) => match tx.commit() {
                        Ok(()) => return Ok(val),
                        Err(e) if is_busy(&e) && attempt + 1 < max_attempts => {
                            sleep_backoff(attempt);
                            continue;
                        }
                        Err(e) if is_busy(&e) => return Err(BrainError::Busy(e.to_string())),
                        Err(e) => return Err(BrainError::Sqlite(e)),
                    },
                    Err(BrainError::Sqlite(e)) if is_busy(&e) && attempt + 1 < max_attempts => {
                        let _ = tx.rollback();
                        sleep_backoff(attempt);
                        continue;
                    }
                    Err(BrainError::Sqlite(e)) if is_busy(&e) => {
                        let _ = tx.rollback();
                        return Err(BrainError::Busy(e.to_string()));
                    }
                    Err(err) => {
                        let _ = tx.rollback();
                        return Err(err);
                    }
                },
                Err(e) if is_busy(&e) && attempt + 1 < max_attempts => {
                    sleep_backoff(attempt);
                    continue;
                }
                Err(e) => {
                    if is_busy(&e) {
                        return Err(BrainError::Busy(e.to_string()));
                    }
                    return Err(BrainError::Sqlite(e));
                }
            }
        }
        Err(BrainError::Busy(
            "exceeded write retry budget under contention".into(),
        ))
    }

    fn migrate(&self, conn: &mut Connection) -> Result<()> {
        let version: i64 = conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
        if version < schema::SCHEMA_VERSION {
            let max_attempts = 10;
            for attempt in 0..max_attempts {
                match conn.transaction_with_behavior(TransactionBehavior::Immediate) {
                    Ok(tx) => {
                        let current: i64 =
                            tx.query_row("PRAGMA user_version", [], |row| row.get(0))?;
                        if current < 1 {
                            tx.execute_batch(schema::SCHEMA_V1_SQL)?;
                        } else if current < 2 {
                            migrate_v1_to_v2(&tx)?;
                        }
                        if current < schema::SCHEMA_VERSION {
                            tx.pragma_update(None, "user_version", schema::SCHEMA_VERSION)?;
                        }
                        tx.commit()?;
                        break;
                    }
                    Err(e) if is_busy(&e) && attempt + 1 < max_attempts => {
                        sleep_backoff(attempt);
                    }
                    Err(e) if is_busy(&e) => return Err(BrainError::Busy(e.to_string())),
                    Err(e) => return Err(BrainError::Sqlite(e)),
                }
            }
        }
        Ok(())
    }

    fn ensure_vault_source(&self, conn: &mut Connection, vault_dir: &Path) -> Result<()> {
        let root = vault_dir.to_string_lossy().to_string();
        let max_attempts = 8;
        for attempt in 0..max_attempts {
            match conn.execute(
                "INSERT INTO sources(name, kind, root_path, last_indexed_at)
                 VALUES (?1, 'vault', ?2, ?3)
                 ON CONFLICT(name) DO UPDATE SET root_path = excluded.root_path",
                params![VAULT_SOURCE_NAME, root, now_unix()],
            ) {
                Ok(_) => return Ok(()),
                Err(e) if is_busy(&e) && attempt + 1 < max_attempts => {
                    sleep_backoff(attempt);
                }
                Err(e) if is_busy(&e) => return Err(BrainError::Busy(e.to_string())),
                Err(e) => return Err(BrainError::Sqlite(e)),
            }
        }
        Ok(())
    }

    pub fn schema_version(&self) -> Result<i64> {
        let conn = self.connect()?;
        Ok(conn.query_row("PRAGMA user_version", [], |row| row.get(0))?)
    }

    pub fn quick_check(&self) -> Result<(bool, String)> {
        let conn = self.connect()?;
        let msg: String = conn.query_row("PRAGMA quick_check", [], |row| row.get(0))?;
        Ok((msg.eq_ignore_ascii_case("ok"), msg))
    }

    pub fn resolve_source_id(conn: &Connection, source: &str) -> Result<Option<i64>> {
        let id = conn
            .query_row(
                "SELECT id FROM sources WHERE name = ?1",
                params![source],
                |row| row.get(0),
            )
            .optional()?;
        Ok(id)
    }

    /// Ensure a named source exists without corrupting `sources.kind`:
    /// - Rejects registering the reserved `"vault"` source as `SourceKind::Repo`.
    /// - Promotes an existing `'vault'` placeholder (created earlier by a repo-scoped page/fact)
    ///   to `'repo'` and updates `root_path` when called with `SourceKind::Repo`.
    /// - Never downgrades an existing `'repo'` source to `'vault'` or overwrites its repo `root_path`.
    pub fn ensure_named_source(
        tx: &Transaction<'_>,
        name: &str,
        kind: SourceKind,
        root_path: &str,
    ) -> Result<i64> {
        if kind == SourceKind::Repo && name.eq_ignore_ascii_case(VAULT_SOURCE_NAME) {
            return Err(BrainError::InvalidArgument(
                "cannot register a code repository with reserved source name `vault`".into(),
            ));
        }

        let existing: Option<(i64, String)> = tx
            .query_row(
                "SELECT id, kind FROM sources WHERE name = ?1",
                params![name],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;

        if let Some((id, existing_kind)) = existing {
            match (SourceKind::parse(&existing_kind), kind) {
                (SourceKind::Repo, SourceKind::Vault) => {
                    // Preserve repo kind and root_path when a vault page/fact references it.
                    return Ok(id);
                }
                (_, SourceKind::Repo) => {
                    tx.execute(
                        "UPDATE sources SET kind = 'repo', root_path = ?2 WHERE id = ?1",
                        params![id, root_path],
                    )?;
                    return Ok(id);
                }
                (SourceKind::Vault, SourceKind::Vault) => {
                    tx.execute(
                        "UPDATE sources SET root_path = ?2 WHERE id = ?1",
                        params![id, root_path],
                    )?;
                    return Ok(id);
                }
            }
        }

        tx.execute(
            "INSERT INTO sources(name, kind, root_path, last_indexed_at) VALUES (?1, ?2, ?3, 0)",
            params![name, kind.as_str(), root_path],
        )?;
        Ok(tx.last_insert_rowid())
    }

    pub fn list_source_statuses(&self) -> Result<Vec<SourceStatus>> {
        let conn = self.connect()?;
        let mut stmt = conn.prepare(
            "SELECT
                s.id, s.name, s.kind, s.root_path, s.last_indexed_at,
                (SELECT COUNT(*) FROM files f WHERE f.source_id = s.id) AS file_cnt,
                (SELECT COUNT(*) FROM pages p WHERE p.source_id = s.id) AS page_cnt,
                (SELECT COUNT(*) FROM symbols sy WHERE sy.source_id = s.id) AS sym_cnt,
                (SELECT COUNT(*) FROM symbol_edges e WHERE e.source_id = s.id) AS edge_cnt
             FROM sources s
             ORDER BY s.kind DESC, s.name ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            let kind_str: String = row.get(2)?;
            Ok(SourceStatus {
                id: row.get(0)?,
                name: row.get(1)?,
                kind: SourceKind::parse(&kind_str),
                root_path: row.get(3)?,
                last_indexed_at: row.get(4)?,
                files: row.get(5)?,
                pages: row.get(6)?,
                symbols: row.get(7)?,
                edges: row.get(8)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }
}

fn is_busy(err: &rusqlite::Error) -> bool {
    matches!(
        err.sqlite_error_code(),
        Some(ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked)
    )
}

fn sleep_backoff(attempt: usize) {
    let base_ms = (15u64 * (attempt as u64 + 1)).min(250);
    let jitter_ms = (std::process::id() as u64 + attempt as u64 * 7) % 23;
    thread::sleep(Duration::from_millis(base_ms + jitter_ms));
}

fn table_has_column(tx: &Transaction<'_>, table: &str, column: &str) -> Result<bool> {
    let mut stmt = tx.prepare(&format!("PRAGMA table_info({table})"))?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let name: String = row.get(1)?;
        if name.eq_ignore_ascii_case(column) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Idempotent v1 -> v2 schema upgrade adding security taint labels, evergreen
/// pinning, and page access recency columns without losing existing rows.
fn migrate_v1_to_v2(tx: &Transaction<'_>) -> Result<()> {
    if !table_has_column(tx, "pages", "taint")? {
        tx.execute(
            "ALTER TABLE pages ADD COLUMN taint TEXT NOT NULL DEFAULT 'user' CHECK (taint IN ('user', 'derived', 'external', 'untrusted'))",
            [],
        )?;
    }
    if !table_has_column(tx, "pages", "pinned")? {
        tx.execute(
            "ALTER TABLE pages ADD COLUMN pinned INTEGER NOT NULL DEFAULT 0",
            [],
        )?;
    }
    if !table_has_column(tx, "pages", "last_accessed_at")? {
        tx.execute(
            "ALTER TABLE pages ADD COLUMN last_accessed_at INTEGER NOT NULL DEFAULT 0",
            [],
        )?;
    }
    if !table_has_column(tx, "pages", "access_count")? {
        tx.execute(
            "ALTER TABLE pages ADD COLUMN access_count INTEGER NOT NULL DEFAULT 0",
            [],
        )?;
    }
    if !table_has_column(tx, "facts", "taint")? {
        tx.execute(
            "ALTER TABLE facts ADD COLUMN taint TEXT NOT NULL DEFAULT 'user' CHECK (taint IN ('user', 'derived', 'external', 'untrusted'))",
            [],
        )?;
    }
    if !table_has_column(tx, "facts", "pinned")? {
        tx.execute(
            "ALTER TABLE facts ADD COLUMN pinned INTEGER NOT NULL DEFAULT 0",
            [],
        )?;
    }
    tx.execute_batch(
        "CREATE INDEX IF NOT EXISTS idx_pages_taint ON pages(taint);
         CREATE INDEX IF NOT EXISTS idx_facts_taint ON facts(taint);",
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn migrates_existing_v1_database_to_v2_preserving_data() {
        let tmp = TempDir::new().unwrap();
        let db_path = tmp.path().join("legacy-v1.db");
        let vault = tmp.path().join("vault");
        fs::create_dir_all(&vault).unwrap();

        // Manually construct a genuine v1 database missing v2 columns.
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch(
                "CREATE TABLE sources (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL UNIQUE,
                    kind TEXT NOT NULL,
                    root_path TEXT NOT NULL,
                    head_commit TEXT NOT NULL DEFAULT '',
                    last_indexed_at INTEGER NOT NULL DEFAULT 0,
                    config_json TEXT NOT NULL DEFAULT '{}'
                 );
                 CREATE TABLE files (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    source_id INTEGER NOT NULL,
                    rel_path TEXT NOT NULL,
                    blake3 TEXT NOT NULL,
                    mtime_ns INTEGER NOT NULL,
                    size_bytes INTEGER NOT NULL,
                    lang TEXT NOT NULL DEFAULT '',
                    indexed_at INTEGER NOT NULL
                 );
                 CREATE TABLE pages (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    slug TEXT NOT NULL UNIQUE,
                    source_id INTEGER NOT NULL,
                    file_id INTEGER,
                    title TEXT NOT NULL,
                    kind TEXT NOT NULL DEFAULT 'note',
                    tags_json TEXT NOT NULL DEFAULT '[]',
                    frontmatter_json TEXT NOT NULL DEFAULT '{}',
                    summary TEXT NOT NULL DEFAULT '',
                    updated_at INTEGER NOT NULL
                 );
                 CREATE TABLE facts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    source_id INTEGER NOT NULL,
                    page_id INTEGER,
                    subject TEXT NOT NULL,
                    predicate TEXT NOT NULL,
                    object TEXT NOT NULL,
                    rationale TEXT NOT NULL DEFAULT '',
                    confidence REAL NOT NULL DEFAULT 1.0,
                    status TEXT NOT NULL DEFAULT 'active',
                    created_at INTEGER NOT NULL,
                    updated_at INTEGER NOT NULL,
                    last_accessed_at INTEGER NOT NULL,
                    access_count INTEGER NOT NULL DEFAULT 0
                 );
                 INSERT INTO sources(name, kind, root_path) VALUES ('vault', 'vault', '/tmp/v');
                 INSERT INTO pages(slug, source_id, title, updated_at) VALUES ('old/note', 1, 'Legacy Note', 1700000000);
                 INSERT INTO facts(source_id, subject, predicate, object, created_at, updated_at, last_accessed_at)
                   VALUES (1, 'db', 'engine', 'sqlite', 1700000000, 1700000000, 1700000000);
                 PRAGMA user_version = 1;",
            )
            .unwrap();
        }

        let db = Db::open(db_path, &vault).unwrap();
        assert_eq!(db.schema_version().unwrap(), 2);

        let conn = db.connect().unwrap();
        let (taint, pinned, accesses): (String, i64, i64) = conn
            .query_row(
                "SELECT taint, pinned, access_count FROM pages WHERE slug = 'old/note'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!(taint, "user");
        assert_eq!(pinned, 0);
        assert_eq!(accesses, 0);

        let (ftaint, fpinned): (String, i64) = conn
            .query_row(
                "SELECT taint, pinned FROM facts WHERE subject = 'db'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(ftaint, "user");
        assert_eq!(fpinned, 0);
    }

    #[test]
    fn opens_wal_and_migrates_idempotently() {
        let tmp = TempDir::new().unwrap();
        let db_path = tmp.path().join("brain.db");
        let vault = tmp.path().join("vault");
        let db = Db::open(db_path.clone(), &vault).unwrap();
        assert_eq!(db.schema_version().unwrap(), schema::SCHEMA_VERSION);
        let (ok, msg) = db.quick_check().unwrap();
        assert!(ok, "quick_check failed: {msg}");

        // Reopen idempotently
        let db2 = Db::open(db_path, &vault).unwrap();
        let sources = db2.list_source_statuses().unwrap();
        assert_eq!(sources.len(), 1);
        assert_eq!(sources[0].name, VAULT_SOURCE_NAME);
    }

    #[test]
    fn ensure_named_source_promotes_vault_placeholder_and_protects_reserved_vault() {
        let tmp = TempDir::new().unwrap();
        let db = Db::open(tmp.path().join("brain.db"), &tmp.path().join("vault")).unwrap();

        // Reserved "vault" cannot be registered as Repo.
        let err = db
            .with_write_tx(|tx| Db::ensure_named_source(tx, "vault", SourceKind::Repo, "/tmp/v"))
            .unwrap_err();
        assert!(err.to_string().contains("reserved"));

        // Placeholder vault source gets promoted to Repo without losing ID, and never downgraded.
        let id1 = db
            .with_write_tx(|tx| {
                Db::ensure_named_source(tx, "my-repo", SourceKind::Vault, "/vault/my-repo")
            })
            .unwrap();
        let id2 = db
            .with_write_tx(|tx| {
                Db::ensure_named_source(tx, "my-repo", SourceKind::Repo, "/code/my-repo")
            })
            .unwrap();
        let id3 = db
            .with_write_tx(|tx| {
                Db::ensure_named_source(tx, "my-repo", SourceKind::Vault, "/vault/my-repo")
            })
            .unwrap();
        assert_eq!(id1, id2);
        assert_eq!(id2, id3);

        let statuses = db.list_source_statuses().unwrap();
        let my = statuses.iter().find(|s| s.name == "my-repo").unwrap();
        assert_eq!(my.kind, SourceKind::Repo);
        assert_eq!(my.root_path, "/code/my-repo");
    }
}
