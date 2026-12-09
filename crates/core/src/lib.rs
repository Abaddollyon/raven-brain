pub mod admission;
pub mod code;
pub mod config;
pub mod db;
pub mod embed;
pub mod error;
pub mod facts;
pub mod search;
pub mod text;
pub mod types;
pub mod vault;

use crate::config::{BrainConfig, resolve_home_dir};
use crate::db::Db;
use crate::error::Result;
use crate::types::*;
use std::collections::HashMap;
use std::ffi::OsString;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Instant;

static CONFIG_SAVE_LOCK: Mutex<()> = Mutex::new(());

/// Primary facade for `raven-brain-core`.
///
/// Stateless across processes (all state persists in `config.toml`, `vault/`, and `brain.db` WAL).
/// A short in-process debounce map avoids re-checking repo git status more than once per 5 seconds.
pub struct Brain {
    home_dir: PathBuf,
    vault_dir: PathBuf,
    config: BrainConfig,
    db: Db,
    freshness_debounce: Mutex<HashMap<i64, Instant>>,
}

impl Brain {
    pub fn open(home_override: Option<PathBuf>) -> Result<Self> {
        let home_dir = resolve_home_dir(home_override);
        let vault_dir = home_dir.join("vault");
        let db_path = home_dir.join("brain.db");
        fs::create_dir_all(&home_dir)?;
        fs::create_dir_all(&vault_dir)?;
        let config = BrainConfig::load_or_default(&home_dir)?;
        let db = Db::open(db_path, &vault_dir)?;
        Ok(Self {
            home_dir,
            vault_dir,
            config,
            db,
            freshness_debounce: Mutex::new(HashMap::new()),
        })
    }

    pub fn init(home_override: Option<PathBuf>) -> Result<Self> {
        let brain = Self::open(home_override)?;
        let cfg_path = brain.home_dir.join("config.toml");
        if !cfg_path.exists() {
            brain.config.save(&brain.home_dir)?;
        }
        Ok(brain)
    }

    pub fn home_dir(&self) -> &Path {
        &self.home_dir
    }

    pub fn vault_dir(&self) -> &Path {
        &self.vault_dir
    }

    pub fn db_path(&self) -> &Path {
        self.db.path()
    }

    pub fn config(&self) -> &BrainConfig {
        &self.config
    }

    pub fn db(&self) -> &Db {
        &self.db
    }

    // -----------------------------------------------------------------------
    // Knowledge & Vault
    // -----------------------------------------------------------------------

    pub fn put_page(&self, params: PutPageParams) -> Result<PageSummary> {
        vault::put_page_with_config(&self.db, &self.vault_dir, &self.config, params)
    }

    pub fn get_page(&self, slug: &str) -> Result<PageDetail> {
        vault::get_page(&self.db, &self.vault_dir, slug)
    }

    pub fn list_pages(&self, params: ListPagesParams) -> Result<Vec<PageSummary>> {
        vault::list_pages(&self.db, params)
    }

    pub fn backlinks(&self, target: &str) -> Result<BacklinksResponse> {
        vault::backlinks(&self.db, target)
    }

    pub fn index_vault(&self, full: bool) -> Result<IndexReport> {
        vault::index_vault(&self.db, &self.vault_dir, full)
    }

    // -----------------------------------------------------------------------
    // Facts (remember / recall / forget)
    // -----------------------------------------------------------------------

    pub fn remember(&self, params: RememberParams) -> Result<RememberResult> {
        facts::remember_with_config(&self.db, &self.vault_dir, &self.config, params)
    }

    pub fn recall(&self, params: RecallParams) -> Result<RecallResponse> {
        facts::recall(&self.db, &self.config, params)
    }

    pub fn forget(&self, params: ForgetParams) -> Result<ForgetResult> {
        facts::forget(&self.db, &self.vault_dir, params)
    }

    // -----------------------------------------------------------------------
    // Hybrid Search & Embeddings
    // -----------------------------------------------------------------------

    pub fn search(&self, params: SearchParams) -> Result<SearchResponse> {
        search::search(&self.db, &self.config, params)
    }

    pub fn embed(&self, params: EmbedParams) -> Result<EmbedReport> {
        embed::embed_pending(&self.db, &self.config.embeddings, params)
    }

    // -----------------------------------------------------------------------
    // Code Intelligence & Indexing
    // -----------------------------------------------------------------------

    pub fn index_repo(&self, params: IndexRepoParams) -> Result<IndexReport> {
        let report = code::index_repo(&self.db, params)?;
        // Persist registered repo in config.toml under a process lock so `doctor --rebuild` knows about it.
        let _guard = CONFIG_SAVE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        if let Ok(mut cfg) = BrainConfig::load_or_default(&self.home_dir) {
            cfg.upsert_repo(&report.source, &report.root_path);
            let _ = cfg.save(&self.home_dir);
        }
        Ok(report)
    }

    pub fn code_def(&self, params: CodeSymbolParams) -> Result<CodeDefResponse> {
        code::ensure_fresh(&self.db, params.source.as_deref(), &self.freshness_debounce)?;
        code::code_def(&self.db, params)
    }

    pub fn code_refs(&self, params: CodeSymbolParams) -> Result<CodeRefsResponse> {
        code::ensure_fresh(&self.db, params.source.as_deref(), &self.freshness_debounce)?;
        code::code_refs(&self.db, params)
    }

    pub fn code_callers(&self, params: CodeGraphParams) -> Result<CodeGraphResponse> {
        code::ensure_fresh(&self.db, params.source.as_deref(), &self.freshness_debounce)?;
        code::code_callers(&self.db, params)
    }

    pub fn code_callees(&self, params: CodeGraphParams) -> Result<CodeGraphResponse> {
        code::ensure_fresh(&self.db, params.source.as_deref(), &self.freshness_debounce)?;
        code::code_callees(&self.db, params)
    }

    pub fn code_flow(&self, params: CodeFlowParams) -> Result<CodeFlowResponse> {
        code::ensure_fresh(&self.db, params.source.as_deref(), &self.freshness_debounce)?;
        code::code_flow(&self.db, params)
    }

    pub fn code_blast(&self, params: CodeBlastParams) -> Result<CodeBlastResponse> {
        code::ensure_fresh(&self.db, params.source.as_deref(), &self.freshness_debounce)?;
        code::code_blast(&self.db, params)
    }

    pub fn watch(&self, sources: Vec<String>) -> Result<()> {
        code::watch_sources(&self.db, &self.vault_dir, sources)
    }

    // -----------------------------------------------------------------------
    // Status & Doctor
    // -----------------------------------------------------------------------

    pub fn status(&self) -> Result<StatusReport> {
        let conn = self.db.connect()?;
        let sources = self.db.list_source_statuses()?;
        let db_size_bytes = fs::metadata(self.db.path()).map(|m| m.len()).unwrap_or(0);
        let schema_version = self.db.schema_version()?;
        let total_files: i64 = conn.query_row("SELECT COUNT(*) FROM files", [], |r| r.get(0))?;
        let total_pages: i64 = conn.query_row("SELECT COUNT(*) FROM pages", [], |r| r.get(0))?;
        let total_chunks: i64 = conn.query_row("SELECT COUNT(*) FROM chunks", [], |r| r.get(0))?;
        let total_facts_active: i64 = conn.query_row(
            "SELECT COUNT(*) FROM facts WHERE status = 'active'",
            [],
            |r| r.get(0),
        )?;
        let total_symbols: i64 =
            conn.query_row("SELECT COUNT(*) FROM symbols", [], |r| r.get(0))?;
        let total_edges: i64 =
            conn.query_row("SELECT COUNT(*) FROM symbol_edges", [], |r| r.get(0))?;
        let total_embeddings: i64 =
            conn.query_row("SELECT COUNT(*) FROM embeddings", [], |r| r.get(0))?;

        Ok(StatusReport {
            home_dir: self.home_dir.to_string_lossy().to_string(),
            db_path: self.db.path().to_string_lossy().to_string(),
            db_size_bytes,
            schema_version,
            embedder_provider: self.config.embeddings.provider.clone(),
            embedder_model: self.config.embeddings.model.clone(),
            total_sources: sources.len(),
            total_files,
            total_pages,
            total_chunks,
            total_facts_active,
            total_symbols,
            total_edges,
            total_embeddings,
            sources,
        })
    }

    pub fn doctor(&self, rebuild: bool) -> Result<DoctorReport> {
        let mut issues = Vec::new();
        let (integrity_ok, integrity_detail) = match self.db.quick_check() {
            Ok(pair) => pair,
            Err(err) => {
                issues.push(format!("quick_check error: {err}"));
                (false, err.to_string())
            }
        };

        if !rebuild {
            return Ok(DoctorReport {
                integrity_ok,
                integrity_detail,
                rebuilt: false,
                pages_reindexed: 0,
                facts_replayed: 0,
                repos_reindexed: 0,
                issues,
            });
        }

        // Collect registered repos from config.toml + existing DB before wiping DB.
        let mut repo_list: Vec<(String, String)> = Vec::new();
        if let Ok(cfg) = BrainConfig::load_or_default(&self.home_dir) {
            for r in cfg.repos {
                repo_list.push((r.name, r.path));
            }
        }
        if let Ok(sources) = self.db.list_source_statuses() {
            for s in sources {
                if s.kind == SourceKind::Repo && !repo_list.iter().any(|(n, _)| n == &s.name) {
                    repo_list.push((s.name, s.root_path));
                }
            }
        }

        // Remove brain.db (+ wal/shm) using OsString (UTF-8 safe) and fail fast if locked.
        for suffix in ["", "-wal", "-shm"] {
            let mut os = OsString::from(self.db.path().as_os_str());
            os.push(suffix);
            let p = PathBuf::from(os);
            match fs::remove_file(&p) {
                Ok(()) => {}
                Err(e) if e.kind() == ErrorKind::NotFound => {}
                Err(e) => {
                    return Err(crate::error::BrainError::Io(std::io::Error::new(
                        e.kind(),
                        format!(
                            "failed to remove `{}` during rebuild (close other rbrain processes first): {e}",
                            p.display()
                        ),
                    )));
                }
            }
        }
        let fresh_db = Db::open(self.db.path().to_path_buf(), &self.vault_dir)?;

        // 1. Reindex vault pages first.
        let vault_report = vault::index_vault(&fresh_db, &self.vault_dir, true)?;

        // 2. Reindex registered code repositories BEFORE replaying facts so repo sources
        //    keep `kind = 'repo'` and repo doc pages exist for `facts.page_id` resolution,
        //    and vault `code_ref` links get backfilled to newly indexed symbols.
        let mut repos_reindexed = 0usize;
        for (name, root_path) in repo_list {
            if Path::new(&root_path).exists() {
                match code::index_repo(
                    &fresh_db,
                    IndexRepoParams {
                        path: root_path.clone(),
                        name: Some(name.clone()),
                        full: true,
                    },
                ) {
                    Ok(_) => repos_reindexed += 1,
                    Err(e) => issues.push(format!("failed to reindex repo `{name}`: {e}")),
                }
            } else {
                issues.push(format!("repo `{name}` root missing: {root_path}"));
            }
        }

        // 3. Replay facts.jsonl onto the freshly rebuilt DB.
        let facts_replayed = facts::replay_facts_jsonl(&fresh_db, &self.vault_dir)?;

        let (ok_after, detail_after) = fresh_db.quick_check()?;
        Ok(DoctorReport {
            integrity_ok: ok_after,
            integrity_detail: detail_after,
            rebuilt: true,
            pages_reindexed: vault_report.files_indexed,
            facts_replayed,
            repos_reindexed,
            issues,
        })
    }
}
