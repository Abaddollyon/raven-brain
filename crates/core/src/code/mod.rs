pub mod extract;
pub mod indexer;
pub mod lang;
pub mod linker;
pub mod query;
pub mod watch;

#[cfg(test)]
mod tests;

use crate::db::Db;
use crate::error::Result;
use crate::types::*;
use std::collections::HashMap;
use std::path::Path;
use std::sync::Mutex;
use std::time::Instant;

pub fn index_repo(db: &Db, params: IndexRepoParams) -> Result<IndexReport> {
    indexer::index_repo(db, params)
}

pub fn ensure_fresh(
    db: &Db,
    source: Option<&str>,
    debounce: &Mutex<HashMap<i64, Instant>>,
) -> Result<()> {
    watch::ensure_fresh(db, source, debounce)
}

pub fn code_def(db: &Db, params: CodeSymbolParams) -> Result<CodeDefResponse> {
    query::code_def(db, params)
}

pub fn code_refs(db: &Db, params: CodeSymbolParams) -> Result<CodeRefsResponse> {
    query::code_refs(db, params)
}

pub fn code_callers(db: &Db, params: CodeGraphParams) -> Result<CodeGraphResponse> {
    query::code_callers(db, params)
}

pub fn code_callees(db: &Db, params: CodeGraphParams) -> Result<CodeGraphResponse> {
    query::code_callees(db, params)
}

pub fn code_flow(db: &Db, params: CodeFlowParams) -> Result<CodeFlowResponse> {
    query::code_flow(db, params)
}

pub fn code_blast(db: &Db, params: CodeBlastParams) -> Result<CodeBlastResponse> {
    query::code_blast(db, params)
}

pub fn watch_sources(db: &Db, vault_dir: &Path, sources: Vec<String>) -> Result<()> {
    watch::watch_sources(db, vault_dir, sources)
}
