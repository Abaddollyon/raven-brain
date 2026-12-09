use crate::db::Db;
use crate::error::{BrainError, Result};
use crate::types::*;
use std::collections::HashMap;
use std::path::Path;
use std::sync::Mutex;
use std::time::Instant;

pub fn index_repo(_db: &Db, _params: IndexRepoParams) -> Result<IndexReport> {
    Err(BrainError::Internal("code::index_repo not implemented yet".into()))
}

pub fn ensure_fresh(
    _db: &Db,
    _source: Option<&str>,
    _debounce: &Mutex<HashMap<i64, Instant>>,
) -> Result<()> {
    Ok(())
}

pub fn code_def(_db: &Db, params: CodeSymbolParams) -> Result<CodeDefResponse> {
    Ok(CodeDefResponse {
        query: params.symbol,
        definitions: Vec::new(),
        linked_pages: Vec::new(),
        linked_facts: Vec::new(),
        untrusted_note: UNTRUSTED_DATA_NOTE,
    })
}

pub fn code_refs(_db: &Db, params: CodeSymbolParams) -> Result<CodeRefsResponse> {
    Ok(CodeRefsResponse {
        query: params.symbol,
        references: Vec::new(),
        untrusted_note: UNTRUSTED_DATA_NOTE,
    })
}

pub fn code_callers(_db: &Db, params: CodeGraphParams) -> Result<CodeGraphResponse> {
    Ok(CodeGraphResponse {
        query: params.symbol,
        direction: "callers".into(),
        roots: Vec::new(),
        nodes: Vec::new(),
        untrusted_note: UNTRUSTED_DATA_NOTE,
    })
}

pub fn code_callees(_db: &Db, params: CodeGraphParams) -> Result<CodeGraphResponse> {
    Ok(CodeGraphResponse {
        query: params.symbol,
        direction: "callees".into(),
        roots: Vec::new(),
        nodes: Vec::new(),
        untrusted_note: UNTRUSTED_DATA_NOTE,
    })
}

pub fn code_flow(_db: &Db, params: CodeFlowParams) -> Result<CodeFlowResponse> {
    Ok(CodeFlowResponse {
        from: params.from,
        to: params.to,
        paths: Vec::new(),
        untrusted_note: UNTRUSTED_DATA_NOTE,
    })
}

pub fn code_blast(_db: &Db, params: CodeBlastParams) -> Result<CodeBlastResponse> {
    Ok(CodeBlastResponse {
        target: params.target,
        matched_symbols: Vec::new(),
        impacted_callers: Vec::new(),
        impacted_files: Vec::new(),
        impacted_tests: Vec::new(),
        linked_pages: Vec::new(),
        linked_facts: Vec::new(),
        untrusted_note: UNTRUSTED_DATA_NOTE,
    })
}

pub fn watch_sources(_db: &Db, _vault_dir: &Path, _sources: Vec<String>) -> Result<()> {
    Err(BrainError::Internal("code::watch_sources not implemented yet".into()))
}
