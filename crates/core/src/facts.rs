use crate::config::BrainConfig;
use crate::db::Db;
use crate::error::{BrainError, Result};
use crate::types::*;
use std::path::Path;

pub fn remember(_db: &Db, _vault_dir: &Path, _params: RememberParams) -> Result<RememberResult> {
    Err(BrainError::Internal("facts::remember not implemented yet".into()))
}

pub fn recall(_db: &Db, _config: &BrainConfig, params: RecallParams) -> Result<RecallResponse> {
    Ok(RecallResponse {
        query: params.query,
        facts: Vec::new(),
        chunks: Vec::new(),
        untrusted_note: UNTRUSTED_DATA_NOTE,
    })
}

pub fn forget(_db: &Db, _vault_dir: &Path, _params: ForgetParams) -> Result<ForgetResult> {
    Ok(ForgetResult {
        forgotten_fact_id: None,
        deleted_slug: None,
        changed: false,
    })
}

pub fn replay_facts_jsonl(_db: &Db, _vault_dir: &Path) -> Result<usize> {
    Ok(0)
}
