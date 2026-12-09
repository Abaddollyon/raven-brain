use crate::db::Db;
use crate::error::{BrainError, Result};
use crate::types::*;
use std::path::Path;

pub fn put_page(_db: &Db, _vault_dir: &Path, _params: PutPageParams) -> Result<PageSummary> {
    Err(BrainError::Internal("vault::put_page not implemented yet".into()))
}

pub fn get_page(_db: &Db, _vault_dir: &Path, _slug: &str) -> Result<PageDetail> {
    Err(BrainError::Internal("vault::get_page not implemented yet".into()))
}

pub fn list_pages(_db: &Db, _params: ListPagesParams) -> Result<Vec<PageSummary>> {
    Ok(Vec::new())
}

pub fn backlinks(_db: &Db, target: &str) -> Result<BacklinksResponse> {
    Ok(BacklinksResponse {
        target: target.to_string(),
        backlinks: Vec::new(),
        linked_facts: Vec::new(),
        untrusted_note: UNTRUSTED_DATA_NOTE,
    })
}

pub fn delete_page(_db: &Db, _vault_dir: &Path, _slug: &str) -> Result<bool> {
    Ok(false)
}

pub fn index_vault(_db: &Db, _vault_dir: &Path, _full: bool) -> Result<IndexReport> {
    Ok(IndexReport {
        source: crate::db::VAULT_SOURCE_NAME.to_string(),
        ..Default::default()
    })
}
