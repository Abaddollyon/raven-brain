use crate::config::BrainConfig;
use crate::db::Db;
use crate::error::Result;
use crate::types::*;

pub fn search(_db: &Db, _config: &BrainConfig, params: SearchParams) -> Result<SearchResponse> {
    Ok(SearchResponse {
        query: params.query,
        mode: "lexical".into(),
        hits: Vec::new(),
        untrusted_note: UNTRUSTED_DATA_NOTE,
    })
}
