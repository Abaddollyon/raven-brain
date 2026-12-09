use crate::config::EmbeddingConfig;
use crate::db::Db;
use crate::error::Result;
use crate::types::{EmbedParams, EmbedReport};

pub trait Embedder: Send + Sync {
    fn provider_name(&self) -> &str;
    fn model_name(&self) -> &str;
    fn embed_batch(&self, texts: &[String]) -> Result<Vec<Vec<f32>>>;
}

pub fn embed_pending(
    _db: &Db,
    config: &EmbeddingConfig,
    _params: EmbedParams,
) -> Result<EmbedReport> {
    Ok(EmbedReport {
        provider: config.provider.clone(),
        model: config.model.clone(),
        items_embedded: 0,
        items_skipped: 0,
        elapsed_ms: 0,
    })
}
