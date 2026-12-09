use crate::config::EmbeddingConfig;
use crate::embed::Embedder;
use crate::error::{BrainError, Result};
use serde::{Deserialize, Serialize};
use std::time::Duration;

/// No-op embedder used when `embeddings.provider = "none"`.
#[derive(Debug, Clone, Default)]
pub struct NoopEmbedder {
    model: String,
}

impl NoopEmbedder {
    pub fn new(model: impl Into<String>) -> Self {
        Self {
            model: model.into(),
        }
    }
}

impl Embedder for NoopEmbedder {
    fn provider_name(&self) -> &str {
        "none"
    }

    fn model_name(&self) -> &str {
        &self.model
    }

    fn embed_batch(&self, texts: &[String]) -> Result<Vec<Vec<f32>>> {
        if texts.is_empty() {
            return Ok(Vec::new());
        }
        Err(BrainError::Embedding(
            "embedding provider is disabled (`none`)".into(),
        ))
    }
}

/// OpenAI-compatible HTTP `/v1/embeddings` client using `ureq`.
///
/// Reads any bearer token strictly from `std::env::var(api_key_env)` — never stores plaintext keys.
#[derive(Debug, Clone)]
pub struct HttpEmbedder {
    endpoint: String,
    model: String,
    api_key_env: Option<String>,
    agent: ureq::Agent,
}

#[derive(Debug, Serialize)]
struct EmbeddingRequest<'a> {
    model: &'a str,
    input: &'a [String],
}

#[derive(Debug, Deserialize)]
struct EmbeddingResponse {
    data: Vec<EmbeddingItem>,
}

#[derive(Debug, Deserialize)]
struct EmbeddingItem {
    index: usize,
    embedding: Vec<f32>,
}

impl HttpEmbedder {
    pub fn from_config(cfg: &EmbeddingConfig) -> Result<Self> {
        let raw_endpoint = cfg
            .endpoint
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                BrainError::Embedding("`embeddings.endpoint` is required for provider = \"http\"".into())
            })?;
        let model = cfg.model.trim();
        if model.is_empty() {
            return Err(BrainError::Embedding(
                "`embeddings.model` is required for provider = \"http\"".into(),
            ));
        }

        let endpoint = normalize_embeddings_endpoint(raw_endpoint);
        let api_key_env = cfg
            .api_key_env
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);

        let timeout = Duration::from_secs(cfg.timeout_secs.max(1));
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .timeout_global(Some(timeout))
            .build()
            .into();

        Ok(Self {
            endpoint,
            model: model.to_string(),
            api_key_env,
            agent,
        })
    }

    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    fn resolve_bearer_token(&self) -> Result<Option<String>> {
        let Some(ref env_name) = self.api_key_env else {
            return Ok(None);
        };
        let val = std::env::var(env_name).map_err(|_| {
            BrainError::Embedding(format!(
                "embedding API key env var `{env_name}` is not set"
            ))
        })?;
        let trimmed = val.trim();
        if trimmed.is_empty() {
            return Err(BrainError::Embedding(format!(
                "embedding API key env var `{env_name}` is empty"
            )));
        }
        Ok(Some(trimmed.to_string()))
    }
}

impl Embedder for HttpEmbedder {
    fn provider_name(&self) -> &str {
        "http"
    }

    fn model_name(&self) -> &str {
        &self.model
    }

    fn embed_batch(&self, texts: &[String]) -> Result<Vec<Vec<f32>>> {
        if texts.is_empty() {
            return Ok(Vec::new());
        }

        let token = self.resolve_bearer_token()?;
        let payload = EmbeddingRequest {
            model: &self.model,
            input: texts,
        };

        let mut req = self
            .agent
            .post(&self.endpoint)
            .header("Content-Type", "application/json");
        if let Some(ref bearer) = token {
            req = req.header("Authorization", &format!("Bearer {bearer}"));
        }

        let mut resp = req
            .send_json(&payload)
            .map_err(|e| BrainError::Embedding(format!("HTTP embedding request failed: {e}")))?;

        let mut parsed: EmbeddingResponse = resp
            .body_mut()
            .read_json()
            .map_err(|e| BrainError::Embedding(format!("invalid embedding JSON response: {e}")))?;

        if parsed.data.len() != texts.len() {
            return Err(BrainError::Embedding(format!(
                "embedding count mismatch: expected {}, got {}",
                texts.len(),
                parsed.data.len()
            )));
        }

        parsed.data.sort_by_key(|item| item.index);

        let expected_dims = parsed.data[0].embedding.len();
        if expected_dims == 0 {
            return Err(BrainError::Embedding(
                "embedding endpoint returned zero-dimension vector".into(),
            ));
        }

        let mut vectors = Vec::with_capacity(parsed.data.len());
        for (idx, item) in parsed.data.into_iter().enumerate() {
            if item.index != idx {
                return Err(BrainError::Embedding(format!(
                    "embedding response index mismatch at position {idx} (got {})",
                    item.index
                )));
            }
            if item.embedding.len() != expected_dims {
                return Err(BrainError::Embedding(format!(
                    "inconsistent embedding dimensions: expected {expected_dims}, got {}",
                    item.embedding.len()
                )));
            }
            if item.embedding.iter().any(|v| !v.is_finite()) {
                return Err(BrainError::Embedding(
                    "embedding vector contains non-finite float".into(),
                ));
            }
            vectors.push(item.embedding);
        }

        Ok(vectors)
    }
}

fn normalize_embeddings_endpoint(raw: &str) -> String {
    let trimmed = raw.trim_end_matches('/');
    if trimmed.ends_with("/embeddings") {
        trimmed.to_string()
    } else if trimmed.ends_with("/v1") {
        format!("{trimmed}/embeddings")
    } else {
        format!("{trimmed}/v1/embeddings")
    }
}

/// Build an active `Embedder` from configuration, or `None` if `provider == "none"`.
pub fn build_embedder(cfg: &EmbeddingConfig) -> Result<Option<Box<dyn Embedder>>> {
    match cfg.provider.trim().to_ascii_lowercase().as_str() {
        "" | "none" => Ok(None),
        "http" => Ok(Some(Box::new(HttpEmbedder::from_config(cfg)?))),
        "local" => Err(BrainError::Embedding(
            "local embedding provider is not enabled in this build; use `none` or `http`".into(),
        )),
        other => Err(BrainError::Embedding(format!(
            "unknown embedding provider `{other}`"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_endpoint_and_rejects_missing_api_key_env() {
        assert_eq!(
            normalize_embeddings_endpoint("http://localhost:11434"),
            "http://localhost:11434/v1/embeddings"
        );
        assert_eq!(
            normalize_embeddings_endpoint("http://localhost:11434/v1/"),
            "http://localhost:11434/v1/embeddings"
        );
        assert_eq!(
            normalize_embeddings_endpoint("http://localhost:11434/v1/embeddings"),
            "http://localhost:11434/v1/embeddings"
        );

        let cfg = EmbeddingConfig {
            provider: "http".into(),
            endpoint: Some("http://127.0.0.1:9".into()),
            model: "test-model".into(),
            api_key_env: Some("RAVEN_BRAIN_DEFINITELY_UNSET_ENV_VAR_98765".into()),
            batch_size: 4,
            timeout_secs: 2,
            quantize_i8: false,
        };
        let emb = HttpEmbedder::from_config(&cfg).unwrap();
        let err = emb.embed_batch(&["hello".into()]).unwrap_err();
        assert!(
            matches!(err, BrainError::Embedding(ref msg) if msg.contains("is not set")),
            "unexpected error: {err:?}"
        );
    }
}
