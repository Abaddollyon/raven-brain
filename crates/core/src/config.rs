use crate::error::Result;
use crate::types::AdmissionMode;
use directories::ProjectDirs;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

pub const ENV_HOME: &str = "RAVEN_BRAIN_HOME";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BrainConfig {
    #[serde(default)]
    pub embeddings: EmbeddingConfig,
    #[serde(default)]
    pub search: SearchDefaults,
    #[serde(default)]
    pub admission: AdmissionConfig,
    #[serde(default)]
    pub repos: Vec<RegisteredRepo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmbeddingConfig {
    /// "none" (default) | "http" | "local"
    #[serde(default = "default_embed_provider")]
    pub provider: String,
    #[serde(default)]
    pub endpoint: Option<String>,
    #[serde(default)]
    pub model: String,
    /// Name of env var holding API bearer token (never store secret directly).
    #[serde(default)]
    pub api_key_env: Option<String>,
    #[serde(default = "default_batch_size")]
    pub batch_size: usize,
    #[serde(default = "default_timeout_secs")]
    pub timeout_secs: u64,
    #[serde(default)]
    pub quantize_i8: bool,
}

fn default_embed_provider() -> String {
    "none".to_string()
}

fn default_batch_size() -> usize {
    32
}

fn default_timeout_secs() -> u64 {
    30
}

impl Default for EmbeddingConfig {
    fn default() -> Self {
        Self {
            provider: default_embed_provider(),
            endpoint: None,
            model: String::new(),
            api_key_env: None,
            batch_size: default_batch_size(),
            timeout_secs: default_timeout_secs(),
            quantize_i8: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SearchDefaults {
    #[serde(default = "default_limit")]
    pub limit: usize,
    #[serde(default = "default_snippet_chars")]
    pub snippet_chars: usize,
    /// Exponential freshness decay half-life in days (`0.0` disables decay).
    #[serde(default = "default_freshness_half_life_days")]
    pub freshness_half_life_days: f64,
    /// Maximum bounded freshness boost applied to search ranking.
    #[serde(default = "default_freshness_weight")]
    pub freshness_weight: f64,
}

fn default_limit() -> usize {
    10
}

fn default_snippet_chars() -> usize {
    500
}

fn default_freshness_half_life_days() -> f64 {
    14.0
}

fn default_freshness_weight() -> f64 {
    0.15
}

impl Default for SearchDefaults {
    fn default() -> Self {
        Self {
            limit: default_limit(),
            snippet_chars: default_snippet_chars(),
            freshness_half_life_days: default_freshness_half_life_days(),
            freshness_weight: default_freshness_weight(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdmissionConfig {
    /// `off` | `warn` (default: score and attach verdict) | `enforce` (reject low-signal writes unless `force: true`).
    #[serde(default)]
    pub mode: AdmissionMode,
    /// Minimum signal score in `[0.0, 1.0]` required for admission.
    #[serde(default = "default_admission_min_score")]
    pub min_score: f64,
}

fn default_admission_min_score() -> f64 {
    0.35
}

impl Default for AdmissionConfig {
    fn default() -> Self {
        Self {
            mode: AdmissionMode::Warn,
            min_score: default_admission_min_score(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegisteredRepo {
    pub name: String,
    pub path: String,
}

pub fn resolve_home_dir(override_dir: Option<PathBuf>) -> PathBuf {
    if let Some(dir) = override_dir {
        return dir;
    }
    if let Ok(env_dir) = std::env::var(ENV_HOME) {
        let trimmed = env_dir.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    if let Some(proj) = ProjectDirs::from("io", "raven", "raven-brain") {
        return proj.data_local_dir().to_path_buf();
    }
    PathBuf::from(".raven-brain")
}

impl BrainConfig {
    pub fn load_or_default(home_dir: &Path) -> Result<Self> {
        let path = home_dir.join("config.toml");
        if !path.exists() {
            return Ok(Self::default());
        }
        let text = fs::read_to_string(&path)?;
        let cfg: BrainConfig = toml::from_str(&text)?;
        Ok(cfg)
    }

    pub fn save(&self, home_dir: &Path) -> Result<()> {
        fs::create_dir_all(home_dir)?;
        let path = home_dir.join("config.toml");
        let text = toml::to_string_pretty(self)?;
        crate::text::atomic_write_file(&path, text.as_bytes())
    }

    pub fn upsert_repo(&mut self, name: &str, path: &str) {
        if let Some(existing) = self.repos.iter_mut().find(|r| r.name == name) {
            existing.path = path.to_string();
        } else {
            self.repos.push(RegisteredRepo {
                name: name.to_string(),
                path: path.to_string(),
            });
        }
    }
}
