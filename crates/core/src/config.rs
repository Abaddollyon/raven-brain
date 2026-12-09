use crate::error::Result;
use directories::ProjectDirs;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

pub const ENV_HOME: &str = "RAVEN_BRAIN_HOME";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BrainConfig {
    #[serde(default)]
    pub embeddings: EmbeddingConfig,
    #[serde(default)]
    pub search: SearchDefaults,
    #[serde(default)]
    pub repos: Vec<RegisteredRepo>,
}

impl Default for BrainConfig {
    fn default() -> Self {
        Self {
            embeddings: EmbeddingConfig::default(),
            search: SearchDefaults::default(),
            repos: Vec::new(),
        }
    }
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
}

fn default_limit() -> usize {
    10
}

fn default_snippet_chars() -> usize {
    500
}

impl Default for SearchDefaults {
    fn default() -> Self {
        Self {
            limit: default_limit(),
            snippet_chars: default_snippet_chars(),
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
        let tmp = home_dir.join(format!(".config.toml.{}.tmp", std::process::id()));
        let text = toml::to_string_pretty(self)?;
        fs::write(&tmp, text)?;
        fs::rename(&tmp, &path)?;
        Ok(())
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
