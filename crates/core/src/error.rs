use std::path::PathBuf;
use thiserror::Error;

pub type Result<T> = std::result::Result<T, BrainError>;

#[derive(Debug, Error)]
pub enum BrainError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("TOML deserialize error: {0}")]
    TomlDe(#[from] toml::de::Error),

    #[error("TOML serialize error: {0}")]
    TomlSer(#[from] toml::ser::Error),

    #[error("invalid slug `{0}`: {1}")]
    InvalidSlug(String, String),

    #[error("invalid path `{0}`: {1}")]
    InvalidPath(PathBuf, String),

    #[error("not found: {0}")]
    NotFound(String),

    #[error("invalid argument: {0}")]
    InvalidArgument(String),

    #[error("admission rejected (score={score:.2}): {reason}")]
    AdmissionRejected { score: f64, reason: String },

    #[error("embedding error: {0}")]
    Embedding(String),

    #[error("watcher error: {0}")]
    Watcher(String),

    #[error("database busy after retries: {0}")]
    Busy(String),

    #[error("internal error: {0}")]
    Internal(String),
}
