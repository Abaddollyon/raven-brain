use std::path::Path;
use tree_sitter::Language;

/// Bundled tree-sitter languages supported by `raven-brain`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Lang {
    TypeScript,
    Tsx,
    JavaScript,
    Rust,
    Python,
    Go,
    Bash,
}

impl Lang {
    /// Detect language from file path extension.
    pub fn from_path(path: &Path) -> Option<Self> {
        let ext = path.extension()?.to_str()?.to_ascii_lowercase();
        match ext.as_str() {
            "ts" | "mts" | "cts" => Some(Self::TypeScript),
            "tsx" => Some(Self::Tsx),
            "js" | "mjs" | "cjs" | "jsx" => Some(Self::JavaScript),
            "rs" => Some(Self::Rust),
            "py" | "pyi" => Some(Self::Python),
            "go" => Some(Self::Go),
            "sh" | "bash" | "zsh" => Some(Self::Bash),
            _ => None,
        }
    }

    pub fn from_str_name(s: &str) -> Option<Self> {
        match s {
            "typescript" => Some(Self::TypeScript),
            "tsx" => Some(Self::Tsx),
            "javascript" => Some(Self::JavaScript),
            "rust" => Some(Self::Rust),
            "python" => Some(Self::Python),
            "go" => Some(Self::Go),
            "bash" => Some(Self::Bash),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::TypeScript => "typescript",
            Self::Tsx => "tsx",
            Self::JavaScript => "javascript",
            Self::Rust => "rust",
            Self::Python => "python",
            Self::Go => "go",
            Self::Bash => "bash",
        }
    }

    pub fn ts_language(&self) -> Language {
        match self {
            Self::TypeScript => tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
            Self::Tsx => tree_sitter_typescript::LANGUAGE_TSX.into(),
            Self::JavaScript => tree_sitter_javascript::LANGUAGE.into(),
            Self::Rust => tree_sitter_rust::LANGUAGE.into(),
            Self::Python => tree_sitter_python::LANGUAGE.into(),
            Self::Go => tree_sitter_go::LANGUAGE.into(),
            Self::Bash => tree_sitter_bash::LANGUAGE.into(),
        }
    }
}

/// Returns true if a repository-relative path should be indexed as a repo
/// documentation Markdown page (`README.md`, `AGENTS.md`, `CLAUDE.md`, `docs/**/*.md`).
pub fn is_repo_doc_markdown(rel_path: &str) -> bool {
    let normalized = normalize_rel_path(rel_path);
    let lower = normalized.to_ascii_lowercase();
    if !lower.ends_with(".md") {
        return false;
    }
    let file_name = lower.rsplit('/').next().unwrap_or(&lower);
    if matches!(file_name, "readme.md" | "agents.md" | "claude.md") {
        return true;
    }
    lower.starts_with("docs/") || lower.contains("/docs/")
}

/// Normalize path separators to forward slashes and strip any leading `./`.
pub fn normalize_rel_path(path: &str) -> String {
    let mut s = path.replace('\\', "/");
    while let Some(rest) = s.strip_prefix("./") {
        s = rest.to_string();
    }
    s.trim_start_matches('/').to_string()
}

/// Returns true if a relative path looks like a test or spec file.
pub fn is_test_file(rel_path: &str) -> bool {
    let lower = normalize_rel_path(rel_path).to_ascii_lowercase();
    if lower.starts_with("tests/")
        || lower.contains("/tests/")
        || lower.starts_with("__tests__/")
        || lower.contains("/__tests__/")
        || lower.starts_with("test/")
        || lower.contains("/test/")
    {
        return true;
    }
    let file_name = lower.rsplit('/').next().unwrap_or(&lower);
    file_name.contains("test") || file_name.contains("spec")
}

/// Returns true if a path segment should always be skipped during indexing/watching.
pub fn is_skipped_dir_name(name: &str) -> bool {
    matches!(
        name,
        ".git" | "node_modules" | "target" | "dist" | "build" | "__pycache__" | ".venv" | ".next"
    )
}
