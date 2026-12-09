use crate::error::{BrainError, Result};
use std::fs::{self, File};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::Duration;

static TMP_COUNTER: AtomicU64 = AtomicU64::new(1);

const WINDOWS_RESERVED_NAMES: &[&str] = &[
    "con", "prn", "aux", "nul", "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8",
    "com9", "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
];

/// Returns true if `segment` (case-insensitive, before its first `.`) is a Windows reserved device name.
pub fn is_windows_reserved_name(segment: &str) -> bool {
    let stem = segment
        .split('.')
        .next()
        .unwrap_or(segment)
        .to_ascii_lowercase();
    WINDOWS_RESERVED_NAMES.contains(&stem.as_str())
}

/// Split identifiers (`camelCase`, `PascalCase`, `snake_case`, `kebab-case`, `a::b/c`)
/// into space-separated lowercase tokens for FTS5 indexing & matching.
pub fn split_identifiers(input: &str) -> String {
    let mut out = Vec::new();
    for raw in input.split(|c: char| !c.is_alphanumeric() && c != '_') {
        if raw.is_empty() {
            continue;
        }
        let lower_whole = raw.to_ascii_lowercase();
        let mut subtokens = Vec::new();
        for under_part in raw.split('_') {
            if under_part.is_empty() {
                continue;
            }
            let chars: Vec<char> = under_part.chars().collect();
            let mut start = 0usize;
            for i in 1..chars.len() {
                let prev = chars[i - 1];
                let curr = chars[i];
                let next = chars.get(i + 1).copied();
                let split_here = (prev.is_lowercase() && curr.is_uppercase())
                    || (prev.is_alphabetic() && curr.is_ascii_digit())
                    || (prev.is_ascii_digit() && curr.is_alphabetic())
                    || (prev.is_uppercase()
                        && curr.is_uppercase()
                        && next.is_some_and(|n| n.is_lowercase()));
                if split_here {
                    let part: String = chars[start..i].iter().collect();
                    if !part.is_empty() {
                        subtokens.push(part.to_ascii_lowercase());
                    }
                    start = i;
                }
            }
            let tail: String = chars[start..].iter().collect();
            if !tail.is_empty() {
                subtokens.push(tail.to_ascii_lowercase());
            }
        }
        if subtokens.len() > 1 {
            out.push(lower_whole);
            out.extend(subtokens);
        } else if let Some(only) = subtokens.into_iter().next() {
            out.push(only);
        }
    }
    out.join(" ")
}

/// Strictly validate and normalize a vault page slug (e.g. `arch/sqlite-wal` or `pool-unify`).
/// Rejects path traversal (`..`), absolute paths, backslashes, control chars, trailing dots,
/// and Windows reserved device names.
pub fn normalize_slug(raw: &str) -> Result<String> {
    let trimmed = raw.trim().trim_matches('/');
    if trimmed.is_empty() {
        return Err(BrainError::InvalidSlug(
            raw.to_string(),
            "slug cannot be empty".into(),
        ));
    }
    if trimmed.len() > 160 {
        return Err(BrainError::InvalidSlug(
            raw.to_string(),
            "slug exceeds 160 characters".into(),
        ));
    }
    if trimmed.contains('\\') || trimmed.starts_with('/') || trimmed.contains('\0') {
        return Err(BrainError::InvalidSlug(
            raw.to_string(),
            "slug contains forbidden path characters".into(),
        ));
    }
    let mut clean_segments = Vec::new();
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." || seg.contains("..") {
            return Err(BrainError::InvalidSlug(
                raw.to_string(),
                format!("invalid path segment `{seg}`"),
            ));
        }
        if !seg
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        {
            return Err(BrainError::InvalidSlug(
                raw.to_string(),
                format!("segment `{seg}` contains unsupported characters"),
            ));
        }
        if seg.starts_with('.') || seg.ends_with('.') {
            return Err(BrainError::InvalidSlug(
                raw.to_string(),
                format!("segment `{seg}` cannot start or end with `.`"),
            ));
        }
        if is_windows_reserved_name(seg) {
            return Err(BrainError::InvalidSlug(
                raw.to_string(),
                format!("segment `{seg}` is a reserved Windows device name"),
            ));
        }
        clean_segments.push(seg.to_ascii_lowercase());
    }
    Ok(clean_segments.join("/"))
}

/// Validate a single source name segment (used for vault subdirs, facts, and repos).
pub fn validate_source_segment(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 96 {
        return Err(BrainError::InvalidArgument(format!(
            "invalid source name `{raw}`: must be 1..=96 characters"
        )));
    }
    if trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains('\0')
        || trimmed == "."
        || trimmed == ".."
        || trimmed.contains("..")
        || trimmed.starts_with('.')
        || trimmed.ends_with('.')
    {
        return Err(BrainError::InvalidArgument(format!(
            "invalid source name `{raw}`: forbidden path characters"
        )));
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err(BrainError::InvalidArgument(format!(
            "invalid source name `{raw}`: only ASCII alphanumeric, `-`, `_`, `.` allowed"
        )));
    }
    if is_windows_reserved_name(trimmed) {
        return Err(BrainError::InvalidArgument(format!(
            "invalid source name `{raw}`: reserved Windows device name"
        )));
    }
    Ok(trimmed.to_string())
}

/// Join a `/`-normalized relative path onto `root` segment-by-segment so Windows verbatim
/// `\\?\` paths receive native `\` separators instead of invalid mixed `/`.
pub fn join_rel_path(root: &Path, rel: &str) -> PathBuf {
    let mut out = root.to_path_buf();
    for seg in rel.split(['/', '\\']) {
        if !seg.is_empty() && seg != "." {
            out.push(seg);
        }
    }
    out
}

/// Strip Windows `\\?\` verbatim prefixes (mapping `\\?\UNC\server\share` -> `\\server\share`)
/// so paths work cleanly with `git -C` and Win32 APIs. No-op on Unix paths.
pub fn strip_verbatim_prefix(path: &Path) -> PathBuf {
    let raw = path.to_string_lossy();
    if let Some(unc) = raw.strip_prefix(r"\\?\UNC\") {
        return PathBuf::from(format!(r"\\{unc}"));
    }
    if let Some(rest) = raw.strip_prefix(r"\\?\") {
        // Only strip drive-letter verbatim paths (e.g. `C:\...`)
        let bytes = rest.as_bytes();
        if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
            return PathBuf::from(rest);
        }
    }
    path.to_path_buf()
}

/// Escape `%`, `_`, and `\` for SQLite `LIKE ... ESCAPE '\'`.
pub fn escape_like(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\\' | '%' | '_' => {
                out.push('\\');
                out.push(ch);
            }
            _ => out.push(ch),
        }
    }
    out
}

/// Atomically write `bytes` to `target` via unique sibling temp file + `sync_all()` + rename,
/// cleaning up the temp file on failure and retrying transient Windows sharing/access errors.
pub fn atomic_write_file(target: &Path, bytes: &[u8]) -> Result<()> {
    let parent = target.parent().ok_or_else(|| {
        BrainError::InvalidPath(target.to_path_buf(), "target path has no parent".into())
    })?;
    fs::create_dir_all(parent)?;
    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let file_name = target
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "file".to_string());
    let tmp = parent.join(format!(".{file_name}.{}.{seq}.tmp", std::process::id()));

    let write_res = (|| -> std::io::Result<()> {
        let mut f = File::create(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(BrainError::Io(err));
    }

    let mut last_err = None;
    for attempt in 0..8usize {
        match fs::rename(&tmp, target) {
            Ok(()) => return Ok(()),
            Err(err)
                if matches!(
                    err.kind(),
                    ErrorKind::PermissionDenied | ErrorKind::AlreadyExists
                ) && attempt + 1 < 8 =>
            {
                last_err = Some(err);
                thread::sleep(Duration::from_millis(10 * (attempt as u64 + 1)));
            }
            Err(err) => {
                let _ = fs::remove_file(&tmp);
                return Err(BrainError::Io(err));
            }
        }
    }
    let _ = fs::remove_file(&tmp);
    Err(BrainError::Io(last_err.unwrap_or_else(|| {
        std::io::Error::new(ErrorKind::PermissionDenied, "atomic rename failed")
    })))
}

/// Center a snippet around the first matching term within `max_chars` (UTF-8 safe).
pub fn centered_snippet(text: &str, query_terms: &[String], max_chars: usize) -> String {
    let clean = text.trim();
    if max_chars == 0 || clean.chars().count() <= max_chars {
        return clean.to_string();
    }
    let lower = clean.to_ascii_lowercase();
    let match_byte = query_terms
        .iter()
        .filter(|t| !t.is_empty())
        .filter_map(|t| lower.find(&t.to_ascii_lowercase()))
        .min()
        .unwrap_or(0);

    let chars: Vec<(usize, char)> = clean.char_indices().collect();
    let match_char_idx = chars
        .iter()
        .position(|(b, _)| *b >= match_byte)
        .unwrap_or(0);

    let half = max_chars / 3;
    let start_idx = match_char_idx.saturating_sub(half);
    let end_idx = (start_idx + max_chars).min(chars.len());
    let adjusted_start = if end_idx == chars.len() {
        chars.len().saturating_sub(max_chars)
    } else {
        start_idx
    };

    let start_byte = chars[adjusted_start].0;
    let end_byte = if end_idx < chars.len() {
        chars[end_idx].0
    } else {
        clean.len()
    };

    let mut out = String::new();
    if adjusted_start > 0 {
        out.push('…');
    }
    out.push_str(clean[start_byte..end_byte].trim());
    if end_idx < chars.len() {
        out.push('…');
    }
    out
}

pub fn now_unix() -> i64 {
    chrono::Utc::now().timestamp()
}

pub fn estimate_tokens(text: &str) -> i64 {
    text.len().div_ceil(4) as i64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_camel_snake_kebab_and_paths() {
        let s = split_identifiers("getUserSession pool-unify HTTPServer src/memory/gbrain_plugin");
        assert!(s.contains("get"));
        assert!(s.contains("user"));
        assert!(s.contains("session"));
        assert!(s.contains("pool"));
        assert!(s.contains("unify"));
        assert!(s.contains("http"));
        assert!(s.contains("server"));
        assert!(s.contains("gbrain"));
        assert!(s.contains("plugin"));
    }

    #[test]
    fn rejects_slug_path_traversal_and_windows_reserved() {
        assert!(normalize_slug("../etc/passwd").is_err());
        assert!(normalize_slug("foo/../../bar").is_err());
        assert!(normalize_slug(".hidden").is_err());
        assert!(normalize_slug("trailing.").is_err());
        assert!(normalize_slug("con").is_err());
        assert!(normalize_slug("arch/NUL.md").is_err());
        assert!(normalize_slug("a\\b").is_err());
        assert_eq!(normalize_slug("Arch/SQLite-WAL").unwrap(), "arch/sqlite-wal");
    }

    #[test]
    fn validates_sources_paths_and_like_escaping() {
        assert!(validate_source_segment("../../etc").is_err());
        assert!(validate_source_segment("CON").is_err());
        assert!(validate_source_segment("foo.").is_err());
        assert_eq!(validate_source_segment("demo-svc_1").unwrap(), "demo-svc_1");

        assert_eq!(escape_like("verify_token%100\\x"), r"verify\_token\%100\\x");
        assert_eq!(
            strip_verbatim_prefix(Path::new(r"\\?\C:\Users\arro\repo")),
            PathBuf::from(r"C:\Users\arro\repo")
        );
        assert_eq!(
            strip_verbatim_prefix(Path::new(r"\\?\UNC\srv\share\repo")),
            PathBuf::from(r"\\srv\share\repo")
        );
        assert_eq!(
            join_rel_path(Path::new("/repo"), "src/auth/verify.ts"),
            PathBuf::from("/repo").join("src").join("auth").join("verify.ts")
        );
    }
}
