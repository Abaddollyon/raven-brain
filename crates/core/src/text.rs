use crate::error::{BrainError, Result};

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
/// Rejects path traversal (`..`), absolute paths, backslashes, or control characters.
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
        if seg.starts_with('.') {
            return Err(BrainError::InvalidSlug(
                raw.to_string(),
                format!("segment `{seg}` cannot start with `.`"),
            ));
        }
        clean_segments.push(seg.to_ascii_lowercase());
    }
    Ok(clean_segments.join("/"))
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
    ((text.len() + 3) / 4) as i64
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
    fn rejects_slug_path_traversal() {
        assert!(normalize_slug("../etc/passwd").is_err());
        assert!(normalize_slug("foo/../../bar").is_err());
        assert!(normalize_slug(".hidden").is_err());
        assert!(normalize_slug("a\\b").is_err());
        assert_eq!(normalize_slug("Arch/SQLite-WAL").unwrap(), "arch/sqlite-wal");
    }
}
