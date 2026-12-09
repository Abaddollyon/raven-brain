use crate::text::split_identifiers;
use std::collections::HashSet;

const MAX_QUERY_GROUPS: usize = 24;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParsedSearchQuery {
    /// Free-text query with inline filters removed (used for embeddings and display).
    pub text: String,
    /// Inline `source:` filter if present.
    pub source: Option<String>,
    /// Inline `kind:` filter if present.
    pub kind: Option<String>,
    /// Inline `lang:` filter if present.
    pub lang: Option<String>,
    /// Strict AND FTS5 MATCH expression (highest precision). `None` if no searchable tokens.
    pub fts_strict: Option<String>,
    /// Relaxed OR FTS5 MATCH expression (recall fallback for multi-term queries).
    pub fts_relaxed: Option<String>,
    /// Normalized lowercase terms for snippet centering and fact matching.
    pub terms: Vec<String>,
}

/// Parse inline filters (`source:`, `kind:`, `lang:`) and build crash-proof FTS5 MATCH expressions.
pub fn parse_search_query(raw: &str) -> ParsedSearchQuery {
    let mut source = None;
    let mut kind = None;
    let mut lang = None;
    let mut remaining_tokens = Vec::new();

    for token in tokenize_preserving_quotes(raw) {
        if let Some((k, v)) = parse_inline_filter(&token) {
            match k {
                "source" => source = Some(v),
                "kind" => kind = Some(v),
                "lang" => lang = Some(v),
                _ => remaining_tokens.push(token),
            }
        } else {
            remaining_tokens.push(token);
        }
    }

    let text = remaining_tokens.join(" ").trim().to_string();
    let (fts_strict, fts_relaxed, terms) = sanitize_fts5_query(&text);

    ParsedSearchQuery {
        text,
        source,
        kind,
        lang,
        fts_strict,
        fts_relaxed,
        terms,
    }
}

/// Build strictly sanitized FTS5 MATCH expressions (strict AND + relaxed OR) and highlight terms.
///
/// Never produces invalid FTS5 syntax regardless of paths (`src/foo/bar.ts`), dashes (`pool-unify`),
/// colons (`a::b`), unbalanced quotes, operators (`AND`/`OR`/`NOT`/`NEAR`), punctuation, or Unicode.
pub fn sanitize_fts5_query(text: &str) -> (Option<String>, Option<String>, Vec<String>) {
    let mut strict_groups: Vec<String> = Vec::new();
    let mut relaxed_atoms: Vec<String> = Vec::new();
    let mut terms: Vec<String> = Vec::new();
    let mut seen_terms: HashSet<String> = HashSet::new();
    let mut seen_atoms: HashSet<String> = HashSet::new();

    for raw_seg in text.split(|c: char| !c.is_alphanumeric() && c != '_') {
        if raw_seg.is_empty() {
            continue;
        }
        if strict_groups.len() >= MAX_QUERY_GROUPS {
            break;
        }

        // Split identifiers (`camelCase`, `PascalCase`, `snake_case`, digit transitions).
        let split_str = split_identifiers(raw_seg);
        let raw_has_underscore = raw_seg.contains('_');
        let mut sub_atoms: Vec<String> = Vec::new();
        for (idx, tok) in split_str.split_whitespace().enumerate() {
            // For `snake_case` inputs, `split_identifiers` emits the whole `snake_case` first,
            // followed by its components. Skip index 0 from FTS atoms since `unicode61` splits `_`.
            if raw_has_underscore && idx == 0 && tok.contains('_') {
                let raw_lower = tok.to_lowercase();
                if seen_terms.insert(raw_lower.clone()) {
                    terms.push(raw_lower);
                }
                continue;
            }
            let clean = clean_fts_token(tok);
            if clean.is_empty() {
                continue;
            }
            if seen_terms.insert(clean.clone()) {
                terms.push(clean.clone());
            }
            if !sub_atoms.contains(&clean) {
                sub_atoms.push(clean);
            }
        }

        if sub_atoms.is_empty() {
            continue;
        }

        // If `split_identifiers` emitted `[whole, part1, part2, ...]` for a camelCase identifier,
        // build `("whole" OR ("part1" AND "part2"))`. For `snake_case`, require all parts.
        if sub_atoms.len() > 1 && !raw_has_underscore {
            let whole = &sub_atoms[0];
            let parts = &sub_atoms[1..];
            let quoted_whole = quote_fts(whole);
            let quoted_parts = parts
                .iter()
                .map(|p| quote_fts(p))
                .collect::<Vec<_>>()
                .join(" AND ");
            strict_groups.push(format!("({quoted_whole} OR ({quoted_parts}))"));
            if seen_atoms.insert(whole.clone()) {
                relaxed_atoms.push(quoted_whole);
            }
            for p in parts {
                if seen_atoms.insert(p.clone()) {
                    relaxed_atoms.push(quote_fts(p));
                }
            }
        } else if raw_has_underscore && sub_atoms.len() > 1 {
            let quoted_parts = sub_atoms
                .iter()
                .map(|p| quote_fts(p))
                .collect::<Vec<_>>()
                .join(" AND ");
            strict_groups.push(format!("({quoted_parts})"));
            for p in &sub_atoms {
                if seen_atoms.insert(p.clone()) {
                    relaxed_atoms.push(quote_fts(p));
                }
            }
        } else {
            let only = &sub_atoms[0];
            let q = quote_fts(only);
            strict_groups.push(q.clone());
            if seen_atoms.insert(only.clone()) {
                relaxed_atoms.push(q);
            }
        }
    }

    if strict_groups.is_empty() {
        return (None, None, terms);
    }

    let fts_strict = strict_groups.join(" AND ");
    let fts_relaxed = if relaxed_atoms.len() > 1 {
        Some(relaxed_atoms.join(" OR "))
    } else {
        None
    };

    (Some(fts_strict), fts_relaxed, terms)
}

fn clean_fts_token(tok: &str) -> String {
    tok.chars()
        .filter(|c| c.is_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect()
}

fn quote_fts(token: &str) -> String {
    let safe = token.replace('"', "");
    format!("\"{safe}\"")
}

fn tokenize_preserving_quotes(raw: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;

    for ch in raw.chars() {
        if ch == '"' {
            in_quotes = !in_quotes;
            cur.push(ch);
        } else if ch.is_whitespace() && !in_quotes {
            if !cur.is_empty() {
                tokens.push(std::mem::take(&mut cur));
            }
        } else {
            cur.push(ch);
        }
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    tokens
}

fn parse_inline_filter(token: &str) -> Option<(&'static str, String)> {
    let (key, raw_val) = token.split_once(':')?;
    let canon_key = match key {
        "source" => "source",
        "kind" => "kind",
        "lang" => "lang",
        _ => return None,
    };
    // Reject `source::foo` or `source://foo` or empty values.
    if raw_val.is_empty() || raw_val.starts_with(':') || raw_val.starts_with('/') {
        return None;
    }
    let trimmed = raw_val
        .trim()
        .trim_matches('"')
        .trim_matches('\'')
        .trim();
    if trimmed.is_empty() {
        return None;
    }
    Some((canon_key, trimmed.to_string()))
}

/// Normalize language filter aliases (`rs` -> `rust`, `ts` -> `typescript`, etc.).
pub fn normalize_lang_filter(lang: &str) -> String {
    match lang.trim().to_ascii_lowercase().as_str() {
        "rs" => "rust".into(),
        "ts" | "mts" | "cts" => "typescript".into(),
        "tsx" => "tsx".into(),
        "js" | "mjs" | "cjs" | "jsx" => "javascript".into(),
        "py" | "pyi" => "python".into(),
        "sh" | "zsh" => "bash".into(),
        "md" => "markdown".into(),
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::Connection;

    #[test]
    fn parses_inline_filters_without_breaking_colons() {
        let q = parse_search_query("source:my-repo kind:decision lang:rs a::b pool-unify");
        assert_eq!(q.source.as_deref(), Some("my-repo"));
        assert_eq!(q.kind.as_deref(), Some("decision"));
        assert_eq!(q.lang.as_deref(), Some("rs"));
        assert_eq!(q.text, "a::b pool-unify");
        assert!(q.terms.contains(&"pool".to_string()));
        assert!(q.terms.contains(&"unify".to_string()));
        assert!(q.terms.contains(&"a".to_string()));
        assert!(q.terms.contains(&"b".to_string()));
    }

    #[test]
    fn fts5_sanitizer_never_throws_syntax_errors_on_hostile_inputs() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE VIRTUAL TABLE t USING fts5(body, tokenize='unicode61 remove_diacritics 2');
             INSERT INTO t(body) VALUES ('src/foo/bar.ts pool-unify a::b handleAuth snake_case_fn café résumé 東京');",
        )
        .unwrap();

        let edge_cases = [
            "src/foo/bar.ts",
            "pool-unify",
            "a::b",
            "handleAuth",
            "snake_case_fn",
            "\"unterminated quote",
            "foo\"bar'baz",
            "AND OR NOT NEAR",
            "*** --- ::: ((( ))) ^^^ +++ ~~~",
            "café résumé 東京 🚀",
            "source::not_a_filter",
            "a:b:c -foo +bar* ^start",
            "",
            "   ",
        ];

        for raw in edge_cases {
            let parsed = parse_search_query(raw);
            if let Some(strict) = parsed.fts_strict {
                let count: i64 = conn
                    .query_row("SELECT COUNT(*) FROM t WHERE t MATCH ?1", [&strict], |r| {
                        r.get(0)
                    })
                    .unwrap_or_else(|e| {
                        panic!("FTS5 syntax error on strict `{raw}` -> `{strict}`: {e}")
                    });
                assert!(count >= 0);
            }
            if let Some(relaxed) = parsed.fts_relaxed {
                let count: i64 = conn
                    .query_row("SELECT COUNT(*) FROM t WHERE t MATCH ?1", [&relaxed], |r| {
                        r.get(0)
                    })
                    .unwrap_or_else(|e| {
                        panic!("FTS5 syntax error on relaxed `{raw}` -> `{relaxed}`: {e}")
                    });
                assert!(count >= 0);
            }
        }
    }
}
