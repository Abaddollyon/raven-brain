use crate::text::normalize_slug;
use pulldown_cmark::{Event, Options, Parser, Tag, TagEnd};
use std::collections::HashSet;
use std::ops::Range;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractedLink {
    pub dst_slug: Option<String>,
    pub dst_symbol: Option<String>,
    pub kind: &'static str, // "wiki" | "markdown" | "code_ref"
    pub context: String,
}

const IGNORED_FILE_EXTENSIONS: &[&str] = &[
    "md", "markdown", "rs", "ts", "tsx", "js", "jsx", "mjs", "cjs", "py", "pyi", "go", "sh",
    "bash", "zsh", "toml", "json", "jsonl", "yaml", "yml", "sql", "db", "txt", "html", "css",
    "lock", "exe", "gz", "tar", "zip", "tmp", "log", "env", "cfg", "ini", "png", "jpg", "svg",
];

/// Extract `[[wikilink]]`, `[[slug|alias]]`, `[label](path.md)`, and backtick code references
/// (`foo::bar`, `handleAuth`, `snake_case_fn`) with surrounding line context.
///
/// Ignores fenced/indented code blocks so code snippets do not generate spurious links.
pub fn extract_links(body: &str) -> Vec<ExtractedLink> {
    if body.is_empty() {
        return Vec::new();
    }

    let mut out = Vec::new();
    let mut seen: HashSet<(&'static str, Option<String>, Option<String>)> = HashSet::new();

    let options = Options::ENABLE_TABLES
        | Options::ENABLE_STRIKETHROUGH
        | Options::ENABLE_TASKLISTS
        | Options::ENABLE_FOOTNOTES;
    let parser = Parser::new_ext(body, options).into_offset_iter();

    let mut excluded_ranges: Vec<Range<usize>> = Vec::new();
    let mut code_block_start: Option<usize> = None;

    for (event, range) in parser {
        match event {
            Event::Start(Tag::CodeBlock(_)) => {
                code_block_start = Some(range.start);
            }
            Event::End(TagEnd::CodeBlock) => {
                if let Some(start) = code_block_start.take() {
                    excluded_ranges.push(start..range.end);
                }
            }
            Event::Start(Tag::Link { dest_url, .. }) if code_block_start.is_none() => {
                if let Some(slug) = parse_markdown_link_slug(&dest_url) {
                    let key = ("markdown", Some(slug.clone()), None);
                    if seen.insert(key) {
                        out.push(ExtractedLink {
                            dst_slug: Some(slug),
                            dst_symbol: None,
                            kind: "markdown",
                            context: line_context_at(body, range.start),
                        });
                    }
                }
            }
            Event::Code(inline_code) if code_block_start.is_none() => {
                excluded_ranges.push(range.clone());
                if let Some(sym) = extract_code_ref(&inline_code) {
                    let key = ("code_ref", None, Some(sym.clone()));
                    if seen.insert(key) {
                        out.push(ExtractedLink {
                            dst_slug: None,
                            dst_symbol: Some(sym),
                            kind: "code_ref",
                            context: line_context_at(body, range.start),
                        });
                    }
                }
            }
            _ => {}
        }
    }

    // Extract `[[wikilink]]` and `[[slug|alias]]` outside code blocks and inline code spans.
    for (slug, offset) in scan_wikilinks(body, &excluded_ranges) {
        let key = ("wiki", Some(slug.clone()), None);
        if seen.insert(key) {
            out.push(ExtractedLink {
                dst_slug: Some(slug),
                dst_symbol: None,
                kind: "wiki",
                context: line_context_at(body, offset),
            });
        }
    }

    out
}

fn scan_wikilinks(body: &str, excluded: &[Range<usize>]) -> Vec<(String, usize)> {
    let mut results = Vec::new();
    let bytes = body.as_bytes();
    let mut i = 0usize;

    while i + 3 < bytes.len() {
        if is_excluded(i, excluded) {
            i += 1;
            continue;
        }
        if bytes[i] == b'[' && bytes[i + 1] == b'[' {
            let start = i;
            let content_start = i + 2;
            // Find matching `]]` on the same line.
            if let Some(rel_end) = body[content_start..].find("]]") {
                let raw_inner = &body[content_start..content_start + rel_end];
                if !raw_inner.contains('\n') && !raw_inner.contains('[') {
                    let target = raw_inner.split('|').next().unwrap_or("").trim();
                    let target = target.split('#').next().unwrap_or("").trim();
                    let target = strip_markdown_ext_ci(target).unwrap_or(target);
                    if let Ok(slug) = normalize_slug(target) {
                        results.push((slug, start));
                    }
                    i = content_start + rel_end + 2;
                    continue;
                }
            }
        }
        i += 1;
    }

    results
}

fn is_excluded(pos: usize, excluded: &[Range<usize>]) -> bool {
    excluded.iter().any(|r| pos >= r.start && pos < r.end)
}

fn parse_markdown_link_slug(dest: &str) -> Option<String> {
    let trimmed = dest.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('#')
        || trimmed.contains("://")
        || trimmed.starts_with("mailto:")
        || trimmed.starts_with("tel:")
        || trimmed.starts_with('/')
    {
        return None;
    }
    let without_frag = trimmed.split('#').next().unwrap_or("");
    let without_query = without_frag.split('?').next().unwrap_or("");
    let cleaned = without_query.strip_prefix("./").unwrap_or(without_query);

    // Only treat `.md` / `.markdown` links as vault/doc markdown links (case-insensitive).
    let stem = strip_markdown_ext_ci(cleaned)?;
    normalize_slug(stem).ok()
}

fn strip_markdown_ext_ci(s: &str) -> Option<&str> {
    if s.len() > 9 && s[s.len() - 9..].eq_ignore_ascii_case(".markdown") {
        Some(&s[..s.len() - 9])
    } else if s.len() > 3 && s[s.len() - 3..].eq_ignore_ascii_case(".md") {
        Some(&s[..s.len() - 3])
    } else {
        None
    }
}

/// Detect whether an inline backtick code span looks like a code symbol reference:
/// - Scoped paths (`foo::bar`, `Db::with_write_tx`)
/// - `camelCase` or `PascalCase` identifiers (`handleAuth`, `BrainConfig`)
/// - `snake_case` identifiers (`snake_case_fn`, `put_page`)
/// - Function-call style (`remember()`, `db.connect()`)
/// - Dotted symbol paths (`Brain.put_page`) excluding filenames (`config.toml`).
pub fn extract_code_ref(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 120 || trimmed.contains(char::is_whitespace) {
        return None;
    }
    let had_parens = trimmed.ends_with("()");
    let candidate = trimmed.strip_suffix("()").unwrap_or(trimmed);
    if candidate.len() < 2 {
        return None;
    }

    // Case 1: Scoped path (`foo::bar`, `crate::vault::put_page`)
    if candidate.contains("::") {
        let parts: Vec<&str> = candidate.split("::").collect();
        if parts.len() >= 2 && parts.iter().all(|p| is_valid_ident(p)) {
            return Some(candidate.to_string());
        }
        return None;
    }

    // Case 2: Dotted path (`obj.method`, `module.func`), excluding common filenames (`config.toml`).
    if candidate.contains('.') {
        let parts: Vec<&str> = candidate.split('.').collect();
        if parts.len() >= 2 && parts.iter().all(|p| is_valid_ident(p)) {
            let last_lower = parts.last().unwrap().to_ascii_lowercase();
            if !had_parens && IGNORED_FILE_EXTENSIONS.contains(&last_lower.as_str()) {
                return None;
            }
            return Some(candidate.to_string());
        }
        return None;
    }

    // Case 3: Single identifier
    if !is_valid_ident(candidate) {
        return None;
    }
    if had_parens && candidate.len() >= 2 {
        return Some(candidate.to_string());
    }

    let has_upper = candidate.chars().any(|c| c.is_ascii_uppercase());
    let has_lower = candidate.chars().any(|c| c.is_ascii_lowercase());
    let has_underscore = candidate.contains('_');
    let has_alpha = has_upper || has_lower;

    // camelCase / PascalCase (mixed case) or snake_case (underscore + alpha, len >= 3)
    if (has_upper && has_lower) || (has_underscore && has_alpha && candidate.len() >= 3) {
        return Some(candidate.to_string());
    }

    None
}

fn is_valid_ident(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_') {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn line_context_at(body: &str, byte_offset: usize) -> String {
    let safe_offset = byte_offset.min(body.len());
    let start = body[..safe_offset]
        .rfind('\n')
        .map(|i| i + 1)
        .unwrap_or(0);
    let end = body[safe_offset..]
        .find('\n')
        .map(|i| safe_offset + i)
        .unwrap_or(body.len());
    let line = body[start..end].trim();
    truncate_chars(line, 200)
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return s.to_string();
    }
    let mut out: String = s.chars().take(max_chars.saturating_sub(1)).collect();
    out.push('…');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_wikilinks_markdown_links_and_code_refs() {
        let md = "\
See [[arch/sqlite-wal]] and [[pool-unify|Pool Unify Gateway]].
Also check [Design Spec](docs/design.md#section) and [External](https://example.com).
Calls `foo::bar`, `handleAuth`, `snake_case_fn`, and ignores `true` or `config.toml`.

```rust
// Inside code block should be ignored:
// [[ignored-wiki]] [ignored](ignored.md) `ignored_symbol`
```
";
        let links = extract_links(md);
        assert!(links.iter().any(|l| l.kind == "wiki" && l.dst_slug.as_deref() == Some("arch/sqlite-wal")));
        assert!(links.iter().any(|l| l.kind == "wiki" && l.dst_slug.as_deref() == Some("pool-unify")));
        assert!(links.iter().any(|l| l.kind == "markdown" && l.dst_slug.as_deref() == Some("docs/design")));
        assert!(links.iter().any(|l| l.kind == "code_ref" && l.dst_symbol.as_deref() == Some("foo::bar")));
        assert!(links.iter().any(|l| l.kind == "code_ref" && l.dst_symbol.as_deref() == Some("handleAuth")));
        assert!(links.iter().any(|l| l.kind == "code_ref" && l.dst_symbol.as_deref() == Some("snake_case_fn")));

        // Verify exclusions
        assert!(!links.iter().any(|l| l.dst_slug.as_deref() == Some("ignored-wiki")));
        assert!(!links.iter().any(|l| l.dst_slug.as_deref() == Some("ignored")));
        assert!(!links.iter().any(|l| l.dst_symbol.as_deref() == Some("ignored_symbol")));
        assert!(!links.iter().any(|l| l.dst_symbol.as_deref() == Some("true")));
        assert!(!links.iter().any(|l| l.dst_symbol.as_deref() == Some("config.toml")));
        assert!(links.iter().all(|l| !l.context.is_empty()));
    }
}
