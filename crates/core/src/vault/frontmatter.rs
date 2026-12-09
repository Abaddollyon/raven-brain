use crate::types::{PageKind, TaintLevel};
use serde_json::{Map, Value};
use std::collections::BTreeMap;

/// Parsed YAML frontmatter for a vault Markdown page.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Frontmatter {
    pub title: Option<String>,
    pub kind: Option<PageKind>,
    pub tags: Vec<String>,
    pub source: Option<String>,
    pub summary: Option<String>,
    pub taint: Option<TaintLevel>,
    pub pinned: bool,
    pub extra: BTreeMap<String, String>,
}

impl Frontmatter {
    /// Convert frontmatter fields into a JSON object for `pages.frontmatter_json`.
    pub fn to_json_value(&self) -> Value {
        let mut map = Map::new();
        if let Some(ref title) = self.title {
            map.insert("title".into(), Value::String(title.clone()));
        }
        if let Some(kind) = self.kind {
            map.insert("kind".into(), Value::String(kind.as_str().to_string()));
        }
        if !self.tags.is_empty() {
            map.insert(
                "tags".into(),
                Value::Array(self.tags.iter().cloned().map(Value::String).collect()),
            );
        }
        if let Some(ref source) = self.source {
            map.insert("source".into(), Value::String(source.clone()));
        }
        if let Some(ref summary) = self.summary {
            map.insert("summary".into(), Value::String(summary.clone()));
        }
        if let Some(taint) = self.taint {
            map.insert("taint".into(), Value::String(taint.as_str().to_string()));
        }
        if self.pinned {
            map.insert("pinned".into(), Value::Bool(true));
        }
        for (k, v) in &self.extra {
            map.insert(k.clone(), Value::String(v.clone()));
        }
        Value::Object(map)
    }
}

/// Parse leading YAML frontmatter (`--- ... ---`) without external YAML dependencies.
///
/// Returns `(frontmatter, body_slice, body_start_line)` where `body_start_line` is the
/// 1-based line number in `raw` where `body_slice` begins.
pub fn parse_frontmatter(raw: &str) -> (Frontmatter, &str, usize) {
    let input = raw.strip_prefix('\u{feff}').unwrap_or(raw);
    let Some(after_open) = strip_opening_fence(input) else {
        return (Frontmatter::default(), input, 1);
    };

    // Scan lines until we hit a closing `---` or `...` delimiter.
    let mut offset = 0usize;
    let mut closing_start = None;
    let mut body_offset = None;
    let mut lines_in_block = 0usize;

    while offset <= after_open.len() {
        let rest = &after_open[offset..];
        let (line_raw, next_offset) = match rest.find('\n') {
            Some(pos) => (&rest[..pos], offset + pos + 1),
            None => (rest, after_open.len() + 1),
        };
        let line = line_raw.strip_suffix('\r').unwrap_or(line_raw);
        let trimmed = line.trim();
        if trimmed == "---" || trimmed == "..." {
            closing_start = Some(offset);
            body_offset = Some(next_offset.min(after_open.len()));
            break;
        }
        lines_in_block += 1;
        offset = next_offset;
    }

    let (Some(close_pos), Some(mut body_pos)) = (closing_start, body_offset) else {
        return (Frontmatter::default(), input, 1);
    };

    let yaml_block = &after_open[..close_pos];
    let Some(fm) = parse_yaml_block(yaml_block) else {
        return (Frontmatter::default(), input, 1);
    };

    // Line number after opening `---` (line 1) + lines inside block + closing `---` (1).
    let mut body_start_line = 2 + lines_in_block + 1;
    // Strip a single optional blank line immediately after closing `---`.
    let body_raw = &after_open[body_pos..];
    if let Some(after_rn) = body_raw.strip_prefix("\r\n") {
        body_pos += 2;
        body_start_line += 1;
        let _ = after_rn;
    } else if body_raw.starts_with('\n') {
        body_pos += 1;
        body_start_line += 1;
    }

    (fm, &after_open[body_pos..], body_start_line)
}

fn strip_opening_fence(input: &str) -> Option<&str> {
    if let Some(rest) = input.strip_prefix("---\r\n") {
        Some(rest)
    } else if let Some(rest) = input.strip_prefix("---\n") {
        Some(rest)
    } else {
        None
    }
}

fn parse_yaml_block(block: &str) -> Option<Frontmatter> {
    let mut fm = Frontmatter::default();
    let mut current_list_key: Option<String> = None;
    let mut saw_yaml_construct = false;
    let mut non_empty_lines = 0usize;

    for raw_line in block.lines() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        non_empty_lines += 1;

        // Multiline YAML list item (`  - item`).
        if let Some(item_rest) = trimmed.strip_prefix("- ") {
            if let Some(ref key) = current_list_key {
                saw_yaml_construct = true;
                let val = parse_scalar(strip_inline_comment(item_rest));
                if !val.is_empty() {
                    if key == "tags" {
                        push_unique_tag(&mut fm.tags, val);
                    } else {
                        fm.extra
                            .entry(key.clone())
                            .and_modify(|e| {
                                if !e.is_empty() {
                                    e.push_str(", ");
                                }
                                e.push_str(&val);
                            })
                            .or_insert(val);
                    }
                }
                continue;
            }
            return None;
        }

        // Standard `key: value` pair.
        let colon_idx = find_key_colon(line)?;
        let key = line[..colon_idx].trim();
        if key.is_empty()
            || !key
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        {
            return None;
        }
        saw_yaml_construct = true;
        let val_raw = line[colon_idx + 1..].trim();
        let val_clean = strip_inline_comment(val_raw);

        if val_clean.is_empty() {
            current_list_key = Some(key.to_string());
            continue;
        }
        current_list_key = None;

        match key {
            "title" => {
                let s = parse_scalar(val_clean);
                if !s.is_empty() {
                    fm.title = Some(s);
                }
            }
            "kind" => {
                let s = parse_scalar(val_clean);
                if !s.is_empty() {
                    fm.kind = Some(PageKind::parse(&s));
                }
            }
            "source" => {
                let s = parse_scalar(val_clean);
                if !s.is_empty() {
                    fm.source = Some(s);
                }
            }
            "summary" => {
                let s = parse_scalar(val_clean);
                if !s.is_empty() {
                    fm.summary = Some(s);
                }
            }
            "tags" => {
                for tag in parse_inline_list_or_scalar(val_clean) {
                    push_unique_tag(&mut fm.tags, tag);
                }
            }
            "taint" => {
                let s = parse_scalar(val_clean);
                if !s.is_empty() {
                    fm.taint = Some(TaintLevel::parse(&s));
                }
            }
            "pinned" => {
                let s = parse_scalar(val_clean);
                fm.pinned = matches!(s.trim().to_ascii_lowercase().as_str(), "true" | "1" | "yes");
            }
            other => {
                let s = if val_clean.starts_with('[') && val_clean.ends_with(']') {
                    parse_inline_list_or_scalar(val_clean).join(", ")
                } else {
                    parse_scalar(val_clean)
                };
                fm.extra.insert(other.to_string(), s);
            }
        }
    }

    if non_empty_lines > 0 && !saw_yaml_construct {
        return None;
    }
    Some(fm)
}

fn find_key_colon(line: &str) -> Option<usize> {
    let bytes = line.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if b == b':' {
            let next_is_ws_or_end = bytes
                .get(i + 1)
                .is_none_or(|&n| n == b' ' || n == b'\t' || n == b'\r');
            if next_is_ws_or_end {
                return Some(i);
            }
        }
    }
    None
}

fn strip_inline_comment(s: &str) -> &str {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return trimmed;
    }
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut prev_ws = false;

    for (idx, ch) in trimmed.char_indices() {
        if escaped {
            escaped = false;
            prev_ws = false;
            continue;
        }
        if in_double {
            if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
            prev_ws = false;
            continue;
        }
        if in_single {
            if ch == '\'' {
                in_single = false;
            }
            prev_ws = false;
            continue;
        }
        match ch {
            '"' => in_double = true,
            '\'' => in_single = true,
            '#' if prev_ws => return trimmed[..idx].trim_end(),
            _ => {}
        }
        prev_ws = ch.is_whitespace();
    }
    trimmed
}

fn parse_scalar(raw: &str) -> String {
    let s = raw.trim();
    if s.len() >= 2 && s.starts_with('"') && s.ends_with('"') {
        return unescape_double_quoted(&s[1..s.len() - 1]);
    }
    if s.len() >= 2 && s.starts_with('\'') && s.ends_with('\'') {
        return s[1..s.len() - 1].replace("''", "'");
    }
    if matches!(s, "~" | "null" | "NULL" | "Null") {
        return String::new();
    }
    s.to_string()
}

fn unescape_double_quoted(inner: &str) -> String {
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn parse_inline_list_or_scalar(raw: &str) -> Vec<String> {
    let trimmed = raw.trim();
    if let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        let mut items = Vec::new();
        let mut current = String::new();
        let mut in_single = false;
        let mut in_double = false;
        let mut escaped = false;

        for ch in inner.chars() {
            if escaped {
                current.push(ch);
                escaped = false;
                continue;
            }
            if in_double {
                current.push(ch);
                if ch == '\\' {
                    escaped = true;
                } else if ch == '"' {
                    in_double = false;
                }
                continue;
            }
            if in_single {
                current.push(ch);
                if ch == '\'' {
                    in_single = false;
                }
                continue;
            }
            match ch {
                '"' => {
                    in_double = true;
                    current.push(ch);
                }
                '\'' => {
                    in_single = true;
                    current.push(ch);
                }
                ',' => {
                    let parsed = parse_scalar(&current);
                    if !parsed.is_empty() {
                        items.push(parsed);
                    }
                    current.clear();
                }
                _ => current.push(ch),
            }
        }
        let parsed = parse_scalar(&current);
        if !parsed.is_empty() {
            items.push(parsed);
        }
        items
    } else {
        let val = parse_scalar(trimmed);
        if val.is_empty() {
            Vec::new()
        } else {
            vec![val]
        }
    }
}

fn push_unique_tag(tags: &mut Vec<String>, tag: String) {
    let clean = tag.trim().to_string();
    if !clean.is_empty() && !tags.iter().any(|t| t == &clean) {
        tags.push(clean);
    }
}

/// Serialize `Frontmatter` into a deterministic YAML frontmatter block (`---\n...\n---\n`).
pub fn serialize_frontmatter(fm: &Frontmatter) -> String {
    let mut out = String::from("---\n");
    if let Some(ref title) = fm.title {
        out.push_str("title: ");
        out.push_str(&format_yaml_scalar(title));
        out.push('\n');
    }
    if let Some(kind) = fm.kind {
        out.push_str("kind: ");
        out.push_str(kind.as_str());
        out.push('\n');
    }
    if let Some(ref source) = fm.source {
        out.push_str("source: ");
        out.push_str(&format_yaml_scalar(source));
        out.push('\n');
    }
    if !fm.tags.is_empty() {
        out.push_str("tags: [");
        for (i, tag) in fm.tags.iter().enumerate() {
            if i > 0 {
                out.push_str(", ");
            }
            out.push_str(&format_yaml_scalar(tag));
        }
        out.push_str("]\n");
    }
    if let Some(ref summary) = fm.summary
        && !summary.is_empty()
    {
        out.push_str("summary: ");
        out.push_str(&format_yaml_scalar(summary));
        out.push('\n');
    }
    if let Some(taint) = fm.taint
        && taint != TaintLevel::User
    {
        out.push_str("taint: ");
        out.push_str(taint.as_str());
        out.push('\n');
    }
    if fm.pinned {
        out.push_str("pinned: true\n");
    }
    for (k, v) in &fm.extra {
        if matches!(
            k.as_str(),
            "title" | "kind" | "source" | "tags" | "summary" | "taint" | "pinned"
        ) {
            continue;
        }
        out.push_str(k);
        out.push_str(": ");
        out.push_str(&format_yaml_scalar(v));
        out.push('\n');
    }
    out.push_str("---\n");
    out
}

/// Render a full Markdown document with YAML frontmatter + body.
pub fn render_markdown(fm: &Frontmatter, body: &str) -> String {
    let mut doc = serialize_frontmatter(fm);
    doc.push('\n');
    let clean_body = body.trim_start_matches(['\r', '\n']);
    doc.push_str(clean_body);
    if !doc.ends_with('\n') {
        doc.push('\n');
    }
    doc
}

fn format_yaml_scalar(val: &str) -> String {
    if needs_quoting(val) {
        let mut escaped = String::with_capacity(val.len() + 2);
        escaped.push('"');
        for ch in val.chars() {
            match ch {
                '\\' => escaped.push_str("\\\\"),
                '"' => escaped.push_str("\\\""),
                '\n' => escaped.push_str("\\n"),
                '\r' => escaped.push_str("\\r"),
                '\t' => escaped.push_str("\\t"),
                other => escaped.push(other),
            }
        }
        escaped.push('"');
        escaped
    } else {
        val.to_string()
    }
}

fn needs_quoting(val: &str) -> bool {
    if val.is_empty() {
        return true;
    }
    if val.starts_with(char::is_whitespace) || val.ends_with(char::is_whitespace) {
        return true;
    }
    let lower = val.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "true" | "false" | "null" | "~" | "yes" | "no" | "---" | "..."
    ) {
        return true;
    }
    if val.starts_with(['-', '?', ':', '[', ']', '{', '}', '#', '&', '*', '!', '|', '>', '\'', '"', '%', '@', '`']) {
        return true;
    }
    val.contains(": ")
        || val.contains(" #")
        || val.contains([',', '[', ']', '{', '}', '\n', '\r', '\t', '"', '\''])
        || val.ends_with(':')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_frontmatter_with_extra_keys_and_special_chars() {
        let mut extra = BTreeMap::new();
        extra.insert("owner".into(), "core-team".into());
        extra.insert("note".into(), "uses: sqlite, WAL #1".into());
        let fm = Frontmatter {
            title: Some("SQLite WAL: Design & Rules".into()),
            kind: Some(PageKind::Decision),
            tags: vec!["sqlite".into(), "arch-v1".into(), "has, comma".into()],
            source: Some("raven-brain".into()),
            summary: Some("Use WAL mode with \"BEGIN IMMEDIATE\"".into()),
            extra,
            ..Default::default()
        };
        let rendered = render_markdown(&fm, "# Overview\n\nBody text here.\n");
        let (parsed, body, start_line) = parse_frontmatter(&rendered);
        assert_eq!(parsed, fm);
        assert_eq!(body, "# Overview\n\nBody text here.\n");
        assert!(start_line >= 8);
    }

    #[test]
    fn parses_block_sequence_tags_and_inline_comments() {
        let raw = "\
---
title: 'Quoted ''Title''' # comment
kind: doc
tags:
  - rust
  - tree-sitter # grammar
source: vault
custom_field: hello world
---

Paragraph line 1.
";
        let (fm, body, start_line) = parse_frontmatter(raw);
        assert_eq!(fm.title.as_deref(), Some("Quoted 'Title'"));
        assert_eq!(fm.kind, Some(PageKind::Doc));
        assert_eq!(fm.tags, vec!["rust", "tree-sitter"]);
        assert_eq!(fm.source.as_deref(), Some("vault"));
        assert_eq!(fm.extra.get("custom_field").map(String::as_str), Some("hello world"));
        assert_eq!(body, "Paragraph line 1.\n");
        assert_eq!(start_line, 11);
    }

    #[test]
    fn treats_plain_markdown_without_frontmatter_as_body() {
        let raw = "# Just a Heading\n\n---\n\nSecond section.\n";
        let (fm, body, start_line) = parse_frontmatter(raw);
        assert_eq!(fm, Frontmatter::default());
        assert_eq!(body, raw);
        assert_eq!(start_line, 1);
    }
}
