use crate::text::{estimate_tokens, split_identifiers};
use pulldown_cmark::{Event, HeadingLevel, Options, Parser, Tag, TagEnd};

/// Target chunk size window (~300-600 tokens per chunk).
pub const TARGET_MIN_TOKENS: usize = 300;
pub const TARGET_MAX_TOKENS: usize = 600;
const OVERSIZED_PROSE_SPLIT_TOKENS: usize = 450;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MarkdownChunk {
    pub heading_path: String,
    pub start_line: i64,
    pub end_line: i64,
    pub content: String,
    pub ident_tokens: String,
    pub token_count: i64,
    pub blake3: String,
}

#[derive(Debug, Clone)]
enum BlockKind {
    Heading { level: u8, text: String },
    CodeBlock,
    Other,
}

#[derive(Debug, Clone)]
struct TopBlock {
    kind: BlockKind,
    start_byte: usize,
    end_byte: usize,
    start_line: i64,
    end_line: i64,
}

struct PendingChunk {
    heading_path: String,
    parts: Vec<String>,
    start_line: i64,
    end_line: i64,
    est_tokens: usize,
    has_body: bool,
}

impl PendingChunk {
    fn new(heading_path: String, start_line: i64) -> Self {
        Self {
            heading_path,
            parts: Vec::new(),
            start_line,
            end_line: start_line,
            est_tokens: 0,
            has_body: false,
        }
    }

    fn is_empty(&self) -> bool {
        self.parts.is_empty()
    }

    fn push_slice(&mut self, slice: &str, start_line: i64, end_line: i64, is_body: bool) {
        let trimmed = slice.trim();
        if trimmed.is_empty() {
            return;
        }
        if self.parts.is_empty() {
            self.start_line = start_line;
        }
        self.end_line = self.end_line.max(end_line);
        self.est_tokens += estimate_tokens(trimmed) as usize;
        self.parts.push(trimmed.to_string());
        if is_body {
            self.has_body = true;
        }
    }

    fn finalize(self) -> Option<MarkdownChunk> {
        if self.parts.is_empty() {
            return None;
        }
        let content = self.parts.join("\n\n");
        let token_count = estimate_tokens(&content);
        let blake3 = blake3::hash(content.as_bytes()).to_hex().to_string();
        let ident_input = if self.heading_path.is_empty() {
            content.clone()
        } else {
            format!("{} {}", self.heading_path, content)
        };
        let ident_tokens = split_identifiers(&ident_input);
        Some(MarkdownChunk {
            heading_path: self.heading_path,
            start_line: self.start_line,
            end_line: self.end_line,
            content,
            ident_tokens,
            token_count,
            blake3,
        })
    }
}

/// Chunk Markdown content into heading-aware segments of ~300-600 tokens.
///
/// Guarantees:
/// - Tracks hierarchical `heading_path` (`H1 > H2 > H3`).
/// - NEVER splits inside a fenced or indented code block.
/// - Computes accurate 1-based `start_line`/`end_line` offset by `base_line`.
pub fn chunk_markdown(body: &str, base_line: usize) -> Vec<MarkdownChunk> {
    if body.trim().is_empty() {
        return Vec::new();
    }

    let line_starts = compute_line_starts(body);
    let blocks = extract_top_blocks(body, &line_starts, base_line.max(1));

    let mut out = Vec::new();
    let mut heading_stack: Vec<(u8, String)> = Vec::new();
    let mut current: Option<PendingChunk> = None;

    for block in blocks {
        let raw_slice = body
            .get(block.start_byte..block.end_byte)
            .unwrap_or("")
            .trim();
        if raw_slice.is_empty() {
            continue;
        }

        match block.kind {
            BlockKind::Heading { level, text } => {
                let prev_level = heading_stack.last().map(|(l, _)| *l);
                let should_flush = match &current {
                    Some(cur) if !cur.is_empty() => {
                        cur.has_body || prev_level.is_some_and(|pl| level <= pl)
                    }
                    _ => false,
                };
                if should_flush && let Some(chunk) = current.take().and_then(PendingChunk::finalize)
                {
                    out.push(chunk);
                }

                while heading_stack.last().is_some_and(|(l, _)| *l >= level) {
                    heading_stack.pop();
                }
                heading_stack.push((level, text));
                let heading_path = format_heading_path(&heading_stack);

                let cur = current
                    .get_or_insert_with(|| PendingChunk::new(heading_path.clone(), block.start_line));
                cur.heading_path = heading_path;
                cur.push_slice(raw_slice, block.start_line, block.end_line, false);
            }
            BlockKind::CodeBlock => {
                // Fenced/indented code blocks are strictly atomic: never split inside them.
                let block_tokens = estimate_tokens(raw_slice) as usize;
                let heading_path = format_heading_path(&heading_stack);

                let should_flush = match &current {
                    Some(cur) if cur.has_body => cur.est_tokens + block_tokens > TARGET_MAX_TOKENS,
                    _ => false,
                };
                if should_flush && let Some(chunk) = current.take().and_then(PendingChunk::finalize)
                {
                    out.push(chunk);
                }

                let cur = current
                    .get_or_insert_with(|| PendingChunk::new(heading_path, block.start_line));
                cur.push_slice(raw_slice, block.start_line, block.end_line, true);
            }
            BlockKind::Other => {
                let block_tokens = estimate_tokens(raw_slice) as usize;
                let heading_path = format_heading_path(&heading_stack);

                if block_tokens > TARGET_MAX_TOKENS {
                    if let Some(cur) = &current
                        && cur.has_body
                        && cur.est_tokens >= TARGET_MIN_TOKENS / 2
                        && let Some(chunk) = current.take().and_then(PendingChunk::finalize)
                    {
                        out.push(chunk);
                    }
                    let pieces =
                        split_oversized_prose(raw_slice, block.start_line, OVERSIZED_PROSE_SPLIT_TOKENS);
                    for (piece_text, p_start, p_end) in pieces {
                        let p_tokens = estimate_tokens(&piece_text) as usize;
                        if let Some(cur) = &current
                            && cur.has_body
                            && cur.est_tokens + p_tokens > TARGET_MAX_TOKENS
                            && let Some(chunk) = current.take().and_then(PendingChunk::finalize)
                        {
                            out.push(chunk);
                        }
                        let cur = current.get_or_insert_with(|| {
                            PendingChunk::new(heading_path.clone(), p_start)
                        });
                        cur.push_slice(&piece_text, p_start, p_end, true);
                    }
                } else {
                    let should_flush = match &current {
                        Some(cur) if cur.has_body => {
                            cur.est_tokens + block_tokens > TARGET_MAX_TOKENS
                                && cur.est_tokens >= TARGET_MIN_TOKENS / 2
                        }
                        _ => false,
                    };
                    if should_flush
                        && let Some(chunk) = current.take().and_then(PendingChunk::finalize)
                    {
                        out.push(chunk);
                    }
                    let cur = current
                        .get_or_insert_with(|| PendingChunk::new(heading_path, block.start_line));
                    cur.push_slice(raw_slice, block.start_line, block.end_line, true);
                }
            }
        }
    }

    if let Some(chunk) = current.take().and_then(PendingChunk::finalize) {
        out.push(chunk);
    }

    out
}

fn extract_top_blocks(body: &str, line_starts: &[usize], base_line: usize) -> Vec<TopBlock> {
    let options = Options::ENABLE_TABLES
        | Options::ENABLE_STRIKETHROUGH
        | Options::ENABLE_TASKLISTS
        | Options::ENABLE_FOOTNOTES;
    let parser = Parser::new_ext(body, options).into_offset_iter();

    let mut blocks = Vec::new();
    let mut depth = 0usize;
    let mut current_start = 0usize;
    let mut current_kind: Option<BlockKind> = None;
    let mut heading_buf = String::new();

    for (event, range) in parser {
        match event {
            Event::Start(tag) => {
                if depth == 0 {
                    current_start = range.start;
                    heading_buf.clear();
                    current_kind = Some(match tag {
                        Tag::Heading { level, .. } => BlockKind::Heading {
                            level: heading_level_u8(level),
                            text: String::new(),
                        },
                        Tag::CodeBlock(_) => BlockKind::CodeBlock,
                        _ => BlockKind::Other,
                    });
                }
                depth += 1;
            }
            Event::End(tag_end) => {
                depth = depth.saturating_sub(1);
                if depth == 0
                    && let Some(mut kind) = current_kind.take()
                {
                    if let (TagEnd::Heading(_), BlockKind::Heading { text, .. }) =
                        (tag_end, &mut kind)
                    {
                        *text = heading_buf.trim().to_string();
                    }
                    let (start_line, end_line) =
                        range_to_lines(body, line_starts, base_line, current_start, range.end);
                    blocks.push(TopBlock {
                        kind,
                        start_byte: current_start,
                        end_byte: range.end,
                        start_line,
                        end_line,
                    });
                }
            }
            Event::Text(t) | Event::Code(t) => {
                if matches!(current_kind, Some(BlockKind::Heading { .. })) {
                    heading_buf.push_str(&t);
                }
            }
            Event::SoftBreak | Event::HardBreak => {
                if matches!(current_kind, Some(BlockKind::Heading { .. })) {
                    heading_buf.push(' ');
                }
            }
            Event::Html(_) | Event::InlineHtml(_) | Event::Rule if depth == 0 => {
                let (start_line, end_line) =
                    range_to_lines(body, line_starts, base_line, range.start, range.end);
                blocks.push(TopBlock {
                    kind: BlockKind::Other,
                    start_byte: range.start,
                    end_byte: range.end,
                    start_line,
                    end_line,
                });
            }
            _ => {}
        }
    }

    blocks
}

fn split_oversized_prose(
    text: &str,
    start_line: i64,
    target_tokens: usize,
) -> Vec<(String, i64, i64)> {
    let lines: Vec<&str> = text.lines().collect();
    if lines.len() <= 1 {
        // Single very long line: split on whitespace boundaries cleanly.
        let mut out = Vec::new();
        let mut cur = String::new();
        for word in text.split_whitespace() {
            let next_len = if cur.is_empty() {
                word.len()
            } else {
                cur.len() + 1 + word.len()
            };
            if !cur.is_empty() && next_len.div_ceil(4) > target_tokens {
                out.push((std::mem::take(&mut cur), start_line, start_line));
            }
            if !cur.is_empty() {
                cur.push(' ');
            }
            cur.push_str(word);
        }
        if !cur.is_empty() {
            out.push((cur, start_line, start_line));
        }
        return out;
    }

    let mut out = Vec::new();
    let mut buf = Vec::new();
    let mut buf_tokens = 0usize;
    let mut piece_start = start_line;
    let mut piece_end = start_line;

    for (idx, line) in lines.iter().enumerate() {
        let line_no = start_line + idx as i64;
        let lt = estimate_tokens(line) as usize;
        if !buf.is_empty() && buf_tokens + lt > target_tokens {
            out.push((buf.join("\n"), piece_start, piece_end));
            buf.clear();
            buf_tokens = 0;
            piece_start = line_no;
        }
        if buf.is_empty() {
            piece_start = line_no;
        }
        buf.push(*line);
        buf_tokens += lt.max(1);
        piece_end = line_no;
    }
    if !buf.is_empty() {
        out.push((buf.join("\n"), piece_start, piece_end));
    }
    out
}

fn format_heading_path(stack: &[(u8, String)]) -> String {
    stack
        .iter()
        .map(|(_, title)| title.as_str())
        .filter(|t| !t.is_empty())
        .collect::<Vec<_>>()
        .join(" > ")
}

fn heading_level_u8(level: HeadingLevel) -> u8 {
    match level {
        HeadingLevel::H1 => 1,
        HeadingLevel::H2 => 2,
        HeadingLevel::H3 => 3,
        HeadingLevel::H4 => 4,
        HeadingLevel::H5 => 5,
        HeadingLevel::H6 => 6,
    }
}

pub(crate) fn compute_line_starts(text: &str) -> Vec<usize> {
    let mut starts = vec![0usize];
    for (i, b) in text.bytes().enumerate() {
        if b == b'\n' {
            starts.push(i + 1);
        }
    }
    starts
}

pub(crate) fn byte_to_line(line_starts: &[usize], base_line: usize, byte_offset: usize) -> i64 {
    let idx = line_starts.partition_point(|&s| s <= byte_offset);
    (base_line + idx.saturating_sub(1)) as i64
}

fn range_to_lines(
    body: &str,
    line_starts: &[usize],
    base_line: usize,
    start: usize,
    end: usize,
) -> (i64, i64) {
    let s = byte_to_line(line_starts, base_line, start);
    let trimmed_end = body
        .get(start..end)
        .map(|sl| start + sl.trim_end().len())
        .unwrap_or(end);
    let last_byte = trimmed_end.saturating_sub(1).max(start);
    let e = byte_to_line(line_starts, base_line, last_byte).max(s);
    (s, e)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tracks_heading_hierarchy_and_line_numbers() {
        let md = "\
# Architecture

Intro paragraph about storage.

## SQLite WAL

WAL allows concurrent readers and writers.

### Retries

Use BEGIN IMMEDIATE with jittered backoff.

## Embeddings

Optional HTTP embedder.
";
        let chunks = chunk_markdown(md, 5);
        assert_eq!(chunks.len(), 4);
        assert_eq!(chunks[0].heading_path, "Architecture");
        assert_eq!(chunks[0].start_line, 5);
        assert_eq!(chunks[1].heading_path, "Architecture > SQLite WAL");
        assert_eq!(chunks[2].heading_path, "Architecture > SQLite WAL > Retries");
        assert_eq!(chunks[3].heading_path, "Architecture > Embeddings");
        assert!(chunks[1].ident_tokens.contains("sqlite"));
        assert!(!chunks[1].blake3.is_empty());
    }

    #[test]
    fn never_splits_inside_fenced_code_blocks() {
        // Build a large fenced code block (> 700 tokens) containing fake `# heading` comments.
        let mut code = String::from("# Real Heading\n\nIntro paragraph before code.\n\n```python\n");
        for i in 0..80 {
            code.push_str(&format!(
                "# Fake Heading {i}\ndef handle_item_{i}(value_one, value_two):\n    return value_one + value_two + {i}\n"
            ));
        }
        code.push_str("```\n\nTrailing paragraph after code.\n");

        let chunks = chunk_markdown(&code, 1);
        assert!(chunks.len() >= 2);

        // Exactly one chunk must hold the entire fenced block intact from opening to closing fence.
        let code_chunks: Vec<&MarkdownChunk> = chunks
            .iter()
            .filter(|c| c.content.contains("```python"))
            .collect();
        assert_eq!(code_chunks.len(), 1, "fenced code block was split across chunks");
        let block = code_chunks[0];
        assert!(block.content.contains("handle_item_0"));
        assert!(block.content.contains("handle_item_79"));
        assert_eq!(block.content.matches("```").count(), 2);
        // Fake `# Fake Heading` inside Python block must NEVER appear in any heading_path!
        assert!(chunks.iter().all(|c| !c.heading_path.contains("Fake Heading")));
    }

    #[test]
    fn splits_long_prose_section_into_bounded_chunks() {
        let mut md = String::from("# Big Section\n\n");
        for i in 0..20 {
            md.push_str(&format!(
                "Paragraph {i}: This is a substantial prose paragraph describing raven-brain hybrid search, \
                 SQLite FTS5 ranking, identifier tokenization, and incremental vault indexing so that the \
                 section comfortably exceeds the six hundred token threshold and triggers clean splitting.\n\n"
            ));
        }
        let chunks = chunk_markdown(&md, 1);
        assert!(chunks.len() >= 2, "expected long section to split, got {}", chunks.len());
        for c in &chunks {
            assert_eq!(c.heading_path, "Big Section");
            assert!(c.token_count <= (TARGET_MAX_TOKENS as i64) + 100);
        }
    }
}
