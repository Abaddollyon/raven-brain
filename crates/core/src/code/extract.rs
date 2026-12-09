use crate::code::lang::{Lang, normalize_rel_path};
use crate::text::{estimate_tokens, is_windows_reserved_name, normalize_slug, split_identifiers};
use pulldown_cmark::{Event, HeadingLevel, Options, Parser as MdParser, Tag, TagEnd};
use std::collections::{HashMap, HashSet};
use tree_sitter::{Node, Parser};

#[derive(Debug, Clone)]
pub struct ExtractedSymbol {
    pub local_idx: usize,
    pub name: String,
    pub qualified_name: String,
    pub kind: &'static str,
    pub signature: String,
    pub doc_comment: String,
    pub ident_tokens: String,
    pub start_line: i64,
    pub end_line: i64,
    pub is_exported: bool,
}

#[derive(Debug, Clone)]
pub struct ExtractedEdge {
    pub caller_local_idx: Option<usize>,
    pub callee_name: String,
    pub qualifier: Option<String>,
    pub line: i64,
    pub kind: &'static str,
}

#[derive(Debug, Clone)]
pub struct ExtractedImport {
    pub module_spec: String,
    pub imported_name: Option<String>,
    pub local_name: Option<String>,
    pub is_wildcard: bool,
    pub is_default: bool,
    pub is_reexport: bool,
    pub line: i64,
}

#[derive(Debug, Clone)]
pub struct ExtractedChunk {
    pub title: String,
    pub heading_path: String,
    pub start_line: i64,
    pub end_line: i64,
    pub content: String,
    pub ident_tokens: String,
    pub token_count: i64,
    pub blake3: String,
}

#[derive(Debug, Clone)]
pub struct ExtractedDocPage {
    pub slug: String,
    pub title: String,
    pub summary: String,
    pub chunks: Vec<ExtractedChunk>,
    pub code_refs: Vec<(String, String)>,
}

#[derive(Debug, Clone)]
pub struct ExtractedFile {
    pub rel_path: String,
    pub lang: String,
    pub blake3: String,
    pub mtime_ns: i64,
    pub size_bytes: i64,
    pub symbols: Vec<ExtractedSymbol>,
    pub edges: Vec<ExtractedEdge>,
    pub imports: Vec<ExtractedImport>,
    pub doc_page: Option<ExtractedDocPage>,
}

/// Extract AST symbols, edges, and imports from a source file using tree-sitter.
/// Tolerant of syntax errors in WIP files: valid outer symbols are still extracted.
pub fn extract_code_file(
    rel_path: &str,
    lang: Lang,
    source: &str,
    blake3_hex: String,
    mtime_ns: i64,
    size_bytes: i64,
) -> ExtractedFile {
    let norm_path = normalize_rel_path(rel_path);
    let mut parser = Parser::new();
    let ts_lang = lang.ts_language();
    let mut ctx = ExtractCtx::new(&norm_path, lang, source);

    if parser.set_language(&ts_lang).is_ok()
        && let Some(tree) = parser.parse(source, None)
    {
        let root = tree.root_node();
        match lang {
            Lang::TypeScript | Lang::Tsx | Lang::JavaScript => {
                ctx.walk_js_ts(root, false);
                ctx.apply_deferred_exports();
            }
            Lang::Rust => {
                ctx.walk_rust(root, false);
            }
            Lang::Python => {
                ctx.walk_python(root);
            }
            Lang::Go => {
                ctx.walk_go(root);
            }
            Lang::Bash => {
                ctx.walk_bash(root);
            }
        }
    }

    let ExtractCtx {
        symbols,
        edges,
        imports,
        ..
    } = ctx;

    ExtractedFile {
        rel_path: norm_path,
        lang: lang.as_str().to_string(),
        blake3: blake3_hex,
        mtime_ns,
        size_bytes,
        symbols,
        edges,
        imports,
        doc_page: None,
    }
}

/// Extract a repo documentation Markdown file (`README.md`, `AGENTS.md`, `CLAUDE.md`, `docs/**/*.md`)
/// into a `pages` (`kind = 'doc'`) + heading-aware `chunks` representation using `pulldown-cmark`.
pub fn extract_repo_markdown(
    source_name: &str,
    rel_path: &str,
    content: &str,
    blake3_hex: String,
    mtime_ns: i64,
    size_bytes: i64,
) -> ExtractedFile {
    let norm_path = normalize_rel_path(rel_path);
    let slug = make_repo_doc_slug(source_name, &norm_path);
    let line_starts = compute_line_starts(content);

    let file_name = norm_path.rsplit('/').next().unwrap_or(&norm_path);
    let fallback_title = strip_md_ext(file_name).to_string();

    let mut doc_title: Option<String> = None;
    let mut summary = String::new();
    let mut heading_stack: Vec<(usize, String)> = Vec::new();
    let mut in_heading: Option<usize> = None;
    let mut heading_buf = String::new();
    let mut in_code_block = false;
    let mut in_paragraph = false;
    let mut first_para_done = false;

    // Track atomic blocks (heading sections & non-splittable blocks) with byte ranges.
    #[derive(Debug)]
    struct MdBlock {
        heading_path: String,
        start_byte: usize,
        end_byte: usize,
    }

    let mut blocks: Vec<MdBlock> = Vec::new();
    let mut current_block_start: Option<usize> = None;
    let mut current_block_end: usize = 0;
    let mut current_heading_path = String::new();

    let mut code_refs: Vec<(String, String)> = Vec::new();
    let mut seen_code_refs: HashSet<String> = HashSet::new();

    let parser = MdParser::new_ext(content, Options::all()).into_offset_iter();

    for (event, range) in parser {
        match event {
            Event::Start(Tag::Heading { level, .. }) => {
                // Flush current pending block before starting a new heading section.
                if let Some(start) = current_block_start.take()
                    && current_block_end > start
                {
                    blocks.push(MdBlock {
                        heading_path: current_heading_path.clone(),
                        start_byte: start,
                        end_byte: current_block_end,
                    });
                }
                in_heading = Some(heading_level_num(level));
                heading_buf.clear();
                current_block_start = Some(range.start);
                current_block_end = range.end;
            }
            Event::End(TagEnd::Heading(_)) => {
                if let Some(lvl) = in_heading.take() {
                    let h_text = heading_buf.trim().to_string();
                    if lvl == 1 && doc_title.is_none() && !h_text.is_empty() {
                        doc_title = Some(h_text.clone());
                    }
                    while let Some((top_lvl, _)) = heading_stack.last() {
                        if *top_lvl >= lvl {
                            heading_stack.pop();
                        } else {
                            break;
                        }
                    }
                    if !h_text.is_empty() {
                        heading_stack.push((lvl, h_text));
                    }
                    current_heading_path = heading_stack
                        .iter()
                        .map(|(_, t)| t.as_str())
                        .collect::<Vec<_>>()
                        .join(" > ");
                }
                current_block_end = current_block_end.max(range.end);
            }
            Event::Start(Tag::CodeBlock(_)) => {
                // Keep fenced code blocks intact: flush before if current block is already large.
                if let Some(start) = current_block_start
                    && current_block_end > start
                    && (current_block_end - start) >= 1200
                {
                    blocks.push(MdBlock {
                        heading_path: current_heading_path.clone(),
                        start_byte: start,
                        end_byte: current_block_end,
                    });
                    current_block_start = Some(range.start);
                } else if current_block_start.is_none() {
                    current_block_start = Some(range.start);
                }
                in_code_block = true;
                current_block_end = current_block_end.max(range.end);
            }
            Event::End(TagEnd::CodeBlock) => {
                in_code_block = false;
                current_block_end = current_block_end.max(range.end);
                // If block including this code fence is now large, close it cleanly right after the fence.
                if let Some(start) = current_block_start
                    && (current_block_end - start) >= 1600
                {
                    blocks.push(MdBlock {
                        heading_path: current_heading_path.clone(),
                        start_byte: start,
                        end_byte: current_block_end,
                    });
                    current_block_start = None;
                }
            }
            Event::Start(Tag::Paragraph) => {
                if !in_code_block {
                    if let Some(start) = current_block_start
                        && current_block_end > start
                        && (current_block_end - start) >= 1600
                    {
                        blocks.push(MdBlock {
                            heading_path: current_heading_path.clone(),
                            start_byte: start,
                            end_byte: current_block_end,
                        });
                        current_block_start = Some(range.start);
                    } else if current_block_start.is_none() {
                        current_block_start = Some(range.start);
                    }
                    in_paragraph = true;
                }
                current_block_end = current_block_end.max(range.end);
            }
            Event::End(TagEnd::Paragraph) => {
                if in_paragraph {
                    in_paragraph = false;
                    if !summary.is_empty() {
                        first_para_done = true;
                    }
                }
                current_block_end = current_block_end.max(range.end);
            }
            Event::Text(t) => {
                if in_heading.is_some() {
                    heading_buf.push_str(&t);
                } else if in_paragraph && !first_para_done && summary.len() < 240 {
                    if !summary.is_empty() && !summary.ends_with(' ') {
                        summary.push(' ');
                    }
                    summary.push_str(t.trim());
                }
                if current_block_start.is_none() {
                    current_block_start = Some(range.start);
                }
                current_block_end = current_block_end.max(range.end);
            }
            Event::Code(c) => {
                if in_heading.is_some() {
                    heading_buf.push_str(&c);
                } else if in_paragraph && !first_para_done && summary.len() < 240 {
                    if !summary.is_empty() && !summary.ends_with(' ') {
                        summary.push(' ');
                    }
                    summary.push_str(c.trim());
                }
                let trimmed = c.trim();
                if is_likely_code_ref(trimmed) && seen_code_refs.insert(trimmed.to_string()) {
                    let line = byte_offset_to_line(&line_starts, range.start);
                    code_refs.push((trimmed.to_string(), format!("{norm_path}:{line}")));
                }
                if current_block_start.is_none() {
                    current_block_start = Some(range.start);
                }
                current_block_end = current_block_end.max(range.end);
            }
            _ => {
                if !in_code_block && current_block_start.is_none() && range.end > range.start {
                    current_block_start = Some(range.start);
                }
                current_block_end = current_block_end.max(range.end);
            }
        }
    }

    if let Some(start) = current_block_start
        && current_block_end > start
    {
        blocks.push(MdBlock {
            heading_path: current_heading_path,
            start_byte: start,
            end_byte: current_block_end,
        });
    }

    let title = doc_title.unwrap_or(fallback_title);
    let summary = truncate_chars(summary.trim(), 240);

    let mut chunks = Vec::new();
    for b in blocks {
        let end = b.end_byte.min(content.len());
        let start = b.start_byte.min(end);
        let slice = content[start..end].trim();
        if slice.is_empty() {
            continue;
        }
        let start_line = byte_offset_to_line(&line_starts, start);
        let end_line = byte_offset_to_line(&line_starts, end.saturating_sub(1));
        let ident_tokens = split_identifiers(&format!("{title} {} {slice}", b.heading_path));
        let token_count = estimate_tokens(slice);
        let chunk_hash = blake3::hash(slice.as_bytes()).to_hex().to_string();
        chunks.push(ExtractedChunk {
            title: title.clone(),
            heading_path: b.heading_path,
            start_line,
            end_line: end_line.max(start_line),
            content: slice.to_string(),
            ident_tokens,
            token_count,
            blake3: chunk_hash,
        });
    }

    // Fallback: if markdown had content but produced no blocks (e.g. plain text)
    if chunks.is_empty() && !content.trim().is_empty() {
        let slice = content.trim();
        let end_line = line_starts.len().max(1) as i64;
        chunks.push(ExtractedChunk {
            title: title.clone(),
            heading_path: String::new(),
            start_line: 1,
            end_line,
            content: slice.to_string(),
            ident_tokens: split_identifiers(&format!("{title} {slice}")),
            token_count: estimate_tokens(slice),
            blake3: blake3::hash(slice.as_bytes()).to_hex().to_string(),
        });
    }

    ExtractedFile {
        rel_path: norm_path,
        lang: "markdown".to_string(),
        blake3: blake3_hex,
        mtime_ns,
        size_bytes,
        symbols: Vec::new(),
        edges: Vec::new(),
        imports: Vec::new(),
        doc_page: Some(ExtractedDocPage {
            slug,
            title,
            summary,
            chunks,
            code_refs,
        }),
    }
}

fn strip_md_ext(s: &str) -> &str {
    if s.len() >= 3 && s[s.len() - 3..].eq_ignore_ascii_case(".md") {
        &s[..s.len() - 3]
    } else {
        s
    }
}

pub(crate) fn make_repo_doc_slug(source_name: &str, rel_path: &str) -> String {
    let mut needs_hash = false;
    let clean_source = sanitize_slug_segment(source_name, "src", &mut needs_hash);
    let without_ext = strip_md_ext(rel_path);

    let mut clean_segments: Vec<String> = Vec::new();
    for raw_seg in without_ext.split('/') {
        if raw_seg.is_empty() || raw_seg == "." || raw_seg == ".." {
            needs_hash = true;
            continue;
        }
        let cleaned = sanitize_slug_segment(raw_seg, "doc", &mut needs_hash);
        clean_segments.push(cleaned);
    }
    if clean_segments.is_empty() {
        needs_hash = true;
        clean_segments.push("doc".to_string());
    }

    let raw_slug = format!("repo/{clean_source}/{}", clean_segments.join("/"));
    let hash_hex = blake3::hash(format!("{source_name}\0{rel_path}").as_bytes())
        .to_hex()
        .to_string();
    let short_hash = &hash_hex[..8];

    let candidate = if needs_hash || raw_slug.len() > 160 {
        let max_prefix = 160 - 1 - short_hash.len(); // 151 bytes
        let mut prefix = raw_slug.as_str();
        if prefix.len() > max_prefix {
            prefix = &prefix[..max_prefix];
        }
        // Trim trailing slashes and dots so appending `-{short_hash}` yields a valid segment.
        let prefix = prefix.trim_end_matches(['/', '.']);
        let min_prefix = format!("repo/{clean_source}");
        if prefix.len() <= min_prefix.len() {
            format!("{min_prefix}/doc-{short_hash}")
        } else if prefix.ends_with('/') {
            format!("{prefix}doc-{short_hash}")
        } else {
            format!("{prefix}-{short_hash}")
        }
    } else {
        raw_slug
    };

    normalize_slug(&candidate)
        .unwrap_or_else(|_| format!("repo/{clean_source}/doc-{short_hash}"))
}

fn sanitize_slug_segment(raw: &str, fallback: &str, needs_hash: &mut bool) -> String {
    let lower = raw.to_ascii_lowercase();
    let mut out = String::with_capacity(lower.len());
    for c in lower.chars() {
        if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
            out.push(c);
        } else {
            out.push('-');
            *needs_hash = true;
        }
    }
    if out.contains("..") {
        while out.contains("..") {
            out = out.replace("..", "-");
        }
        *needs_hash = true;
    }
    let trimmed = out.trim_matches('.');
    if trimmed.len() != out.len() {
        *needs_hash = true;
    }
    let mut clean = if trimmed.is_empty() {
        *needs_hash = true;
        fallback.to_string()
    } else {
        trimmed.to_string()
    };
    if is_windows_reserved_name(&clean) {
        *needs_hash = true;
        clean = format!("f-{clean}");
    }
    clean
}

fn heading_level_num(level: HeadingLevel) -> usize {
    match level {
        HeadingLevel::H1 => 1,
        HeadingLevel::H2 => 2,
        HeadingLevel::H3 => 3,
        HeadingLevel::H4 => 4,
        HeadingLevel::H5 => 5,
        HeadingLevel::H6 => 6,
    }
}

fn compute_line_starts(text: &str) -> Vec<usize> {
    let mut starts = vec![0usize];
    for (idx, b) in text.bytes().enumerate() {
        if b == b'\n' {
            starts.push(idx + 1);
        }
    }
    starts
}

fn byte_offset_to_line(line_starts: &[usize], offset: usize) -> i64 {
    match line_starts.binary_search(&offset) {
        Ok(i) => (i + 1) as i64,
        Err(i) => i.max(1) as i64,
    }
}

pub(crate) fn is_likely_code_ref(token: &str) -> bool {
    if token.len() < 3 || token.len() > 120 {
        return false;
    }
    if token.contains(char::is_whitespace) || token.contains('/') || token.contains('\\') {
        return false;
    }
    if !token
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | ':' | '.'))
    {
        return false;
    }
    if is_common_filename(token) {
        return false;
    }
    token.contains('_')
        || token.contains("::")
        || token.chars().any(|c| c.is_ascii_uppercase())
}

fn is_common_filename(token: &str) -> bool {
    let Some((_, ext)) = token.rsplit_once('.') else {
        return false;
    };
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "md" | "markdown"
            | "toml"
            | "json"
            | "jsonl"
            | "yaml"
            | "yml"
            | "txt"
            | "lock"
            | "rs"
            | "ts"
            | "tsx"
            | "mts"
            | "cts"
            | "js"
            | "jsx"
            | "mjs"
            | "cjs"
            | "py"
            | "pyi"
            | "go"
            | "sh"
            | "bash"
            | "zsh"
            | "html"
            | "css"
            | "scss"
            | "sql"
            | "xml"
            | "csv"
            | "env"
            | "ini"
            | "cfg"
            | "conf"
            | "log"
            | "db"
            | "sqlite"
            | "png"
            | "jpg"
            | "jpeg"
            | "svg"
            | "gif"
            | "pdf"
            | "zip"
            | "gz"
            | "tar"
            | "exe"
            | "dll"
            | "so"
            | "dylib"
            | "wasm"
    )
}

// ---------------------------------------------------------------------------
// AST Extraction Engine
// ---------------------------------------------------------------------------

type EdgeDedupKey = (Option<usize>, String, Option<String>, i64, &'static str);

struct ExtractCtx<'a> {
    rel_path: &'a str,
    lang: Lang,
    source: &'a str,
    bytes: &'a [u8],
    symbols: Vec<ExtractedSymbol>,
    edges: Vec<ExtractedEdge>,
    imports: Vec<ExtractedImport>,
    container_stack: Vec<String>,
    caller_stack: Vec<usize>,
    /// Tracks (caller_idx, callee_name, qualifier, line, kind) to avoid duplicate edges on same line.
    seen_edges: HashSet<EdgeDedupKey>,
    /// For JS/TS deferred `export { foo }` / `export default foo` / `module.exports`.
    deferred_exports: HashSet<String>,
    /// Local symbol name -> first local_idx in file (used e.g. to bind Rust `impl Trait for Type`).
    local_sym_by_name: HashMap<String, usize>,
    /// Active Go receiver variable name -> receiver type name (e.g., "s" -> "AuthService").
    go_receiver_var: Option<(String, String)>,
}

impl<'a> ExtractCtx<'a> {
    fn new(rel_path: &'a str, lang: Lang, source: &'a str) -> Self {
        Self {
            rel_path,
            lang,
            source,
            bytes: source.as_bytes(),
            symbols: Vec::new(),
            edges: Vec::new(),
            imports: Vec::new(),
            container_stack: Vec::new(),
            caller_stack: Vec::new(),
            seen_edges: HashSet::new(),
            deferred_exports: HashSet::new(),
            local_sym_by_name: HashMap::new(),
            go_receiver_var: None,
        }
    }

    fn text(&self, node: Node<'_>) -> &'a str {
        node.utf8_text(self.bytes).unwrap_or("")
    }

    fn make_qualified(&self, name: &str) -> String {
        if self.container_stack.is_empty() {
            format!("{}::{name}", self.rel_path)
        } else {
            format!("{}::{}::{name}", self.rel_path, self.container_stack.join("::"))
        }
    }

    fn push_symbol(
        &mut self,
        decl_node: Node<'_>,
        doc_anchor: Node<'_>,
        name: &str,
        kind: &'static str,
        is_exported: bool,
        custom_doc: Option<String>,
    ) -> Option<usize> {
        let trimmed = name.trim();
        if trimmed.is_empty() || trimmed.contains('\n') {
            return None;
        }
        let local_idx = self.symbols.len();
        let qualified_name = self.make_qualified(trimmed);
        let signature = extract_signature(self.source, decl_node);
        let doc_comment = custom_doc.unwrap_or_else(|| self.extract_preceding_doc(doc_anchor));
        let start_line = decl_node.start_position().row as i64 + 1;
        let end_line = (decl_node.end_position().row as i64 + 1).max(start_line);
        let ident_tokens = split_identifiers(&format!("{trimmed} {qualified_name} {signature}"));

        self.local_sym_by_name
            .entry(trimmed.to_string())
            .or_insert(local_idx);

        self.symbols.push(ExtractedSymbol {
            local_idx,
            name: trimmed.to_string(),
            qualified_name,
            kind,
            signature,
            doc_comment,
            ident_tokens,
            start_line,
            end_line,
            is_exported,
        });
        Some(local_idx)
    }

    fn push_edge(
        &mut self,
        caller_local_idx: Option<usize>,
        callee_name: String,
        qualifier: Option<String>,
        line: i64,
        kind: &'static str,
    ) {
        let name = callee_name.trim().to_string();
        if name.is_empty() {
            return;
        }
        let qual = qualifier.and_then(|q| {
            let qt = q.trim().to_string();
            if qt.is_empty() { None } else { Some(qt) }
        });
        let key = (caller_local_idx, name.clone(), qual.clone(), line, kind);
        if self.seen_edges.insert(key) {
            self.edges.push(ExtractedEdge {
                caller_local_idx,
                callee_name: name,
                qualifier: qual,
                line,
                kind,
            });
        }
    }

    fn current_caller(&self) -> Option<usize> {
        self.caller_stack.last().copied()
    }

    fn apply_deferred_exports(&mut self) {
        if self.deferred_exports.is_empty() {
            return;
        }
        for sym in &mut self.symbols {
            if self.deferred_exports.contains(&sym.name) {
                sym.is_exported = true;
            }
        }
    }

    fn extract_preceding_doc(&self, anchor: Node<'_>) -> String {
        let mut docs: Vec<String> = Vec::new();
        let mut cursor_node = anchor;
        let mut expected_row = anchor.start_position().row;

        while let Some(prev) = cursor_node.prev_sibling() {
            let kind = prev.kind();
            let prev_end_row = prev.end_position().row;
            // Allow skipping attributes/decorators in Rust/Python/TS
            if matches!(
                kind,
                "attribute_item" | "decorator" | "inner_attribute_item"
            ) {
                if self.lang == Lang::Rust {
                    let txt = self.text(prev).trim();
                    if let Some(inner) = txt
                        .strip_prefix("#[doc = \"")
                        .and_then(|s| s.strip_suffix("\"]"))
                    {
                        docs.push(inner.trim().to_string());
                    }
                }
                expected_row = prev.start_position().row;
                cursor_node = prev;
                continue;
            }
            if matches!(kind, "comment" | "line_comment" | "block_comment") {
                if expected_row > prev_end_row + 1 {
                    break;
                }
                let raw = self.text(prev).trim();
                // Skip bash shebangs
                if self.lang == Lang::Bash && raw.starts_with("#!") {
                    break;
                }
                let cleaned = clean_comment_text(raw);
                if !cleaned.is_empty() {
                    docs.push(cleaned);
                }
                expected_row = prev.start_position().row;
                cursor_node = prev;
            } else {
                break;
            }
        }

        docs.reverse();
        truncate_chars(&docs.join("\n"), 600)
    }

    // -----------------------------------------------------------------------
    // TypeScript / TSX / JavaScript
    // -----------------------------------------------------------------------

    fn walk_js_ts(&mut self, node: Node<'_>, exported_ctx: bool) {
        match node.kind() {
            "export_statement" => {
                // Re-export: `export { a, b as c } from './x'` or `export * from './x'`
                if let Some(src_node) = node.child_by_field_name("source") {
                    let module_spec = unquote(self.text(src_node));
                    let line = node.start_position().row as i64 + 1;
                    let mut found_named = false;
                    let mut cursor = node.walk();
                    for child in node.children(&mut cursor) {
                        if child.kind() == "export_clause" {
                            found_named = true;
                            let mut c2 = child.walk();
                            for spec in child.children(&mut c2) {
                                if spec.kind() == "export_specifier"
                                    && let Some(name_n) = spec.child_by_field_name("name")
                                {
                                    let orig = self.text(name_n).to_string();
                                    let alias = spec
                                        .child_by_field_name("alias")
                                        .map(|a| self.text(a).to_string())
                                        .unwrap_or_else(|| orig.clone());
                                    self.imports.push(ExtractedImport {
                                        module_spec: module_spec.clone(),
                                        imported_name: Some(orig.clone()),
                                        local_name: Some(alias),
                                        is_wildcard: false,
                                        is_default: false,
                                        is_reexport: true,
                                        line,
                                    });
                                    self.push_edge(
                                        None,
                                        orig,
                                        Some(module_spec.clone()),
                                        line,
                                        "import",
                                    );
                                }
                            }
                        } else if child.kind() == "namespace_export" {
                            found_named = true;
                            let alias = find_first_ident(child, self.bytes);
                            self.imports.push(ExtractedImport {
                                module_spec: module_spec.clone(),
                                imported_name: None,
                                local_name: alias.clone(),
                                is_wildcard: true,
                                is_default: false,
                                is_reexport: true,
                                line,
                            });
                            if let Some(a) = alias {
                                self.push_edge(None, a, Some(module_spec.clone()), line, "import");
                            }
                        }
                    }
                    if !found_named {
                        // `export * from './x'`
                        self.imports.push(ExtractedImport {
                            module_spec: module_spec.clone(),
                            imported_name: None,
                            local_name: None,
                            is_wildcard: true,
                            is_default: false,
                            is_reexport: true,
                            line,
                        });
                        let leaf = path_leaf_stem(&module_spec);
                        self.push_edge(None, leaf, Some(module_spec), line, "import");
                    }
                    return;
                }

                // Export of a declaration: `export function foo() {}`, `export class C {}`
                if let Some(decl) = node.child_by_field_name("declaration") {
                    self.walk_js_ts_decl(decl, node, true);
                    return;
                }

                // `export default Foo`
                if let Some(val) = node.child_by_field_name("value") {
                    if val.kind() == "identifier" {
                        self.deferred_exports.insert(self.text(val).to_string());
                    } else {
                        self.walk_js_ts(val, true);
                    }
                    return;
                }

                // `export { foo, bar as baz }`
                let mut cursor = node.walk();
                for child in node.children(&mut cursor) {
                    if child.kind() == "export_clause" {
                        let mut c2 = child.walk();
                        for spec in child.children(&mut c2) {
                            if spec.kind() == "export_specifier"
                                && let Some(name_n) = spec.child_by_field_name("name")
                            {
                                self.deferred_exports.insert(self.text(name_n).to_string());
                            }
                        }
                    } else {
                        self.walk_js_ts(child, true);
                    }
                }
                return;
            }
            "import_statement" => {
                self.extract_js_ts_import(node);
                return;
            }
            "function_declaration"
            | "generator_function_declaration"
            | "function_signature"
            | "class_declaration"
            | "abstract_class_declaration"
            | "interface_declaration"
            | "type_alias_declaration"
            | "enum_declaration"
            | "internal_module"
            | "module"
            | "lexical_declaration"
            | "variable_declaration" => {
                self.walk_js_ts_decl(node, node, exported_ctx);
                return;
            }
            "method_definition" | "method_signature" | "abstract_method_signature" => {
                if let Some(name_n) = node.child_by_field_name("name") {
                    let name = self.text(name_n).to_string();
                    let is_private = has_js_private_modifier(node, self.bytes)
                        || name.starts_with('#');
                    let is_exp = exported_ctx && !is_private;
                    if let Some(sym_idx) = self.push_symbol(node, node, &name, "method", is_exp, None)
                    {
                        self.caller_stack.push(sym_idx);
                        self.walk_children_js_ts(node, false);
                        self.caller_stack.pop();
                        return;
                    }
                }
            }
            "public_field_definition" | "field_definition" => {
                let name_node = node
                    .child_by_field_name("name")
                    .or_else(|| node.child_by_field_name("property"));
                if let (Some(name_n), Some(val_n)) = (name_node, node.child_by_field_name("value"))
                    && matches!(
                        val_n.kind(),
                        "arrow_function" | "function_expression" | "generator_function"
                    )
                {
                    let name = self.text(name_n).to_string();
                    let is_private = has_js_private_modifier(node, self.bytes)
                        || name.starts_with('#');
                    if let Some(sym_idx) =
                        self.push_symbol(node, node, &name, "method", exported_ctx && !is_private, None)
                    {
                        self.caller_stack.push(sym_idx);
                        self.walk_js_ts(val_n, false);
                        self.caller_stack.pop();
                        return;
                    }
                }
            }
            "assignment_expression" => {
                // CommonJS: `module.exports = ...` or `exports.foo = ...`
                self.check_commonjs_export(node);
            }
            "call_expression" => {
                self.extract_js_ts_call(node);
            }
            "new_expression" => {
                if let Some(ctor) = node.child_by_field_name("constructor") {
                    let line = node.start_position().row as i64 + 1;
                    self.emit_js_ts_callee(ctor, line);
                }
            }
            "jsx_opening_element" | "jsx_self_closing_element" => {
                if let Some(name_n) = node.child_by_field_name("name") {
                    let line = node.start_position().row as i64 + 1;
                    match name_n.kind() {
                        "identifier" => {
                            let name = self.text(name_n);
                            if name.chars().next().is_some_and(|c| c.is_ascii_uppercase()) {
                                self.push_edge(
                                    self.current_caller(),
                                    name.to_string(),
                                    None,
                                    line,
                                    "call",
                                );
                            }
                        }
                        "member_expression" => {
                            if let Some((q, prop)) = self.split_js_member(name_n) {
                                self.push_edge(self.current_caller(), prop, Some(q), line, "call");
                            }
                        }
                        _ => {}
                    }
                }
            }
            "type_identifier" => {
                let name = self.text(node);
                if !is_builtin_type(name) && !is_type_decl_name(node) {
                    let line = node.start_position().row as i64 + 1;
                    self.push_edge(
                        self.current_caller(),
                        name.to_string(),
                        None,
                        line,
                        "type_ref",
                    );
                }
            }
            "nested_type_identifier" => {
                if let (Some(mod_n), Some(name_n)) =
                    (node.child_by_field_name("module"), node.child_by_field_name("name"))
                {
                    let name = self.text(name_n);
                    if !is_builtin_type(name) {
                        let line = node.start_position().row as i64 + 1;
                        self.push_edge(
                            self.current_caller(),
                            name.to_string(),
                            Some(self.text(mod_n).to_string()),
                            line,
                            "type_ref",
                        );
                    }
                }
                return;
            }
            _ => {}
        }

        self.walk_children_js_ts(node, exported_ctx);
    }

    fn walk_children_js_ts(&mut self, node: Node<'_>, exported_ctx: bool) {
        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            self.walk_js_ts(child, exported_ctx);
        }
    }

    fn walk_js_ts_decl(&mut self, decl: Node<'_>, doc_anchor: Node<'_>, is_exported: bool) {
        match decl.kind() {
            "function_declaration" | "generator_function_declaration" | "function_signature" => {
                if let Some(name_n) = decl.child_by_field_name("name") {
                    let name = self.text(name_n).to_string();
                    if let Some(sym_idx) =
                        self.push_symbol(decl, doc_anchor, &name, "fn", is_exported, None)
                    {
                        self.caller_stack.push(sym_idx);
                        self.walk_children_js_ts(decl, false);
                        self.caller_stack.pop();
                        return;
                    }
                }
            }
            "class_declaration" | "abstract_class_declaration" => {
                if let Some(name_n) = decl.child_by_field_name("name") {
                    let name = self.text(name_n).to_string();
                    if let Some(sym_idx) =
                        self.push_symbol(decl, doc_anchor, &name, "class", is_exported, None)
                    {
                        self.extract_js_ts_heritage(decl, sym_idx);
                        self.container_stack.push(name);
                        self.caller_stack.push(sym_idx);
                        if let Some(body) = decl.child_by_field_name("body") {
                            self.walk_children_js_ts(body, is_exported);
                        }
                        self.caller_stack.pop();
                        self.container_stack.pop();
                        return;
                    }
                }
            }
            "interface_declaration" => {
                if let Some(name_n) = decl.child_by_field_name("name") {
                    let name = self.text(name_n).to_string();
                    if let Some(sym_idx) =
                        self.push_symbol(decl, doc_anchor, &name, "interface", is_exported, None)
                    {
                        self.extract_js_ts_heritage(decl, sym_idx);
                        self.container_stack.push(name);
                        self.caller_stack.push(sym_idx);
                        if let Some(body) = decl.child_by_field_name("body") {
                            self.walk_children_js_ts(body, is_exported);
                        }
                        self.caller_stack.pop();
                        self.container_stack.pop();
                        return;
                    }
                }
            }
            "type_alias_declaration" => {
                if let Some(name_n) = decl.child_by_field_name("name") {
                    let name = self.text(name_n).to_string();
                    if let Some(sym_idx) =
                        self.push_symbol(decl, doc_anchor, &name, "type", is_exported, None)
                    {
                        self.caller_stack.push(sym_idx);
                        if let Some(val) = decl.child_by_field_name("value") {
                            self.walk_js_ts(val, false);
                        }
                        self.caller_stack.pop();
                        return;
                    }
                }
            }
            "enum_declaration" => {
                if let Some(name_n) = decl.child_by_field_name("name") {
                    let name = self.text(name_n).to_string();
                    self.push_symbol(decl, doc_anchor, &name, "enum", is_exported, None);
                    return;
                }
            }
            "internal_module" | "module" => {
                if let Some(name_n) = decl.child_by_field_name("name") {
                    let name = self.text(name_n).to_string();
                    self.push_symbol(decl, doc_anchor, &name, "mod", is_exported, None);
                    self.container_stack.push(name);
                    if let Some(body) = decl.child_by_field_name("body") {
                        self.walk_children_js_ts(body, is_exported);
                    }
                    self.container_stack.pop();
                    return;
                }
            }
            "lexical_declaration" | "variable_declaration" => {
                let is_const = self.text(decl).trim_start().starts_with("const");
                let top_level = self.caller_stack.is_empty();
                let mut cursor = decl.walk();
                for child in decl.children(&mut cursor) {
                    if child.kind() != "variable_declarator" {
                        continue;
                    }
                    let name_n = child.child_by_field_name("name");
                    let val_n = child.child_by_field_name("value");

                    // Check CommonJS `const x = require('./mod')` or `const { a, b: c } = require('./mod')`
                    if let (Some(nn), Some(vn)) = (name_n, val_n)
                        && self.try_extract_commonjs_require(nn, vn)
                    {
                        continue;
                    }

                    if let Some(nn) = name_n
                        && nn.kind() == "identifier"
                    {
                        let name = self.text(nn).to_string();
                        if let Some(vn) = val_n {
                            match vn.kind() {
                                "arrow_function" | "function_expression" | "generator_function" => {
                                    if (top_level || is_exported)
                                        && let Some(sym_idx) = self.push_symbol(
                                            decl,
                                            doc_anchor,
                                            &name,
                                            "fn",
                                            is_exported,
                                            None,
                                        )
                                    {
                                        self.caller_stack.push(sym_idx);
                                        self.walk_js_ts(vn, false);
                                        self.caller_stack.pop();
                                        continue;
                                    }
                                }
                                "class" => {
                                    if (top_level || is_exported)
                                        && let Some(sym_idx) = self.push_symbol(
                                            decl,
                                            doc_anchor,
                                            &name,
                                            "class",
                                            is_exported,
                                            None,
                                        )
                                    {
                                        self.extract_js_ts_heritage(vn, sym_idx);
                                        self.container_stack.push(name);
                                        self.caller_stack.push(sym_idx);
                                        if let Some(body) = vn.child_by_field_name("body") {
                                            self.walk_children_js_ts(body, is_exported);
                                        }
                                        self.caller_stack.pop();
                                        self.container_stack.pop();
                                        continue;
                                    }
                                }
                                _ => {
                                    if (top_level && is_const) || is_exported {
                                        let sym_idx = self.push_symbol(
                                            decl,
                                            doc_anchor,
                                            &name,
                                            "const",
                                            is_exported,
                                            None,
                                        );
                                        if let Some(idx) = sym_idx {
                                            self.caller_stack.push(idx);
                                            self.walk_js_ts(vn, false);
                                            self.caller_stack.pop();
                                            continue;
                                        }
                                    }
                                }
                            }
                            self.walk_js_ts(vn, false);
                        }
                    } else if let Some(vn) = val_n {
                        self.walk_js_ts(vn, false);
                    }
                }
                return;
            }
            _ => {}
        }
        self.walk_children_js_ts(decl, is_exported);
    }

    fn extract_js_ts_heritage(&mut self, class_node: Node<'_>, sym_idx: usize) {
        let mut cursor = class_node.walk();
        for child in class_node.children(&mut cursor) {
            if matches!(
                child.kind(),
                "class_heritage" | "extends_clause" | "implements_clause" | "extends_type_clause"
            ) {
                self.collect_js_ts_heritage_targets(child, sym_idx);
            }
        }
    }

    fn collect_js_ts_heritage_targets(&mut self, node: Node<'_>, sym_idx: usize) {
        let line = node.start_position().row as i64 + 1;
        match node.kind() {
            "identifier" | "type_identifier" => {
                let name = self.text(node);
                if !is_builtin_type(name) {
                    self.push_edge(Some(sym_idx), name.to_string(), None, line, "implements");
                }
            }
            "member_expression" => {
                if let Some((q, prop)) = self.split_js_member(node) {
                    self.push_edge(Some(sym_idx), prop, Some(q), line, "implements");
                }
            }
            "nested_type_identifier" => {
                if let (Some(m), Some(n)) =
                    (node.child_by_field_name("module"), node.child_by_field_name("name"))
                {
                    self.push_edge(
                        Some(sym_idx),
                        self.text(n).to_string(),
                        Some(self.text(m).to_string()),
                        line,
                        "implements",
                    );
                }
            }
            "generic_type" => {
                if let Some(name_n) = node.child_by_field_name("name") {
                    self.collect_js_ts_heritage_targets(name_n, sym_idx);
                }
            }
            "type_arguments" => {} // do not emit type args as implements targets
            _ => {
                let mut cursor = node.walk();
                for child in node.children(&mut cursor) {
                    self.collect_js_ts_heritage_targets(child, sym_idx);
                }
            }
        }
    }

    fn extract_js_ts_import(&mut self, node: Node<'_>) {
        let Some(src_node) = node.child_by_field_name("source") else {
            return;
        };
        let module_spec = unquote(self.text(src_node));
        let line = node.start_position().row as i64 + 1;
        let mut emitted = false;

        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            if child.kind() != "import_clause" {
                continue;
            }
            let mut c2 = child.walk();
            for clause_item in child.children(&mut c2) {
                match clause_item.kind() {
                    "identifier" => {
                        let local = self.text(clause_item).to_string();
                        self.imports.push(ExtractedImport {
                            module_spec: module_spec.clone(),
                            imported_name: None,
                            local_name: Some(local.clone()),
                            is_wildcard: false,
                            is_default: true,
                            is_reexport: false,
                            line,
                        });
                        self.push_edge(None, local, Some(module_spec.clone()), line, "import");
                        emitted = true;
                    }
                    "namespace_import" => {
                        if let Some(alias) = find_first_ident(clause_item, self.bytes) {
                            self.imports.push(ExtractedImport {
                                module_spec: module_spec.clone(),
                                imported_name: None,
                                local_name: Some(alias.clone()),
                                is_wildcard: true,
                                is_default: false,
                                is_reexport: false,
                                line,
                            });
                            self.push_edge(None, alias, Some(module_spec.clone()), line, "import");
                            emitted = true;
                        }
                    }
                    "named_imports" => {
                        let mut c3 = clause_item.walk();
                        for spec in clause_item.children(&mut c3) {
                            if spec.kind() == "import_specifier"
                                && let Some(name_n) = spec.child_by_field_name("name")
                            {
                                let orig = self.text(name_n).to_string();
                                let alias = spec
                                    .child_by_field_name("alias")
                                    .map(|a| self.text(a).to_string())
                                    .unwrap_or_else(|| orig.clone());
                                self.imports.push(ExtractedImport {
                                    module_spec: module_spec.clone(),
                                    imported_name: Some(orig.clone()),
                                    local_name: Some(alias),
                                    is_wildcard: false,
                                    is_default: false,
                                    is_reexport: false,
                                    line,
                                });
                                self.push_edge(
                                    None,
                                    orig,
                                    Some(module_spec.clone()),
                                    line,
                                    "import",
                                );
                                emitted = true;
                            }
                        }
                    }
                    _ => {}
                }
            }
        }

        if !emitted {
            // Side-effect import `import './polyfill'`
            let leaf = path_leaf_stem(&module_spec);
            self.imports.push(ExtractedImport {
                module_spec: module_spec.clone(),
                imported_name: None,
                local_name: None,
                is_wildcard: true,
                is_default: false,
                is_reexport: false,
                line,
            });
            self.push_edge(None, leaf, Some(module_spec), line, "import");
        }
    }

    fn try_extract_commonjs_require(&mut self, name_n: Node<'_>, val_n: Node<'_>) -> bool {
        if val_n.kind() != "call_expression" {
            return false;
        }
        let Some(func) = val_n.child_by_field_name("function") else {
            return false;
        };
        if self.text(func) != "require" {
            return false;
        }
        let Some(args) = val_n.child_by_field_name("arguments") else {
            return false;
        };
        let mut module_spec = None;
        let mut cursor = args.walk();
        for arg in args.children(&mut cursor) {
            if arg.kind() == "string" {
                module_spec = Some(unquote(self.text(arg)));
                break;
            }
        }
        let Some(module_spec) = module_spec else {
            return false;
        };
        let line = val_n.start_position().row as i64 + 1;

        match name_n.kind() {
            "identifier" => {
                let local = self.text(name_n).to_string();
                self.imports.push(ExtractedImport {
                    module_spec: module_spec.clone(),
                    imported_name: None,
                    local_name: Some(local.clone()),
                    is_wildcard: true,
                    is_default: true,
                    is_reexport: false,
                    line,
                });
                self.push_edge(None, local, Some(module_spec), line, "import");
                true
            }
            "object_pattern" => {
                let mut c = name_n.walk();
                for prop in name_n.children(&mut c) {
                    match prop.kind() {
                        "shorthand_property_identifier_pattern" => {
                            let ident = self.text(prop).to_string();
                            self.imports.push(ExtractedImport {
                                module_spec: module_spec.clone(),
                                imported_name: Some(ident.clone()),
                                local_name: Some(ident.clone()),
                                is_wildcard: false,
                                is_default: false,
                                is_reexport: false,
                                line,
                            });
                            self.push_edge(None, ident, Some(module_spec.clone()), line, "import");
                        }
                        "pair_pattern" => {
                            if let (Some(k), Some(v)) =
                                (prop.child_by_field_name("key"), prop.child_by_field_name("value"))
                            {
                                let orig = self.text(k).to_string();
                                let local = self.text(v).to_string();
                                self.imports.push(ExtractedImport {
                                    module_spec: module_spec.clone(),
                                    imported_name: Some(orig.clone()),
                                    local_name: Some(local),
                                    is_wildcard: false,
                                    is_default: false,
                                    is_reexport: false,
                                    line,
                                });
                                self.push_edge(
                                    None,
                                    orig,
                                    Some(module_spec.clone()),
                                    line,
                                    "import",
                                );
                            }
                        }
                        _ => {}
                    }
                }
                true
            }
            _ => false,
        }
    }

    fn check_commonjs_export(&mut self, node: Node<'_>) {
        let (Some(left), Some(right)) =
            (node.child_by_field_name("left"), node.child_by_field_name("right"))
        else {
            return;
        };
        let left_text = self.text(left).trim();
        if left_text == "module.exports" {
            match right.kind() {
                "identifier" => {
                    self.deferred_exports.insert(self.text(right).to_string());
                }
                "object" => {
                    let mut c = right.walk();
                    for prop in right.children(&mut c) {
                        match prop.kind() {
                            "shorthand_property_identifier" => {
                                self.deferred_exports.insert(self.text(prop).to_string());
                            }
                            "pair" => {
                                if let Some(val) = prop.child_by_field_name("value")
                                    && val.kind() == "identifier"
                                {
                                    self.deferred_exports.insert(self.text(val).to_string());
                                }
                            }
                            _ => {}
                        }
                    }
                }
                _ => {}
            }
        } else if let Some(prop_name) = left_text
            .strip_prefix("exports.")
            .or_else(|| left_text.strip_prefix("module.exports."))
        {
            if right.kind() == "identifier" {
                self.deferred_exports.insert(self.text(right).to_string());
            } else if matches!(
                right.kind(),
                "arrow_function" | "function_expression" | "generator_function"
            ) {
                self.push_symbol(node, node, prop_name, "fn", true, None);
            }
        }
    }

    fn extract_js_ts_call(&mut self, node: Node<'_>) {
        let Some(func) = node.child_by_field_name("function") else {
            return;
        };
        if func.kind() == "identifier" && self.text(func) == "require" {
            return;
        }
        let line = node.start_position().row as i64 + 1;
        self.emit_js_ts_callee(func, line);
    }

    fn emit_js_ts_callee(&mut self, func: Node<'_>, line: i64) {
        match func.kind() {
            "identifier" => {
                let name = self.text(func).to_string();
                self.push_edge(self.current_caller(), name, None, line, "call");
            }
            "member_expression" => {
                if let Some((q, prop)) = self.split_js_member(func) {
                    self.push_edge(self.current_caller(), prop, Some(q), line, "call");
                }
            }
            "super" => {
                self.push_edge(
                    self.current_caller(),
                    "constructor".to_string(),
                    Some("super".to_string()),
                    line,
                    "call",
                );
            }
            _ => {}
        }
    }

    fn split_js_member(&self, member: Node<'_>) -> Option<(String, String)> {
        let obj = member.child_by_field_name("object")?;
        let prop = member.child_by_field_name("property")?;
        let prop_name = self.text(prop).trim().to_string();
        if prop_name.is_empty() {
            return None;
        }
        let obj_text = self.text(obj).trim();
        let qualifier = if obj_text.len() <= 80 && !obj_text.contains('\n') {
            obj_text.to_string()
        } else {
            obj_text
                .rsplit('.')
                .next()
                .unwrap_or("")
                .trim()
                .to_string()
        };
        Some((qualifier, prop_name))
    }

    // -----------------------------------------------------------------------
    // Rust
    // -----------------------------------------------------------------------

    fn walk_rust(&mut self, node: Node<'_>, in_trait_or_impl_trait: bool) {
        match node.kind() {
            "function_item" | "function_signature_item" => {
                if let Some(name_n) = node.child_by_field_name("name") {
                    let name = self.text(name_n).to_string();
                    let in_impl_or_trait = !self.container_stack.is_empty()
                        && matches!(
                            node.parent().and_then(|p| p.parent()).map(|gp| gp.kind()),
                            Some("impl_item" | "trait_item")
                        );
                    let kind = if in_impl_or_trait { "method" } else { "fn" };
                    let is_exported = has_rust_visibility(node) || in_trait_or_impl_trait;
                    if let Some(sym_idx) = self.push_symbol(node, node, &name, kind, is_exported, None)
                    {
                        self.caller_stack.push(sym_idx);
                        self.walk_children_rust(node, in_trait_or_impl_trait);
                        self.caller_stack.pop();
                        return;
                    }
                }
            }
            "struct_item" => {
                if let Some(name_n) = node.child_by_field_name("name") {
                    let name = self.text(name_n).to_string();
                    let is_exported = has_rust_visibility(node);
                    if let Some(sym_idx) =
                        self.push_symbol(node, node, &name, "struct", is_exported, None)
                    {
                        self.caller_stack.push(sym_idx);
                        self.walk_children_rust(node, false);
                        self.caller_stack.pop();
                        return;
                    }
                }
            }
            "enum_item" => {
                if let Some(name_n) = node.child_by_field_name("name") {
                    let name = self.text(name_n).to_string();
                    let is_exported = has_rust_visibility(node);
                    if let Some(sym_idx) =
                        self.push_symbol(node, node, &name, "enum", is_exported, None)
                    {
                        self.caller_stack.push(sym_idx);
                        self.walk_children_rust(node, false);
                        self.caller_stack.pop();
                        return;
                    }
                }
            }
            "trait_item" => {
                if let Some(name_n) = node.child_by_field_name("name") {
                    let name = self.text(name_n).to_string();
                    let is_exported = has_rust_visibility(node);
                    if let Some(sym_idx) =
                        self.push_symbol(node, node, &name, "trait", is_exported, None)
                    {
                        if let Some(bounds) = node.child_by_field_name("bounds") {
                            self.extract_rust_trait_bounds(bounds, sym_idx);
                        }
                        self.container_stack.push(name);
                        self.caller_stack.push(sym_idx);
                        if let Some(body) = node.child_by_field_name("body") {
                            self.walk_children_rust(body, is_exported);
                        }
                        self.caller_stack.pop();
                        self.container_stack.pop();
                        return;
                    }
                }
            }
            "type_item" => {
                if let Some(name_n) = node.child_by_field_name("name") {
                    let name = self.text(name_n).to_string();
                    let is_exported = has_rust_visibility(node);
                    if let Some(sym_idx) =
                        self.push_symbol(node, node, &name, "type", is_exported, None)
                    {
                        self.caller_stack.push(sym_idx);
                        if let Some(ty) = node.child_by_field_name("type") {
                            self.walk_rust(ty, false);
                        }
                        self.caller_stack.pop();
                        return;
                    }
                }
            }
            "const_item" | "static_item" => {
                if let Some(name_n) = node.child_by_field_name("name") {
                    let name = self.text(name_n).to_string();
                    let is_exported = has_rust_visibility(node);
                    if let Some(sym_idx) =
                        self.push_symbol(node, node, &name, "const", is_exported, None)
                    {
                        self.caller_stack.push(sym_idx);
                        self.walk_children_rust(node, false);
                        self.caller_stack.pop();
                        return;
                    }
                }
            }
            "mod_item" => {
                if let Some(name_n) = node.child_by_field_name("name") {
                    let name = self.text(name_n).to_string();
                    let is_exported = has_rust_visibility(node);
                    let line = node.start_position().row as i64 + 1;
                    self.push_symbol(node, node, &name, "mod", is_exported, None);
                    if let Some(body) = node.child_by_field_name("body") {
                        self.container_stack.push(name);
                        self.walk_children_rust(body, false);
                        self.container_stack.pop();
                    } else {
                        // External `mod auth;` declares a submodule file (`auth.rs` / `auth/mod.rs`).
                        self.imports.push(ExtractedImport {
                            module_spec: format!("self::{name}"),
                            imported_name: None,
                            local_name: Some(name.clone()),
                            is_wildcard: false,
                            is_default: false,
                            is_reexport: is_exported,
                            line,
                        });
                        self.push_edge(None, name.clone(), Some(format!("self::{name}")), line, "import");
                    }
                    return;
                }
            }
            "impl_item" => {
                let type_name = node
                    .child_by_field_name("type")
                    .map(|t| rust_type_leaf_name(self.text(t)))
                    .unwrap_or_default();
                let is_trait_impl = node.child_by_field_name("trait").is_some();
                if let Some(trait_n) = node.child_by_field_name("trait") {
                    let line = trait_n.start_position().row as i64 + 1;
                    let (qual, trait_leaf) = split_rust_type_path(self.text(trait_n));
                    let caller = self.local_sym_by_name.get(&type_name).copied();
                    if !trait_leaf.is_empty() && !is_builtin_type(&trait_leaf) {
                        self.push_edge(caller, trait_leaf, qual, line, "implements");
                    }
                }
                let pushed_container = !type_name.is_empty();
                if pushed_container {
                    self.container_stack.push(type_name);
                }
                if let Some(body) = node.child_by_field_name("body") {
                    self.walk_children_rust(body, is_trait_impl);
                }
                if pushed_container {
                    self.container_stack.pop();
                }
                return;
            }
            "use_declaration" => {
                let is_reexport = has_rust_visibility(node);
                let line = node.start_position().row as i64 + 1;
                if let Some(arg) = node.child_by_field_name("argument") {
                    self.extract_rust_use_tree(arg, "", is_reexport, line);
                }
                return;
            }
            "call_expression" => {
                self.extract_rust_call(node);
            }
            "type_identifier" => {
                let name = self.text(node);
                if !is_builtin_type(name) && !is_rust_decl_name(node) {
                    let line = node.start_position().row as i64 + 1;
                    self.push_edge(
                        self.current_caller(),
                        name.to_string(),
                        None,
                        line,
                        "type_ref",
                    );
                }
            }
            "scoped_type_identifier" => {
                if let Some(name_n) = node.child_by_field_name("name") {
                    let name = self.text(name_n);
                    if !is_builtin_type(name) {
                        let qual = node
                            .child_by_field_name("path")
                            .map(|p| self.text(p).to_string());
                        let line = node.start_position().row as i64 + 1;
                        self.push_edge(self.current_caller(), name.to_string(), qual, line, "type_ref");
                    }
                }
                return;
            }
            _ => {}
        }

        self.walk_children_rust(node, in_trait_or_impl_trait);
    }

    fn walk_children_rust(&mut self, node: Node<'_>, in_trait_or_impl_trait: bool) {
        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            self.walk_rust(child, in_trait_or_impl_trait);
        }
    }

    fn extract_rust_trait_bounds(&mut self, bounds: Node<'_>, sym_idx: usize) {
        let mut cursor = bounds.walk();
        for child in bounds.children(&mut cursor) {
            let line = child.start_position().row as i64 + 1;
            match child.kind() {
                "type_identifier" => {
                    let name = self.text(child);
                    if !is_builtin_type(name) {
                        self.push_edge(Some(sym_idx), name.to_string(), None, line, "implements");
                    }
                }
                "scoped_type_identifier" => {
                    let (q, leaf) = split_rust_type_path(self.text(child));
                    if !leaf.is_empty() && !is_builtin_type(&leaf) {
                        self.push_edge(Some(sym_idx), leaf, q, line, "implements");
                    }
                }
                "generic_type" => {
                    if let Some(ty) = child.child_by_field_name("type") {
                        let (q, leaf) = split_rust_type_path(self.text(ty));
                        if !leaf.is_empty() && !is_builtin_type(&leaf) {
                            self.push_edge(Some(sym_idx), leaf, q, line, "implements");
                        }
                    }
                }
                _ => {}
            }
        }
    }

    fn extract_rust_use_tree(
        &mut self,
        node: Node<'_>,
        prefix: &str,
        is_reexport: bool,
        line: i64,
    ) {
        match node.kind() {
            "scoped_identifier" => {
                let full = join_rust_path(prefix, self.text(node));
                if let Some((mod_part, leaf)) = full.rsplit_once("::") {
                    self.imports.push(ExtractedImport {
                        module_spec: mod_part.to_string(),
                        imported_name: Some(leaf.to_string()),
                        local_name: Some(leaf.to_string()),
                        is_wildcard: false,
                        is_default: false,
                        is_reexport,
                        line,
                    });
                    self.push_edge(
                        None,
                        leaf.to_string(),
                        Some(mod_part.to_string()),
                        line,
                        "import",
                    );
                }
            }
            "identifier" => {
                let ident = self.text(node).trim();
                if ident == "self" {
                    if !prefix.is_empty() {
                        let alias = prefix.rsplit("::").next().unwrap_or(prefix).to_string();
                        self.imports.push(ExtractedImport {
                            module_spec: prefix.to_string(),
                            imported_name: None,
                            local_name: Some(alias.clone()),
                            is_wildcard: false,
                            is_default: false,
                            is_reexport,
                            line,
                        });
                        self.push_edge(None, alias, Some(prefix.to_string()), line, "import");
                    }
                } else if !prefix.is_empty() {
                    self.imports.push(ExtractedImport {
                        module_spec: prefix.to_string(),
                        imported_name: Some(ident.to_string()),
                        local_name: Some(ident.to_string()),
                        is_wildcard: false,
                        is_default: false,
                        is_reexport,
                        line,
                    });
                    self.push_edge(
                        None,
                        ident.to_string(),
                        Some(prefix.to_string()),
                        line,
                        "import",
                    );
                }
            }
            "self" => {
                if !prefix.is_empty() {
                    let alias = prefix.rsplit("::").next().unwrap_or(prefix).to_string();
                    self.imports.push(ExtractedImport {
                        module_spec: prefix.to_string(),
                        imported_name: None,
                        local_name: Some(alias.clone()),
                        is_wildcard: false,
                        is_default: false,
                        is_reexport,
                        line,
                    });
                    self.push_edge(None, alias, Some(prefix.to_string()), line, "import");
                }
            }
            "use_as_clause" => {
                if let (Some(path_n), Some(alias_n)) =
                    (node.child_by_field_name("path"), node.child_by_field_name("alias"))
                {
                    let full = join_rust_path(prefix, self.text(path_n));
                    let alias = self.text(alias_n).trim().to_string();
                    if let Some((mod_part, leaf)) = full.rsplit_once("::") {
                        if leaf == "self" {
                            self.imports.push(ExtractedImport {
                                module_spec: mod_part.to_string(),
                                imported_name: None,
                                local_name: Some(alias.clone()),
                                is_wildcard: false,
                                is_default: false,
                                is_reexport,
                                line,
                            });
                            self.push_edge(None, alias, Some(mod_part.to_string()), line, "import");
                        } else {
                            self.imports.push(ExtractedImport {
                                module_spec: mod_part.to_string(),
                                imported_name: Some(leaf.to_string()),
                                local_name: Some(alias),
                                is_wildcard: false,
                                is_default: false,
                                is_reexport,
                                line,
                            });
                            self.push_edge(
                                None,
                                leaf.to_string(),
                                Some(mod_part.to_string()),
                                line,
                                "import",
                            );
                        }
                    }
                }
            }
            "use_wildcard" => {
                let target = if let Some(first) = node.named_child(0) {
                    join_rust_path(prefix, self.text(first))
                } else {
                    prefix.to_string()
                };
                if !target.is_empty() {
                    let leaf = target.rsplit("::").next().unwrap_or(&target).to_string();
                    self.imports.push(ExtractedImport {
                        module_spec: target.clone(),
                        imported_name: None,
                        local_name: None,
                        is_wildcard: true,
                        is_default: false,
                        is_reexport,
                        line,
                    });
                    self.push_edge(None, leaf, Some(target), line, "import");
                }
            }
            "scoped_use_list" => {
                let next_prefix = node
                    .child_by_field_name("path")
                    .map(|p| join_rust_path(prefix, self.text(p)))
                    .unwrap_or_else(|| prefix.to_string());
                if let Some(list) = node.child_by_field_name("list") {
                    self.extract_rust_use_tree(list, &next_prefix, is_reexport, line);
                }
            }
            "use_list" => {
                let mut cursor = node.walk();
                for child in node.children(&mut cursor) {
                    if child.is_named() {
                        self.extract_rust_use_tree(child, prefix, is_reexport, line);
                    }
                }
            }
            _ => {}
        }
    }

    fn extract_rust_call(&mut self, node: Node<'_>) {
        let Some(mut func) = node.child_by_field_name("function") else {
            return;
        };
        if func.kind() == "generic_function"
            && let Some(inner) = func.child_by_field_name("function")
        {
            func = inner;
        }
        let line = node.start_position().row as i64 + 1;
        match func.kind() {
            "identifier" => {
                let name = self.text(func).to_string();
                self.push_edge(self.current_caller(), name, None, line, "call");
            }
            "field_expression" => {
                if let Some(field) = func.child_by_field_name("field") {
                    let name = self.text(field).to_string();
                    let qual = func
                        .child_by_field_name("value")
                        .map(|v| self.text(v).trim().to_string())
                        .filter(|s| s.len() <= 80 && !s.contains('\n'));
                    self.push_edge(self.current_caller(), name, qual, line, "call");
                }
            }
            "scoped_identifier" => {
                if let Some(name_n) = func.child_by_field_name("name") {
                    let name = self.text(name_n).to_string();
                    let qual = func
                        .child_by_field_name("path")
                        .map(|p| self.text(p).trim().to_string());
                    self.push_edge(self.current_caller(), name, qual, line, "call");
                }
            }
            _ => {}
        }
    }

    // -----------------------------------------------------------------------
    // Python
    // -----------------------------------------------------------------------

    fn walk_python(&mut self, node: Node<'_>) {
        match node.kind() {
            "decorated_definition" => {
                // Walk decorator calls at outer scope
                let mut cursor = node.walk();
                for child in node.children(&mut cursor) {
                    if child.kind() == "decorator" {
                        self.walk_python(child);
                    }
                }
                if let Some(def) = node.child_by_field_name("definition") {
                    self.walk_python_def(def, node);
                }
                return;
            }
            "function_definition" | "class_definition" => {
                self.walk_python_def(node, node);
                return;
            }
            "type_alias_statement" => {
                if let Some(left) = node.child_by_field_name("left") {
                    let name = self.text(left).trim().to_string();
                    let is_exported = !name.starts_with('_');
                    if let Some(sym_idx) =
                        self.push_symbol(node, node, &name, "type", is_exported, None)
                    {
                        self.caller_stack.push(sym_idx);
                        if let Some(right) = node.child_by_field_name("right") {
                            self.walk_python(right);
                        }
                        self.caller_stack.pop();
                        return;
                    }
                }
            }
            "assignment" if self.caller_stack.is_empty() && self.container_stack.is_empty() => {
                if let Some(left) = node.child_by_field_name("left")
                    && left.kind() == "identifier"
                {
                    let name = self.text(left).trim().to_string();
                    if is_upper_snake(&name) {
                        let is_exported = !name.starts_with('_');
                        let anchor = node
                            .parent()
                            .filter(|p| p.kind() == "expression_statement")
                            .unwrap_or(node);
                        self.push_symbol(node, anchor, &name, "const", is_exported, None);
                    }
                }
            }
            "import_statement" => {
                self.extract_python_import(node);
                return;
            }
            "import_from_statement" => {
                self.extract_python_from_import(node);
                return;
            }
            "call" => {
                self.extract_python_call(node);
            }
            "type" => {
                self.extract_python_type_refs(node);
                return;
            }
            _ => {}
        }

        self.walk_children_python(node);
    }

    fn walk_children_python(&mut self, node: Node<'_>) {
        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            self.walk_python(child);
        }
    }

    fn walk_python_def(&mut self, def: Node<'_>, doc_anchor: Node<'_>) {
        match def.kind() {
            "function_definition" => {
                if let Some(name_n) = def.child_by_field_name("name") {
                    let name = self.text(name_n).to_string();
                    let kind = if self.container_stack.is_empty() {
                        "fn"
                    } else {
                        "method"
                    };
                    let is_exported = !name.starts_with('_');
                    let doc = self
                        .extract_python_docstring(def)
                        .or_else(|| {
                            let c = self.extract_preceding_doc(doc_anchor);
                            if c.is_empty() { None } else { Some(c) }
                        })
                        .unwrap_or_default();
                    if let Some(sym_idx) =
                        self.push_symbol(def, doc_anchor, &name, kind, is_exported, Some(doc))
                    {
                        self.caller_stack.push(sym_idx);
                        self.walk_children_python(def);
                        self.caller_stack.pop();
                        return;
                    }
                }
            }
            "class_definition" => {
                if let Some(name_n) = def.child_by_field_name("name") {
                    let name = self.text(name_n).to_string();
                    let is_exported = !name.starts_with('_');
                    let doc = self
                        .extract_python_docstring(def)
                        .or_else(|| {
                            let c = self.extract_preceding_doc(doc_anchor);
                            if c.is_empty() { None } else { Some(c) }
                        })
                        .unwrap_or_default();
                    if let Some(sym_idx) =
                        self.push_symbol(def, doc_anchor, &name, "class", is_exported, Some(doc))
                    {
                        if let Some(supers) = def.child_by_field_name("superclasses") {
                            let line = supers.start_position().row as i64 + 1;
                            let mut c = supers.walk();
                            for base in supers.children(&mut c) {
                                match base.kind() {
                                    "identifier" => {
                                        let bname = self.text(base);
                                        if !is_builtin_type(bname) {
                                            self.push_edge(
                                                Some(sym_idx),
                                                bname.to_string(),
                                                None,
                                                line,
                                                "implements",
                                            );
                                        }
                                    }
                                    "attribute" => {
                                        if let (Some(obj), Some(attr)) = (
                                            base.child_by_field_name("object"),
                                            base.child_by_field_name("attribute"),
                                        ) {
                                            self.push_edge(
                                                Some(sym_idx),
                                                self.text(attr).to_string(),
                                                Some(self.text(obj).to_string()),
                                                line,
                                                "implements",
                                            );
                                        }
                                    }
                                    _ => {}
                                }
                            }
                        }
                        self.container_stack.push(name);
                        self.caller_stack.push(sym_idx);
                        if let Some(body) = def.child_by_field_name("body") {
                            self.walk_children_python(body);
                        }
                        self.caller_stack.pop();
                        self.container_stack.pop();
                        return;
                    }
                }
            }
            _ => {}
        }
        self.walk_children_python(def);
    }

    fn extract_python_docstring(&self, def: Node<'_>) -> Option<String> {
        let body = def.child_by_field_name("body")?;
        let mut cursor = body.walk();
        for child in body.children(&mut cursor) {
            if child.kind() == "expression_statement" {
                let first = child.named_child(0)?;
                if first.kind() == "string" {
                    let cleaned = unquote_python_string(self.text(first));
                    if !cleaned.is_empty() {
                        return Some(truncate_chars(&cleaned, 600));
                    }
                }
                break;
            }
            if child.is_named() && child.kind() != "comment" {
                break;
            }
        }
        None
    }

    fn extract_python_import(&mut self, node: Node<'_>) {
        let line = node.start_position().row as i64 + 1;
        let mut cursor = node.walk();
        for item in node.children_by_field_name("name", &mut cursor) {
            match item.kind() {
                "dotted_name" => {
                    let mod_spec = self.text(item).trim().to_string();
                    let top = mod_spec.split('.').next().unwrap_or(&mod_spec).to_string();
                    self.imports.push(ExtractedImport {
                        module_spec: mod_spec.clone(),
                        imported_name: None,
                        local_name: Some(mod_spec.clone()),
                        is_wildcard: false,
                        is_default: false,
                        is_reexport: false,
                        line,
                    });
                    if top != mod_spec {
                        self.imports.push(ExtractedImport {
                            module_spec: mod_spec.clone(),
                            imported_name: None,
                            local_name: Some(top),
                            is_wildcard: false,
                            is_default: false,
                            is_reexport: false,
                            line,
                        });
                    }
                    let leaf = mod_spec.rsplit('.').next().unwrap_or(&mod_spec).to_string();
                    self.push_edge(None, leaf, Some(mod_spec), line, "import");
                }
                "aliased_import" => {
                    if let (Some(n), Some(a)) =
                        (item.child_by_field_name("name"), item.child_by_field_name("alias"))
                    {
                        let mod_spec = self.text(n).trim().to_string();
                        let alias = self.text(a).trim().to_string();
                        self.imports.push(ExtractedImport {
                            module_spec: mod_spec.clone(),
                            imported_name: None,
                            local_name: Some(alias.clone()),
                            is_wildcard: false,
                            is_default: false,
                            is_reexport: false,
                            line,
                        });
                        self.push_edge(None, alias, Some(mod_spec), line, "import");
                    }
                }
                _ => {}
            }
        }
    }

    fn extract_python_from_import(&mut self, node: Node<'_>) {
        let line = node.start_position().row as i64 + 1;
        let module_spec = node
            .child_by_field_name("module_name")
            .map(|m| self.text(m).trim().to_string())
            .unwrap_or_default();

        let mut has_wildcard = false;
        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            if child.kind() == "wildcard_import" {
                has_wildcard = true;
            }
        }
        if has_wildcard {
            self.imports.push(ExtractedImport {
                module_spec: module_spec.clone(),
                imported_name: None,
                local_name: None,
                is_wildcard: true,
                is_default: false,
                is_reexport: false,
                line,
            });
            let leaf = module_spec
                .trim_start_matches('.')
                .rsplit('.')
                .next()
                .unwrap_or(&module_spec)
                .to_string();
            if !leaf.is_empty() {
                self.push_edge(None, leaf, Some(module_spec), line, "import");
            }
            return;
        }

        let mut name_cursor = node.walk();
        for item in node.children_by_field_name("name", &mut name_cursor) {
            match item.kind() {
                "dotted_name" | "identifier" => {
                    let orig = self.text(item).trim().to_string();
                    self.imports.push(ExtractedImport {
                        module_spec: module_spec.clone(),
                        imported_name: Some(orig.clone()),
                        local_name: Some(orig.clone()),
                        is_wildcard: false,
                        is_default: false,
                        is_reexport: false,
                        line,
                    });
                    self.push_edge(None, orig, Some(module_spec.clone()), line, "import");
                }
                "aliased_import" => {
                    if let (Some(n), Some(a)) =
                        (item.child_by_field_name("name"), item.child_by_field_name("alias"))
                    {
                        let orig = self.text(n).trim().to_string();
                        let alias = self.text(a).trim().to_string();
                        self.imports.push(ExtractedImport {
                            module_spec: module_spec.clone(),
                            imported_name: Some(orig.clone()),
                            local_name: Some(alias),
                            is_wildcard: false,
                            is_default: false,
                            is_reexport: false,
                            line,
                        });
                        self.push_edge(None, orig, Some(module_spec.clone()), line, "import");
                    }
                }
                _ => {}
            }
        }
    }

    fn extract_python_call(&mut self, node: Node<'_>) {
        let Some(func) = node.child_by_field_name("function") else {
            return;
        };
        let line = node.start_position().row as i64 + 1;
        match func.kind() {
            "identifier" => {
                let name = self.text(func).to_string();
                self.push_edge(self.current_caller(), name, None, line, "call");
            }
            "attribute" => {
                if let Some(attr) = func.child_by_field_name("attribute") {
                    let name = self.text(attr).to_string();
                    let qual = func
                        .child_by_field_name("object")
                        .map(|o| self.text(o).trim().to_string())
                        .filter(|s| s.len() <= 80 && !s.contains('\n'));
                    self.push_edge(self.current_caller(), name, qual, line, "call");
                }
            }
            _ => {}
        }
    }

    fn extract_python_type_refs(&mut self, node: Node<'_>) {
        let line = node.start_position().row as i64 + 1;
        match node.kind() {
            "identifier" => {
                let name = self.text(node);
                if !is_builtin_type(name) {
                    self.push_edge(
                        self.current_caller(),
                        name.to_string(),
                        None,
                        line,
                        "type_ref",
                    );
                }
            }
            "attribute" => {
                if let (Some(o), Some(a)) =
                    (node.child_by_field_name("object"), node.child_by_field_name("attribute"))
                {
                    let name = self.text(a);
                    if !is_builtin_type(name) {
                        self.push_edge(
                            self.current_caller(),
                            name.to_string(),
                            Some(self.text(o).to_string()),
                            line,
                            "type_ref",
                        );
                    }
                }
            }
            _ => {
                let mut cursor = node.walk();
                for child in node.children(&mut cursor) {
                    self.extract_python_type_refs(child);
                }
            }
        }
    }

    // -----------------------------------------------------------------------
    // Go
    // -----------------------------------------------------------------------

    fn walk_go(&mut self, node: Node<'_>) {
        match node.kind() {
            "function_declaration" => {
                if let Some(name_n) = node.child_by_field_name("name") {
                    let name = self.text(name_n).to_string();
                    let is_exported = starts_with_upper(&name);
                    if let Some(sym_idx) =
                        self.push_symbol(node, node, &name, "fn", is_exported, None)
                    {
                        self.caller_stack.push(sym_idx);
                        self.walk_children_go(node);
                        self.caller_stack.pop();
                        return;
                    }
                }
            }
            "method_declaration" => {
                if let Some(name_n) = node.child_by_field_name("name") {
                    let name = self.text(name_n).to_string();
                    let is_exported = starts_with_upper(&name);
                    let (recv_var, recv_type) = node
                        .child_by_field_name("receiver")
                        .map(|r| extract_go_receiver(r, self.bytes))
                        .unwrap_or((None, None));
                    if let Some(ref rt) = recv_type {
                        self.container_stack.push(rt.clone());
                    }
                    let prev_recv = self.go_receiver_var.take();
                    if let (Some(rv), Some(rt)) = (recv_var, recv_type.clone()) {
                        self.go_receiver_var = Some((rv, rt));
                    }
                    if let Some(sym_idx) =
                        self.push_symbol(node, node, &name, "method", is_exported, None)
                    {
                        self.caller_stack.push(sym_idx);
                        self.walk_children_go(node);
                        self.caller_stack.pop();
                    }
                    self.go_receiver_var = prev_recv;
                    if recv_type.is_some() {
                        self.container_stack.pop();
                    }
                    return;
                }
            }
            "type_declaration" => {
                let mut cursor = node.walk();
                for child in node.children(&mut cursor) {
                    if matches!(child.kind(), "type_spec" | "type_alias")
                        && let Some(name_n) = child.child_by_field_name("name")
                    {
                        let name = self.text(name_n).to_string();
                        let is_exported = starts_with_upper(&name);
                        let type_node = child.child_by_field_name("type");
                        let kind = match type_node.map(|t| t.kind()) {
                            Some("struct_type") => "struct",
                            Some("interface_type") => "interface",
                            _ => "type",
                        };
                        let anchor = if node.named_child_count() == 1 {
                            node
                        } else {
                            child
                        };
                        if let Some(sym_idx) =
                            self.push_symbol(child, anchor, &name, kind, is_exported, None)
                        {
                            self.caller_stack.push(sym_idx);
                            if let Some(tn) = type_node {
                                if tn.kind() == "interface_type" {
                                    self.container_stack.push(name);
                                    self.walk_go_interface_members(tn, sym_idx);
                                    self.container_stack.pop();
                                } else {
                                    self.walk_go(tn);
                                }
                            }
                            self.caller_stack.pop();
                        }
                    }
                }
                return;
            }
            "const_declaration" => {
                let mut cursor = node.walk();
                for child in node.children(&mut cursor) {
                    if child.kind() == "const_spec" {
                        let mut nc = child.walk();
                        for name_n in child.children_by_field_name("name", &mut nc) {
                            let name = self.text(name_n).to_string();
                            let is_exported = starts_with_upper(&name);
                            let anchor = if node.named_child_count() == 1 {
                                node
                            } else {
                                child
                            };
                            self.push_symbol(child, anchor, &name, "const", is_exported, None);
                        }
                    }
                }
                return;
            }
            "import_spec" => {
                if let Some(path_n) = node.child_by_field_name("path") {
                    let mod_spec = unquote(self.text(path_n));
                    let line = node.start_position().row as i64 + 1;
                    let alias_raw = node
                        .child_by_field_name("name")
                        .map(|n| self.text(n).trim().to_string());
                    if alias_raw.as_deref() == Some("_") {
                        return;
                    }
                    let is_wildcard = alias_raw.as_deref() == Some(".");
                    let pkg_name = if is_wildcard {
                        None
                    } else {
                        alias_raw.or_else(|| {
                            mod_spec
                                .rsplit('/')
                                .next()
                                .map(|s| s.to_string())
                        })
                    };
                    let edge_name = pkg_name
                        .clone()
                        .unwrap_or_else(|| path_leaf_stem(&mod_spec));
                    self.imports.push(ExtractedImport {
                        module_spec: mod_spec.clone(),
                        imported_name: None,
                        local_name: pkg_name,
                        is_wildcard,
                        is_default: false,
                        is_reexport: false,
                        line,
                    });
                    self.push_edge(None, edge_name, Some(mod_spec), line, "import");
                }
                return;
            }
            "call_expression" => {
                self.extract_go_call(node);
            }
            "type_identifier" => {
                let name = self.text(node);
                if !is_builtin_type(name) && !is_go_decl_name(node) {
                    let line = node.start_position().row as i64 + 1;
                    self.push_edge(
                        self.current_caller(),
                        name.to_string(),
                        None,
                        line,
                        "type_ref",
                    );
                }
            }
            "qualified_type" => {
                if let (Some(pkg), Some(name_n)) =
                    (node.child_by_field_name("package"), node.child_by_field_name("name"))
                {
                    let name = self.text(name_n);
                    if !is_builtin_type(name) {
                        let line = node.start_position().row as i64 + 1;
                        self.push_edge(
                            self.current_caller(),
                            name.to_string(),
                            Some(self.text(pkg).to_string()),
                            line,
                            "type_ref",
                        );
                    }
                }
                return;
            }
            _ => {}
        }

        self.walk_children_go(node);
    }

    fn walk_children_go(&mut self, node: Node<'_>) {
        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            self.walk_go(child);
        }
    }

    fn walk_go_interface_members(&mut self, iface: Node<'_>, iface_idx: usize) {
        let mut cursor = iface.walk();
        for child in iface.children(&mut cursor) {
            match child.kind() {
                "method_elem" => {
                    if let Some(name_n) = child.child_by_field_name("name") {
                        let name = self.text(name_n).to_string();
                        self.push_symbol(
                            child,
                            child,
                            &name,
                            "method",
                            starts_with_upper(&name),
                            None,
                        );
                    }
                }
                "type_elem" => {
                    let line = child.start_position().row as i64 + 1;
                    let txt = self.text(child).trim();
                    if let Some((pkg, ty)) = txt.split_once('.') {
                        self.push_edge(
                            Some(iface_idx),
                            ty.trim().to_string(),
                            Some(pkg.trim().to_string()),
                            line,
                            "implements",
                        );
                    } else if !txt.is_empty() && !is_builtin_type(txt) {
                        self.push_edge(Some(iface_idx), txt.to_string(), None, line, "implements");
                    }
                }
                _ => {}
            }
        }
    }

    fn extract_go_call(&mut self, node: Node<'_>) {
        let Some(mut func) = node.child_by_field_name("function") else {
            return;
        };
        if func.kind() == "type_instantiation_expression"
            && let Some(inner) = func.child_by_field_name("type")
        {
            func = inner;
        }
        let line = node.start_position().row as i64 + 1;
        match func.kind() {
            "identifier" => {
                let name = self.text(func).to_string();
                if !is_builtin_type(&name) {
                    self.push_edge(self.current_caller(), name, None, line, "call");
                }
            }
            "selector_expression" => {
                if let Some(field) = func.child_by_field_name("field") {
                    let name = self.text(field).to_string();
                    let raw_op = func
                        .child_by_field_name("operand")
                        .map(|o| self.text(o).trim().to_string());
                    let qual = match raw_op {
                        Some(op) => {
                            if let Some((ref rv, ref rt)) = self.go_receiver_var
                                && &op == rv
                            {
                                Some(rt.clone())
                            } else if op.len() <= 80 && !op.contains('\n') {
                                Some(op)
                            } else {
                                None
                            }
                        }
                        None => None,
                    };
                    self.push_edge(self.current_caller(), name, qual, line, "call");
                }
            }
            _ => {}
        }
    }

    // -----------------------------------------------------------------------
    // Bash
    // -----------------------------------------------------------------------

    fn walk_bash(&mut self, node: Node<'_>) {
        match node.kind() {
            "function_definition" => {
                if let Some(name_n) = node.child_by_field_name("name") {
                    let name = self.text(name_n).trim().to_string();
                    if let Some(sym_idx) = self.push_symbol(node, node, &name, "fn", true, None) {
                        self.caller_stack.push(sym_idx);
                        if let Some(body) = node.child_by_field_name("body") {
                            self.walk_bash(body);
                        }
                        self.caller_stack.pop();
                        return;
                    }
                }
            }
            "declaration_command" if self.caller_stack.is_empty() => {
                let raw = self.text(node).trim_start();
                let is_exported = raw.starts_with("export") || raw.starts_with("readonly");
                let mut cursor = node.walk();
                for child in node.children(&mut cursor) {
                    if child.kind() == "variable_assignment"
                        && let Some(vn) = child.child_by_field_name("name")
                    {
                        let name = self.text(vn).trim().to_string();
                        if !name.is_empty() {
                            self.push_symbol(node, node, &name, "const", is_exported, None);
                        }
                    }
                }
            }
            "variable_assignment" if self.caller_stack.is_empty() => {
                if node.parent().is_some_and(|p| p.kind() == "program")
                    && let Some(vn) = node.child_by_field_name("name")
                {
                    let name = self.text(vn).trim().to_string();
                    if is_upper_snake(&name) {
                        self.push_symbol(node, node, &name, "const", true, None);
                    }
                }
            }
            "command" => {
                self.extract_bash_command(node);
            }
            _ => {}
        }

        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            self.walk_bash(child);
        }
    }

    fn extract_bash_command(&mut self, node: Node<'_>) {
        let Some(cmd_name_node) = node.child_by_field_name("name") else {
            return;
        };
        let cmd_name = self.text(cmd_name_node).trim();
        let line = node.start_position().row as i64 + 1;

        if cmd_name == "source" || cmd_name == "." {
            let mut cursor = node.walk();
            for arg in node.children_by_field_name("argument", &mut cursor) {
                let raw_arg = self.text(arg).trim();
                let cleaned = clean_bash_source_path(raw_arg);
                if !cleaned.is_empty() {
                    let leaf = path_leaf_stem(&cleaned);
                    self.imports.push(ExtractedImport {
                        module_spec: cleaned.clone(),
                        imported_name: None,
                        local_name: None,
                        is_wildcard: true,
                        is_default: false,
                        is_reexport: false,
                        line,
                    });
                    self.push_edge(None, leaf, Some(cleaned), line, "import");
                    break;
                }
            }
            return;
        }

        if is_bash_builtin_noise(cmd_name)
            || cmd_name.is_empty()
            || cmd_name.starts_with('$')
            || cmd_name.starts_with('-')
            || cmd_name.contains('/')
        {
            return;
        }
        self.push_edge(
            self.current_caller(),
            cmd_name.to_string(),
            None,
            line,
            "call",
        );
    }
}

// ---------------------------------------------------------------------------
// Utility helpers
// ---------------------------------------------------------------------------

fn extract_signature(source: &str, node: Node<'_>) -> String {
    let start = node.start_byte().min(source.len());
    let end = node.end_byte().min(source.len());
    let snippet = &source[start..end];

    // Cut before opening body `{` (unless TS type/interface single-line alias) or first body line.
    let header = if let Some(body) = node.child_by_field_name("body") {
        let b_start = body.start_byte().clamp(start, end);
        &source[start..b_start]
    } else if let Some(pos) = snippet.find('{') {
        &snippet[..pos]
    } else {
        snippet.lines().next().unwrap_or(snippet)
    };

    let collapsed = header
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .trim_end_matches(':')
        .trim_end_matches('{')
        .trim()
        .to_string();
    truncate_chars(&collapsed, 240)
}

fn clean_comment_text(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some(body) = trimmed
        .strip_prefix("/**")
        .or_else(|| trimmed.strip_prefix("/*"))
    {
        let body = body.strip_suffix("*/").unwrap_or(body);
        return body
            .lines()
            .map(|l| l.trim().trim_start_matches('*').trim())
            .filter(|l| !l.is_empty())
            .collect::<Vec<_>>()
            .join("\n");
    }
    if let Some(rest) = trimmed
        .strip_prefix("///")
        .or_else(|| trimmed.strip_prefix("//!"))
        .or_else(|| trimmed.strip_prefix("//"))
        .or_else(|| trimmed.strip_prefix('#'))
    {
        return rest.trim().to_string();
    }
    trimmed.to_string()
}

fn unquote(raw: &str) -> String {
    let s = raw.trim();
    if (s.starts_with('"') && s.ends_with('"'))
        || (s.starts_with('\'') && s.ends_with('\''))
        || (s.starts_with('`') && s.ends_with('`'))
    {
        s[1..s.len().saturating_sub(1)].to_string()
    } else {
        s.to_string()
    }
}

fn unquote_python_string(raw: &str) -> String {
    let s = raw
        .trim()
        .trim_start_matches(['r', 'R', 'u', 'U', 'b', 'B', 'f', 'F']);
    for delim in ["\"\"\"", "'''", "\"", "'"] {
        if s.starts_with(delim) && s.ends_with(delim) && s.len() >= delim.len() * 2 {
            return s[delim.len()..s.len() - delim.len()].trim().to_string();
        }
    }
    s.trim().to_string()
}

fn clean_bash_source_path(raw: &str) -> String {
    let mut s = unquote(raw);
    for prefix in [
        "$SCRIPT_DIR/",
        "${SCRIPT_DIR}/",
        "$DIR/",
        "${DIR}/",
        "$(dirname \"$0\")/",
        "$(dirname \"${BASH_SOURCE[0]}\")/",
        "${BASH_SOURCE[0]%/*}/",
    ] {
        if let Some(rest) = s.strip_prefix(prefix) {
            s = format!("./{rest}");
            break;
        }
    }
    s
}

fn path_leaf_stem(spec: &str) -> String {
    let leaf = spec
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(spec)
        .trim_start_matches('.');
    match leaf.rsplit_once('.') {
        Some((stem, _)) if !stem.is_empty() => stem.to_string(),
        _ => leaf.to_string(),
    }
}

fn find_first_ident(node: Node<'_>, bytes: &[u8]) -> Option<String> {
    if node.kind() == "identifier" {
        return node.utf8_text(bytes).ok().map(|s| s.to_string());
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if let Some(id) = find_first_ident(child, bytes) {
            return Some(id);
        }
    }
    None
}

fn has_js_private_modifier(node: Node<'_>, bytes: &[u8]) -> bool {
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if child.kind() == "accessibility_modifier"
            && child.utf8_text(bytes).ok().is_some_and(|t| t.trim() == "private")
        {
            return true;
        }
    }
    false
}

fn has_rust_visibility(node: Node<'_>) -> bool {
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if child.kind() == "visibility_modifier" {
            return true;
        }
    }
    false
}

fn rust_type_leaf_name(raw: &str) -> String {
    let no_generics = raw.split('<').next().unwrap_or(raw).trim();
    let cleaned = no_generics.trim_start_matches('&').trim_start_matches("mut ").trim();
    cleaned
        .rsplit("::")
        .next()
        .unwrap_or(cleaned)
        .trim()
        .to_string()
}

fn split_rust_type_path(raw: &str) -> (Option<String>, String) {
    let no_generics = raw.split('<').next().unwrap_or(raw).trim();
    if let Some((path, leaf)) = no_generics.rsplit_once("::") {
        (Some(path.trim().to_string()), leaf.trim().to_string())
    } else {
        (None, no_generics.to_string())
    }
}

fn join_rust_path(prefix: &str, segment: &str) -> String {
    let seg = segment.trim();
    if prefix.is_empty() {
        seg.to_string()
    } else if seg.is_empty() {
        prefix.to_string()
    } else {
        format!("{prefix}::{seg}")
    }
}

fn extract_go_receiver(recv_node: Node<'_>, bytes: &[u8]) -> (Option<String>, Option<String>) {
    let mut cursor = recv_node.walk();
    for child in recv_node.children(&mut cursor) {
        if child.kind() == "parameter_declaration" {
            let var_name = child
                .child_by_field_name("name")
                .and_then(|n| n.utf8_text(bytes).ok())
                .map(|s| s.trim().to_string());
            let type_name = child
                .child_by_field_name("type")
                .and_then(|t| t.utf8_text(bytes).ok())
                .map(|s| {
                    let s = s.trim().trim_start_matches('*').trim();
                    s.split('[').next().unwrap_or(s).trim().to_string()
                })
                .filter(|s| !s.is_empty());
            return (var_name, type_name);
        }
    }
    (None, None)
}

fn starts_with_upper(name: &str) -> bool {
    name.chars().next().is_some_and(|c| c.is_ascii_uppercase())
}

fn is_upper_snake(name: &str) -> bool {
    name.len() >= 2
        && name.chars().any(|c| c.is_ascii_uppercase())
        && name
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
}

fn is_type_decl_name(node: Node<'_>) -> bool {
    if let Some(parent) = node.parent()
        && let Some(name_child) = parent.child_by_field_name("name")
    {
        return name_child.id() == node.id()
            && matches!(
                parent.kind(),
                "interface_declaration"
                    | "type_alias_declaration"
                    | "class_declaration"
                    | "abstract_class_declaration"
                    | "type_parameter"
            );
    }
    false
}

fn is_rust_decl_name(node: Node<'_>) -> bool {
    if let Some(parent) = node.parent()
        && let Some(name_child) = parent.child_by_field_name("name")
    {
        return name_child.id() == node.id()
            && matches!(
                parent.kind(),
                "struct_item"
                    | "enum_item"
                    | "trait_item"
                    | "type_item"
                    | "type_parameter"
                    | "associated_type"
            );
    }
    false
}

fn is_go_decl_name(node: Node<'_>) -> bool {
    if let Some(parent) = node.parent()
        && let Some(name_child) = parent.child_by_field_name("name")
    {
        return name_child.id() == node.id()
            && matches!(parent.kind(), "type_spec" | "type_alias" | "type_parameter_declaration");
    }
    false
}

fn is_builtin_type(name: &str) -> bool {
    matches!(
        name,
        // TS / JS
        "string"
            | "number"
            | "boolean"
            | "void"
            | "any"
            | "unknown"
            | "never"
            | "null"
            | "undefined"
            | "object"
            | "symbol"
            | "bigint"
            | "Promise"
            | "Array"
            | "Record"
            | "Partial"
            | "Required"
            | "Readonly"
            | "Pick"
            | "Omit"
            | "Map"
            | "Set"
            | "Error"
            | "Date"
            | "RegExp"
            | "Function"
            // Rust
            | "bool"
            | "char"
            | "str"
            | "u8"
            | "u16"
            | "u32"
            | "u64"
            | "u128"
            | "usize"
            | "i8"
            | "i16"
            | "i32"
            | "i64"
            | "i128"
            | "isize"
            | "f32"
            | "f64"
            | "Self"
            | "String"
            | "Vec"
            | "Option"
            | "Result"
            | "Box"
            | "Arc"
            | "Rc"
            | "Cell"
            | "RefCell"
            | "Mutex"
            | "RwLock"
            | "HashMap"
            | "HashSet"
            | "BTreeMap"
            | "BTreeSet"
            | "Path"
            | "PathBuf"
            | "Cow"
            | "Pin"
            | "PhantomData"
            // Python
            | "int"
            | "float"
            | "bytes"
            | "list"
            | "dict"
            | "tuple"
            | "set"
            | "frozenset"
            | "None"
            | "Any"
            | "Optional"
            | "Union"
            | "List"
            | "Dict"
            | "Tuple"
            | "Callable"
            | "Iterable"
            | "Sequence"
            | "Exception"
            // Go
            | "error"
            | "byte"
            | "rune"
            | "uint"
            | "uint8"
            | "uint16"
            | "uint32"
            | "uint64"
            | "uintptr"
            | "int8"
            | "int16"
            | "int32"
            | "int64"
            | "float32"
            | "float64"
            | "complex64"
            | "complex128"
            | "comparable"
            | "make"
            | "len"
            | "cap"
            | "append"
            | "copy"
            | "close"
            | "delete"
            | "new"
            | "panic"
            | "recover"
            | "print"
            | "println"
    )
}

fn is_bash_builtin_noise(cmd: &str) -> bool {
    matches!(
        cmd,
        "echo"
            | "printf"
            | "local"
            | "export"
            | "readonly"
            | "declare"
            | "typeset"
            | "return"
            | "exit"
            | "shift"
            | "set"
            | "unset"
            | "cd"
            | "pwd"
            | "test"
            | "["
            | "[["
            | "true"
            | "false"
            | "eval"
            | "exec"
            | "trap"
            | "read"
            | "source"
            | "."
            | "break"
            | "continue"
            | "command"
            | "builtin"
            | "type"
            | "hash"
            | "umask"
            | "ulimit"
            | "wait"
            | "jobs"
            | "fg"
            | "bg"
            | "kill"
            | "let"
            | "shopt"
    )
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return s.to_string();
    }
    s.chars().take(max_chars).collect()
}
