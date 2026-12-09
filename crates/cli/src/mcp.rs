use raven_brain_core::Brain;
use raven_brain_core::error::{BrainError, Result};
use raven_brain_core::types::*;
use serde::Deserialize;
use serde_json::{Value, json};
use std::io::{self, BufRead, BufReader, BufWriter, Write};
use tracing::{debug, warn};

const SERVER_NAME: &str = "raven-brain";
const SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");
const SUPPORTED_PROTOCOLS: &[&str] = &["2025-03-26", "2024-11-05"];
const DEFAULT_PROTOCOL: &str = "2025-03-26";
const MAX_LINE_BYTES: usize = 16 * 1024 * 1024; // 16 MiB max per JSON-RPC line
const SHRINK_BUFFER_THRESHOLD: usize = 1024 * 1024; // shrink reusable buffer if > 1 MiB

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LineRead {
    Eof,
    Line,
    TooLong,
}

pub fn run_stdio(brain: &Brain) -> Result<()> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let reader = BufReader::new(stdin.lock());
    let writer = BufWriter::new(stdout.lock());
    run_io(brain, reader, writer)
}

pub fn run_io<R: BufRead, W: Write>(brain: &Brain, reader: R, writer: W) -> Result<()> {
    run_io_capped(brain, reader, writer, MAX_LINE_BYTES)
}

fn run_io_capped<R: BufRead, W: Write>(
    brain: &Brain,
    mut reader: R,
    mut writer: W,
    max_line_bytes: usize,
) -> Result<()> {
    let mut raw_buf: Vec<u8> = Vec::new();
    loop {
        if raw_buf.capacity() > SHRINK_BUFFER_THRESHOLD {
            raw_buf.clear();
            raw_buf.shrink_to_fit();
        }
        match read_capped_line(&mut reader, &mut raw_buf, max_line_bytes)? {
            LineRead::Eof => {
                debug!("mcp stdio EOF; shutting down cleanly");
                break;
            }
            LineRead::TooLong => {
                warn!(max_line_bytes, "mcp line exceeded max byte limit");
                let err = rpc_error(
                    Value::Null,
                    -32600,
                    format!("Invalid Request: line exceeds {max_line_bytes} byte limit"),
                );
                if !write_response(&mut writer, &err)? {
                    break;
                }
            }
            LineRead::Line => {
                let text = match std::str::from_utf8(&raw_buf) {
                    Ok(s) => s,
                    Err(err) => {
                        warn!("mcp invalid UTF-8 input: {err}");
                        let resp = rpc_error(
                            Value::Null,
                            -32700,
                            format!("Parse error: invalid UTF-8: {err}"),
                        );
                        if !write_response(&mut writer, &resp)? {
                            break;
                        }
                        continue;
                    }
                };
                let trimmed = text.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if let Some(response) = handle_line(brain, trimmed)
                    && !write_response(&mut writer, &response)?
                {
                    break;
                }
            }
        }
    }
    Ok(())
}

fn write_response<W: Write>(writer: &mut W, response: &Value) -> Result<bool> {
    let encoded = serde_json::to_string(response)?;
    if let Err(err) = writeln!(writer, "{encoded}").and_then(|()| writer.flush()) {
        if err.kind() == io::ErrorKind::BrokenPipe {
            debug!("mcp stdout closed (broken pipe); exiting");
            return Ok(false);
        }
        return Err(err.into());
    }
    Ok(true)
}

/// Read one `\n`-delimited line into `buf` without allowing unbounded allocation.
/// If the line exceeds `max_bytes`, drains the remaining bytes up to `\n` (or EOF)
/// and returns `LineRead::TooLong`.
fn read_capped_line<R: BufRead>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    max_bytes: usize,
) -> io::Result<LineRead> {
    buf.clear();
    let mut read_any = false;
    let mut exceeded = false;

    loop {
        let available = match reader.fill_buf() {
            Ok(slice) => slice,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if available.is_empty() {
            if !read_any {
                return Ok(LineRead::Eof);
            }
            return Ok(if exceeded {
                LineRead::TooLong
            } else {
                LineRead::Line
            });
        }
        read_any = true;

        let newline_pos = available.iter().position(|&b| b == b'\n');
        let chunk_len = match newline_pos {
            Some(pos) => pos + 1,
            None => available.len(),
        };

        if !exceeded {
            let payload_len = match newline_pos {
                Some(pos) => pos,
                None => chunk_len,
            };
            if buf.len().saturating_add(payload_len) > max_bytes {
                exceeded = true;
                buf.clear();
            } else {
                buf.extend_from_slice(&available[..payload_len]);
            }
        }

        reader.consume(chunk_len);

        if newline_pos.is_some() {
            return Ok(if exceeded {
                LineRead::TooLong
            } else {
                LineRead::Line
            });
        }
    }
}

fn is_valid_request_id(v: &Value) -> bool {
    v.is_string() || v.is_number()
}

pub fn handle_line(brain: &Brain, line: &str) -> Option<Value> {
    let parsed: Value = match serde_json::from_str(line) {
        Ok(v) => v,
        Err(err) => {
            warn!("mcp parse error: {err}");
            return Some(rpc_error(Value::Null, -32700, format!("Parse error: {err}")));
        }
    };

    let obj = match parsed.as_object() {
        Some(o) => o,
        None => {
            return Some(rpc_error(
                Value::Null,
                -32600,
                "Invalid Request: expected JSON object",
            ));
        }
    };

    let raw_id = obj.get("id");
    let safe_err_id = raw_id
        .filter(|v| is_valid_request_id(v))
        .cloned()
        .unwrap_or(Value::Null);

    if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Some(rpc_error(
            safe_err_id,
            -32600,
            "Invalid Request: jsonrpc must be \"2.0\"",
        ));
    }

    let method = match obj.get("method").and_then(Value::as_str) {
        Some(m) if !m.is_empty() => m,
        _ => {
            return Some(rpc_error(
                safe_err_id,
                -32600,
                "Invalid Request: missing method",
            ));
        }
    };

    let has_id = raw_id.is_some();
    debug!(method, has_id, "mcp request");

    // Suppress replies for all notifications (`notifications/*` even with `"id": null`, or omitted `id`).
    if method.starts_with("notifications/") || !has_id {
        return None;
    }

    let id = match raw_id {
        Some(v) if is_valid_request_id(v) => v.clone(),
        _ => {
            return Some(rpc_error(
                Value::Null,
                -32600,
                "Invalid Request: `id` must be a string or number",
            ));
        }
    };

    let params = obj.get("params").cloned().unwrap_or(Value::Null);

    let reply = match method {
        "initialize" => Ok(handle_initialize(&params)),
        "ping" => Ok(json!({})),
        "tools/list" => Ok(tools_list_result()),
        "tools/call" => handle_tools_call(brain, &params),
        _ => Err((-32601, format!("Method not found: {method}"))),
    };

    Some(match reply {
        Ok(result) => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": result,
        }),
        Err((code, message)) => rpc_error(id, code, message),
    })
}

fn rpc_error(id: Value, code: i64, message: impl Into<String>) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message.into(),
        }
    })
}

fn handle_initialize(params: &Value) -> Value {
    let requested = params
        .get("protocolVersion")
        .and_then(Value::as_str)
        .unwrap_or(DEFAULT_PROTOCOL);

    let protocol_version = if SUPPORTED_PROTOCOLS.contains(&requested) {
        requested
    } else {
        DEFAULT_PROTOCOL
    };

    json!({
        "protocolVersion": protocol_version,
        "capabilities": {
            "tools": {}
        },
        "serverInfo": {
            "name": SERVER_NAME,
            "version": SERVER_VERSION
        }
    })
}

fn handle_tools_call(
    brain: &Brain,
    params: &Value,
) -> std::result::Result<Value, (i64, String)> {
    let obj = params
        .as_object()
        .ok_or_else(|| (-32602, "Invalid params: expected object".to_string()))?;

    let name = obj
        .get("name")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| (-32602, "Invalid params: missing tool `name`".to_string()))?;

    let args = match obj.get("arguments") {
        None | Some(Value::Null) => json!({}),
        Some(v) if v.is_object() => v.clone(),
        Some(_) => {
            return Ok(tool_error("invalid arguments: expected JSON object"));
        }
    };

    match dispatch_tool(brain, name, args) {
        Ok(compact_json) => Ok(tool_ok(compact_json)),
        Err(err_msg) => Ok(tool_error(err_msg)),
    }
}

fn tool_ok(text: String) -> Value {
    json!({
        "content": [{ "type": "text", "text": text }],
        "isError": false
    })
}

fn tool_error(msg: impl Into<String>) -> Value {
    json!({
        "content": [{ "type": "text", "text": msg.into() }],
        "isError": true
    })
}

#[derive(Debug, Deserialize)]
struct McpRememberArgs {
    subject: String,
    predicate: String,
    object: String,
    rationale: Option<String>,
    source: Option<String>,
    #[serde(alias = "page")]
    page_slug: Option<String>,
    confidence: Option<f64>,
    #[serde(default)]
    taint: Option<TaintLevel>,
    #[serde(default)]
    pinned: bool,
    #[serde(default)]
    force: bool,
    #[serde(default)]
    admission_mode: Option<AdmissionMode>,
}

#[derive(Debug, Deserialize)]
struct SlugArg {
    slug: String,
}

#[derive(Debug, Deserialize)]
struct TargetArg {
    target: String,
}

fn parse_args<T: for<'de> Deserialize<'de>>(args: Value) -> std::result::Result<T, String> {
    serde_json::from_value(args).map_err(|e| format!("invalid arguments: {e}"))
}

fn require_non_empty(field: &str, value: &str) -> std::result::Result<(), String> {
    if value.trim().is_empty() {
        return Err(format!("invalid argument: `{field}` must not be empty"));
    }
    Ok(())
}

fn to_compact_json<T: serde::Serialize>(val: &T) -> std::result::Result<String, String> {
    serde_json::to_string(val).map_err(|e| format!("serialization error: {e}"))
}

fn dispatch_tool(
    brain: &Brain,
    name: &str,
    args: Value,
) -> std::result::Result<String, String> {
    match name {
        "search" => {
            let p: SearchParams = parse_args(args)?;
            require_non_empty("query", &p.query)?;
            let res = brain.search(p).map_err(|e| e.to_string())?;
            to_compact_json(&res)
        }
        "recall" => {
            let p: RecallParams = parse_args(args)?;
            require_non_empty("query", &p.query)?;
            let res = brain.recall(p).map_err(|e| e.to_string())?;
            to_compact_json(&res)
        }
        "remember" => {
            let a: McpRememberArgs = parse_args(args)?;
            require_non_empty("subject", &a.subject)?;
            require_non_empty("predicate", &a.predicate)?;
            require_non_empty("object", &a.object)?;
            if let Some(c) = a.confidence
                && (!c.is_finite() || !(0.0..=1.0).contains(&c))
            {
                return Err("invalid argument: `confidence` must be between 0.0 and 1.0".into());
            }
            match brain.remember(RememberParams {
                subject: a.subject,
                predicate: a.predicate,
                object: a.object,
                rationale: a.rationale,
                source: a.source,
                page_slug: a.page_slug,
                confidence: a.confidence,
                taint: a.taint,
                pinned: a.pinned,
                force: a.force,
                admission_mode: a.admission_mode,
            }) {
                Ok(res) => to_compact_json(&res),
                Err(BrainError::AdmissionRejected { score, reason }) => to_compact_json(&json!({
                    "admitted": false,
                    "score": score,
                    "reason": reason
                })),
                Err(e) => Err(e.to_string()),
            }
        }
        "forget" => {
            let p: ForgetParams = parse_args(args)?;
            let has_slug = p.slug.as_deref().is_some_and(|s| !s.trim().is_empty());
            if p.fact_id.is_none() && !has_slug {
                return Err("invalid argument: provide `fact_id` and/or `slug`".into());
            }
            let res = brain.forget(p).map_err(|e| e.to_string())?;
            to_compact_json(&res)
        }
        "get_page" => {
            let a: SlugArg = parse_args(args)?;
            require_non_empty("slug", &a.slug)?;
            let res = brain.get_page(&a.slug).map_err(|e| e.to_string())?;
            to_compact_json(&res)
        }
        "put_page" => {
            let p: PutPageParams = parse_args(args)?;
            require_non_empty("slug", &p.slug)?;
            require_non_empty("title", &p.title)?;
            match brain.put_page(p) {
                Ok(res) => to_compact_json(&res),
                Err(BrainError::AdmissionRejected { score, reason }) => to_compact_json(&json!({
                    "admitted": false,
                    "score": score,
                    "reason": reason
                })),
                Err(e) => Err(e.to_string()),
            }
        }
        "list_pages" => {
            let p: ListPagesParams = parse_args(args)?;
            let pages = brain.list_pages(p).map_err(|e| e.to_string())?;
            to_compact_json(&json!({
                "pages": pages,
                "untrusted_note": UNTRUSTED_DATA_NOTE
            }))
        }
        "backlinks" => {
            let a: TargetArg = parse_args(args)?;
            require_non_empty("target", &a.target)?;
            let res = brain.backlinks(&a.target).map_err(|e| e.to_string())?;
            to_compact_json(&res)
        }
        "code_def" => {
            let p: CodeSymbolParams = parse_args(args)?;
            require_non_empty("symbol", &p.symbol)?;
            let res = brain.code_def(p).map_err(|e| e.to_string())?;
            to_compact_json(&res)
        }
        "code_refs" => {
            let p: CodeSymbolParams = parse_args(args)?;
            require_non_empty("symbol", &p.symbol)?;
            let res = brain.code_refs(p).map_err(|e| e.to_string())?;
            to_compact_json(&res)
        }
        "code_callers" => {
            let p: CodeGraphParams = parse_args(args)?;
            require_non_empty("symbol", &p.symbol)?;
            let res = brain.code_callers(p).map_err(|e| e.to_string())?;
            to_compact_json(&res)
        }
        "code_callees" => {
            let p: CodeGraphParams = parse_args(args)?;
            require_non_empty("symbol", &p.symbol)?;
            let res = brain.code_callees(p).map_err(|e| e.to_string())?;
            to_compact_json(&res)
        }
        "code_flow" => {
            let p: CodeFlowParams = parse_args(args)?;
            require_non_empty("from", &p.from)?;
            require_non_empty("to", &p.to)?;
            let res = brain.code_flow(p).map_err(|e| e.to_string())?;
            to_compact_json(&res)
        }
        "code_blast" => {
            let p: CodeBlastParams = parse_args(args)?;
            require_non_empty("target", &p.target)?;
            let res = brain.code_blast(p).map_err(|e| e.to_string())?;
            to_compact_json(&res)
        }
        "index_repo" => {
            let p: IndexRepoParams = parse_args(args)?;
            require_non_empty("path", &p.path)?;
            let res = brain.index_repo(p).map_err(|e| e.to_string())?;
            to_compact_json(&res)
        }
        "status" => {
            let res = brain.status().map_err(|e| e.to_string())?;
            to_compact_json(&res)
        }
        _ => Err(format!("unknown tool: {name}")),
    }
}

pub fn tools_list_result() -> Value {
    json!({
        "tools": [
            {
                "name": "search",
                "description": "Hybrid search across vault pages, facts, and code symbols.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "query": { "type": "string", "description": "Query; supports source:, kind:, lang: filters" },
                        "source": { "type": "string" },
                        "kind": { "type": "string", "description": "chunk|symbol|fact|note|decision|doc|entity" },
                        "lang": { "type": "string" },
                        "limit": { "type": "integer", "description": "Max hits (>=1)" },
                        "snippet_chars": { "type": "integer", "description": "Max snippet chars (>=64)" },
                        "taint": { "type": "string", "enum": ["user", "derived", "external", "untrusted"] },
                        "exclude_untrusted": { "type": "boolean" },
                        "half_life_days": { "type": "number", "description": "Freshness decay half-life in days (0 disables)" }
                    },
                    "required": ["query"]
                }
            },
            {
                "name": "recall",
                "description": "Recall structured facts and related context chunks for a topic.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "query": { "type": "string" },
                        "source": { "type": "string" },
                        "include_superseded": { "type": "boolean" },
                        "limit": { "type": "integer", "description": "Max items (>=1)" },
                        "taint": { "type": "string", "enum": ["user", "derived", "external", "untrusted"] },
                        "exclude_untrusted": { "type": "boolean" },
                        "half_life_days": { "type": "number", "description": "Freshness decay half-life in days (0 disables)" }
                    },
                    "required": ["query"]
                }
            },
            {
                "name": "remember",
                "description": "Store a structured subject/predicate/object fact (auto-supersedes conflicts).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "subject": { "type": "string" },
                        "predicate": { "type": "string" },
                        "object": { "type": "string" },
                        "rationale": { "type": "string" },
                        "source": { "type": "string" },
                        "page_slug": { "type": "string" },
                        "confidence": { "type": "number", "description": "Confidence in 0.0..1.0" },
                        "taint": { "type": "string", "enum": ["user", "derived", "external", "untrusted"] },
                        "pinned": { "type": "boolean", "description": "Exempt from freshness decay" },
                        "force": { "type": "boolean", "description": "Bypass admission filter" },
                        "admission_mode": { "type": "string", "enum": ["off", "warn", "enforce"] }
                    },
                    "required": ["subject", "predicate", "object"]
                }
            },
            {
                "name": "forget",
                "description": "Soft-forget a fact by ID or delete a vault page by slug.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "fact_id": { "type": "integer" },
                        "slug": { "type": "string" }
                    }
                }
            },
            {
                "name": "get_page",
                "description": "Read a vault page with frontmatter, links, backlinks, and linked facts.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "slug": { "type": "string" }
                    },
                    "required": ["slug"]
                }
            },
            {
                "name": "put_page",
                "description": "Create or update a Markdown vault page and index its chunks and links.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "slug": { "type": "string" },
                        "title": { "type": "string" },
                        "body": { "type": "string" },
                        "kind": { "type": "string", "enum": ["note", "decision", "doc", "entity"] },
                        "tags": { "type": "array", "items": { "type": "string" } },
                        "source": { "type": "string" },
                        "summary": { "type": "string" },
                        "taint": { "type": "string", "enum": ["user", "derived", "external", "untrusted"] },
                        "pinned": { "type": "boolean", "description": "Exempt from freshness decay" },
                        "force": { "type": "boolean", "description": "Bypass admission filter" },
                        "admission_mode": { "type": "string", "enum": ["off", "warn", "enforce"] }
                    },
                    "required": ["slug", "title", "body"]
                }
            },
            {
                "name": "list_pages",
                "description": "List vault pages filtered by source, kind, tag, or taint.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "source": { "type": "string" },
                        "kind": { "type": "string", "enum": ["note", "decision", "doc", "entity"] },
                        "tag": { "type": "string" },
                        "taint": { "type": "string", "enum": ["user", "derived", "external", "untrusted"] },
                        "exclude_untrusted": { "type": "boolean" },
                        "limit": { "type": "integer", "description": "Max pages (>=1)" }
                    }
                }
            },
            {
                "name": "backlinks",
                "description": "Find vault pages and facts linking to a page slug or code symbol.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "target": { "type": "string" }
                    },
                    "required": ["target"]
                }
            },
            {
                "name": "code_def",
                "description": "Find symbol definitions, signatures, docs, and linked vault context.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "symbol": { "type": "string" },
                        "source": { "type": "string" },
                        "limit": { "type": "integer", "description": "Max results (>=1)" }
                    },
                    "required": ["symbol"]
                }
            },
            {
                "name": "code_refs",
                "description": "Find incoming calls, imports, and type references to a symbol.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "symbol": { "type": "string" },
                        "source": { "type": "string" },
                        "limit": { "type": "integer", "description": "Max results (>=1)" }
                    },
                    "required": ["symbol"]
                }
            },
            {
                "name": "code_callers",
                "description": "Traverse incoming caller call graph for a symbol (bounded depth).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "symbol": { "type": "string" },
                        "source": { "type": "string" },
                        "depth": { "type": "integer", "description": "Graph depth 1..5" },
                        "limit": { "type": "integer", "description": "Max nodes (>=1)" }
                    },
                    "required": ["symbol"]
                }
            },
            {
                "name": "code_callees",
                "description": "Traverse outgoing callee call graph for a symbol (bounded depth).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "symbol": { "type": "string" },
                        "source": { "type": "string" },
                        "depth": { "type": "integer", "description": "Graph depth 1..5" },
                        "limit": { "type": "integer", "description": "Max nodes (>=1)" }
                    },
                    "required": ["symbol"]
                }
            },
            {
                "name": "code_flow",
                "description": "Find bounded shortest call paths between two symbols.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "from": { "type": "string" },
                        "to": { "type": "string" },
                        "source": { "type": "string" },
                        "max_depth": { "type": "integer", "description": "Max path depth 1..8" }
                    },
                    "required": ["from", "to"]
                }
            },
            {
                "name": "code_blast",
                "description": "Reverse impact analysis: callers, files, tests, and linked decisions.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "target": { "type": "string", "description": "Symbol name or relative file path" },
                        "source": { "type": "string" },
                        "depth": { "type": "integer", "description": "Graph depth 1..5" }
                    },
                    "required": ["target"]
                }
            },
            {
                "name": "index_repo",
                "description": "Index or incrementally re-index a git/source repository.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "path": { "type": "string" },
                        "name": { "type": "string" },
                        "full": { "type": "boolean" }
                    },
                    "required": ["path"]
                }
            },
            {
                "name": "status",
                "description": "Return index health, source counts, DB size, and embedder config.",
                "inputSchema": {
                    "type": "object",
                    "properties": {}
                }
            }
        ]
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn tools_list_has_16_tools_under_12kb() {
        let list = tools_list_result();
        let tools = list["tools"].as_array().expect("tools array");
        assert_eq!(tools.len(), 16);
        let serialized = serde_json::to_string(&list).unwrap();
        assert!(
            serialized.len() < 12_288,
            "tools/list exceeded 12KB budget: {} bytes",
            serialized.len()
        );
    }

    #[test]
    fn handles_protocol_basics_and_notifications() {
        let tmp = TempDir::new().unwrap();
        let brain = Brain::open(Some(tmp.path().to_path_buf())).unwrap();

        let init = handle_line(
            &brain,
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}"#,
        )
        .expect("initialize response");
        assert_eq!(init["result"]["protocolVersion"], "2024-11-05");
        assert_eq!(init["result"]["serverInfo"]["name"], "raven-brain");

        // Notification must not produce a reply.
        assert!(
            handle_line(
                &brain,
                r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#
            )
            .is_none()
        );

        let ping = handle_line(&brain, r#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#)
            .expect("ping response");
        assert_eq!(ping["result"], json!({}));

        let parse_err = handle_line(&brain, "{not json").expect("parse error response");
        assert_eq!(parse_err["error"]["code"], -32700);
    }

    #[test]
    fn suppresses_all_notifications_and_validates_request_id() {
        let tmp = TempDir::new().unwrap();
        let brain = Brain::open(Some(tmp.path().to_path_buf())).unwrap();

        // notifications/* suppressed even with explicit id: null or numeric id
        assert!(
            handle_line(
                &brain,
                r#"{"jsonrpc":"2.0","id":null,"method":"notifications/cancelled"}"#
            )
            .is_none()
        );
        assert!(
            handle_line(
                &brain,
                r#"{"jsonrpc":"2.0","id":7,"method":"notifications/progress"}"#
            )
            .is_none()
        );
        // Any method without an id field is a notification
        assert!(handle_line(&brain, r#"{"jsonrpc":"2.0","method":"ping"}"#).is_none());

        // Non-notification invalid id types rejected with -32600 and id: null
        for bad in [
            r#"{"jsonrpc":"2.0","id":null,"method":"ping"}"#,
            r#"{"jsonrpc":"2.0","id":true,"method":"ping"}"#,
            r#"{"jsonrpc":"2.0","id":[1,2],"method":"ping"}"#,
            r#"{"jsonrpc":"2.0","id":{"k":"v"},"method":"ping"}"#,
        ] {
            let resp = handle_line(&brain, bad).expect("invalid id error response");
            assert_eq!(resp["id"], Value::Null, "bad={bad} resp={resp}");
            assert_eq!(resp["error"]["code"], -32600, "bad={bad} resp={resp}");
        }
    }

    #[test]
    fn capped_reader_drains_oversized_and_survives_invalid_utf8() {
        let tmp = TempDir::new().unwrap();
        let brain = Brain::open(Some(tmp.path().to_path_buf())).unwrap();

        let mut input: Vec<u8> = Vec::new();
        // Line 1: oversized line (> 128 byte limit)
        input.extend_from_slice(&vec![b'x'; 256]);
        input.push(b'\n');
        // Line 2: invalid UTF-8 bytes
        input.extend_from_slice(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"\xff\xfe\"}\n");
        // Line 3: valid ping proving full recovery and clean line alignment
        input.extend_from_slice(b"{\"jsonrpc\":\"2.0\",\"id\":42,\"method\":\"ping\"}\n");

        let mut out = Vec::new();
        run_io_capped(&brain, io::Cursor::new(input), &mut out, 128).unwrap();

        let text = String::from_utf8(out).unwrap();
        let lines: Vec<Value> = text
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(lines.len(), 3, "lines: {lines:?}");
        assert_eq!(lines[0]["error"]["code"], -32600);
        assert_eq!(lines[0]["id"], Value::Null);
        assert_eq!(lines[1]["error"]["code"], -32700);
        assert_eq!(lines[1]["id"], Value::Null);
        assert_eq!(lines[2]["id"], 42);
        assert_eq!(lines[2]["result"], json!({}));
    }

    #[test]
    fn tool_schemas_conform_to_strict_subset_and_describe_bounds() {
        let allowed_keys = [
            "type",
            "oneOf",
            "properties",
            "required",
            "additionalProperties",
            "items",
            "enum",
            "const",
            "description",
            "title",
            "default",
            "examples",
        ];

        fn check_node(node: &Value, allowed: &[&str], path: &str) {
            let obj = node.as_object().expect("schema node must be object");
            for (k, v) in obj {
                assert!(
                    allowed.contains(&k.as_str()),
                    "unsupported JSON Schema keyword `{k}` at {path}"
                );
                if k == "properties" {
                    for (prop, sub) in v.as_object().expect("properties object") {
                        check_node(sub, allowed, &format!("{path}.properties.{prop}"));
                    }
                } else if k == "items" {
                    check_node(v, allowed, &format!("{path}.items"));
                } else if k == "oneOf" {
                    for (idx, sub) in v.as_array().expect("oneOf array").iter().enumerate() {
                        check_node(sub, allowed, &format!("{path}.oneOf[{idx}]"));
                    }
                }
            }
        }

        let list = tools_list_result();
        let tools = list["tools"].as_array().unwrap();
        for tool in tools {
            let name = tool["name"].as_str().unwrap();
            check_node(&tool["inputSchema"], &allowed_keys, name);
        }

        let search = tools.iter().find(|t| t["name"] == "search").unwrap();
        assert!(
            search["inputSchema"]["properties"]["snippet_chars"]["description"]
                .as_str()
                .unwrap()
                .contains("64")
        );
        let flow = tools.iter().find(|t| t["name"] == "code_flow").unwrap();
        assert!(
            flow["inputSchema"]["properties"]["max_depth"]["description"]
                .as_str()
                .unwrap()
                .contains("8")
        );
    }

    #[test]
    fn mcp_supports_taint_pin_and_admission_enforce_or_force() {
        let tmp = TempDir::new().unwrap();
        let brain = Brain::open(Some(tmp.path().to_path_buf())).unwrap();

        // Low-signal noise rejected cleanly in enforce mode (returns structured JSON, not RPC crash)
        let rej = handle_line(
            &brain,
            r#"{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"remember","arguments":{"subject":"chat","predicate":"said","object":"ok","taint":"untrusted","admission_mode":"enforce"}}}"#,
        )
        .unwrap();
        let rej_text = rej["result"]["content"][0]["text"].as_str().unwrap();
        let rej_val: Value = serde_json::from_str(rej_text).unwrap();
        assert_eq!(rej_val["admitted"], false);

        // Explicit force bypass admits even in enforce mode and persists taint + pinned
        let ok = handle_line(
            &brain,
            r#"{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"remember","arguments":{"subject":"lease","predicate":"notice_period","object":"60 days written notice","taint":"untrusted","pinned":true,"admission_mode":"enforce","force":true}}}"#,
        )
        .unwrap();
        let ok_text = ok["result"]["content"][0]["text"].as_str().unwrap();
        let ok_val: Value = serde_json::from_str(ok_text).unwrap();
        assert_eq!(ok_val["fact"]["taint"], "untrusted");
        assert_eq!(ok_val["fact"]["pinned"], true);

        // Recall with exclude_untrusted filters out the untrusted fact
        let filtered = handle_line(
            &brain,
            r#"{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"recall","arguments":{"query":"lease notice_period","exclude_untrusted":true}}}"#,
        )
        .unwrap();
        let filtered_val: Value =
            serde_json::from_str(filtered["result"]["content"][0]["text"].as_str().unwrap())
                .unwrap();
        assert!(filtered_val["facts"].as_array().unwrap().is_empty());
    }
}
