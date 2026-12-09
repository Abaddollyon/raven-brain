use raven_brain_core::Brain;
use raven_brain_core::error::Result;
use raven_brain_core::types::*;
use serde::Deserialize;
use serde_json::{Value, json};
use std::io::{self, BufRead, BufReader, BufWriter, Write};
use tracing::{debug, warn};

const SERVER_NAME: &str = "raven-brain";
const SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");
const SUPPORTED_PROTOCOLS: &[&str] = &["2025-03-26", "2024-11-05"];
const DEFAULT_PROTOCOL: &str = "2025-03-26";

pub fn run_stdio(brain: &Brain) -> Result<()> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let reader = BufReader::new(stdin.lock());
    let writer = BufWriter::new(stdout.lock());
    run_io(brain, reader, writer)
}

pub fn run_io<R: BufRead, W: Write>(brain: &Brain, mut reader: R, mut writer: W) -> Result<()> {
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader.read_line(&mut line)?;
        if n == 0 {
            debug!("mcp stdio EOF; shutting down cleanly");
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        if let Some(response) = handle_line(brain, trimmed) {
            let encoded = serde_json::to_string(&response)?;
            if let Err(err) = writeln!(writer, "{encoded}").and_then(|()| writer.flush()) {
                if err.kind() == io::ErrorKind::BrokenPipe {
                    debug!("mcp stdout closed (broken pipe); exiting");
                    break;
                }
                return Err(err.into());
            }
        }
    }
    Ok(())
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

    let has_id = obj.contains_key("id");
    let id = obj.get("id").cloned().unwrap_or(Value::Null);

    if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Some(rpc_error(
            if has_id { id } else { Value::Null },
            -32600,
            "Invalid Request: jsonrpc must be \"2.0\"",
        ));
    }

    let method = match obj.get("method").and_then(Value::as_str) {
        Some(m) if !m.is_empty() => m,
        _ => {
            return Some(rpc_error(
                if has_id { id } else { Value::Null },
                -32600,
                "Invalid Request: missing method",
            ));
        }
    };

    let params = obj.get("params").cloned().unwrap_or(Value::Null);
    debug!(method, has_id, "mcp request");

    // Notifications receive no reply.
    if method == "notifications/initialized" || !has_id {
        return None;
    }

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
            let res = brain
                .remember(RememberParams {
                    subject: a.subject,
                    predicate: a.predicate,
                    object: a.object,
                    rationale: a.rationale,
                    source: a.source,
                    page_slug: a.page_slug,
                    confidence: a.confidence,
                })
                .map_err(|e| e.to_string())?;
            to_compact_json(&res)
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
            let res = brain.put_page(p).map_err(|e| e.to_string())?;
            to_compact_json(&res)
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
                        "limit": { "type": "integer", "minimum": 1 },
                        "snippet_chars": { "type": "integer", "minimum": 50 }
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
                        "limit": { "type": "integer", "minimum": 1 }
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
                        "confidence": { "type": "number", "minimum": 0, "maximum": 1 }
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
                        "summary": { "type": "string" }
                    },
                    "required": ["slug", "title", "body"]
                }
            },
            {
                "name": "list_pages",
                "description": "List vault pages filtered by source, kind, or tag.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "source": { "type": "string" },
                        "kind": { "type": "string", "enum": ["note", "decision", "doc", "entity"] },
                        "tag": { "type": "string" },
                        "limit": { "type": "integer", "minimum": 1 }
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
                        "limit": { "type": "integer", "minimum": 1 }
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
                        "limit": { "type": "integer", "minimum": 1 }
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
                        "depth": { "type": "integer", "minimum": 1, "maximum": 5 },
                        "limit": { "type": "integer", "minimum": 1 }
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
                        "depth": { "type": "integer", "minimum": 1, "maximum": 5 },
                        "limit": { "type": "integer", "minimum": 1 }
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
                        "max_depth": { "type": "integer", "minimum": 1, "maximum": 10 }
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
                        "depth": { "type": "integer", "minimum": 1, "maximum": 5 }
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
}
