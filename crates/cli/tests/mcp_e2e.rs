use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};
use tempfile::TempDir;

const BIN: &str = env!("CARGO_BIN_EXE_rbrain");

fn send_json(stdin: &mut impl Write, payload: &Value) {
    let line = serde_json::to_string(payload).expect("serialize request");
    writeln!(stdin, "{line}").expect("write request line");
    stdin.flush().expect("flush stdin");
}

fn read_json_line(reader: &mut impl BufRead) -> (String, Value) {
    let mut line = String::new();
    let n = reader.read_line(&mut line).expect("read stdout line");
    assert!(n > 0, "unexpected EOF waiting for JSON-RPC response");
    let trimmed = line.trim().to_string();
    let val: Value = serde_json::from_str(&trimmed)
        .unwrap_or_else(|e| panic!("stdout contained non-JSON line `{trimmed}`: {e}"));
    (trimmed, val)
}

#[test]
fn mcp_stdio_full_lifecycle() {
    let tmp = TempDir::new().unwrap();
    let mut child = Command::new(BIN)
        .args(["mcp", "--home"])
        .arg(tmp.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn rbrain mcp");

    let mut stdin = child.stdin.take().expect("piped stdin");
    let stdout = child.stdout.take().expect("piped stdout");
    let mut reader = BufReader::new(stdout);

    // 1. initialize (2024-11-05)
    send_json(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": { "name": "mcp-e2e-test", "version": "1.0" }
            }
        }),
    );
    let (_, init_resp) = read_json_line(&mut reader);
    assert_eq!(init_resp["jsonrpc"], "2.0");
    assert_eq!(init_resp["id"], 1);
    assert_eq!(init_resp["result"]["protocolVersion"], "2024-11-05");
    assert_eq!(init_resp["result"]["serverInfo"]["name"], "raven-brain");
    assert_eq!(init_resp["result"]["serverInfo"]["version"], "0.1.0");
    assert!(init_resp["result"]["capabilities"]["tools"].is_object());

    // 2. notifications/initialized (MUST produce zero bytes on stdout)
    send_json(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        }),
    );

    // 3. ping immediately after notification to prove no spurious reply was sent
    send_json(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "ping"
        }),
    );
    let (_, ping_resp) = read_json_line(&mut reader);
    assert_eq!(ping_resp["id"], 2);
    assert_eq!(ping_resp["result"], json!({}));

    // 4. tools/list — verify exact 16 tools & < 12 KB budget
    send_json(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/list"
        }),
    );
    let (raw_list_line, list_resp) = read_json_line(&mut reader);
    assert_eq!(list_resp["id"], 3);
    let result_bytes = serde_json::to_string(&list_resp["result"]).unwrap().len();
    assert!(
        result_bytes < 12_288,
        "tools/list result exceeded 12 KB budget: {result_bytes} bytes"
    );
    assert!(
        raw_list_line.len() < 12_288,
        "tools/list response line exceeded 12 KB budget: {} bytes",
        raw_list_line.len()
    );

    let tools = list_resp["result"]["tools"].as_array().expect("tools array");
    let names: BTreeSet<String> = tools
        .iter()
        .map(|t| {
            assert!(
                t["description"].as_str().is_some_and(|d| !d.is_empty()),
                "tool missing description: {t}"
            );
            assert_eq!(
                t["inputSchema"]["type"], "object",
                "tool inputSchema must be object: {t}"
            );
            t["name"].as_str().expect("tool name").to_string()
        })
        .collect();

    let expected: BTreeSet<String> = [
        "search",
        "recall",
        "remember",
        "forget",
        "get_page",
        "put_page",
        "list_pages",
        "backlinks",
        "code_def",
        "code_refs",
        "code_callers",
        "code_callees",
        "code_flow",
        "code_blast",
        "index_repo",
        "status",
    ]
    .into_iter()
    .map(String::from)
    .collect();
    assert_eq!(names.len(), 16);
    assert_eq!(names, expected);

    // 5. tools/call: status (with omitted arguments)
    send_json(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": { "name": "status" }
        }),
    );
    let (_, status_resp) = read_json_line(&mut reader);
    assert_eq!(status_resp["id"], 10);
    assert_eq!(status_resp["result"]["isError"], false);
    let status_text = status_resp["result"]["content"][0]["text"]
        .as_str()
        .expect("status text");
    let status_json: Value = serde_json::from_str(status_text).expect("compact status JSON");
    assert_eq!(status_json["schema_version"], 2);
    assert_eq!(status_json["total_sources"], 1);

    // 6. tools/call: list_pages
    send_json(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": { "name": "list_pages", "arguments": {} }
        }),
    );
    let (_, lp_resp) = read_json_line(&mut reader);
    assert_eq!(lp_resp["result"]["isError"], false);
    let lp_json: Value =
        serde_json::from_str(lp_resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(lp_json["pages"], json!([]));
    assert!(lp_json["untrusted_note"].is_string());

    // 7. tools/call: search
    send_json(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": 12,
            "method": "tools/call",
            "params": { "name": "search", "arguments": { "query": "sqlite wal", "limit": 5 } }
        }),
    );
    let (_, search_resp) = read_json_line(&mut reader);
    assert_eq!(search_resp["result"]["isError"], false);
    let search_json: Value =
        serde_json::from_str(search_resp["result"]["content"][0]["text"].as_str().unwrap())
            .unwrap();
    assert_eq!(search_json["query"], "sqlite wal");
    assert!(search_json["hits"].is_array());
    assert!(search_json["untrusted_note"].is_string());

    // 8. tools/call: code_def + remaining scaffold read tools
    for (id, tool, args) in [
        (13, "code_def", json!({ "symbol": "Brain" })),
        (14, "code_refs", json!({ "symbol": "Brain" })),
        (15, "code_callers", json!({ "symbol": "Brain", "depth": 2 })),
        (16, "code_callees", json!({ "symbol": "Brain", "depth": 2 })),
        (17, "code_flow", json!({ "from": "main", "to": "Brain" })),
        (18, "code_blast", json!({ "target": "Brain" })),
        (19, "recall", json!({ "query": "architecture" })),
        (20, "backlinks", json!({ "target": "arch/sqlite" })),
    ] {
        send_json(
            &mut stdin,
            &json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "tools/call",
                "params": { "name": tool, "arguments": args }
            }),
        );
        let (_, resp) = read_json_line(&mut reader);
        assert_eq!(resp["id"], id);
        assert_eq!(resp["result"]["isError"], false, "tool {tool} failed: {resp}");
        let payload: Value =
            serde_json::from_str(resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert!(
            payload["untrusted_note"].is_string(),
            "tool {tool} missing untrusted_note"
        );
    }

    // 9. Bad-args & invalid-tool error recovery (isError: true, server stays alive)
    for (id, tool, args) in [
        (30, "search", json!({})),
        (31, "search", json!({ "query": "   " })),
        (32, "forget", json!({})),
        (
            33,
            "put_page",
            json!({ "slug": "a", "title": "t", "body": "b", "kind": "invalid_kind" }),
        ),
        (34, "unknown_tool_xyz", json!({})),
    ] {
        send_json(
            &mut stdin,
            &json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "tools/call",
                "params": { "name": tool, "arguments": args }
            }),
        );
        let (_, err_resp) = read_json_line(&mut reader);
        assert_eq!(err_resp["id"], id);
        assert_eq!(
            err_resp["result"]["isError"], true,
            "expected isError=true for {tool} with {args}: {err_resp}"
        );
        assert!(
            err_resp["result"]["content"][0]["text"]
                .as_str()
                .is_some_and(|s| !s.is_empty())
        );
    }

    // Malformed JSON line returns -32700 without crashing the server loop.
    writeln!(stdin, "{{not valid json").unwrap();
    stdin.flush().unwrap();
    let (_, parse_err) = read_json_line(&mut reader);
    assert_eq!(parse_err["error"]["code"], -32700);

    // Unknown JSON-RPC method returns -32601 without crashing.
    send_json(
        &mut stdin,
        &json!({ "jsonrpc": "2.0", "id": 35, "method": "no/such/method" }),
    );
    let (_, method_err) = read_json_line(&mut reader);
    assert_eq!(method_err["id"], 35);
    assert_eq!(method_err["error"]["code"], -32601);

    // Final ping proves complete recovery after all error cases.
    send_json(
        &mut stdin,
        &json!({ "jsonrpc": "2.0", "id": 99, "method": "ping" }),
    );
    let (_, final_ping) = read_json_line(&mut reader);
    assert_eq!(final_ping["id"], 99);
    assert_eq!(final_ping["result"], json!({}));

    // 10. Clean EOF exit 0
    drop(stdin);
    let mut eof_buf = String::new();
    assert_eq!(
        reader.read_line(&mut eof_buf).unwrap(),
        0,
        "unexpected trailing stdout after EOF: {eof_buf}"
    );
    let output = child.wait_with_output().expect("wait for rbrain mcp");
    assert!(
        output.status.success(),
        "rbrain mcp exited non-zero: {:?}, stderr={}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn mcp_accepts_2025_03_26_protocol() {
    let tmp = TempDir::new().unwrap();
    let mut child = Command::new(BIN)
        .arg("--home")
        .arg(tmp.path())
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn rbrain --home <tmp> mcp");

    let mut stdin = child.stdin.take().unwrap();
    let mut reader = BufReader::new(child.stdout.take().unwrap());

    send_json(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": "init-1",
            "method": "initialize",
            "params": { "protocolVersion": "2025-03-26" }
        }),
    );
    let (_, resp) = read_json_line(&mut reader);
    assert_eq!(resp["id"], "init-1");
    assert_eq!(resp["result"]["protocolVersion"], "2025-03-26");

    drop(stdin);
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
}

#[test]
fn cli_init_status_and_doctor_smoke() {
    let tmp = TempDir::new().unwrap();

    let init_out = Command::new(BIN)
        .args(["init", "--json", "--home"])
        .arg(tmp.path())
        .output()
        .expect("run rbrain init");
    assert!(
        init_out.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );
    let init_json: Value = serde_json::from_slice(&init_out.stdout).expect("init json");
    assert_eq!(init_json["home_dir"], tmp.path().to_string_lossy().as_ref());
    assert!(tmp.path().join("config.toml").exists());
    assert!(tmp.path().join("brain.db").exists());

    // Human-readable status
    let human_status = Command::new(BIN)
        .args(["status", "--home"])
        .arg(tmp.path())
        .output()
        .expect("run rbrain status");
    assert!(human_status.status.success());
    let human_text = String::from_utf8_lossy(&human_status.stdout);
    assert!(human_text.contains("raven-brain status"));
    assert!(human_text.contains("schema v2"));

    // Doctor check
    let doc_out = Command::new(BIN)
        .args(["doctor", "--json", "--home"])
        .arg(tmp.path())
        .output()
        .expect("run rbrain doctor");
    assert!(doc_out.status.success());
    let doc_json: Value = serde_json::from_slice(&doc_out.stdout).expect("doctor json");
    assert_eq!(doc_json["integrity_ok"], true);
    assert_eq!(doc_json["rebuilt"], false);

    // Doctor --rebuild
    let rebuild_out = Command::new(BIN)
        .args(["doctor", "--rebuild", "--json", "--home"])
        .arg(tmp.path())
        .output()
        .expect("run rbrain doctor --rebuild");
    assert!(rebuild_out.status.success());
    let rebuild_json: Value =
        serde_json::from_slice(&rebuild_out.stdout).expect("doctor rebuild json");
    assert_eq!(rebuild_json["integrity_ok"], true);
    assert_eq!(rebuild_json["rebuilt"], true);

    // Invalid forget args exit non-zero
    let bad_forget = Command::new(BIN)
        .args(["forget", "--home"])
        .arg(tmp.path())
        .output()
        .expect("run rbrain forget without args");
    assert!(!bad_forget.status.success());
}

#[test]
fn mcp_full_16_tools_cross_module_and_rebuild() {
    let home = TempDir::new().unwrap();
    let repo = TempDir::new().unwrap();

    // Create a small realistic TypeScript + Markdown repo.
    std::fs::create_dir_all(repo.path().join("src")).unwrap();
    std::fs::create_dir_all(repo.path().join("tests")).unwrap();
    std::fs::write(
        repo.path().join("README.md"),
        "# Demo Service\n\nUses `verifyToken` inside the gateway pipeline.\n",
    )
    .unwrap();
    std::fs::write(
        repo.path().join("src/auth.ts"),
        "/// Validates bearer tokens.\nexport function verifyToken(raw: string): boolean {\n  return raw.startsWith('tok_');\n}\n",
    )
    .unwrap();
    std::fs::write(
        repo.path().join("src/middleware.ts"),
        "import { verifyToken } from './auth';\nexport function authGuard(header: string): boolean {\n  return verifyToken(header);\n}\n",
    )
    .unwrap();
    std::fs::write(
        repo.path().join("src/server.ts"),
        "import { authGuard } from './middleware';\nexport function handleRequest(h: string): number {\n  return authGuard(h) ? 200 : 401;\n}\n",
    )
    .unwrap();
    std::fs::write(
        repo.path().join("tests/auth.test.ts"),
        "import { verifyToken } from '../src/auth';\nexport function testVerify() {\n  return verifyToken('tok_ok');\n}\n",
    )
    .unwrap();

    let mut child = Command::new(BIN)
        .args(["mcp", "--home"])
        .arg(home.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn rbrain mcp");

    let mut stdin = child.stdin.take().unwrap();
    let mut reader = BufReader::new(child.stdout.take().unwrap());

    // Initialize first before creating borrow-capturing call_tool helper
    send_json(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "protocolVersion": "2024-11-05" }
        }),
    );
    let _ = read_json_line(&mut reader);

    let mut call_tool = |id: u64, name: &str, args: Value| -> Value {
        send_json(
            &mut stdin,
            &json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "tools/call",
                "params": { "name": name, "arguments": args }
            }),
        );
        let (_, resp) = read_json_line(&mut reader);
        assert_eq!(resp["id"], id);
        assert_eq!(
            resp["result"]["isError"], false,
            "tool {name} returned error: {resp}"
        );
        let text = resp["result"]["content"][0]["text"]
            .as_str()
            .expect("tool content text");
        serde_json::from_str(text).expect("tool JSON payload")
    };

    // 1. put_page BEFORE index_repo to verify later backfill of code_ref links!
    let p1 = call_tool(
        2,
        "put_page",
        json!({
            "slug": "arch/auth-policy",
            "title": "Auth Policy",
            "kind": "decision",
            "tags": ["security", "auth"],
            "body": "All gateway traffic must pass through `verifyToken` and [[arch/gateway]]."
        }),
    );
    assert_eq!(p1["slug"], "arch/auth-policy");

    let p2 = call_tool(
        3,
        "put_page",
        json!({
            "slug": "arch/gateway",
            "title": "Gateway Notes",
            "kind": "note",
            "body": "See [[arch/auth-policy]] for token rules."
        }),
    );
    assert_eq!(p2["slug"], "arch/gateway");

    // 2. index_repo
    let idx = call_tool(
        4,
        "index_repo",
        json!({
            "path": repo.path().to_string_lossy(),
            "name": "demo-svc"
        }),
    );
    assert_eq!(idx["source"], "demo-svc");
    assert!(idx["symbols_indexed"].as_u64().unwrap() >= 4);
    assert!(idx["edges_resolved"].as_u64().unwrap() >= 2);

    // 3. remember + superseding timeline
    let r1 = call_tool(
        5,
        "remember",
        json!({
            "subject": "verifyToken",
            "predicate": "token_prefix",
            "object": "old_",
            "rationale": "Legacy format",
            "source": "demo-svc",
            "page_slug": "arch/auth-policy"
        }),
    );
    let first_fact_id = r1["fact"]["id"].as_i64().unwrap();
    let r2 = call_tool(
        6,
        "remember",
        json!({
            "subject": "verifyToken",
            "predicate": "token_prefix",
            "object": "tok_",
            "rationale": "Migrated to tok_ prefix",
            "source": "demo-svc",
            "page_slug": "arch/auth-policy"
        }),
    );
    assert_eq!(r2["superseded_ids"], json!([first_fact_id]));

    // 4. code_def should return definition + linked vault page + linked active fact!
    let cdef = call_tool(
        7,
        "code_def",
        json!({ "symbol": "verifyToken", "source": "demo-svc" }),
    );
    assert_eq!(cdef["definitions"][0]["name"], "verifyToken");
    assert!(
        cdef["linked_pages"]
            .as_array()
            .unwrap()
            .iter()
            .any(|l| l["src_slug"] == "arch/auth-policy"),
        "expected backfilled vault decision link in code_def: {cdef}"
    );
    assert!(
        cdef["linked_facts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["object"] == "tok_"),
        "expected active linked fact in code_def: {cdef}"
    );

    // 5. code_refs, code_callers, code_callees, code_flow, code_blast
    let crefs = call_tool(
        8,
        "code_refs",
        json!({ "symbol": "verifyToken", "source": "demo-svc" }),
    );
    assert!(crefs["references"].as_array().unwrap().len() >= 2);

    let callers = call_tool(
        9,
        "code_callers",
        json!({ "symbol": "verifyToken", "source": "demo-svc", "depth": 3 }),
    );
    let caller_names: Vec<&str> = callers["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|n| n["name"].as_str())
        .collect();
    assert!(caller_names.contains(&"authGuard"), "callers: {callers}");
    assert!(caller_names.contains(&"handleRequest"), "callers: {callers}");

    let callees = call_tool(
        10,
        "code_callees",
        json!({ "symbol": "handleRequest", "source": "demo-svc", "depth": 3 }),
    );
    let callee_names: Vec<&str> = callees["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|n| n["name"].as_str())
        .collect();
    assert!(callee_names.contains(&"authGuard"), "callees: {callees}");
    assert!(callee_names.contains(&"verifyToken"), "callees: {callees}");

    let flow = call_tool(
        11,
        "code_flow",
        json!({ "from": "handleRequest", "to": "verifyToken", "source": "demo-svc" }),
    );
    assert!(!flow["paths"].as_array().unwrap().is_empty(), "flow: {flow}");

    let blast = call_tool(
        12,
        "code_blast",
        json!({ "target": "verifyToken", "source": "demo-svc", "depth": 3 }),
    );
    let impacted_tests: Vec<&str> = blast["impacted_tests"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|s| s.as_str())
        .collect();
    assert!(
        impacted_tests.iter().any(|p| p.contains("auth.test.ts")),
        "expected auth.test.ts in impacted_tests: {blast}"
    );
    assert!(
        blast["linked_pages"]
            .as_array()
            .unwrap()
            .iter()
            .any(|l| l["src_slug"] == "arch/auth-policy"),
        "expected arch/auth-policy in blast linked_pages: {blast}"
    );

    // 6. get_page, list_pages, backlinks, search, recall
    let gp = call_tool(13, "get_page", json!({ "slug": "arch/gateway" }));
    assert!(
        gp["backlinks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|b| b["src_slug"] == "arch/auth-policy")
    );

    let lp = call_tool(14, "list_pages", json!({ "kind": "decision" }));
    assert!(
        lp["pages"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["slug"] == "arch/auth-policy")
    );

    let bl = call_tool(15, "backlinks", json!({ "target": "verifyToken" }));
    assert!(
        bl["backlinks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|b| b["src_slug"] == "arch/auth-policy"),
        "expected backlinks for symbol verifyToken: {bl}"
    );

    let sr = call_tool(16, "search", json!({ "query": "verifyToken gateway" }));
    assert!(!sr["hits"].as_array().unwrap().is_empty(), "search: {sr}");

    let rec = call_tool(17, "recall", json!({ "query": "verifyToken tok_" }));
    assert!(
        rec["facts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["object"] == "tok_"),
        "recall: {rec}"
    );

    // 7. forget (soft-forget superseded fact? Forget a fresh temp fact)
    let tmp_fact = call_tool(
        18,
        "remember",
        json!({
            "subject": "temp",
            "predicate": "note",
            "object": "ephemeral"
        }),
    );
    let fg = call_tool(
        19,
        "forget",
        json!({ "fact_id": tmp_fact["fact"]["id"] }),
    );
    assert_eq!(fg["changed"], true);

    // 8. status
    let st = call_tool(20, "status", json!({}));
    assert!(st["total_pages"].as_i64().unwrap() >= 2);
    assert!(st["total_symbols"].as_i64().unwrap() >= 4);
    assert_eq!(st["total_facts_active"], 1);

    // Close MCP cleanly
    drop(stdin);
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());

    // 9. Doctor --rebuild must losslessly reconstruct vault pages, facts, AND indexed repo!
    let rebuild_out = Command::new(BIN)
        .args(["doctor", "--rebuild", "--json", "--home"])
        .arg(home.path())
        .output()
        .expect("run doctor --rebuild");
    assert!(
        rebuild_out.status.success(),
        "doctor rebuild failed: {}",
        String::from_utf8_lossy(&rebuild_out.stderr)
    );
    let rebuild: Value = serde_json::from_slice(&rebuild_out.stdout).unwrap();
    assert_eq!(rebuild["integrity_ok"], true);
    assert_eq!(rebuild["rebuilt"], true);
    assert!(rebuild["pages_reindexed"].as_u64().unwrap() >= 2);
    assert!(rebuild["facts_replayed"].as_u64().unwrap() >= 2);
    assert_eq!(rebuild["repos_reindexed"], 1);

    // Confirm recall & code_def still work after full DB wipe & rebuild
    let post_status = Command::new(BIN)
        .args(["status", "--json", "--home"])
        .arg(home.path())
        .output()
        .unwrap();
    assert!(post_status.status.success());
    let pst: Value = serde_json::from_slice(&post_status.stdout).unwrap();
    assert_eq!(pst["total_facts_active"], 1, "post-rebuild status: {pst}");
    assert!(pst["total_symbols"].as_i64().unwrap() >= 4);
}

#[test]
fn mcp_protocol_hardening_regression() {
    let tmp = TempDir::new().unwrap();
    let mut child = Command::new(BIN)
        .args(["mcp", "--home"])
        .arg(tmp.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn rbrain mcp");

    let mut stdin = child.stdin.take().unwrap();
    let mut reader = BufReader::new(child.stdout.take().unwrap());

    // 1. Invalid UTF-8 line returns -32700 and server stays alive.
    stdin
        .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"\xff\xfe\"}\n")
        .unwrap();
    stdin.flush().unwrap();
    let (_, utf8_err) = read_json_line(&mut reader);
    assert_eq!(utf8_err["id"], Value::Null);
    assert_eq!(utf8_err["error"]["code"], -32700);

    // 2. notifications/cancelled WITH explicit "id": null produces ZERO bytes on stdout.
    send_json(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": null,
            "method": "notifications/cancelled",
            "params": { "requestId": 1 }
        }),
    );

    // Follow immediately with ping (id: 2) to prove notifications/cancelled emitted no reply.
    send_json(
        &mut stdin,
        &json!({ "jsonrpc": "2.0", "id": 2, "method": "ping" }),
    );
    let (_, ping_after_notif) = read_json_line(&mut reader);
    assert_eq!(ping_after_notif["id"], 2);
    assert_eq!(ping_after_notif["result"], json!({}));

    // 3. Invalid non-notification id types (Bool, Array, Object, Null) return -32600.
    for bad_id in [json!(true), json!([1, 2]), json!({ "a": 1 }), Value::Null] {
        send_json(
            &mut stdin,
            &json!({
                "jsonrpc": "2.0",
                "id": bad_id,
                "method": "ping"
            }),
        );
        let (_, err_resp) = read_json_line(&mut reader);
        assert_eq!(err_resp["id"], Value::Null, "resp={err_resp}");
        assert_eq!(err_resp["error"]["code"], -32600, "resp={err_resp}");
    }

    // 4. Verify aligned schema bounds in tools/list.
    send_json(
        &mut stdin,
        &json!({ "jsonrpc": "2.0", "id": "list-bounds", "method": "tools/list" }),
    );
    let (_, list_resp) = read_json_line(&mut reader);
    assert_eq!(list_resp["id"], "list-bounds");
    let tools = list_resp["result"]["tools"].as_array().unwrap();
    let search_tool = tools.iter().find(|t| t["name"] == "search").unwrap();
    assert!(
        search_tool["inputSchema"]["properties"]["snippet_chars"]["minimum"].is_null(),
        "minimum must be omitted for strict JSON Schema subset compatibility"
    );
    assert!(
        search_tool["inputSchema"]["properties"]["snippet_chars"]["description"]
            .as_str()
            .unwrap()
            .contains("64")
    );
    let flow_tool = tools.iter().find(|t| t["name"] == "code_flow").unwrap();
    assert!(
        flow_tool["inputSchema"]["properties"]["max_depth"]["maximum"].is_null(),
        "maximum must be omitted for strict JSON Schema subset compatibility"
    );
    assert!(
        flow_tool["inputSchema"]["properties"]["max_depth"]["description"]
            .as_str()
            .unwrap()
            .contains("8")
    );

    // 5. Oversized line (> 16 MiB) returns -32600 without OOMing/crashing, then recovers cleanly.
    let chunk = vec![b'a'; 64 * 1024];
    for _ in 0..257 {
        // 257 * 64 KiB = 16 MiB + 64 KiB
        stdin.write_all(&chunk).unwrap();
    }
    stdin.write_all(b"\n").unwrap();
    stdin.flush().unwrap();
    let (_, too_long_err) = read_json_line(&mut reader);
    assert_eq!(too_long_err["id"], Value::Null);
    assert_eq!(too_long_err["error"]["code"], -32600);

    // Final ping proves full recovery after invalid UTF-8, invalid IDs, and oversized line.
    send_json(
        &mut stdin,
        &json!({ "jsonrpc": "2.0", "id": 999, "method": "ping" }),
    );
    let (_, final_ping) = read_json_line(&mut reader);
    assert_eq!(final_ping["id"], 999);
    assert_eq!(final_ping["result"], json!({}));

    drop(stdin);
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "rbrain mcp failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn mcp_preregistered_source_promotion_and_vault_protection() {
    let home = TempDir::new().unwrap();
    let repo = TempDir::new().unwrap();

    std::fs::create_dir_all(repo.path().join("src")).unwrap();
    std::fs::write(
        repo.path().join("src/lib.rs"),
        "pub fn serve_requests() -> u16 { 8080 }\n",
    )
    .unwrap();

    let mut child = Command::new(BIN)
        .args(["mcp", "--home"])
        .arg(home.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn rbrain mcp");

    let mut stdin = child.stdin.take().unwrap();
    let mut reader = BufReader::new(child.stdout.take().unwrap());

    send_json(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "protocolVersion": "2025-03-26" }
        }),
    );
    let _ = read_json_line(&mut reader);

    let mut call_tool_raw = |id: u64, name: &str, args: Value| -> Value {
        send_json(
            &mut stdin,
            &json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "tools/call",
                "params": { "name": name, "arguments": args }
            }),
        );
        let (_, resp) = read_json_line(&mut reader);
        assert_eq!(resp["id"], id);
        resp
    };

    // 1. Create a vault page to verify vault protection below.
    let put_resp = call_tool_raw(
        2,
        "put_page",
        json!({
            "slug": "notes/keep-me",
            "title": "Keep Me",
            "body": "Important vault note that must survive invalid index_repo attempts."
        }),
    );
    assert_eq!(put_resp["result"]["isError"], false, "put_page: {put_resp}");

    // 2. remember() with source="pre-reg-repo" BEFORE index_repo(name="pre-reg-repo").
    let rem_resp = call_tool_raw(
        3,
        "remember",
        json!({
            "subject": "serve_requests",
            "predicate": "port",
            "object": "8080",
            "source": "pre-reg-repo"
        }),
    );
    assert_eq!(rem_resp["result"]["isError"], false, "remember: {rem_resp}");

    // 3. index_repo(name="pre-reg-repo") must promote the pre-registered source to kind="repo".
    let idx_resp = call_tool_raw(
        4,
        "index_repo",
        json!({
            "path": repo.path().to_string_lossy(),
            "name": "pre-reg-repo"
        }),
    );
    assert_eq!(idx_resp["result"]["isError"], false, "index_repo: {idx_resp}");

    let status_resp = call_tool_raw(5, "status", json!({}));
    assert_eq!(status_resp["result"]["isError"], false);
    let st: Value =
        serde_json::from_str(status_resp["result"]["content"][0]["text"].as_str().unwrap())
            .unwrap();
    let pre_reg = st["sources"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["name"] == "pre-reg-repo")
        .unwrap_or_else(|| panic!("pre-reg-repo missing from status: {st}"));
    assert_eq!(pre_reg["kind"], "repo", "expected promoted repo kind: {st}");

    // 4. index_repo(name="vault") must be rejected with isError: true and leave vault intact.
    let bad_vault = call_tool_raw(
        6,
        "index_repo",
        json!({
            "path": repo.path().to_string_lossy(),
            "name": "vault"
        }),
    );
    assert_eq!(
        bad_vault["result"]["isError"], true,
        "expected index_repo(name=vault) to fail: {bad_vault}"
    );

    let keep_resp = call_tool_raw(7, "get_page", json!({ "slug": "notes/keep-me" }));
    assert_eq!(
        keep_resp["result"]["isError"], false,
        "vault page damaged after rejected index_repo(name=vault): {keep_resp}"
    );

    drop(stdin);
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());

    // 5. doctor --rebuild must preserve `pre-reg-repo` as kind == "repo" and keep fact + vault page.
    let rebuild_out = Command::new(BIN)
        .args(["doctor", "--rebuild", "--json", "--home"])
        .arg(home.path())
        .output()
        .expect("run doctor --rebuild");
    assert!(
        rebuild_out.status.success(),
        "doctor --rebuild failed: {}",
        String::from_utf8_lossy(&rebuild_out.stderr)
    );
    let rebuild: Value = serde_json::from_slice(&rebuild_out.stdout).unwrap();
    assert_eq!(rebuild["integrity_ok"], true);
    assert_eq!(rebuild["rebuilt"], true);
    assert_eq!(rebuild["repos_reindexed"], 1);

    let post_status = Command::new(BIN)
        .args(["status", "--json", "--home"])
        .arg(home.path())
        .output()
        .unwrap();
    assert!(post_status.status.success());
    let pst: Value = serde_json::from_slice(&post_status.stdout).unwrap();
    let post_repo = pst["sources"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["name"] == "pre-reg-repo")
        .unwrap_or_else(|| panic!("pre-reg-repo missing after rebuild: {pst}"));
    assert_eq!(
        post_repo["kind"], "repo",
        "pre-reg-repo downgraded after doctor --rebuild: {pst}"
    );
    assert!(post_repo["symbols"].as_i64().unwrap() >= 1);
    assert_eq!(pst["total_facts_active"], 1);
    assert!(pst["total_pages"].as_i64().unwrap() >= 1);
}
