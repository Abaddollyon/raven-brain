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
    assert_eq!(status_json["schema_version"], 1);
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
    assert!(human_text.contains("schema v1"));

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
