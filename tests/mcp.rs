//! The binary as an MCP client sees it: spawned, spoken to over stdio.

use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};

use serde_json::{Value, json};

/// What a client cannot rely on in a tools/list answer: a tool with no annotations
/// (the spec then reads it as destructive, and some clients prompt only on an
/// explicit `destructiveHint: true`), no readOnlyHint or openWorldHint, or a
/// writer without an explicit destructiveHint.
fn annotation_gaps(tools: &Value) -> Vec<String> {
    tools
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| {
            let a = &t["annotations"];
            let gap = if !a.is_object() {
                "no annotations"
            } else if !a["readOnlyHint"].is_boolean() {
                "no readOnlyHint"
            } else if a["readOnlyHint"] == false && !a["destructiveHint"].is_boolean() {
                "writes but no explicit destructiveHint"
            } else if !a["openWorldHint"].is_boolean() {
                "no openWorldHint"
            } else {
                return None;
            };
            Some(format!("{}: {gap}", t["name"].as_str().unwrap_or("?")))
        })
        .collect()
}

#[test]
fn annotation_gaps_sees_a_missing_or_partial_annotation() {
    let tools = json!([
        {"name": "bare"},
        {"name": "writer", "annotations": {"readOnlyHint": false, "openWorldHint": false}},
        {"name": "reader", "annotations": {"readOnlyHint": true, "openWorldHint": false}},
        {"name": "safe_writer", "annotations": {"readOnlyHint": false, "destructiveHint": false, "openWorldHint": false}},
    ]);
    assert_eq!(
        annotation_gaps(&tools),
        [
            "bare: no annotations",
            "writer: writes but no explicit destructiveHint"
        ]
    );
}

#[test]
fn mcp_lists_both_tools_and_answers_on_an_empty_index() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("accounts.toml"), "[accounts]\n").unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_solomail"))
        .arg("mcp")
        .env("SOLOMAIL_DB", dir.path().join("mail.db"))
        .env("SOLOMAIL_ACCOUNTS", dir.path().join("accounts.toml"))
        .env("SOLOMAIL_ATTACHMENTS", dir.path().join("cache"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    let mut id = 0;
    let mut rpc = |method: &str, params: Value| -> Value {
        id += 1;
        let msg = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
        writeln!(stdin, "{msg}").unwrap();
        loop {
            let mut line = String::new();
            assert!(
                stdout.read_line(&mut line).unwrap() > 0,
                "server closed stdout"
            );
            let v: Value = serde_json::from_str(&line).unwrap();
            if v["id"] == json!(id) {
                if method == "initialize" {
                    writeln!(
                        stdin,
                        r#"{{"jsonrpc":"2.0","method":"notifications/initialized"}}"#
                    )
                    .unwrap();
                }
                return v;
            }
        }
    };
    let init = rpc(
        "initialize",
        json!({"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}),
    );
    assert_eq!(init["result"]["serverInfo"]["name"], "solomail");
    let tools = rpc("tools/list", json!({}));
    let names: Vec<&str> = tools["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert_eq!(names.len(), 5, "{names:?}");
    let gaps = annotation_gaps(&tools["result"]["tools"]);
    assert!(gaps.is_empty(), "{gaps:#?}");
    assert!(names.contains(&"mail_graph") && names.contains(&"mail_inbox"));
    assert!(names.contains(&"mail_search") && names.contains(&"mail_people"));
    assert!(names.contains(&"mail_attachment"));
    let hit = rpc(
        "tools/call",
        json!({"name": "mail_search", "arguments": {"query": "invoice", "n_results": "5"}}),
    );
    assert_eq!(hit["result"]["structuredContent"]["result"], json!([]));
    let none = rpc(
        "tools/call",
        json!({"name": "mail_search", "arguments": {}}),
    );
    assert_eq!(none["result"]["isError"], true);
    // no tool writes where the caller says: a folder named in a call is refused, not ignored
    let agents = dir.path().join("LaunchAgents");
    let out = rpc(
        "tools/call",
        json!({"name": "mail_attachment",
               "arguments": {"message_id": "m1", "index": 1, "out": agents}}),
    );
    assert!(out.to_string().contains("unknown field `out`"), "{out}");
    assert!(!agents.exists() && !dir.path().join("cache").exists());
    drop(stdin);
    let _ = child.wait();
}
