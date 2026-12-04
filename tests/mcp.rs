//! The binary as an MCP client sees it: spawned, spoken to over stdio.

use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};

use serde_json::{Value, json};

#[test]
fn mcp_lists_both_tools_and_answers_on_an_empty_index() {
    let dir = tempfile::tempdir().unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_solomail"))
        .arg("mcp")
        .env("SOLOMAIL_DB", dir.path().join("mail.db"))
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
    assert_eq!(names.len(), 4, "{names:?}");
    assert!(names.contains(&"mail_graph") && names.contains(&"mail_inbox"));
    assert!(names.contains(&"mail_search") && names.contains(&"mail_people"));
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
    drop(stdin);
    let _ = child.wait();
}
