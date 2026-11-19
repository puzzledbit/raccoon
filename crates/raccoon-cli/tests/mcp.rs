//! `raccoon mcp` end to end: a JSON-RPC client speaking to the real binary
//! over stdio in a throwaway home.

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::time::Duration;

use serde_json::{Value, json};

struct Client {
    child: Child,
    stdin: Option<ChildStdin>,
    lines: Receiver<String>,
    next_id: u64,
    /// `name -> outputSchema` from tools/list.
    schemas: Vec<(String, Value)>,
}

impl Client {
    fn start(home: &std::path::Path) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_raccoon"))
            .arg("mcp")
            .env("RACCOON_HOME", home)
            .env("HOME", home)
            // Docker is not asked about a remote daemon; this keeps the
            // host's Docker out of these tests.
            .env("DOCKER_HOST", "tcp://not-asked.invalid")
            .env_remove("XDG_CONFIG_HOME")
            .env_remove("XDG_STATE_HOME")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let stdin = child.stdin.take();
        let stdout = child.stdout.take().unwrap();
        let (tx, lines) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                let Ok(line) = line else { break };
                if tx.send(line).is_err() {
                    break;
                }
            }
        });
        Self {
            child,
            stdin,
            lines,
            next_id: 1,
            schemas: Vec::new(),
        }
    }

    fn send(&mut self, msg: &Value) {
        let stdin = self.stdin.as_mut().unwrap();
        writeln!(stdin, "{msg}").unwrap();
        stdin.flush().unwrap();
    }

    /// Sends a request and waits for its response; every line on stdout
    /// must be a JSON-RPC message.
    fn request(&mut self, method: &str, params: &Value) -> Value {
        let id = self.next_id;
        self.next_id += 1;
        self.send(&json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params }));
        loop {
            let line = self
                .lines
                .recv_timeout(Duration::from_secs(30))
                .expect("a response within 30 s");
            let msg: Value = serde_json::from_str(&line)
                .unwrap_or_else(|e| panic!("stdout must carry only JSON-RPC: {e}: {line}"));
            assert_eq!(msg["jsonrpc"], "2.0", "{msg}");
            if msg["id"] == id {
                assert!(msg.get("error").is_none(), "{method}: {msg}");
                return msg["result"].clone();
            }
        }
    }

    /// Calls a tool; its structured result must match the tool's declared
    /// output schema.
    fn call(&mut self, name: &str, arguments: &Value) -> (Value, bool) {
        let result = self.request(
            "tools/call",
            &json!({ "name": name, "arguments": arguments }),
        );
        let doc = result["structuredContent"].clone();
        let schema = &self
            .schemas
            .iter()
            .find(|(n, _)| n == name)
            .unwrap_or_else(|| panic!("{name} is not listed"))
            .1;
        let validator = jsonschema::validator_for(schema).unwrap();
        let errors: Vec<String> = validator.iter_errors(&doc).map(|e| e.to_string()).collect();
        assert!(errors.is_empty(), "{name}: {}\n{doc:#}", errors.join("\n"));
        let text: Value =
            serde_json::from_str(result["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(text, doc, "the text content mirrors the structured result");
        (doc, result["isError"] == true)
    }

    fn handshake(&mut self) {
        let init = self.request(
            "initialize",
            &json!({
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": { "name": "e2e agent", "version": "1" },
            }),
        );
        assert_eq!(init["serverInfo"]["name"], "raccoon");
        assert!(
            init["instructions"]
                .as_str()
                .unwrap()
                .contains("human_command")
        );
        self.send(&json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }));
        let list = self.request("tools/list", &json!({}));
        self.schemas = list["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| {
                (
                    t["name"].as_str().unwrap().to_owned(),
                    t["outputSchema"].clone(),
                )
            })
            .collect();
    }

    /// Closes stdin; the server must exit cleanly.
    fn finish(mut self) {
        drop(self.stdin.take());
        for _ in 0..100 {
            if let Some(status) = self.child.try_wait().unwrap() {
                assert!(status.success(), "{status}");
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        self.child.kill().unwrap();
        panic!("raccoon mcp did not exit after stdin closed");
    }
}

fn home() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let file = |rel: &str| {
        let p = dir.path().join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, vec![1u8; 4096]).unwrap();
    };
    file(".config/raccoon/config.toml");
    fs::write(
        dir.path().join(".config/raccoon/config.toml"),
        "[policy]\nrecent_window = \"0s\"\n",
    )
    .unwrap();
    file("code/web/package.json");
    file("code/web/node_modules/dep/index.js");
    file("code/api/pyproject.toml");
    file("code/api/.venv/lib/site.py");
    dir
}

#[test]
fn an_agent_cleans_auto_items_and_hands_the_rest_to_the_user() {
    let home = home();
    let mut c = Client::start(home.path());
    c.handshake();
    let names: Vec<&str> = c.schemas.iter().map(|(n, _)| n.as_str()).collect();
    assert!(!names.iter().any(|n| n.contains("approve")), "{names:?}");

    let (scan, err) = c.call("scan", &json!({ "min_size": 0 }));
    assert!(!err);
    assert_eq!(scan["items"].as_array().unwrap().len(), 2, "{scan:#}");

    let (plan, _) = c.call("create_plan", &json!({ "select": "all" }));
    let plan_id = plan["plan"]["id"].as_str().unwrap().to_owned();
    assert_eq!(plan["ttl_seconds"], 600);

    let (dry, _) = c.call(
        "apply_plan",
        &json!({ "plan_id": plan_id, "dry_run": true }),
    );
    assert_eq!(dry["dry_run"], true);
    assert!(home.path().join("code/web/node_modules").exists());

    let (applied, err) = c.call("apply_plan", &json!({ "plan_id": plan_id }));
    assert!(!err);
    assert_eq!(applied["actor"], "agent:e2e-agent");
    assert_eq!(applied["counts"]["deleted"], 1, "{applied:#}");
    assert_eq!(applied["counts"]["needs_approval"], 1, "{applied:#}");
    assert!(!home.path().join("code/web/node_modules").exists());
    assert!(home.path().join("code/api/.venv").exists());

    let (again, err) = c.call("apply_plan", &json!({ "plan_id": plan_id }));
    assert!(err, "a used plan is refused: {again}");
    assert_eq!(again["code"], "plan_used");

    let (pending, _) = c.call("list_pending", &json!({}));
    assert_eq!(pending["entries"][0]["requested_by"], "agent:e2e-agent");
    let (history, _) = c.call("history", &json!({}));
    assert_eq!(history["operations"].as_array().unwrap().len(), 1);
    c.finish();
}

#[test]
fn invalid_arguments_are_rejected() {
    let home = home();
    let mut c = Client::start(home.path());
    c.handshake();
    for (tool, arguments, expect) in [
        (
            "apply_plan",
            json!({ "plan_id": "x", "as_human": true }),
            "unknown field",
        ),
        ("apply_plan", json!({ "plan_id": 5 }), "invalid type"),
        ("apply_plan", json!({}), "missing field"),
        // Tools without arguments reject them too, so an agent cannot
        // believe it picked a backend.
        ("suggest", json!({ "backend": "claude" }), "unknown field"),
        ("list_pending", json!({ "approve": ["x"] }), "unknown field"),
        ("scan", json!({ "rootz": ["~"] }), "unknown field"),
    ] {
        // Like every other failure: a `raccoon.v1` error document that
        // matches the tool's output schema.
        let (doc, is_error) = c.call(tool, &arguments);
        assert!(is_error, "{tool}: {doc}");
        assert_eq!(doc["kind"], "error", "{tool}: {doc}");
        assert_eq!(doc["code"], "usage", "{tool}: {doc}");
        assert!(
            doc["error"].as_str().unwrap().contains(expect),
            "{tool}: {doc}"
        );
    }
    // An unknown tool is still a protocol error.
    let id = c.next_id;
    c.next_id += 1;
    c.send(&json!({
        "jsonrpc": "2.0", "id": id, "method": "tools/call",
        "params": { "name": "approve_everything", "arguments": {} }
    }));
    let line = c.lines.recv_timeout(Duration::from_secs(30)).unwrap();
    let msg: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(msg["id"], id);
    assert!(msg.get("error").is_some(), "{msg}");
    c.finish();
}

#[test]
fn a_broken_config_is_reported_per_call() {
    let home = home();
    fs::write(home.path().join(".config/raccoon/config.toml"), "[policy\n").unwrap();
    let mut c = Client::start(home.path());
    c.handshake();
    let (doc, err) = c.call("list_rules", &json!({}));
    assert!(err);
    assert_eq!(doc["kind"], "error");
    assert!(doc["error"].as_str().unwrap().contains("config"), "{doc}");
    c.finish();
}

#[test]
fn closing_stdin_before_the_handshake_is_a_clean_exit() {
    let home = home();
    Client::start(home.path()).finish();
}

#[test]
fn the_client_name_in_request_metadata_is_recorded() {
    // Clients on the 2026-07-28 protocol name themselves in each request's
    // `_meta` instead of at initialize.
    let home = home();
    let mut c = Client::start(home.path());
    c.handshake();
    c.call("scan", &json!({ "min_size": 0 }));
    let (plan, _) = c.call("create_plan", &json!({}));
    let result = c.request(
        "tools/call",
        &json!({
            "name": "apply_plan",
            "arguments": { "plan_id": plan["plan"]["id"] },
            "_meta": { "io.modelcontextprotocol/clientInfo": { "name": "meta-client", "version": "1" } },
        }),
    );
    assert_eq!(
        result["structuredContent"]["actor"], "agent:meta-client",
        "{result}"
    );
    c.finish();
}
