//! The server over a real loopback socket, with a throwaway home.

use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, TcpStream};
use std::path::Path;
use std::time::{Duration, Instant};

use raccoon_core::Env;
use raccoon_core::exec::Actor;
use raccoon_core::plan::{Plan, Selection};
use raccoon_core::scan::ScanOptions;
use serde_json::{Value, json};

use crate::Running;
use crate::api::Api;

struct Server {
    _dir: tempfile::TempDir,
    env: Env,
    port: u16,
    token: String,
}

fn write(home: &Path, rel: &str) {
    let p = home.join(rel);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, vec![1u8; 4096]).unwrap();
}

/// A home with a node project (auto) and a Python venv (ask), and a
/// server for it running in the background.
fn start(config: &str) -> Server {
    start_with(config, |api| api)
}

fn start_with(config: &str, setup: impl FnOnce(Api) -> Api) -> Server {
    let dir = tempfile::tempdir().unwrap();
    let mut env = Env::with_home(dir.path()).unwrap();
    env.isolated = true;
    write(&env.home, "code/web/package.json");
    write(&env.home, "code/web/node_modules/dep/index.js");
    write(&env.home, "code/api/pyproject.toml");
    write(&env.home, "code/api/.venv/lib/site.py");
    fs::create_dir_all(&env.config_dir).unwrap();
    fs::write(
        env.config_file(),
        format!("[policy]\nrecent_window = \"0s\"\n{config}"),
    )
    .unwrap();
    let running = Running::bind(0).unwrap();
    let (port, token) = (running.port, running.token.clone());
    let api = setup(Api::new(env.clone()).with_docker("/nonexistent/docker".into()));
    std::thread::spawn(move || running.run(api, Duration::from_secs(600)));
    Server {
        _dir: dir,
        env,
        port,
        token,
    }
}

struct Reply {
    status: u16,
    head: String,
    body: Vec<u8>,
}

impl Reply {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body)
            .unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&self.body)))
    }

    fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    fn header(&self, name: &str) -> Option<&str> {
        self.head.lines().find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.eq_ignore_ascii_case(name).then(|| v.trim())
        })
    }
}

/// Sends a raw HTTP/1.1 request with exactly the given headers.
fn raw(port: u16, method: &str, path: &str, headers: &[(&str, &str)], body: &str) -> Reply {
    use std::fmt::Write as _;
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    // A stalled server fails the test instead of hanging it.
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut request = format!(
        "{method} {path} HTTP/1.1\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (k, v) in headers {
        let _ = write!(request, "{k}: {v}\r\n");
    }
    request.push_str("\r\n");
    request.push_str(body);
    stream.write_all(request.as_bytes()).unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).unwrap();
    let split = response.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let head = String::from_utf8_lossy(&response[..split]).into_owned();
    let status = head.split(' ').nth(1).unwrap().parse().unwrap();
    Reply {
        status,
        head,
        body: response[split + 4..].to_vec(),
    }
}

impl Server {
    fn host(&self) -> String {
        format!("127.0.0.1:{}", self.port)
    }

    /// A request as the page makes it.
    fn call(&self, method: &str, path: &str, body: Option<&Value>) -> Reply {
        let host = self.host();
        let auth = format!("Bearer {}", self.token);
        let origin = format!("http://{host}");
        let mut headers = vec![
            ("Host", host.as_str()),
            ("Authorization", auth.as_str()),
            ("Origin", origin.as_str()),
        ];
        if body.is_some() {
            headers.push(("Content-Type", "application/json"));
        }
        let body = body.map(Value::to_string).unwrap_or_default();
        raw(self.port, method, path, &headers, &body)
    }

    fn scan(&self) -> Value {
        assert_eq!(
            self.call("POST", "/api/scan/start", Some(&json!({})))
                .status,
            202
        );
        let deadline = Instant::now() + Duration::from_secs(30);
        while self.call("GET", "/api/status", None).json()["scanning"] == true {
            assert!(Instant::now() < deadline, "scan did not finish");
            std::thread::sleep(Duration::from_millis(50));
        }
        let reply = self.call("GET", "/api/scan", None);
        assert_eq!(reply.status, 200, "{}", reply.text());
        reply.json()
    }
}

fn id_of(scan: &Value, suffix: &str) -> String {
    scan["scan"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["item"]["path"].as_str().unwrap().ends_with(suffix))
        .unwrap()["item"]["id"]
        .as_str()
        .unwrap()
        .to_owned()
}

#[test]
fn it_listens_on_loopback_only() {
    let running = Running::bind(0).unwrap();
    let addr = running.local_addr().unwrap();
    assert_eq!(addr.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
    assert_eq!(running.token.len(), 64, "256 bits, hex");
    assert!(
        running
            .url()
            .starts_with(&format!("http://127.0.0.1:{}/#token=", running.port))
    );
    assert_ne!(Running::bind(0).unwrap().token, running.token);
}

#[test]
fn cached_scan_filters_captures_and_downloads_without_changing_the_saved_scan() {
    let server = start("");
    for name in [
        "Desktop/Screenshot.png",
        "Movies/Screen Recording.mov",
        "Downloads/old.zip",
        "Downloads/recent.zip",
    ] {
        write(&server.env.home, name);
        fs::write(server.env.home.join(name), vec![42; 1_200_000]).unwrap();
    }
    fs::File::open(server.env.home.join("Downloads/old.zip"))
        .unwrap()
        .set_modified(std::time::SystemTime::now() - Duration::from_secs(45 * 86_400))
        .unwrap();
    let original = server.scan();
    let count = original["scan"]["items"].as_array().unwrap().len();
    for (filter, suffix) in [
        ("screenshots", "Screenshot.png"),
        ("screen-recordings", "Screen Recording.mov"),
        ("old-downloads", "Downloads/old.zip"),
        ("recent-downloads", "Downloads/recent.zip"),
    ] {
        let reply = server.call("GET", &format!("/api/scan?filter=kind%3A{filter}"), None);
        assert_eq!(reply.status, 200, "{}", reply.text());
        let doc = reply.json();
        let items = doc["scan"]["items"].as_array().unwrap();
        assert_eq!(items.len(), 1, "{filter}: {doc}");
        assert!(items[0]["item"]["path"].as_str().unwrap().ends_with(suffix));
    }
    let restored = server.call("GET", "/api/scan", None).json();
    assert_eq!(restored["scan"]["items"].as_array().unwrap().len(), count);
    assert_eq!(
        server
            .call("GET", "/api/scan?filter=kind%3Atypo", None)
            .status,
        400
    );
}

#[test]
fn requests_without_the_token_a_wrong_host_or_a_foreign_origin_are_refused() {
    let s = start("");
    let host = s.host();
    let auth = format!("Bearer {}", s.token);
    let missing = raw(s.port, "GET", "/api/pending", &[("Host", &host)], "");
    assert_eq!(missing.status, 401);
    let wrong = raw(
        s.port,
        "GET",
        "/api/pending",
        &[("Host", &host), ("Authorization", "Bearer nope")],
        "",
    );
    assert_eq!(wrong.status, 401);
    // DNS rebinding: a foreign name resolving to 127.0.0.1.
    let rebound = raw(
        s.port,
        "GET",
        "/api/pending",
        &[("Host", "evil.example"), ("Authorization", &auth)],
        "",
    );
    assert_eq!(rebound.status, 421);
    let page = raw(s.port, "GET", "/", &[("Host", "evil.example")], "");
    assert_eq!(page.status, 421, "even the page needs the right host");
    let foreign = raw(
        s.port,
        "POST",
        "/api/remove",
        &[
            ("Host", &host),
            ("Authorization", &auth),
            ("Origin", "https://evil.example"),
            ("Content-Type", "application/json"),
        ],
        r#"{"ids":["x"]}"#,
    );
    assert_eq!(foreign.status, 403);
}

#[test]
fn changes_need_post_with_json() {
    let s = start("");
    assert_eq!(s.call("GET", "/api/remove", None).status, 405);
    assert_eq!(s.call("GET", "/api/scan/start", None).status, 405);
    assert_eq!(s.call("POST", "/api/nope", Some(&json!({}))).status, 404);
    let host = s.host();
    let auth = format!("Bearer {}", s.token);
    let form = raw(
        s.port,
        "POST",
        "/api/pending/approve",
        &[
            ("Host", &host),
            ("Authorization", &auth),
            ("Content-Type", "application/x-www-form-urlencoded"),
        ],
        "ids=x",
    );
    assert_eq!(form.status, 415);
    let unknown = s.call(
        "POST",
        "/api/remove",
        Some(&json!({ "ids": ["x"], "as": "agent" })),
    );
    assert_eq!(unknown.status, 400);
    assert!(
        unknown.text().contains("unknown field"),
        "{}",
        unknown.text()
    );
    let big = format!("{{\"ids\":[\"{}\"]}}", "x".repeat(1024 * 1024));
    let host = s.host();
    let auth = format!("Bearer {}", s.token);
    let too_large = raw(
        s.port,
        "POST",
        "/api/remove",
        &[
            ("Host", &host),
            ("Authorization", &auth),
            ("Content-Type", "application/json"),
        ],
        &big,
    );
    assert_eq!(too_large.status, 413);
}

#[test]
fn the_page_is_self_contained_with_a_strict_policy() {
    let s = start("");
    let host = s.host();
    let page = raw(s.port, "GET", "/", &[("Host", &host)], "");
    assert_eq!(page.status, 200);
    let csp = page.header("Content-Security-Policy").unwrap();
    assert!(
        csp.contains("default-src 'self'") && csp.contains("frame-ancestors 'none'"),
        "{csp}"
    );
    assert_eq!(page.header("X-Content-Type-Options"), Some("nosniff"));
    assert!(
        page.header("Access-Control-Allow-Origin").is_none(),
        "no CORS"
    );
    for path in ["/", "/app.js", "/style.css"] {
        let (_, body) = crate::asset(path).unwrap();
        let text = String::from_utf8_lossy(body);
        // A deliberate user click may open the fixed releases page. No
        // remote resources, fetches or arbitrary destinations are allowed.
        let resources = text.replace(
            "href=\"https://github.com/puzzledbit/raccoon/releases\"",
            "href=\"manual-updates\"",
        );
        assert!(
            !resources.contains("http://") && !resources.contains("https://"),
            "{path}: no external resource URLs beyond the manual releases link"
        );
        assert!(!text.contains("innerHTML"), "{path}: data goes in as text");
        // Invisible characters (bidirectional controls in particular) could
        // make the code read differently from what it does; escapes only.
        assert!(
            body.iter()
                .all(|&b| b == b'\n' || (0x20..0x7f).contains(&b)),
            "{path}: printable ASCII only"
        );
    }
    assert_eq!(
        raw(s.port, "GET", "/nope", &[("Host", &host)], "").status,
        404
    );
}

#[test]
fn the_browser_scans_and_removes_as_the_human() {
    let s = start("");
    let scan = s.scan();
    assert_eq!(scan["scan"]["items"].as_array().unwrap().len(), 2);
    let venv = id_of(&scan, ".venv");
    assert_eq!(scan["remove_modes"][&venv], "trash");
    // An `ask` item: the human may remove it after the page's confirmation.
    let removed = s.call("POST", "/api/remove", Some(&json!({ "ids": [venv] })));
    assert_eq!(removed.status, 200, "{}", removed.text());
    let doc = removed.json();
    assert_eq!(doc["actor"], "human");
    assert_eq!(doc["counts"]["trashed"], 1, "{doc}");
    assert!(!s.env.home.join("code/api/.venv").exists());
    // The scan is stale now; the page scans again.
    assert_eq!(s.call("GET", "/api/scan", None).json()["scan"], Value::Null);

    let history = s.call("GET", "/api/history", None).json();
    let op = history["operations"][0]["op_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let restored = s.call("POST", "/api/restore", Some(&json!({ "op_id": op })));
    assert_eq!(restored.status, 200, "{}", restored.text());
    assert!(s.env.home.join("code/api/.venv/lib/site.py").exists());
}

#[test]
fn the_browser_approves_what_an_agent_queued() {
    let s = start("");
    let session = raccoon_core::Session::load(s.env.clone()).unwrap();
    let items = session.scan(&ScanOptions::default()).items;
    let at = raccoon_core::util::now();
    let plan = Plan::build(
        &s.env,
        &session.config,
        &session.policy().unwrap(),
        &items,
        &Selection::All,
        at,
    )
    .unwrap();
    session
        .apply(&plan, &Actor::agent("claude-code"), false, at)
        .unwrap();

    let pending = s.call("GET", "/api/pending", None).json();
    let entries = pending["pending"]["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 1);
    let id = entries[0]["item"]["id"].as_str().unwrap().to_owned();
    assert_eq!(pending["remove_modes"][&id], "trash");
    let approved = s.call(
        "POST",
        "/api/pending/approve",
        Some(&json!({ "ids": [id] })),
    );
    assert_eq!(approved.status, 200, "{}", approved.text());
    assert_eq!(approved.json()["apply"]["actor"], "human");
    assert!(!s.env.home.join("code/api/.venv").exists());
    let after = s.call("GET", "/api/pending", None).json();
    assert_eq!(after["pending"]["entries"], json!([]));
}

/// A remote backend that is available and fails when asked, so a test can
/// see whether the request got past the consent check.
#[derive(Debug)]
struct FakeRemote;

impl raccoon_ai::Advisor for FakeRemote {
    fn name(&self) -> &'static str {
        "claude"
    }
    fn provider(&self) -> &'static str {
        "Anthropic"
    }
    fn remote(&self) -> bool {
        true
    }
    fn max_items(&self) -> usize {
        100
    }
    fn availability(&self) -> raccoon_ai::Availability {
        raccoon_ai::Availability::Available
    }
    fn ask(
        &self,
        _: &str,
        _: &str,
        _: &std::sync::atomic::AtomicBool,
    ) -> Result<String, raccoon_ai::AiError> {
        Err(raccoon_ai::AiError::Backend {
            backend: "claude",
            message: "asked".to_owned(),
        })
    }
}

#[test]
fn a_remote_ai_backend_needs_consent_first() {
    let s = start_with("[ai]\nsend_paths = \"basename-only\"\n", |api| {
        api.with_advisor(|_| Ok(Box::new(FakeRemote)))
    });
    s.scan();
    let asked = s.call("POST", "/api/suggest", Some(&json!({})));
    assert_eq!(asked.status, 409, "{}", asked.text());
    let consent = &asked.json()["needs_consent"];
    assert_eq!(consent["backend"], "claude");
    assert_eq!(consent["sends"], "the last two folder names of each path");
    let sent = s.call("POST", "/api/suggest", Some(&json!({ "consent": true })));
    assert_eq!(sent.status, 502, "{}", sent.text());
    assert!(sent.text().contains("asked"), "the backend was asked");
}

/// A remote backend that is not installed.
#[derive(Debug)]
struct MissingRemote;

impl raccoon_ai::Advisor for MissingRemote {
    fn name(&self) -> &'static str {
        "claude"
    }
    fn provider(&self) -> &'static str {
        "Anthropic"
    }
    fn remote(&self) -> bool {
        true
    }
    fn max_items(&self) -> usize {
        100
    }
    fn availability(&self) -> raccoon_ai::Availability {
        raccoon_ai::Availability::Unavailable("not installed".to_owned())
    }
    fn ask(
        &self,
        _: &str,
        _: &str,
        _: &std::sync::atomic::AtomicBool,
    ) -> Result<String, raccoon_ai::AiError> {
        unreachable!("never asked")
    }
}

#[test]
fn an_unavailable_backend_is_reported_before_asking_for_consent() {
    let s = start_with("", |api| api.with_advisor(|_| Ok(Box::new(MissingRemote))));
    s.scan();
    let asked = s.call("POST", "/api/suggest", Some(&json!({})));
    assert_eq!(asked.status, 409, "{}", asked.text());
    assert!(
        asked.json().get("needs_consent").is_none(),
        "{}",
        asked.text()
    );
    assert_eq!(asked.json()["code"], "ai_unavailable");
}

#[test]
fn a_second_scan_waits_and_a_cancelled_one_keeps_the_previous_results() {
    use std::os::unix::fs::PermissionsExt;
    let bin = tempfile::tempdir().unwrap();
    let slow = bin.path().join("slow");
    let docker = bin.path().join("docker");
    // Slow only once `slow` exists, so the first scan is quick.
    fs::write(
        &docker,
        format!("#!/bin/sh\n[ -f {} ] && sleep 5\nexit 1\n", slow.display()),
    )
    .unwrap();
    fs::set_permissions(&docker, fs::Permissions::from_mode(0o755)).unwrap();
    let s = start_with("", |api| api.with_docker(docker.clone()));
    let first = s.scan();
    // Something new on disk that only the cancelled scan would see.
    write(&s.env.home, "code/new/package.json");
    write(&s.env.home, "code/new/node_modules/x/y.js");
    fs::write(&slow, b"").unwrap();
    assert_eq!(
        s.call("POST", "/api/scan/start", Some(&json!({}))).status,
        202
    );
    let again = s.call("POST", "/api/scan/start", Some(&json!({})));
    assert_eq!(again.json()["started"], false, "{}", again.text());
    s.call("POST", "/api/scan/cancel", Some(&json!({})));
    let deadline = Instant::now() + Duration::from_secs(10);
    while s.call("GET", "/api/status", None).json()["scanning"] == true {
        assert!(Instant::now() < deadline, "cancel did not stop the scan");
        std::thread::sleep(Duration::from_millis(50));
    }
    let kept = s.call("GET", "/api/scan", None).json();
    let ids = |doc: &Value| -> Vec<String> {
        doc["scan"]["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|d| d["item"]["id"].as_str().unwrap().to_owned())
            .collect()
    };
    assert_eq!(ids(&kept), ids(&first), "the previous scan is kept");
    assert!(
        !kept.to_string().contains("code/new"),
        "the cancelled scan's results are not shown"
    );
}

#[test]
fn reject_can_remember_the_answer() {
    let s = start("");
    let session = raccoon_core::Session::load(s.env.clone()).unwrap();
    let items = session.scan(&ScanOptions::default()).items;
    let at = raccoon_core::util::now();
    let plan = Plan::build(
        &s.env,
        &session.config,
        &session.policy().unwrap(),
        &items,
        &Selection::All,
        at,
    )
    .unwrap();
    session.apply(&plan, &Actor::agent("t"), false, at).unwrap();
    let pending = s.call("GET", "/api/pending", None).json();
    let id = pending["pending"]["entries"][0]["item"]["id"].clone();
    let rejected = s.call(
        "POST",
        "/api/pending/reject",
        Some(&json!({ "ids": [id], "remember": true })),
    );
    assert_eq!(rejected.status, 200, "{}", rejected.text());
    assert!(
        s.env.home.join("code/api/.venv").exists(),
        "nothing removed"
    );
    assert!(s.env.decisions_file().exists(), "the answer is remembered");
}

/// Deadlines short enough for tests; a small connection cap.
const TEST_LIMITS: crate::Limits = crate::Limits {
    headers: Duration::from_secs(1),
    body: Duration::from_secs(1),
    write: Duration::from_secs(1),
    connections: 16,
};

fn serve_for(idle: Duration) -> (u16, String, std::thread::JoinHandle<std::io::Result<()>>) {
    let mut running = Running::bind(0).unwrap();
    running.limits = TEST_LIMITS;
    let (port, token) = (running.port, running.token.clone());
    let dir = tempfile::tempdir().unwrap();
    let env = Env::with_home(dir.path()).unwrap();
    let server = std::thread::spawn(move || {
        let _dir = dir;
        running.run(Api::new(env), idle)
    });
    (port, token, server)
}

fn wait_for_exit(server: &std::thread::JoinHandle<std::io::Result<()>>, limit: Duration) -> bool {
    let started = Instant::now();
    while !server.is_finished() && started.elapsed() < limit {
        std::thread::sleep(Duration::from_millis(100));
    }
    server.is_finished()
}

#[test]
fn refused_requests_and_page_loads_do_not_keep_the_server_alive() {
    let (port, _, server) = serve_for(Duration::from_secs(2));
    let started = Instant::now();
    // A page elsewhere keeps knocking with the wrong host, or loads the
    // page itself (which needs no token) as an image.
    let host = format!("127.0.0.1:{port}");
    // The server may stop between knocks; a refused connection is fine.
    let knock = |path: &str, host: &str| {
        if let Ok(mut stream) = TcpStream::connect(("127.0.0.1", port)) {
            let request =
                format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
            let _ = stream.write_all(request.as_bytes());
            let _ = stream.read_to_end(&mut Vec::new());
        }
    };
    while !server.is_finished() && started.elapsed() < Duration::from_secs(8) {
        knock("/api/status", "evil.example");
        knock("/", &host);
        std::thread::sleep(Duration::from_millis(200));
    }
    assert!(
        server.is_finished(),
        "still running after {:?}",
        started.elapsed()
    );
    assert!(started.elapsed() < Duration::from_secs(6));
}

/// Opens a connection that sends `request` and then neither sends a body
/// nor reads.
fn hold(port: u16, request: &str) -> TcpStream {
    let mut held = TcpStream::connect(("127.0.0.1", port)).unwrap();
    held.write_all(request.as_bytes()).unwrap();
    held
}

fn status_answered(port: u16, token: &str) -> bool {
    let host = format!("127.0.0.1:{port}");
    let auth = format!("Bearer {token}");
    let started = Instant::now();
    let reply = raw(
        port,
        "GET",
        "/api/status",
        &[("Host", &host), ("Authorization", &auth)],
        "",
    );
    reply.status == 200 && started.elapsed() < Duration::from_secs(2)
}

#[test]
fn clients_that_hold_back_bodies_stall_nothing() {
    let (port, token, server) = serve_for(Duration::from_secs(2));
    let host = format!("127.0.0.1:{port}");
    // Refused (wrong host), with a body that never comes.
    let _refused = hold(
        port,
        "POST /x HTTP/1.1\r\nHost: evil:1\r\nContent-Length: 100000\r\n\r\n",
    );
    // The page needs no token: same trick on it.
    let _page = hold(
        port,
        &format!("GET / HTTP/1.1\r\nHost: {host}\r\nContent-Length: 100000\r\n\r\n"),
    );
    std::thread::sleep(Duration::from_millis(300));
    assert!(
        status_answered(port, &token),
        "the API is answered while those are held"
    );
    assert!(
        wait_for_exit(&server, Duration::from_secs(6)),
        "idle shutdown still happens"
    );
}

/// Whether the server closed `stream` (end of stream or reset) within
/// `limit`, reading whatever it had sent.
fn closed_by_server(stream: &mut TcpStream, limit: Duration) -> bool {
    // macOS refuses options on a socket the peer has already reset.
    if stream.set_read_timeout(Some(limit)).is_err() {
        return true;
    }
    let mut sink = vec![0u8; 64 * 1024];
    loop {
        match stream.read(&mut sink) {
            Ok(0) => return true,
            Ok(_) => {}
            Err(e) => {
                return !matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                );
            }
        }
    }
}

#[test]
fn a_flood_of_hanging_connections_never_wedges_the_server() {
    let (port, token, server) = serve_for(Duration::from_secs(600));
    // More than the connection cap, each stuck halfway through its headers.
    let held: Vec<TcpStream> = (0..TEST_LIMITS.connections * 3)
        .filter_map(|_| {
            let mut stream = TcpStream::connect(("127.0.0.1", port)).ok()?;
            stream.write_all(b"GET / HTTP/1.1\r\nHo").ok()?;
            Some(stream)
        })
        .collect();
    assert!(!held.is_empty());
    // The header deadline frees the slots; the API is answered again.
    std::thread::sleep(TEST_LIMITS.headers * 2);
    assert!(status_answered(port, &token), "answered once slots free up");
    assert!(!server.is_finished(), "the server keeps running");
}

#[test]
fn slow_headers_and_held_api_bodies_are_cut_off() {
    let (port, token, _server) = serve_for(Duration::from_secs(600));
    let mut slow = hold(port, "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1\r\n");
    assert!(
        closed_by_server(&mut slow, TEST_LIMITS.headers * 4),
        "headers that never finish"
    );
    let host = format!("127.0.0.1:{port}");
    let mut held = hold(
        port,
        &format!(
            "POST /api/pending/reject HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n"
        ),
    );
    held.set_read_timeout(Some(TEST_LIMITS.body * 4)).unwrap();
    let mut answer = String::new();
    let _ = held.read_to_string(&mut answer);
    assert!(answer.starts_with("HTTP/1.1 408"), "{answer}");
}

#[test]
fn a_client_that_never_reads_is_cut_off() {
    let (port, token, server) = serve_for(Duration::from_secs(600));
    let host = format!("127.0.0.1:{port}");
    // Hundreds of page requests on one connection, answers never read.
    let pipelined = format!("GET /app.js HTTP/1.1\r\nHost: {host}\r\n\r\n").repeat(400);
    let mut unread = hold(port, &pipelined);
    std::thread::sleep(TEST_LIMITS.write * 3);
    assert!(status_answered(port, &token), "the API is not affected");
    // Only what fit in the socket buffers before the write deadline cut the
    // connection arrives, far from all 400 answers.
    let full = 400 * crate::asset("/app.js").unwrap().1.len();
    let mut received = Vec::new();
    // macOS refuses options on a socket the peer has already reset.
    let _ = unread.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = unread.read_to_end(&mut received);
    assert!(
        received.len() < full / 2,
        "{} of {full} bytes: the stalled connection was not cut",
        received.len()
    );
    assert!(!server.is_finished(), "the server keeps running");
}

#[test]
fn idle_kept_alive_connections_are_closed() {
    let (port, _, _server) = serve_for(Duration::from_secs(600));
    let host = format!("127.0.0.1:{port}");
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .write_all(format!("GET /style.css HTTP/1.1\r\nHost: {host}\r\n\r\n").as_bytes())
        .unwrap();
    // Read the answer, then send nothing more on the kept-alive connection.
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let mut first = [0u8; 12];
    stream.read_exact(&mut first).unwrap();
    assert_eq!(&first, b"HTTP/1.1 200");
    assert!(
        closed_by_server(&mut stream, TEST_LIMITS.headers * 4),
        "closed after the header deadline"
    );
}

#[test]
fn a_second_host_or_another_server_in_the_url_is_refused() {
    let s = start("");
    let host = s.host();
    let auth = format!("Bearer {}", s.token);
    let twice = raw(
        s.port,
        "GET",
        "/api/status",
        &[
            ("Host", &host),
            ("Host", "evil.example"),
            ("Authorization", &auth),
        ],
        "",
    );
    assert_eq!(twice.status, 421);
    let other = raw(
        s.port,
        "GET",
        "http://evil.example/api/status",
        &[("Host", &host), ("Authorization", &auth)],
        "",
    );
    assert_eq!(other.status, 421);
    let same = raw(
        s.port,
        "GET",
        &format!("http://{host}/api/status"),
        &[("Host", &host), ("Authorization", &auth)],
        "",
    );
    assert_eq!(same.status, 200, "{}", same.text());
}

#[test]
fn using_the_page_keeps_the_server_alive() {
    let (port, token, server) = serve_for(Duration::from_secs(1));
    let host = format!("127.0.0.1:{port}");
    let auth = format!("Bearer {token}");
    let started = Instant::now();
    while started.elapsed() < Duration::from_secs(3) {
        let status = raw(
            port,
            "GET",
            "/api/status",
            &[("Host", &host), ("Authorization", &auth)],
            "",
        );
        assert_eq!(status.status, 200);
        std::thread::sleep(Duration::from_millis(300));
    }
    assert!(!server.is_finished(), "polled every 300 ms, idle limit 1 s");
    assert!(
        wait_for_exit(&server, Duration::from_secs(4)),
        "stops once the polling stops"
    );
}

#[test]
fn query_values_are_percent_decoded() {
    let q = crate::api::query;
    assert_eq!(
        q("/api/explore?path=%7E%2Fcode%20x", "path").as_deref(),
        Some("~/code x")
    );
    assert_eq!(
        q("/api/explore?a=1&path=%zz", "path").as_deref(),
        Some("%zz")
    );
    assert_eq!(
        q("/api/explore?path=%E2%82%AC%", "path").as_deref(),
        Some("€%")
    );
    assert_eq!(q("/api/explore", "path"), None);
}

#[test]
fn explore_can_rank_individual_files_recursively() {
    let server = start("");
    let page = server.call("GET", "/", None);
    assert!(page.text().contains("id=\"explore-files-only\""));
    let folder = server.call("GET", "/api/explore?path=~/code", None);
    assert_eq!(folder.status, 200);
    assert!(
        folder.json()["entries"]
            .as_array()
            .unwrap()
            .iter()
            .all(|entry| entry["is_dir"] == true)
    );

    let files = server.call("GET", "/api/explore?path=~/code&files_only=true", None);
    assert_eq!(files.status, 200, "{}", files.text());
    let doc = files.json();
    let entries = doc["entries"].as_array().unwrap();
    assert_eq!(doc["total_entries"], 4);
    assert!(entries.iter().all(|entry| entry["is_dir"] == false));
    assert!(
        entries
            .iter()
            .any(|entry| entry["path"].as_str().unwrap().ends_with("/dep/index.js"))
    );
}
