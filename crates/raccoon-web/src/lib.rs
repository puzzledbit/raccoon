//! `raccoon web`: the terminal UI's views in a browser, served on
//! 127.0.0.1 only. The browser acts as the human at this machine, under
//! the same policy and confirmations as the TUI.
//!
//! The page is a static bundle compiled into the binary; it makes no
//! requests except to this server. See `guard.rs` for which requests are
//! accepted.

mod api;
mod guard;

use std::io::{self, Read};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use raccoon_core::Env;
use raccoon_core::schema;
use tiny_http::{Header, Request, Response, Server};

use crate::api::Api;
use crate::guard::{Guard, Verdict};

/// Request bodies are small JSON objects (item ids).
const MAX_BODY: usize = 1024 * 1024;
/// Requests handled at once; more are answered 503 at once. The page
/// itself needs two or three.
const MAX_IN_FLIGHT: usize = 32;
/// How long the file that hands the link to the browser stays on disk.
const HANDOFF_LIFETIME: Duration = Duration::from_secs(60);

#[derive(Debug, Clone)]
pub struct Options {
    /// 0 picks a free port.
    pub port: u16,
    /// Open the page in the default browser.
    pub open: bool,
    /// Stop after this long without an accepted request.
    pub idle: Duration,
}

/// A server bound to loopback, ready to [`run`](Running::run).
pub(crate) struct Running {
    server: Server,
    pub port: u16,
    pub token: String,
}

impl std::fmt::Debug for Running {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The token stays out of logs.
        f.debug_struct("Running")
            .field("port", &self.port)
            .finish_non_exhaustive()
    }
}

impl Running {
    /// Binds to 127.0.0.1 only; there is no option to listen elsewhere.
    pub fn bind(port: u16) -> io::Result<Self> {
        let server = Server::http(SocketAddr::from((Ipv4Addr::LOCALHOST, port)))
            .map_err(io::Error::other)?;
        let port = server
            .server_addr()
            .to_ip()
            .map(|a| a.port())
            .ok_or_else(|| io::Error::other("not a TCP listener"))?;
        Ok(Self {
            server,
            port,
            token: new_token()?,
        })
    }

    #[cfg(test)]
    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.server.server_addr().to_ip()
    }

    /// The page's address. The token is in the fragment, which browsers
    /// never send to the server or in a `Referer`.
    pub fn url(&self) -> String {
        format!("http://127.0.0.1:{}/#token={}", self.port, self.token)
    }

    /// Serves until nothing happened for `idle`: no accepted request, no
    /// request in progress and no scan running.
    pub fn run(self, api: Api, idle: Duration) -> io::Result<()> {
        let guard = Guard::new(self.port, self.token);
        let api = Arc::new(api);
        let responder = Responder::start()?;
        let mut last = Instant::now();
        let in_flight = Arc::new(AtomicUsize::new(0));
        loop {
            if last.elapsed() >= idle && in_flight.load(Ordering::SeqCst) == 0 && !api.scanning() {
                return Ok(());
            }
            let Some(request) = self.server.recv_timeout(Duration::from_secs(1))? else {
                continue;
            };
            // Checked here, before any thread. Refusals and the page itself
            // need no token, so they neither count as use nor as work in
            // progress, and they are answered off this loop by the
            // responder: answering can wait on a client that holds back its
            // body or does not read.
            let (verdict, method, path) = inspect(&request, &guard);
            let reply = match verdict {
                Err(refusal) => Some(Reply::json(
                    refusal.status(),
                    schema::error("refused", refusal.message()),
                )),
                Ok(Verdict::Asset) => Some(Reply::asset(&method, &path)),
                Ok(_) if in_flight.load(Ordering::SeqCst) >= MAX_IN_FLIGHT => Some(Reply::json(
                    503,
                    schema::error("error", "too many requests at once"),
                )),
                Ok(_) => None,
            };
            if let Some(reply) = reply {
                if !responder.send(request, reply) {
                    eprintln!(
                        "raccoon web: stopping; too many connections were left hanging (run it again for a new link)"
                    );
                    return Ok(());
                }
                continue;
            }
            let Ok(verdict) = verdict else {
                unreachable!("refusals are answered above")
            };
            last = Instant::now();
            in_flight.fetch_add(1, Ordering::SeqCst);
            let (api, done) = (Arc::clone(&api), Arc::clone(&in_flight));
            // Scans and removals can take a while; one slow request must
            // not stall the page's polling. If no thread can be started,
            // the request is dropped and the browser sees a closed
            // connection.
            let spawned = std::thread::Builder::new().spawn(move || {
                respond(request, verdict, &method, &path, &api);
                done.fetch_sub(1, Ordering::SeqCst);
            });
            if spawned.is_err() {
                in_flight.fetch_sub(1, Ordering::SeqCst);
            }
        }
    }
}

/// Answers waiting for the responder; more are left unanswered.
const QUEUED: usize = 32;
/// Threads that send answers which need no token.
const RESPONDERS: usize = 2;
/// Requests left unanswered because the queue was full before the server
/// stops: each holds a connection, and the process has few to spare.
const MAX_UNANSWERED: usize = 64;

/// An answer that needs no work: a refusal or a static file.
enum Reply {
    Json(u16, serde_json::Value),
    Static(u16, &'static str, &'static [u8]),
}

impl Reply {
    fn json(status: u16, body: serde_json::Value) -> Self {
        Self::Json(status, body)
    }

    fn asset(method: &str, path: &str) -> Self {
        let route = path.split('?').next().unwrap_or_default();
        match asset(route) {
            Some((content_type, body)) if method == "GET" => Self::Static(200, content_type, body),
            Some((content_type, _)) => Self::Static(200, content_type, b""),
            None => Self::Static(404, "text/plain; charset=utf-8", b"not found"),
        }
    }
}

/// A few threads that send answers needing no token, so a client that
/// never sends its body or never reads stalls at most these threads,
/// never the server or the API.
struct Responder {
    tx: std::sync::mpsc::SyncSender<(Request, Reply)>,
    unanswered: AtomicUsize,
}

impl Responder {
    fn start() -> io::Result<Self> {
        let (tx, rx) = std::sync::mpsc::sync_channel::<(Request, Reply)>(QUEUED);
        let rx = Arc::new(std::sync::Mutex::new(rx));
        for _ in 0..RESPONDERS {
            let rx = Arc::clone(&rx);
            std::thread::Builder::new().spawn(move || {
                loop {
                    let next = rx.lock().map(|r| r.recv());
                    let Ok(Ok((request, answer))) = next else {
                        return;
                    };
                    match answer {
                        Reply::Json(status, body) => reply_json(request, status, &body),
                        Reply::Static(status, content_type, body) => {
                            reply(request, status, content_type, body.to_vec());
                        }
                    }
                }
            })?;
        }
        Ok(Self {
            tx,
            unanswered: AtomicUsize::new(0),
        })
    }

    /// Queues an answer; false once too many could not be queued and the
    /// server should stop rather than run out of connections.
    fn send(&self, request: Request, answer: Reply) -> bool {
        match self.tx.try_send((request, answer)) {
            Ok(()) => true,
            // Answering or dropping it here would wait for its client;
            // leave the connection to whoever is holding it open.
            Err(
                std::sync::mpsc::TrySendError::Full((unanswered, _))
                | std::sync::mpsc::TrySendError::Disconnected((unanswered, _)),
            ) => {
                std::mem::forget(unanswered);
                self.unanswered.fetch_add(1, Ordering::SeqCst) + 1 < MAX_UNANSWERED
            }
        }
    }
}

/// Binds, prints the address, optionally opens the browser and serves.
pub fn serve(env: Env, options: &Options) -> io::Result<()> {
    let running = Running::bind(options.port)?;
    let url = running.url();
    eprintln!(
        "raccoon web: {url}\nThe link contains a token that works until this server stops; run `raccoon web` again for a new one.\nStops after {} min without use, or Ctrl-C.",
        options.idle.as_secs() / 60
    );
    if options.open {
        open_browser(&env.state_dir, &url);
    }
    running.run(Api::new(env), options.idle)
}

/// 256 bits from the operating system's random source, hex-encoded.
fn new_token() -> io::Result<String> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(io::Error::other)?;
    Ok(hex::encode(bytes))
}

/// Opens the page without putting the token on a command line, where other
/// users can read it (`/proc/*/cmdline` on Linux): the browser is given a
/// private file that forwards to the link, deleted shortly after.
fn open_browser(state_dir: &Path, url: &str) {
    let handoff = state_dir.join("web-open.html");
    let page = format!(
        "<!doctype html><meta charset=\"utf-8\"><meta http-equiv=\"refresh\" content=\"0;url={url}\"><title>raccoon</title>"
    );
    if let Err(e) = raccoon_core::util::write_private_atomic(&handoff, page.as_bytes()) {
        eprintln!("raccoon web: could not open a browser ({e}); open the link yourself");
        return;
    }
    let program = if cfg!(target_os = "macos") {
        "open"
    } else {
        "xdg-open"
    };
    match std::process::Command::new(program)
        .arg(&handoff)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
    {
        Ok(_) => remove_later(handoff),
        Err(e) => {
            let _ = std::fs::remove_file(&handoff);
            eprintln!("raccoon web: could not open a browser ({e}); open the link yourself");
        }
    }
}

fn remove_later(path: PathBuf) {
    // Best effort: if the process stops first, the file stays (private,
    // and the token in it dies with the server).
    let _ = std::thread::Builder::new().spawn(move || {
        std::thread::sleep(HANDOFF_LIFETIME);
        let _ = std::fs::remove_file(path);
    });
}

fn header(name: &str, value: &str) -> Header {
    Header::from_bytes(name.as_bytes(), value.as_bytes())
        .expect("static header names and values are valid")
}

/// Sent with every response. There are deliberately no CORS headers.
fn security_headers() -> Vec<Header> {
    vec![
        header(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
        ),
        header("X-Content-Type-Options", "nosniff"),
        header("Referrer-Policy", "no-referrer"),
        header("Cache-Control", "no-store"),
        header("X-Frame-Options", "DENY"),
    ]
}

fn reply(request: Request, status: u16, content_type: &str, body: Vec<u8>) {
    let mut response = Response::from_data(body).with_status_code(status);
    for h in security_headers() {
        response.add_header(h);
    }
    response.add_header(header("Content-Type", content_type));
    // The browser may have gone away; nothing to do about it.
    let _ = request.respond(response);
}

fn reply_json(request: Request, status: u16, body: &serde_json::Value) {
    reply(
        request,
        status,
        "application/json",
        body.to_string().into_bytes(),
    );
}

fn asset(path: &str) -> Option<(&'static str, &'static [u8])> {
    Some(match path {
        "/" | "/index.html" => (
            "text/html; charset=utf-8",
            include_bytes!("../assets/index.html"),
        ),
        "/app.js" => (
            "text/javascript; charset=utf-8",
            include_bytes!("../assets/app.js"),
        ),
        "/style.css" => (
            "text/css; charset=utf-8",
            include_bytes!("../assets/style.css"),
        ),
        _ => return None,
    })
}

/// Reads at most `MAX_BODY` bytes; `Err(413)` beyond that, `Err(400)` when
/// the connection fails.
fn read_body(request: &mut Request) -> Result<Vec<u8>, u16> {
    let mut body = Vec::new();
    let limit = u64::try_from(MAX_BODY).unwrap_or(u64::MAX) + 1;
    request
        .as_reader()
        .take(limit)
        .read_to_end(&mut body)
        .map_err(|_| 400u16)?;
    if body.len() > MAX_BODY {
        return Err(413);
    }
    Ok(body)
}

/// The guard's verdict, with the method and path it was given.
fn inspect(request: &Request, guard: &Guard) -> (Result<Verdict, guard::Refusal>, String, String) {
    let get = |name: &'static str| {
        request
            .headers()
            .iter()
            .find(|h| h.field.equiv(name))
            .map(|h| h.value.as_str().to_owned())
    };
    let (host, origin, authorization, content_type) = (
        get("Host"),
        get("Origin"),
        get("Authorization"),
        get("Content-Type"),
    );
    let method = request.method().as_str().to_owned();
    let path = request.url().to_owned();
    let verdict = guard.check(&guard::Request {
        method: &method,
        path: &path,
        host: host.as_deref(),
        origin: origin.as_deref(),
        authorization: authorization.as_deref(),
        content_type: content_type.as_deref(),
        has_body: get("Transfer-Encoding").is_some()
            || get("Content-Length").is_some_and(|l| l.trim() != "0"),
    });
    (verdict, method, path)
}

/// Answers a request the guard let through.
fn respond(mut request: Request, verdict: Verdict, method: &str, path: &str, api: &Api) {
    match verdict {
        Verdict::Asset => unreachable!("static files are sent by the responder"),
        Verdict::Read | Verdict::Change => match read_body(&mut request) {
            Ok(body) => {
                let (status, value) = api.handle(method, path, &body);
                reply_json(request, status, &value);
            }
            Err(status) => {
                let message = if status == 413 {
                    "request body too large"
                } else {
                    "could not read the request body"
                };
                reply_json(request, status, &schema::error("usage", message));
            }
        },
    }
}

#[cfg(test)]
mod tests;
