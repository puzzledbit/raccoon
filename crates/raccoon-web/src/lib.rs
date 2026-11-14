//! `raccoon web`: the terminal UI's views in a browser, served on
//! 127.0.0.1 only. The browser acts as the human at this machine, under
//! the same policy and confirmations as the TUI.
//!
//! The page is a static bundle compiled into the binary; it makes no
//! requests except to this server. See `guard.rs` for which requests are
//! accepted. Every connection has its own task and deadlines for reading
//! headers, reading a body and writing an answer, so a client that sends
//! slowly, holds back a body or never reads can tie up only its own
//! connection, and only for seconds.

mod api;
mod guard;

use std::convert::Infallible;
use std::future::Future;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::header::{self, HeaderValue};
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use raccoon_core::Env;
use raccoon_core::schema;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;

use crate::api::Api;
use crate::guard::{Guard, Verdict};

/// Request bodies are small JSON objects (item ids).
const MAX_BODY: usize = 1024 * 1024;
/// Bytes buffered while reading a request's headers. hyper may overshoot
/// this (measured: refused from about 128 KiB); it still bounds memory.
const MAX_HEADERS: usize = 64 * 1024;
/// API requests handled at once; more are answered 503. The page itself
/// needs two or three.
const MAX_IN_FLIGHT: usize = 32;
/// How long the file that hands the link to the browser stays on disk.
const HANDOFF_LIFETIME: Duration = Duration::from_secs(60);

#[derive(Debug, Clone)]
pub struct Options {
    /// 0 picks a free port.
    pub port: u16,
    /// Open the page in the default browser.
    pub open: bool,
    /// Stop after this long without an accepted API request.
    pub idle: Duration,
}

/// Deadlines and caps for clients; tests shorten them.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Limits {
    /// To receive a request's headers, which is also how long an idle
    /// kept-alive connection may wait for its next request.
    pub headers: Duration,
    /// To receive a request body.
    pub body: Duration,
    /// For any write to make progress; a client that does not read is cut.
    pub write: Duration,
    /// Open connections; more are closed at once. With the deadlines above
    /// every connection frees its slot within seconds unless it is being
    /// served.
    pub connections: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            headers: Duration::from_secs(10),
            body: Duration::from_secs(10),
            write: Duration::from_secs(10),
            connections: 64,
        }
    }
}

/// A server bound to loopback, ready to [`run`](Running::run).
pub(crate) struct Running {
    listener: std::net::TcpListener,
    pub port: u16,
    pub token: String,
    pub limits: Limits,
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
        let listener = std::net::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, port)))?;
        listener.set_nonblocking(true)?;
        Ok(Self {
            port: listener.local_addr()?.port(),
            listener,
            token: new_token()?,
            limits: Limits::default(),
        })
    }

    #[cfg(test)]
    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.listener.local_addr().ok()
    }

    /// The page's address. The token is in the fragment, which browsers
    /// never send to the server or in a `Referer`.
    pub fn url(&self) -> String {
        format!("http://127.0.0.1:{}/#token={}", self.port, self.token)
    }

    /// Serves until nothing happened for `idle`: no accepted API request,
    /// none in progress and no scan running.
    pub fn run(self, api: Api, idle: Duration) -> io::Result<()> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()?;
        let result = runtime.block_on(self.serve(api, idle));
        // Nothing is in progress when the loop ends; do not wait on a
        // client that is still connected.
        runtime.shutdown_timeout(Duration::from_secs(1));
        result
    }

    async fn serve(self, api: Api, idle: Duration) -> io::Result<()> {
        let listener = tokio::net::TcpListener::from_std(self.listener)?;
        let shared = Arc::new(Shared {
            guard: Guard::new(self.port, self.token),
            api,
            limits: self.limits,
            last_use: Mutex::new(Instant::now()),
            in_flight: AtomicUsize::new(0),
        });
        let slots = Arc::new(Semaphore::new(self.limits.connections));
        let mut tick = tokio::time::interval(Duration::from_millis(500));
        loop {
            tokio::select! {
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else {
                        // E.g. out of file descriptors: do not spin.
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        continue;
                    };
                    // Over the cap the connection is closed at once; the
                    // others free their slots within seconds.
                    let Ok(slot) = Arc::clone(&slots).try_acquire_owned() else { continue };
                    let shared = Arc::clone(&shared);
                    tokio::spawn(async move {
                        connection(stream, shared).await;
                        drop(slot);
                    });
                }
                _ = tick.tick() => {
                    if shared.idle_for() >= idle
                        && shared.in_flight.load(Ordering::SeqCst) == 0
                        && !shared.api.scanning()
                    {
                        return Ok(());
                    }
                }
            }
        }
    }
}

/// What every connection task shares.
struct Shared {
    guard: Guard,
    api: Api,
    limits: Limits,
    /// When the last API request passed the guard.
    last_use: Mutex<Instant>,
    /// API requests being handled now.
    in_flight: AtomicUsize,
}

impl Shared {
    fn idle_for(&self) -> Duration {
        self.last_use
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .elapsed()
    }
}

/// Serves one connection with its own deadlines.
async fn connection(stream: TcpStream, shared: Arc<Shared>) {
    let limits = shared.limits;
    let io = TokioIo::new(WriteDeadline::new(stream, limits.write));
    let service = service_fn(move |request| {
        let shared = Arc::clone(&shared);
        async move { Ok::<_, Infallible>(handle(request, shared).await) }
    });
    // Errors here are the client's (timeouts, malformed requests); the
    // connection simply ends.
    let _ = hyper::server::conn::http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(limits.headers)
        // Requests are small; this bounds memory per connection.
        .max_buf_size(MAX_HEADERS)
        .serve_connection(io, service)
        .await;
}

async fn handle(request: Request<Incoming>, shared: Arc<Shared>) -> Response<Full<Bytes>> {
    let get = |name: header::HeaderName| {
        request
            .headers()
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
    };
    let (origin, authorization, content_type) = (
        get(header::ORIGIN),
        get(header::AUTHORIZATION),
        get(header::CONTENT_TYPE),
    );
    // One Host header, and an absolute-form URL may not name another
    // server; otherwise the guard sees no host and refuses.
    let hosts: Vec<&str> = request
        .headers()
        .get_all(header::HOST)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect();
    let host = match (hosts.as_slice(), request.uri().authority()) {
        ([one], None) => Some((*one).to_owned()),
        ([one], Some(authority)) if authority.as_str() == *one => Some((*one).to_owned()),
        _ => None,
    };
    let has_body = request.headers().contains_key(header::TRANSFER_ENCODING)
        || get(header::CONTENT_LENGTH).is_some_and(|l| l.trim() != "0");
    let method = request.method().as_str().to_owned();
    let path = request
        .uri()
        .path_and_query()
        .map_or_else(|| "/".to_owned(), |p| p.as_str().to_owned());
    let verdict = shared.guard.check(&guard::Request {
        method: &method,
        path: &path,
        host: host.as_deref(),
        origin: origin.as_deref(),
        authorization: authorization.as_deref(),
        content_type: content_type.as_deref(),
        has_body,
    });
    match verdict {
        // The body of a refused request is never read; the connection is
        // closed after the answer.
        Err(refusal) => closing(json(
            refusal.status(),
            &schema::error("refused", refusal.message()),
        )),
        Ok(Verdict::Asset) => static_file(&method, &path),
        Ok(Verdict::Read | Verdict::Change) => {
            // Only the API counts as use: the page itself can be fetched by
            // any web page (e.g. as an image) without the token.
            *shared
                .last_use
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = Instant::now();
            let Some(slot) = InFlight::take(&shared) else {
                return closing(json(
                    503,
                    &schema::error("error", "too many requests at once"),
                ));
            };
            api_call(request, method, path, slot).await
        }
    }
}

/// One API request in progress; counted until dropped, wherever that
/// happens (the request finished, or hyper dropped it).
struct InFlight(Arc<Shared>);

impl InFlight {
    fn take(shared: &Arc<Shared>) -> Option<Self> {
        if shared.in_flight.fetch_add(1, Ordering::SeqCst) >= MAX_IN_FLIGHT {
            shared.in_flight.fetch_sub(1, Ordering::SeqCst);
            return None;
        }
        Some(Self(Arc::clone(shared)))
    }
}

impl Drop for InFlight {
    fn drop(&mut self) {
        self.0.in_flight.fetch_sub(1, Ordering::SeqCst);
    }
}

async fn api_call(
    request: Request<Incoming>,
    method: String,
    path: String,
    slot: InFlight,
) -> Response<Full<Bytes>> {
    let limited = Limited::new(request.into_body(), MAX_BODY);
    let body = match tokio::time::timeout(slot.0.limits.body, limited.collect()).await {
        Ok(Ok(collected)) => collected.to_bytes(),
        Ok(Err(e))
            if e.downcast_ref::<http_body_util::LengthLimitError>()
                .is_some() =>
        {
            return closing(json(413, &schema::error("usage", "request body too large")));
        }
        Ok(Err(_)) => {
            return closing(json(
                400,
                &schema::error("usage", "could not read the request body"),
            ));
        }
        Err(_) => {
            return closing(json(
                408,
                &schema::error("usage", "the request body did not arrive in time"),
            ));
        }
    };
    // `Api` is synchronous (it walks the disk and runs removals); keep it
    // off the async workers. A blocking task runs to the end even if the
    // client goes away, so a removal is never cut short.
    // The slot moves into the blocking task: it stays counted until the
    // work is done, even if this future is dropped.
    let work = tokio::task::spawn_blocking(move || {
        let result = slot.0.api.handle(&method, &path, &body);
        drop(slot);
        result
    });
    match work.await {
        Ok((status, value)) => json(status, &value),
        Err(e) => json(
            500,
            &schema::error("error", &format!("the call failed: {e}")),
        ),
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

/// A response with the headers every answer carries. There are
/// deliberately no CORS headers.
fn response(status: u16, content_type: &'static str, body: Bytes) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(body));
    *response.status_mut() =
        StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let headers = response.headers_mut();
    for (name, value) in [
        (
            header::CONTENT_SECURITY_POLICY,
            "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
        ),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::REFERRER_POLICY, "no-referrer"),
        (header::CACHE_CONTROL, "no-store"),
        (header::X_FRAME_OPTIONS, "DENY"),
        (header::CONTENT_TYPE, content_type),
    ] {
        headers.insert(name, HeaderValue::from_static(value));
    }
    response
}

fn json(status: u16, body: &serde_json::Value) -> Response<Full<Bytes>> {
    response(status, "application/json", Bytes::from(body.to_string()))
}

/// Closes the connection after this answer, so an unread body never has to
/// be drained.
fn closing(mut response: Response<Full<Bytes>>) -> Response<Full<Bytes>> {
    response
        .headers_mut()
        .insert(header::CONNECTION, HeaderValue::from_static("close"));
    response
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

fn static_file(method: &str, path: &str) -> Response<Full<Bytes>> {
    let route = path.split('?').next().unwrap_or_default();
    match asset(route) {
        // HEAD gets the headers only.
        Some((content_type, body)) => response(
            200,
            content_type,
            if method == "GET" {
                Bytes::from_static(body)
            } else {
                Bytes::new()
            },
        ),
        None => response(
            404,
            "text/plain; charset=utf-8",
            Bytes::from_static(b"not found"),
        ),
    }
}

/// A socket whose writes fail once they have made no progress for `limit`:
/// a client that stops reading loses its connection instead of holding it.
struct WriteDeadline {
    inner: TcpStream,
    limit: Duration,
    stalled: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl WriteDeadline {
    fn new(inner: TcpStream, limit: Duration) -> Self {
        Self {
            inner,
            limit,
            stalled: None,
        }
    }

    /// Called while a write is pending: an error once it has waited too long.
    fn wait(&mut self, cx: &mut Context<'_>) -> Poll<io::Error> {
        let limit = self.limit;
        let sleep = self
            .stalled
            .get_or_insert_with(|| Box::pin(tokio::time::sleep(limit)));
        match sleep.as_mut().poll(cx) {
            Poll::Ready(()) => Poll::Ready(io::Error::new(
                io::ErrorKind::TimedOut,
                "client did not read the answer",
            )),
            Poll::Pending => Poll::Pending,
        }
    }

    fn progress<T>(
        &mut self,
        cx: &mut Context<'_>,
        poll: Poll<io::Result<T>>,
    ) -> Poll<io::Result<T>> {
        match poll {
            Poll::Ready(result) => {
                self.stalled = None;
                Poll::Ready(result)
            }
            Poll::Pending => self.wait(cx).map(Err),
        }
    }
}

impl AsyncRead for WriteDeadline {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for WriteDeadline {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let poll = Pin::new(&mut this.inner).poll_write(cx, buf);
        this.progress(cx, poll)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let poll = Pin::new(&mut this.inner).poll_write_vectored(cx, bufs);
        this.progress(cx, poll)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let poll = Pin::new(&mut this.inner).poll_flush(cx);
        this.progress(cx, poll)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let poll = Pin::new(&mut this.inner).poll_shutdown(cx);
        this.progress(cx, poll)
    }
}

#[cfg(test)]
mod tests;
