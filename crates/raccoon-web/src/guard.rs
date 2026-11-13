//! Which requests reach the API. A local server that can delete files is
//! a target for any web page the user visits, so every request is checked
//! before it is routed:
//!
//! - `Host` must name this server on loopback, which defeats DNS
//!   rebinding (a foreign name resolving to 127.0.0.1);
//! - an `Origin`, when present, must be this server, so other pages cannot
//!   even make the browser send the request;
//! - API calls need the session token as a bearer header. It is never in a
//!   cookie, so the browser never attaches it on its own (no CSRF);
//! - API reads are `GET`; everything else must be a `POST` with a JSON
//!   body, which a plain HTML form cannot send.

/// What the guard needs from a request.
#[derive(Debug, Clone, Copy)]
pub struct Request<'a> {
    pub method: &'a str,
    pub path: &'a str,
    pub host: Option<&'a str>,
    pub origin: Option<&'a str>,
    pub authorization: Option<&'a str>,
    pub content_type: Option<&'a str>,
    /// A body is announced (`Content-Length` above 0, or chunked).
    pub has_body: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// A static asset: the page itself carries no data.
    Asset,
    /// An API call that only reads.
    Read,
    /// An API call that changes something.
    Change,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// 421: not addressed to this server.
    WrongHost,
    /// 403: sent by another web page.
    ForeignOrigin,
    /// 401: missing or wrong token.
    Unauthorized,
    /// 405: neither a read nor a POST.
    MethodNotAllowed,
    /// 415: a change without a JSON body.
    NotJson,
    /// 400: a page request with a body.
    UnexpectedBody,
}

impl Refusal {
    pub const fn status(self) -> u16 {
        match self {
            Self::WrongHost => 421,
            Self::ForeignOrigin => 403,
            Self::Unauthorized => 401,
            Self::MethodNotAllowed => 405,
            Self::NotJson => 415,
            Self::UnexpectedBody => 400,
        }
    }

    pub const fn message(self) -> &'static str {
        match self {
            Self::WrongHost => "request not addressed to this server",
            Self::ForeignOrigin => "requests from other web pages are refused",
            Self::Unauthorized => {
                "missing or wrong token; open the link raccoon web printed, or run it again for a new one"
            }
            Self::MethodNotAllowed => "use GET to read and POST to change",
            Self::NotJson => "send a JSON body",
            Self::UnexpectedBody => "page requests have no body",
        }
    }
}

#[derive(Debug)]
pub struct Guard {
    hosts: [String; 2],
    origins: [String; 2],
    token: String,
}

impl Guard {
    pub fn new(port: u16, token: String) -> Self {
        // Browsers leave out the default port.
        let at = if port == 80 {
            String::new()
        } else {
            format!(":{port}")
        };
        Self {
            hosts: [format!("127.0.0.1{at}"), format!("localhost{at}")],
            origins: [
                format!("http://127.0.0.1{at}"),
                format!("http://localhost{at}"),
            ],
            token,
        }
    }

    pub fn check(&self, req: &Request<'_>) -> Result<Verdict, Refusal> {
        if !req
            .host
            .is_some_and(|h| self.hosts.iter().any(|ok| ok == h))
        {
            return Err(Refusal::WrongHost);
        }
        if req
            .origin
            .is_some_and(|o| !self.origins.iter().any(|ok| ok == o))
        {
            return Err(Refusal::ForeignOrigin);
        }
        let path = req.path.split('?').next().unwrap_or_default();
        if !path.starts_with("/api/") {
            // The page needs no token, so its requests must be cheap to
            // answer: no body to wait for.
            return match (req.method, req.has_body) {
                ("GET" | "HEAD", false) => Ok(Verdict::Asset),
                ("GET" | "HEAD", true) => Err(Refusal::UnexpectedBody),
                _ => Err(Refusal::MethodNotAllowed),
            };
        }
        let token = req
            .authorization
            .and_then(|a| a.strip_prefix("Bearer "))
            .unwrap_or_default();
        if !constant_time_eq(token.as_bytes(), self.token.as_bytes()) {
            return Err(Refusal::Unauthorized);
        }
        match req.method {
            "GET" => Ok(Verdict::Read),
            "POST" => {
                let json = req
                    .content_type
                    .and_then(|c| c.split(';').next())
                    .is_some_and(|c| c.trim().eq_ignore_ascii_case("application/json"));
                if json {
                    Ok(Verdict::Change)
                } else {
                    Err(Refusal::NotJson)
                }
            }
            _ => Err(Refusal::MethodNotAllowed),
        }
    }
}

/// Compares without an early exit, so the time taken does not reveal how
/// much of a guessed token was right.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOKEN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn guard() -> Guard {
        Guard::new(8123, TOKEN.to_owned())
    }

    fn api(method: &'static str, path: &'static str) -> Request<'static> {
        Request {
            method,
            path,
            host: Some("127.0.0.1:8123"),
            origin: Some("http://127.0.0.1:8123"),
            authorization: Some(
                "Bearer 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            ),
            content_type: Some("application/json"),
            has_body: false,
        }
    }

    #[test]
    fn a_proper_request_passes() {
        assert_eq!(
            guard().check(&api("POST", "/api/remove")),
            Ok(Verdict::Change)
        );
        assert_eq!(
            guard().check(&api("GET", "/api/pending")),
            Ok(Verdict::Read)
        );
        let localhost = Request {
            host: Some("localhost:8123"),
            origin: None,
            ..api("GET", "/api/history?limit=5")
        };
        assert_eq!(guard().check(&localhost), Ok(Verdict::Read));
    }

    #[test]
    fn requests_without_the_token_are_refused() {
        for authorization in [
            None,
            Some("Bearer wrong"),
            Some(TOKEN),
            Some("bearer 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"),
            Some("Bearer 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdee"),
        ] {
            let req = Request {
                authorization,
                ..api("GET", "/api/pending")
            };
            assert_eq!(
                guard().check(&req),
                Err(Refusal::Unauthorized),
                "{authorization:?}"
            );
        }
    }

    #[test]
    fn a_wrong_host_is_refused_even_with_the_token() {
        // DNS rebinding: evil.example resolves to 127.0.0.1.
        for host in [
            None,
            Some("evil.example:8123"),
            Some("127.0.0.1:9999"),
            Some("127.0.0.1"),
            Some("LOCALHOST:8123"),
            Some("[::1]:8123"),
        ] {
            let req = Request {
                host,
                ..api("GET", "/")
            };
            assert_eq!(guard().check(&req), Err(Refusal::WrongHost), "{host:?}");
        }
    }

    #[test]
    fn the_default_port_is_left_out_by_browsers() {
        let g = Guard::new(80, TOKEN.to_owned());
        let req = Request {
            host: Some("127.0.0.1"),
            origin: Some("http://127.0.0.1"),
            ..api("GET", "/api/pending")
        };
        assert_eq!(g.check(&req), Ok(Verdict::Read));
    }

    #[test]
    fn a_foreign_origin_is_refused() {
        for origin in ["https://evil.example", "http://127.0.0.1:9999", "null"] {
            let req = Request {
                origin: Some(origin),
                ..api("POST", "/api/remove")
            };
            assert_eq!(guard().check(&req), Err(Refusal::ForeignOrigin), "{origin}");
        }
    }

    #[test]
    fn changes_need_post_and_json() {
        for method in ["PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"] {
            assert_eq!(
                guard().check(&api(method, "/api/remove")),
                Err(Refusal::MethodNotAllowed),
                "{method}"
            );
        }
        for content_type in [
            None,
            Some("text/plain"),
            Some("application/x-www-form-urlencoded"),
            Some("multipart/form-data"),
        ] {
            let req = Request {
                content_type,
                ..api("POST", "/api/remove")
            };
            assert_eq!(
                guard().check(&req),
                Err(Refusal::NotJson),
                "{content_type:?}"
            );
        }
        let charset = Request {
            content_type: Some("application/json; charset=utf-8"),
            ..api("POST", "/api/remove")
        };
        assert_eq!(guard().check(&charset), Ok(Verdict::Change));
    }

    #[test]
    fn assets_need_only_the_right_host() {
        let page = Request {
            authorization: None,
            content_type: None,
            origin: None,
            ..api("GET", "/")
        };
        assert_eq!(guard().check(&page), Ok(Verdict::Asset));
        let posted = Request {
            method: "POST",
            ..page
        };
        assert_eq!(guard().check(&posted), Err(Refusal::MethodNotAllowed));
        let with_body = Request {
            has_body: true,
            ..page
        };
        assert_eq!(guard().check(&with_body), Err(Refusal::UnexpectedBody));
    }

    #[test]
    fn token_comparison_handles_lengths() {
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
        assert!(!constant_time_eq(b"abc", b"abcd"));
        assert!(!constant_time_eq(b"", b"a"));
    }
}
