//! Access tokens for an upstream MCP server, from the OAuth 2.1
//! `client_credentials` grant (#793, phase 4).
//!
//! The proxy is the OAuth client here: it authenticates to the token
//! endpoint with its client id and secret, and sends the access token it gets
//! to the upstream as `Authorization: Bearer <token>`.
//!
//! Bounded as the key set fetch of a route's `authorization` is
//! ([`crate::agentic::oauth::jwks`]), whose HTTP client it shares:
//!
//! - a request takes at most [`FETCH_TIMEOUT`], reads at most
//!   [`MAX_TOKEN_RESPONSE_BYTES`] and follows no redirect; the token endpoint
//!   is `https`, or `http` to a loopback host (checked with the
//!   configuration);
//! - a token is cached and refreshed at [`REFRESH_AT`] of its lifetime, by
//!   one request however many callers need it at once (they wait for it);
//! - a failed request is not repeated for [`FIRST_RETRY`], doubling to
//!   [`MAX_RETRY`], so an outage of the authorization server is not answered
//!   with a flood of token requests;
//! - while the cached token has not expired a failed refresh keeps it in use;
//!   once it has, every request to the upstream is refused until a token is
//!   obtained. Nothing is ever sent without one.
//!
//! The client secret and every token are kept out of `Debug`, logs, errors
//! and metrics. Errors carry the HTTP status and the OAuth `error` code of a
//! refusal, never a body.

use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use http::HeaderValue;
use parking_lot::Mutex;
use tracing::{debug, info, warn};
use zentinel_common::observability::RequestMetrics;
use zentinel_config::agentic::{McpClientAuth, McpClientCredentials};

use crate::agentic::oauth::jwks::{client, read_bounded};

/// How long one token request may take.
pub const FETCH_TIMEOUT: Duration = Duration::from_secs(5);
/// Largest token response read.
pub const MAX_TOKEN_RESPONSE_BYTES: usize = 64 * 1024;
/// The fraction of a token's lifetime after which it is refreshed.
pub const REFRESH_AT: f64 = 0.8;
/// The lifetime assumed for a token whose response has no `expires_in`.
pub const DEFAULT_LIFETIME: Duration = Duration::from_secs(300);
/// The longest lifetime believed, whatever `expires_in` says.
pub const MAX_LIFETIME: Duration = Duration::from_secs(24 * 60 * 60);
/// How long before its expiry a token stops being sent, at most: it has to
/// reach the upstream and be checked there before it expires.
const EXPIRY_MARGIN: Duration = Duration::from_secs(5);
/// First pause after a failed token request; doubled up to [`MAX_RETRY`].
pub const FIRST_RETRY: Duration = Duration::from_secs(1);
/// Longest pause between token requests while they fail.
pub const MAX_RETRY: Duration = Duration::from_secs(30);
/// Least time between two tokens dropped because the upstream refused them.
pub const REJECT_INTERVAL: Duration = Duration::from_secs(10);
/// Longest OAuth `error` code repeated in a message.
const MAX_ERROR_CODE: usize = 64;

/// A client secret. Its `Debug` prints nothing of it.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(String);

impl Secret {
    pub(super) fn new(value: String) -> Self {
        Self(value)
    }

    fn expose(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("<redacted>")
    }
}

/// No token can be sent: none is cached that has not expired, and none
/// could be obtained.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unavailable {
    /// Why, without any secret: the HTTP status, OAuth error code or
    /// transport error of the last request, or that requests are paused.
    pub reason: String,
}

impl std::fmt::Display for Unavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "no upstream access token: {}", self.reason)
    }
}

impl std::error::Error for Unavailable {}

/// A token and its schedule.
struct Token {
    /// `Bearer <access token>`, marked sensitive.
    value: HeaderValue,
    /// When to ask for the next one.
    refresh_at: Instant,
    /// When to stop sending this one.
    usable_until: Instant,
}

/// What the single fetch slot remembers between requests.
#[derive(Default)]
struct FetchState {
    /// No request before this, after a failure.
    paused_until: Option<Instant>,
    /// The pause after the next failure.
    backoff: Option<Duration>,
    /// Why the last request failed, for callers refused during the pause.
    last_error: Option<String>,
}

/// The tokens of one `client-credentials` source.
pub struct TokenSource {
    /// The upstream's configured id: a metric label, and named in messages.
    upstream: String,
    grant: McpClientCredentials,
    secret: Secret,
    cached: Mutex<Option<Arc<Token>>>,
    /// Held while a token is requested, so concurrent callers wait for that
    /// request instead of making their own.
    fetch: tokio::sync::Mutex<FetchState>,
    last_reject: Mutex<Option<Instant>>,
    metrics: OnceLock<Arc<RequestMetrics>>,
}

impl std::fmt::Debug for TokenSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokenSource")
            .field("upstream", &self.upstream)
            .field("token_endpoint", &self.grant.token_endpoint)
            .field("client_id", &self.grant.client_id)
            .field("client_secret", &self.secret)
            .field("token", &self.cached.lock().as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

impl TokenSource {
    pub(super) fn new(upstream: &str, grant: McpClientCredentials, secret: Secret) -> Self {
        Self {
            upstream: upstream.to_string(),
            grant,
            secret,
            cached: Mutex::new(None),
            fetch: tokio::sync::Mutex::new(FetchState::default()),
            last_reject: Mutex::new(None),
            metrics: OnceLock::new(),
        }
    }

    pub(super) fn set_metrics(&self, metrics: &Arc<RequestMetrics>) {
        let _ = self.metrics.set(Arc::clone(metrics));
    }

    /// Same upstream, same settings, same secret.
    pub(super) fn same_as(&self, other: &Self) -> bool {
        self.upstream == other.upstream && self.grant == other.grant && self.secret == other.secret
    }

    /// The cached token, if it may still be sent.
    fn usable(&self, now: Instant) -> Option<Arc<Token>> {
        self.cached
            .lock()
            .as_ref()
            .filter(|t| now < t.usable_until)
            .cloned()
    }

    /// `Bearer <token>`: the cached one, or a new one when none is cached or
    /// the cached one is due for a refresh.
    pub async fn token(&self) -> Result<HeaderValue, Unavailable> {
        let now = Instant::now();
        if let Some(t) = self.usable(now).filter(|t| now < t.refresh_at) {
            return Ok(t.value.clone());
        }

        // One request at a time. A caller that waited here finds the token
        // the request it waited for obtained, or the pause it left.
        let mut state = self.fetch.lock().await;
        let now = Instant::now();
        let cached = self.usable(now);
        if let Some(t) = cached.as_ref().filter(|t| now < t.refresh_at) {
            return Ok(t.value.clone());
        }
        if state.paused_until.is_some_and(|until| now < until) {
            return match cached {
                Some(t) => Ok(t.value.clone()),
                None => Err(Unavailable {
                    reason: state
                        .last_error
                        .clone()
                        .unwrap_or_else(|| "token requests are paused".to_string()),
                }),
            };
        }

        match self.request().await {
            Ok((value, lifetime)) => {
                let now = Instant::now();
                let token = Arc::new(schedule(value.clone(), now, lifetime));
                let first = self.cached.lock().replace(token).is_none();
                *state = FetchState::default();
                self.record("success");
                if first {
                    info!(
                        upstream = %self.upstream,
                        token_endpoint = %self.grant.token_endpoint,
                        expires_in_secs = lifetime.as_secs(),
                        "Upstream MCP access token obtained"
                    );
                } else {
                    debug!(
                        upstream = %self.upstream,
                        expires_in_secs = lifetime.as_secs(),
                        "Upstream MCP access token refreshed"
                    );
                }
                Ok(value)
            }
            Err(e) => {
                self.record("failure");
                let backoff = state.backoff.unwrap_or(FIRST_RETRY);
                state.paused_until = Some(Instant::now() + backoff);
                state.backoff = Some((backoff * 2).min(MAX_RETRY));
                state.last_error = Some(e.clone());
                warn!(
                    upstream = %self.upstream,
                    token_endpoint = %self.grant.token_endpoint,
                    error = %e,
                    retry_in_secs = backoff.as_secs(),
                    kept_previous_token = cached.is_some(),
                    "Upstream MCP access token request failed"
                );
                match cached {
                    Some(t) => Ok(t.value.clone()),
                    None => Err(Unavailable { reason: e }),
                }
            }
        }
    }

    /// Drop `sent` because the upstream refused it, if it is still the token
    /// held and no token was dropped in the last [`REJECT_INTERVAL`].
    pub fn reject(&self, sent: &HeaderValue) -> bool {
        let now = Instant::now();
        {
            let mut last = self.last_reject.lock();
            if last.is_some_and(|t| now.duration_since(t) < REJECT_INTERVAL) {
                return false;
            }
            let mut cached = self.cached.lock();
            if cached.as_ref().is_none_or(|t| t.value != *sent) {
                return false;
            }
            *cached = None;
            *last = Some(now);
        }
        warn!(
            upstream = %self.upstream,
            "Upstream MCP server refused the access token as invalid; a new one will be requested"
        );
        true
    }

    fn record(&self, result: &str) {
        if let Some(m) = self.metrics.get() {
            m.record_mcp_upstream_token_fetch(&self.upstream, result);
        }
    }

    /// Ask the token endpoint for a token.
    async fn request(&self) -> Result<(HeaderValue, Duration), String> {
        let (body, basic) = request_body(&self.grant, &self.secret);
        let mut req = client()
            .post(&self.grant.token_endpoint)
            .timeout(FETCH_TIMEOUT)
            .header("content-type", "application/x-www-form-urlencoded")
            .header("accept", "application/json")
            .body(body);
        if let Some(basic) = basic {
            req = req.header("authorization", basic);
        }
        let mut resp = req.send().await.map_err(transport_error)?;
        let status = resp.status();
        let body = read_bounded(&mut resp, MAX_TOKEN_RESPONSE_BYTES)
            .await
            .map_err(|e| format!("HTTP {status}: {e}"))?;
        if status != reqwest::StatusCode::OK {
            return Err(match oauth_error(&body) {
                Some(code) => format!("HTTP {status}, error \"{code}\""),
                None => format!("HTTP {status}"),
            });
        }
        parse_token_response(&body)
    }
}

/// A transport error, without the URL's query (there is none to leak, but a
/// `reqwest` error prints the URL, which is configuration and fine).
fn transport_error(e: reqwest::Error) -> String {
    if e.is_timeout() {
        format!("timed out after {}s", FETCH_TIMEOUT.as_secs())
    } else if e.is_connect() {
        "could not connect".to_string()
    } else {
        e.without_url().to_string()
    }
}

/// When to refresh and when to stop sending a token obtained at `now`.
fn schedule(value: HeaderValue, now: Instant, lifetime: Duration) -> Token {
    let margin = EXPIRY_MARGIN.min(lifetime / 10);
    Token {
        value,
        refresh_at: now + lifetime.mul_f64(REFRESH_AT),
        usable_until: now + lifetime - margin,
    }
}

/// The form body of a token request, and the `Authorization` header that
/// goes with it (`client_secret_basic`), or none (`client_secret_post`).
///
/// RFC 6749 §2.3.1: for Basic authentication the client id and secret are
/// each form-urlencoded before they are joined and base64-encoded.
fn request_body(grant: &McpClientCredentials, secret: &Secret) -> (String, Option<HeaderValue>) {
    let mut form = url::form_urlencoded::Serializer::new(String::new());
    form.append_pair("grant_type", "client_credentials");
    if !grant.scopes.is_empty() {
        form.append_pair("scope", &grant.scopes.join(" "));
    }
    if let Some(resource) = &grant.resource {
        form.append_pair("resource", resource);
    }
    let basic = match grant.client_auth {
        McpClientAuth::Post => {
            form.append_pair("client_id", &grant.client_id);
            form.append_pair("client_secret", secret.expose());
            None
        }
        McpClientAuth::Basic => {
            let encode =
                |v: &str| url::form_urlencoded::byte_serialize(v.as_bytes()).collect::<String>();
            let pair = format!("{}:{}", encode(&grant.client_id), encode(secret.expose()));
            HeaderValue::from_str(&format!("Basic {}", STANDARD.encode(pair)))
                .ok()
                .map(|mut v| {
                    v.set_sensitive(true);
                    v
                })
        }
    };
    (form.finish(), basic)
}

/// The OAuth `error` code of a refusal (RFC 6749 §5.2), if the body has a
/// usable one: short, and only the characters the RFC allows.
fn oauth_error(body: &[u8]) -> Option<String> {
    let doc: serde_json::Value = serde_json::from_slice(body).ok()?;
    let code = doc.get("error")?.as_str()?;
    (!code.is_empty()
        && code.len() <= MAX_ERROR_CODE
        && code
            .bytes()
            .all(|b| matches!(b, 0x20..=0x21 | 0x23..=0x5B | 0x5D..=0x7E)))
    .then(|| code.to_string())
}

/// Read a successful token response (RFC 6749 §5.1): an `access_token`,
/// a `token_type` of `Bearer` (in any case), and `expires_in` if given.
///
/// Returns `Bearer <access token>`, marked sensitive, and the lifetime.
/// Errors name what is wrong, never the token.
pub fn parse_token_response(body: &[u8]) -> Result<(HeaderValue, Duration), String> {
    let doc: serde_json::Value =
        serde_json::from_slice(body).map_err(|_| "the token response is not JSON".to_string())?;
    let token = doc
        .get("access_token")
        .and_then(serde_json::Value::as_str)
        .ok_or("the token response has no access_token")?;
    if token.is_empty() || !token.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return Err("the access_token is empty or not one token".to_string());
    }
    match doc.get("token_type").and_then(serde_json::Value::as_str) {
        Some(t) if t.eq_ignore_ascii_case("bearer") => {}
        Some(t) => {
            let shown: String = t.chars().take(MAX_ERROR_CODE).collect();
            return Err(format!(
                "the token_type is \"{shown}\"; only Bearer tokens can be sent"
            ));
        }
        None => return Err("the token response has no token_type".to_string()),
    }
    let lifetime = match doc.get("expires_in") {
        None | Some(serde_json::Value::Null) => DEFAULT_LIFETIME,
        Some(v) => {
            // A number, as the RFC says; some servers send a numeric string.
            let secs = v
                .as_u64()
                .or_else(|| v.as_f64().filter(|f| *f >= 0.0).map(|f| f as u64))
                .or_else(|| v.as_str().and_then(|s| s.trim().parse::<u64>().ok()))
                .ok_or("the expires_in is not a number of seconds")?;
            if secs == 0 {
                return Err("the expires_in is 0: the token has already expired".to_string());
            }
            Duration::from_secs(secs).min(MAX_LIFETIME)
        }
    };
    let mut value = HeaderValue::from_str(&format!("Bearer {token}"))
        .map_err(|_| "the access_token is not a header value".to_string())?;
    value.set_sensitive(true);
    Ok((value, lifetime))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &str = "s3cr3t:with/odd chars";
    const TOKEN: &str = "at-0123456789";

    fn grant(auth: McpClientAuth) -> McpClientCredentials {
        McpClientCredentials {
            token_endpoint: "https://auth.example.com/token".into(),
            client_id: "gw client".into(),
            client_secret_env: Some("X".into()),
            scopes: vec!["mcp:call".into(), "mcp:list".into()],
            resource: Some("https://up.example.com/mcp".into()),
            client_auth: auth,
            ..McpClientCredentials::default()
        }
    }

    #[test]
    fn a_basic_request_encodes_the_client_in_the_header_and_not_the_body() {
        let (body, basic) = request_body(&grant(McpClientAuth::Basic), &Secret::new(SECRET.into()));
        assert_eq!(
            body,
            "grant_type=client_credentials&scope=mcp%3Acall+mcp%3Alist\
             &resource=https%3A%2F%2Fup.example.com%2Fmcp"
        );
        let basic = basic.expect("basic header");
        assert!(basic.is_sensitive());
        let encoded = basic.to_str().unwrap().strip_prefix("Basic ").unwrap();
        let decoded = String::from_utf8(STANDARD.decode(encoded).unwrap()).unwrap();
        assert_eq!(decoded, "gw+client:s3cr3t%3Awith%2Fodd+chars");
    }

    #[test]
    fn a_post_request_puts_the_client_in_the_body() {
        let (body, basic) = request_body(&grant(McpClientAuth::Post), &Secret::new("pw".into()));
        assert!(basic.is_none());
        assert!(
            body.ends_with("&client_id=gw+client&client_secret=pw"),
            "{body}"
        );
    }

    #[test]
    fn a_token_response_is_read() {
        let (value, lifetime) = parse_token_response(
            format!(r#"{{"access_token":"{TOKEN}","token_type":"bearer","expires_in":120}}"#)
                .as_bytes(),
        )
        .unwrap();
        assert_eq!(value.to_str().unwrap(), format!("Bearer {TOKEN}"));
        assert!(value.is_sensitive());
        assert_eq!(lifetime, Duration::from_secs(120));

        let (_, lifetime) = parse_token_response(
            format!(r#"{{"access_token":"{TOKEN}","token_type":"Bearer","expires_in":"60"}}"#)
                .as_bytes(),
        )
        .unwrap();
        assert_eq!(lifetime, Duration::from_secs(60));
        let (_, lifetime) = parse_token_response(
            format!(r#"{{"access_token":"{TOKEN}","token_type":"BEARER"}}"#).as_bytes(),
        )
        .unwrap();
        assert_eq!(lifetime, DEFAULT_LIFETIME);
        let (_, lifetime) = parse_token_response(
            format!(r#"{{"access_token":"{TOKEN}","token_type":"Bearer","expires_in":999999999}}"#)
                .as_bytes(),
        )
        .unwrap();
        assert_eq!(lifetime, MAX_LIFETIME);
    }

    #[test]
    fn an_unusable_token_response_is_refused_without_repeating_the_token() {
        for (body, expected) in [
            ("not json".to_string(), "not JSON"),
            (r#"{"token_type":"Bearer"}"#.to_string(), "no access_token"),
            (format!(r#"{{"access_token":"{TOKEN}"}}"#), "no token_type"),
            (
                format!(r#"{{"access_token":"{TOKEN}","token_type":"DPoP"}}"#),
                "only Bearer",
            ),
            (
                format!(r#"{{"access_token":"{TOKEN} x","token_type":"Bearer"}}"#),
                "not one token",
            ),
            (
                format!(r#"{{"access_token":"{TOKEN}","token_type":"Bearer","expires_in":0}}"#),
                "already expired",
            ),
            (
                format!(
                    r#"{{"access_token":"{TOKEN}","token_type":"Bearer","expires_in":"soon"}}"#
                ),
                "not a number",
            ),
        ] {
            let e = parse_token_response(body.as_bytes()).unwrap_err();
            assert!(e.contains(expected), "{body}: {e}");
            assert!(!e.contains(TOKEN), "{e}");
        }
    }

    #[test]
    fn only_a_well_formed_oauth_error_code_is_repeated() {
        assert_eq!(
            oauth_error(br#"{"error":"invalid_client","error_description":"x"}"#).as_deref(),
            Some("invalid_client")
        );
        assert_eq!(oauth_error(br#"{"error":"a\"b"}"#), None);
        assert_eq!(
            oauth_error(format!(r#"{{"error":"{}"}}"#, "x".repeat(65)).as_bytes()),
            None
        );
        assert_eq!(oauth_error(b"<html>"), None);
    }

    #[test]
    fn a_token_is_refreshed_before_it_expires_and_dropped_just_before() {
        let now = Instant::now();
        let t = schedule(
            HeaderValue::from_static("Bearer x"),
            now,
            Duration::from_secs(100),
        );
        assert_eq!(t.refresh_at, now + Duration::from_secs(80));
        assert_eq!(t.usable_until, now + Duration::from_secs(95));
        let t = schedule(
            HeaderValue::from_static("Bearer x"),
            now,
            Duration::from_secs(10),
        );
        assert_eq!(t.refresh_at, now + Duration::from_secs(8));
        assert_eq!(t.usable_until, now + Duration::from_secs(9));
    }

    #[test]
    fn debug_never_prints_the_secret_or_a_token() {
        let source = TokenSource::new(
            "up",
            grant(McpClientAuth::Basic),
            Secret::new(SECRET.into()),
        );
        *source.cached.lock() = Some(Arc::new(schedule(
            HeaderValue::from_str(&format!("Bearer {TOKEN}")).unwrap(),
            Instant::now(),
            Duration::from_secs(60),
        )));
        let debug = format!("{source:?}");
        assert!(!debug.contains("s3cr3t"), "{debug}");
        assert!(!debug.contains(TOKEN), "{debug}");
        assert!(debug.contains("redacted"), "{debug}");
        assert!(debug.contains("auth.example.com"), "{debug}");
    }

    #[test]
    fn a_rejected_token_is_dropped_once_per_interval_and_only_if_still_held() {
        let source = TokenSource::new(
            "up",
            grant(McpClientAuth::Basic),
            Secret::new(SECRET.into()),
        );
        let held = HeaderValue::from_static("Bearer held");
        let set = |v: &HeaderValue| {
            *source.cached.lock() = Some(Arc::new(schedule(
                v.clone(),
                Instant::now(),
                Duration::from_secs(60),
            )))
        };
        set(&held);
        assert!(!source.reject(&HeaderValue::from_static("Bearer older")));
        assert!(source.usable(Instant::now()).is_some());
        assert!(source.reject(&held));
        assert!(source.usable(Instant::now()).is_none());
        set(&held);
        assert!(!source.reject(&held), "a second drop within the interval");
        assert!(source.usable(Instant::now()).is_some());
    }

    #[test]
    fn sources_are_the_same_only_with_the_same_settings_and_secret() {
        let a = TokenSource::new("up", grant(McpClientAuth::Basic), Secret::new("a".into()));
        let b = TokenSource::new("up", grant(McpClientAuth::Basic), Secret::new("a".into()));
        let c = TokenSource::new("up", grant(McpClientAuth::Basic), Secret::new("b".into()));
        let d = TokenSource::new("up", grant(McpClientAuth::Post), Secret::new("a".into()));
        let e = TokenSource::new(
            "other",
            grant(McpClientAuth::Basic),
            Secret::new("a".into()),
        );
        assert!(a.same_as(&b));
        assert!(!a.same_as(&c));
        assert!(!a.same_as(&d));
        assert!(!a.same_as(&e));
    }

    /// A token endpoint that answers every request after a delay, counting
    /// them, so concurrent callers can be seen to share one request.
    async fn token_endpoint(
        status: u16,
        expires_in: u64,
    ) -> (String, Arc<std::sync::atomic::AtomicUsize>) {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let count = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&count);
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    return;
                };
                let counter = Arc::clone(&counter);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let _ = sock.read(&mut buf).await;
                    let n = counter.fetch_add(1, Ordering::SeqCst) + 1;
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    let body = format!(
                        r#"{{"access_token":"tok-{n}","token_type":"Bearer","expires_in":{expires_in}}}"#
                    );
                    let resp = format!(
                        "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\n\
                         content-length: {}\r\nconnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });
        (format!("http://{addr}/token"), count)
    }

    fn source_for(endpoint: &str) -> TokenSource {
        TokenSource::new(
            "up",
            McpClientCredentials {
                token_endpoint: endpoint.to_string(),
                client_id: "gw".into(),
                client_secret_env: Some("X".into()),
                ..McpClientCredentials::default()
            },
            Secret::new("pw".into()),
        )
    }

    #[tokio::test]
    async fn concurrent_callers_share_one_request() {
        use std::sync::atomic::Ordering;
        let (endpoint, count) = token_endpoint(200, 3600).await;
        let source = Arc::new(source_for(&endpoint));
        let calls = (0..16).map(|_| {
            let source = Arc::clone(&source);
            tokio::spawn(async move { source.token().await })
        });
        for r in futures::future::join_all(calls).await {
            assert_eq!(r.unwrap().unwrap().to_str().unwrap(), "Bearer tok-1");
        }
        assert_eq!(count.load(Ordering::SeqCst), 1);
        // And cached afterwards.
        source.token().await.unwrap();
        assert_eq!(count.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn a_failing_endpoint_is_paused_rather_than_hammered() {
        use std::sync::atomic::Ordering;
        let (endpoint, count) = token_endpoint(500, 3600).await;
        let source = Arc::new(source_for(&endpoint));
        let calls = (0..8).map(|_| {
            let source = Arc::clone(&source);
            tokio::spawn(async move { source.token().await })
        });
        for r in futures::future::join_all(calls).await {
            let e = r.unwrap().unwrap_err();
            assert!(e.reason.contains("500"), "{e}");
        }
        assert_eq!(count.load(Ordering::SeqCst), 1);
    }
}
