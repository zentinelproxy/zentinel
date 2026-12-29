//! Talking MCP to an upstream on the gateway's own behalf.
//!
//! A multiplexing route cannot be served by forwarding. `tools/list` has to ask
//! every upstream and merge what comes back, which is N requests where proxying
//! makes one; and the merged answer is something the gateway composes rather
//! than relays. So for these routes Zentinel stops forwarding and originates —
//! the same inversion [#443] identifies for serving MCP generally, arriving
//! early and in a much narrower form.
//!
//! **What that costs, stated plainly:** these requests do not use Pingora's
//! connection pool, its retry policy, or its per-peer TLS settings. They *do*
//! still go through the route's `UpstreamPool`, so load balancing, service
//! discovery and health checking all apply — a fan-out reaches the same targets
//! a proxied request would. Putting tool calls back on the proxy path, and
//! keeping only the listing fan-out here, is a worthwhile follow-up; it needs
//! body-driven peer selection, which is a larger change than this.
//!
//! [#443]: https://github.com/zentinelproxy/zentinel/issues/443

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use serde_json::Value;

use super::credentials::Credential;
use super::mcp;

/// Protocol revision the gateway announces upstream.
pub const PROTOCOL_VERSION: &str = "2026-07-28";

/// Header carrying a session, in the casing the spec uses.
pub const SESSION_HEADER: &str = "Mcp-Session-Id";

/// How long any single upstream call may take.
const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(10);

/// Largest upstream response the gateway will read.
const MAX_RESPONSE_BYTES: usize = 1024 * 1024;

/// The `_meta` keys a 2026-07-28 request carries (2026-07-28, Base Protocol,
/// "Per-request protocol fields": `protocolVersion` and `clientCapabilities`
/// are required on every request, `clientInfo` "SHOULD" be included).
const META_PROTOCOL_VERSION: &str = "io.modelcontextprotocol/protocolVersion";
const META_CLIENT_CAPABILITIES: &str = "io.modelcontextprotocol/clientCapabilities";
pub const META_CLIENT_INFO: &str = "io.modelcontextprotocol/clientInfo";

/// The JSON-RPC error codes 2026-07-28 defines (Base Protocol, Error Codes),
/// and the one it pins an HTTP status to for unknown methods.
const HEADER_MISMATCH: i64 = -32020;
const MISSING_REQUIRED_CLIENT_CAPABILITY: i64 = -32021;
const UNSUPPORTED_PROTOCOL_VERSION: i64 = -32022;
const METHOD_NOT_FOUND: i64 = -32601;

/// What the gateway agreed with one upstream, carried in the client's
/// session token.
///
/// `revision` is the protocol revision every request to that upstream is
/// sent on: the one the upstream answered `initialize` with (2025-11-25,
/// lifecycle: "If the server supports the requested protocol version, it
/// MUST respond with the same version. Otherwise, the server MUST respond
/// with another protocol version it supports"), or `2026-07-28` for an
/// upstream that speaks it and has no handshake. `session` is the
/// `Mcp-Session-Id` the upstream issued, if it issued one; a 2026-07-28
/// upstream never does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpstreamState {
    /// The revision requests are sent on.
    pub revision: String,
    /// The upstream's session, on revisions that have sessions.
    pub session: Option<String>,
}

impl UpstreamState {
    /// An upstream spoken to on 2026-07-28: no handshake, no session.
    pub fn modern() -> Self {
        Self {
            revision: PROTOCOL_VERSION.to_string(),
            session: None,
        }
    }

    /// Whether requests carry their metadata in `_meta` (2026-07-28 and
    /// later) rather than relying on an `initialize` handshake.
    pub fn is_modern(&self) -> bool {
        mcp::version_is_validated(&self.revision)
    }

    /// `<revision>` or `<revision> <session>`, for the session token.
    ///
    /// A space separates them because neither can contain one: a revision is
    /// `YYYY-MM-DD`, and a session ID "MUST only contain visible ASCII
    /// characters (ranging from 0x21 to 0x7E)" (2025-11-25, Streamable HTTP,
    /// Session Management).
    pub fn encode(&self) -> String {
        match &self.session {
            Some(s) => format!("{} {s}", self.revision),
            None => self.revision.clone(),
        }
    }

    /// The inverse of [`Self::encode`]. `None` for anything that is not a
    /// revision optionally followed by a session.
    pub fn decode(value: &str) -> Option<Self> {
        let (revision, session) = match value.split_once(' ') {
            Some((r, s)) => (r, Some(s)),
            None => (value, None),
        };
        if !mcp::looks_dated(revision) {
            return None;
        }
        let session = match session {
            Some(s) if is_session_id(s) => Some(s.to_string()),
            Some(_) => return None,
            None => None,
        };
        Some(Self {
            revision: revision.to_string(),
            session,
        })
    }
}

/// Whether a value is a usable session ID: non-empty visible ASCII.
pub fn is_session_id(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

/// What an upstream said.
pub struct UpstreamReply {
    /// The JSON-RPC document.
    pub doc: Value,
    /// A session ID the upstream issued, if it did.
    pub session: Option<String>,
}

/// Why a call to an upstream did not produce a usable reply.
#[derive(Debug)]
pub enum GatewayError {
    /// The upstream could not be reached or did not answer in time.
    Unreachable(String),
    /// The upstream answered with an HTTP error status. `error` is the
    /// JSON-RPC error object in the body, if there was one.
    Refused {
        /// The HTTP status.
        status: u16,
        /// The JSON-RPC `error` member of the body, if it had one.
        error: Option<Value>,
    },
    /// The upstream answered, but not with a JSON-RPC document.
    Malformed(String),
}

impl std::fmt::Display for GatewayError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unreachable(e) => write!(f, "upstream unreachable: {e}"),
            Self::Refused { status, error } => {
                write!(f, "upstream refused the request: HTTP {status}")?;
                if let Some(e) = error {
                    write!(f, " {e}")?;
                }
                Ok(())
            }
            Self::Malformed(e) => write!(f, "upstream reply not usable: {e}"),
        }
    }
}

impl std::error::Error for GatewayError {}

impl GatewayError {
    /// The JSON-RPC error code the upstream refused with, if any.
    fn code(&self) -> Option<i64> {
        match self {
            Self::Refused { error, .. } => error.as_ref()?.get("code")?.as_i64(),
            _ => None,
        }
    }

    /// Whether the upstream says it does not implement the method: `-32601`
    /// (2026-07-28 sends it with `404`).
    pub fn is_method_not_found(&self) -> bool {
        self.code() == Some(METHOD_NOT_FOUND)
    }

    /// Whether what the gateway holds for this upstream has probably gone
    /// stale, so that reconnecting and asking once more could succeed.
    ///
    /// `404` is how a 2025 server says a session ended: it "MUST respond to
    /// requests containing that session ID with HTTP 404 Not Found", and the
    /// client "MUST start a new session" (2025-11-25, Session Management).
    /// `400` is how it refuses a request without one ("Servers that require a
    /// session ID SHOULD respond to requests without an `MCP-Session-Id`
    /// header (other than initialization) with HTTP 400 Bad Request") or on a
    /// revision it does not support. A `404` carrying `-32601` is a 2026-07-28
    /// server saying it lacks the method, which reconnecting does not change.
    pub fn warrants_reconnect(&self) -> bool {
        matches!(
            self,
            Self::Refused {
                status: 400 | 404,
                ..
            }
        ) && !self.is_method_not_found()
    }
}

/// The HTTP client used for gateway-originated MCP calls.
///
/// One client, built once: it owns a connection pool, and building one per
/// request would open a fresh connection to every upstream on every fan-out.
pub fn client() -> &'static reqwest::Client {
    static CLIENT: OnceLock<reqwest::Client> = OnceLock::new();
    CLIENT.get_or_init(|| {
        reqwest::Client::builder()
            .timeout(UPSTREAM_TIMEOUT)
            .build()
            .unwrap_or_default()
    })
}

/// An upstream MCP endpoint the gateway talks to: its URL, and the
/// credential the route's configuration gives it, if any
/// ([`super::credentials`]).
///
/// Every request the gateway originates to it -- the era probe, the
/// `initialize` handshake and its notification, listings, forwarded
/// notifications -- carries the credential, exactly as a proxied call to
/// the same upstream does. Its `Debug` says whether there is a credential,
/// never what it is.
#[derive(Clone)]
pub struct Endpoint {
    url: String,
    credential: Option<Arc<Credential>>,
}

impl std::fmt::Debug for Endpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Endpoint")
            .field("url", &self.url)
            .field("credential", &self.credential.as_ref().map(|c| c.source()))
            .finish()
    }
}

impl Endpoint {
    /// An endpoint at `url`, sent `credential` when there is one.
    pub fn new(url: String, credential: Option<Arc<Credential>>) -> Self {
        Self { url, credential }
    }

    /// The URL requests are POSTed to.
    pub fn url(&self) -> &str {
        &self.url
    }
}

/// What came back from one POST, before it is judged.
struct Raw {
    status: u16,
    session: Option<String>,
    text: String,
}

/// POST one JSON-RPC message with the given MCP headers.
///
/// The credential's current token is taken for every POST
/// ([`Credential::bearer`], from its cache), so a token renewed during a
/// fan-out is used from then on. Without a token nothing is sent.
///
/// An upstream that refuses the endpoint's access token as invalid (`401`
/// with `WWW-Authenticate: Bearer error="invalid_token"`) gets the message
/// once more with a new token, when the credential is a grant that drops
/// the refused token ([`Credential::reject`]). Sending it again is safe: a
/// request refused for its token was not processed, and the gateway only
/// originates handshakes, listings and notifications.
async fn post(
    to: &Endpoint,
    body: &Value,
    headers: &[(&'static str, String)],
) -> Result<Raw, GatewayError> {
    let mut retried = false;
    loop {
        let bearer = match &to.credential {
            None => None,
            Some(credential) => Some(
                credential
                    .bearer()
                    .await
                    .map_err(|e| GatewayError::Unreachable(e.to_string()))?,
            ),
        };
        let (raw, invalid_token) = post_once(to, body, headers, bearer.as_ref()).await?;
        if invalid_token && !retried {
            if let (Some(credential), Some(sent)) = (&to.credential, &bearer) {
                if credential.reject(sent) {
                    retried = true;
                    continue;
                }
            }
        }
        return Ok(raw);
    }
}

/// One POST. Returns what came back, and whether it refused the bearer
/// token as invalid.
async fn post_once(
    to: &Endpoint,
    body: &Value,
    headers: &[(&'static str, String)],
    bearer: Option<&http::HeaderValue>,
) -> Result<(Raw, bool), GatewayError> {
    let mut req = client()
        .post(to.url())
        .header("content-type", "application/json")
        // Both framings, because a Streamable HTTP server may answer either and
        // a gateway that accepted only one would fail against conforming
        // servers.
        .header("accept", "application/json, text/event-stream");
    for (name, value) in headers {
        req = req.header(*name, value.as_str());
    }
    if let Some(bearer) = bearer {
        req = req.header(super::credentials::HEADER, bearer.clone());
    }

    let resp = req
        .json(body)
        .send()
        .await
        .map_err(|e| GatewayError::Unreachable(e.to_string()))?;

    let status = resp.status().as_u16();
    let invalid_token = status == 401
        && resp
            .headers()
            .get_all("www-authenticate")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .any(super::credentials::says_invalid_token);
    let session = resp
        .headers()
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let text = resp
        .text()
        .await
        .map_err(|e| GatewayError::Unreachable(e.to_string()))?;
    if text.len() > MAX_RESPONSE_BYTES {
        return Err(GatewayError::Malformed(format!(
            "reply is {} bytes, over the {MAX_RESPONSE_BYTES} limit",
            text.len()
        )));
    }
    Ok((
        Raw {
            status,
            session,
            text,
        },
        invalid_token,
    ))
}

/// Turn a POST's outcome into a reply, or into the refusal it was.
fn judge(raw: Raw) -> Result<UpstreamReply, GatewayError> {
    if !(200..300).contains(&raw.status) {
        let error = parse_reply(&raw.text)
            .ok()
            .and_then(|d| d.get("error").cloned());
        return Err(GatewayError::Refused {
            status: raw.status,
            error,
        });
    }
    Ok(UpstreamReply {
        doc: parse_reply(&raw.text)?,
        session: raw.session,
    })
}

/// Send one JSON-RPC request to an upstream on the revision agreed with it,
/// and read its reply.
///
/// The body is completed with what that revision requires
/// ([`prepare_request`]) and sent with its headers ([`request_headers`]).
pub async fn call(
    to: &Endpoint,
    body: &Value,
    state: &UpstreamState,
) -> Result<UpstreamReply, GatewayError> {
    let mut body = body.clone();
    prepare_request(&mut body, state);
    let headers = request_headers(&body, state);
    judge(post(to, &body, &headers).await?)
}

/// Complete a request for the revision agreed with its upstream.
///
/// On 2026-07-28 every request carries its metadata in `_meta`: "fields
/// marked as required MUST be included on every request", which are
/// `io.modelcontextprotocol/protocolVersion` and
/// `io.modelcontextprotocol/clientCapabilities`, and clients "SHOULD include
/// `io.modelcontextprotocol/clientInfo`" (Base Protocol, `_meta`). The
/// version is set to the upstream's, which the header must match. A client
/// that sent its own capabilities keeps them, so input requests embedded in
/// a result (MRTR) still reach it; otherwise the gateway declares none, for
/// the reason [`initialize_body`] gives. Earlier revisions carry this in the
/// handshake, and their requests are left as they are.
pub fn prepare_request(body: &mut Value, state: &UpstreamState) {
    if !state.is_modern() {
        return;
    }
    let Some(obj) = body.as_object_mut() else {
        return;
    };
    if !obj.contains_key("id") {
        // A notification: 2026-07-28 "defines no client-to-server
        // notifications over Streamable HTTP".
        return;
    }
    let params = obj
        .entry("params")
        .or_insert_with(|| Value::Object(Default::default()));
    let Some(params) = params.as_object_mut() else {
        return;
    };
    let meta = params
        .entry("_meta")
        .or_insert_with(|| Value::Object(Default::default()));
    let Some(meta) = meta.as_object_mut() else {
        return;
    };
    meta.insert(
        META_PROTOCOL_VERSION.to_string(),
        Value::from(state.revision.clone()),
    );
    meta.entry(META_CLIENT_CAPABILITIES)
        .or_insert_with(|| serde_json::json!({}));
    meta.entry(META_CLIENT_INFO).or_insert_with(client_info);
}

/// The MCP headers a request to an upstream carries on the agreed revision.
///
/// - `MCP-Protocol-Version`, always. 2025-06-18 and later: the client "MUST
///   include the `MCP-Protocol-Version: <protocol-version>` HTTP header on
///   all subsequent requests", and it "SHOULD be the one negotiated during
///   initialization"; a server receiving "an invalid or unsupported
///   `MCP-Protocol-Version` [...] MUST respond with `400 Bad Request`".
///   2026-07-28: "Every POST request to the MCP endpoint MUST include an
///   `MCP-Protocol-Version` header", matching `_meta`.
/// - `Mcp-Method` and `Mcp-Name`, on 2026-07-28 only (Standard Request
///   Headers: `Mcp-Method` from `method` for "All requests", `Mcp-Name` from
///   `params.name` or `params.uri` for "`tools/call`, `resources/read`,
///   `prompts/get` requests"; "These headers are REQUIRED for compliance").
///   Earlier revisions do not define them.
/// - `Mcp-Session-Id`, when the upstream issued one.
pub fn request_headers(body: &Value, state: &UpstreamState) -> Vec<(&'static str, String)> {
    let mut headers = vec![(mcp::HEADER_PROTOCOL_VERSION, state.revision.clone())];
    if state.is_modern() {
        let method = body.get("method").and_then(Value::as_str);
        if let Some(m) = method {
            headers.push((mcp::HEADER_METHOD, m.to_string()));
        }
        if matches!(
            method,
            Some("tools/call" | "prompts/get" | "resources/read")
        ) {
            let name = method
                .and_then(super::jsonrpc::target_member)
                .and_then(|member| body.get("params")?.get(member)?.as_str());
            if let Some(n) = name {
                headers.push((mcp::HEADER_NAME, mcp::encode_header_value(n)));
            }
        }
    }
    if let Some(s) = &state.session {
        headers.push((SESSION_HEADER, s.clone()));
    }
    headers
}

/// Parse a reply that may be plain JSON or a Streamable HTTP event.
pub fn parse_reply(text: &str) -> Result<Value, GatewayError> {
    let payload = if text.contains("data:") {
        text.lines()
            .filter_map(|l| l.strip_prefix("data:"))
            .map(|l| l.strip_prefix(' ').unwrap_or(l))
            .collect::<Vec<_>>()
            .join("\n")
    } else {
        text.to_string()
    };

    serde_json::from_str(payload.trim()).map_err(|e| {
        let preview: String = payload.trim().chars().take(200).collect();
        GatewayError::Malformed(format!("{e}: {preview}"))
    })
}

/// Send one JSON-RPC notification to an upstream.
///
/// A notification has no reply: a conforming server answers `202 Accepted`
/// with no body, so any 2xx is success and the body is not read as JSON-RPC.
pub async fn notify(
    to: &Endpoint,
    body: &Value,
    state: &UpstreamState,
) -> Result<(), GatewayError> {
    let headers = request_headers(body, state);
    let raw = post(to, body, &headers).await?;
    if !(200..300).contains(&raw.status) {
        return Err(GatewayError::Refused {
            status: raw.status,
            error: None,
        });
    }
    Ok(())
}

/// Open a session on a 2025 upstream: `initialize`, then
/// `notifications/initialized`.
///
/// Returns the revision the upstream agreed to and the session it issued,
/// if it issued one. `initialize` goes without an `MCP-Protocol-Version`
/// header: the header belongs on "all subsequent requests" (2025-06-18 and
/// 2025-11-25, Protocol Version Header), and the version is negotiated in the
/// body. A reply without a usable `protocolVersion` is an error rather than
/// a guess: every later request would carry the guess in its header, and a
/// strict server refuses a wrong one with `400`.
///
/// The notification is part of the handshake (2025-11-25, lifecycle: "the
/// client MUST send an initialized notification to indicate it is ready to
/// begin normal operations"); a server may refuse requests until it arrives.
/// A failure to deliver it is not an error here: the session is open, and a
/// server that insists on it refuses the next call, which is reported there.
pub async fn open_session(to: &Endpoint) -> Result<UpstreamState, GatewayError> {
    let reply = judge(post(to, &initialize_body(), &[]).await?)?;
    let revision = reply
        .doc
        .pointer("/result/protocolVersion")
        .and_then(Value::as_str)
        .filter(|v| mcp::looks_dated(v))
        .ok_or_else(|| {
            let preview: String = reply.doc.to_string().chars().take(200).collect();
            GatewayError::Malformed(format!(
                "initialize was not answered with a protocol revision: {preview}"
            ))
        })?;
    let state = UpstreamState {
        revision: revision.to_string(),
        session: reply.session.filter(|s| is_session_id(s)),
    };
    let _ = notify(to, &initialized_notification(), &state).await;
    Ok(state)
}

/// Which generation of MCP an upstream speaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Era {
    /// 2026-07-28 and later: metadata on every request, no handshake.
    Modern,
    /// 2025-11-25 and earlier: an `initialize` handshake, then a session.
    Legacy,
}

/// The era of every upstream URL probed so far.
///
/// 2026-07-28, Versioning, Backward Compatibility: "The era determination is
/// a property of the server, not of an individual request. Clients SHOULD
/// cache the result for the lifetime of the [...] origin (HTTP) [...]
/// re-probing if the cached assumption later fails." Kept per process and
/// per URL; [`forget_era`] is the re-probe. Bounded, because service
/// discovery can keep producing new targets.
fn eras() -> &'static Mutex<HashMap<String, Era>> {
    static ERAS: OnceLock<Mutex<HashMap<String, Era>>> = OnceLock::new();
    ERAS.get_or_init(Default::default)
}

const MAX_CACHED_ERAS: usize = 4096;

fn cached_era(url: &str) -> Option<Era> {
    eras().lock().ok()?.get(url).copied()
}

fn remember_era(url: &str, era: Era) {
    if let Ok(mut m) = eras().lock() {
        if m.len() >= MAX_CACHED_ERAS {
            m.clear();
        }
        m.insert(url.to_string(), era);
    }
}

/// Drop what is known about an upstream's era, so the next
/// [`connect`] probes it again.
pub fn forget_era(url: &str) {
    if let Ok(mut m) = eras().lock() {
        m.remove(url);
    }
}

/// Get ready to talk to an upstream the client holds nothing for: find out
/// which era it speaks (from the cache, or by probing it), and open a session
/// on a 2025 upstream.
pub async fn connect(to: &Endpoint) -> Result<UpstreamState, GatewayError> {
    let era = match cached_era(to.url()) {
        Some(era) => era,
        None => {
            let era = probe(to).await?;
            remember_era(to.url(), era);
            era
        }
    };
    match era {
        Era::Modern => Ok(UpstreamState::modern()),
        Era::Legacy => open_session(to).await,
    }
}

/// Ask an upstream which era it speaks, with a 2026-07-28 `server/discover`.
///
/// 2026-07-28, Streamable HTTP, Backward Compatibility: a client "MAY detect
/// which era the server implements by attempting a modern request first", and
/// `server/discover` is one every modern server has ("Servers MUST implement
/// `server/discover`", Versioning). How the answer is read is
/// [`classify_probe`].
async fn probe(to: &Endpoint) -> Result<Era, GatewayError> {
    let modern = UpstreamState::modern();
    let mut body = discover_request();
    prepare_request(&mut body, &modern);
    let headers = request_headers(&body, &modern);
    let raw = post(to, &body, &headers).await?;
    let doc = parse_reply(&raw.text).ok();
    classify_probe(raw.status, doc.as_ref())
}

/// The `server/discover` request the gateway and the health check probe with.
pub fn discover_request() -> Value {
    serde_json::json!({
        "jsonrpc": "2.0",
        "id": "zentinel-discover",
        "method": "server/discover",
        "params": {},
    })
}

/// Read the answer to the era probe.
///
/// - A result: the upstream speaks 2026-07-28.
/// - A `4xx` carrying "a recognized modern JSON-RPC error": the upstream is
///   modern, and the client should "retry using the advertised `supported`
///   versions or correct the request, rather than falling back". The modern
///   errors are the three 2026-07-28 defines (`-32020` HeaderMismatch,
///   `-32021` MissingRequiredClientCapability, `-32022`
///   UnsupportedProtocolVersion), all sent with `400`, and `-32601` sent with
///   `404`, the status 2026-07-28 pins to an unknown method. An
///   UnsupportedProtocolVersion whose `supported` list names no modern
///   revision the gateway speaks but does name an earlier one is a dual-era
///   server that does not speak 2026-07-28: it is spoken to over
///   `initialize`. Naming neither, it cannot be spoken to at all.
/// - Any other `4xx` ("If the body is empty or is not a recognized modern
///   JSON-RPC error, fall back to `initialize`"), and a `2xx` carrying an
///   error: an earlier revision answers an unknown method in a `200`, where
///   2026-07-28 never sends one of its errors.
/// - A `5xx`: nothing learned. The probe fails and is not cached.
pub fn classify_probe(status: u16, doc: Option<&Value>) -> Result<Era, GatewayError> {
    let error = doc.and_then(|d| d.get("error"));
    if (200..300).contains(&status) {
        return Ok(match doc.and_then(|d| d.get("result")) {
            Some(_) if error.is_none() => Era::Modern,
            _ => Era::Legacy,
        });
    }
    if !(400..500).contains(&status) {
        return Err(GatewayError::Refused {
            status,
            error: error.cloned(),
        });
    }
    let code = error.and_then(|e| e.get("code")).and_then(Value::as_i64);
    match (status, code) {
        (400, Some(UNSUPPORTED_PROTOCOL_VERSION)) => {
            let supported: Vec<&str> = error
                .and_then(|e| e.pointer("/data/supported"))
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(Value::as_str).collect())
                .unwrap_or_default();
            if supported.contains(&PROTOCOL_VERSION) {
                Ok(Era::Modern)
            } else if supported.iter().any(|v| mcp::EARLIER_REVISIONS.contains(v)) {
                Ok(Era::Legacy)
            } else {
                Err(GatewayError::Refused {
                    status,
                    error: error.cloned(),
                })
            }
        }
        (400, Some(HEADER_MISMATCH | MISSING_REQUIRED_CLIENT_CAPABILITY))
        | (404, Some(METHOD_NOT_FOUND)) => Ok(Era::Modern),
        _ => Ok(Era::Legacy),
    }
}

/// Ask an upstream for one listing, getting ready to talk to it first if the
/// client holds nothing for it.
///
/// `known` is what the client's token holds for this upstream. Without it the
/// upstream is connected to first ([`connect`]): a 2025 server that requires
/// a session refuses a listing without one ("Servers that require a session
/// ID SHOULD respond to requests without an `MCP-Session-Id` header (other
/// than initialization) with HTTP 400 Bad Request", 2025-11-25), and a
/// 2026-07-28 server needs the request metadata. A refusal that suggests the
/// state is stale ([`GatewayError::warrants_reconnect`]) re-probes, reconnects
/// and asks once more.
///
/// Returns what to keep for this upstream (`None` when nothing usable is
/// known) and the listing's reply.
pub async fn list(
    to: &Endpoint,
    request: &Value,
    known: Option<UpstreamState>,
) -> (Option<UpstreamState>, Result<Value, GatewayError>) {
    let mut state = match known {
        Some(s) => s,
        None => match connect(to).await {
            Ok(s) => s,
            Err(e) => return (None, Err(e)),
        },
    };
    let mut retried = false;
    loop {
        match call(to, request, &state).await {
            Ok(reply) => {
                if let Some(s) = reply.session.filter(|s| is_session_id(s)) {
                    if !state.is_modern() {
                        state.session = Some(s);
                    }
                }
                return (Some(state), Ok(reply.doc));
            }
            Err(e) if !retried && e.warrants_reconnect() => {
                retried = true;
                forget_era(to.url());
                state = match connect(to).await {
                    Ok(s) => s,
                    Err(e) => return (None, Err(e)),
                };
            }
            Err(e) => return (Some(state), Err(e)),
        }
    }
}

/// How the gateway names itself to an upstream.
fn client_info() -> Value {
    serde_json::json!({ "name": "zentinel-gateway", "version": "1.0" })
}

/// The `notifications/initialized` that completes the handshake.
pub fn initialized_notification() -> Value {
    serde_json::json!({ "jsonrpc": "2.0", "method": "notifications/initialized" })
}

/// The `initialize` message the gateway sends to open an upstream session.
///
/// **It declares no client capabilities, deliberately.** On a multiplexing
/// route the gateway, not the client, holds the upstream session, so a
/// server-initiated request (`sampling/createMessage`, `elicitation/create`,
/// `roots/list`) would arrive on a stream the gateway relays and be answered
/// by a client that never negotiated with that upstream, over an endpoint that
/// cannot route the answer back. Declaring none makes the refusal the
/// specification's own: a server "MUST NOT" send requests for capabilities
/// the client did not declare. A client on 2026-07-28 declares its
/// capabilities per request in `_meta`, which reaches the upstream untouched
/// on a proxied call, so input requests embedded in a result (MRTR) work.
pub fn initialize_body() -> Value {
    serde_json::json!({
        "jsonrpc": "2.0",
        "id": "zentinel-init",
        "method": "initialize",
        "params": {
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": client_info(),
        },
    })
}

/// Revisions the gateway serves a client on, newest first.
///
/// The gateway's own revision, then the earlier published ones the route's
/// version gate accepts. `server/discover` lists them, and `initialize`
/// agrees to any of them.
pub fn supported_versions() -> Vec<&'static str> {
    let mut v = vec![PROTOCOL_VERSION];
    v.extend(super::mcp::EARLIER_REVISIONS.iter().rev().copied());
    v
}

/// The revision to answer a client's `initialize` with.
///
/// The client's own when the gateway serves it, else the gateway's. The
/// lifecycle (2025-11-25): "If the server supports the requested protocol
/// version, it MUST respond with the same version. Otherwise, the server MUST
/// respond with another protocol version it supports." Answering every
/// client with the newest revision made a client on an earlier one, which
/// "SHOULD disconnect" when it does not support the answer, give up.
pub fn negotiated_version(requested: Option<&str>) -> &'static str {
    requested
        .and_then(|r| supported_versions().into_iter().find(|v| *v == r))
        .unwrap_or(PROTOCOL_VERSION)
}

/// What a multiplexing route serves, for `initialize` and `server/discover`.
///
/// Tools and prompts, which are merged and routed by prefix. Not
/// `resources` (refused: a URI cannot carry a prefix), not `logging` or
/// `completions` (not implemented), and no `listChanged`: there is no stream
/// on which the gateway could deliver a change notification.
fn server_capabilities() -> Value {
    serde_json::json!({ "tools": {}, "prompts": {} })
}

/// The gateway's answer to a client's `initialize`.
pub fn initialize_result(id: &Value, requested: Option<&str>) -> Value {
    serde_json::json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": {
            "protocolVersion": negotiated_version(requested),
            "capabilities": server_capabilities(),
            "serverInfo": { "name": "zentinel-gateway", "version": "1.0" },
        },
    })
}

/// The gateway's answer to `server/discover` (2026-07-28), which "Servers
/// MUST implement".
///
/// Not cached by anyone else (`cacheScope: private`, `ttlMs: 0`): what the
/// route serves follows its configuration, which a reload changes.
pub fn discover_result(id: &Value) -> Value {
    serde_json::json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": {
            "resultType": "complete",
            "supportedVersions": supported_versions(),
            "capabilities": server_capabilities(),
            "_meta": {
                "io.modelcontextprotocol/serverInfo": {
                    "name": "zentinel-gateway", "version": "1.0",
                },
            },
            "ttlMs": 0,
            "cacheScope": "private",
        },
    })
}

/// The answer to `ping`, which earlier revisions require to be prompt and
/// empty.
pub fn ping_result(id: &Value) -> Value {
    serde_json::json!({ "jsonrpc": "2.0", "id": id, "result": {} })
}

/// A JSON-RPC error response, for telling the client something the gateway
/// itself decided.
pub fn error_response(id: &Value, code: i64, message: &str) -> Value {
    serde_json::json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": code, "message": message },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_plain_json_reply_parses() {
        let doc = parse_reply(r#"{"jsonrpc":"2.0","id":1,"result":{}}"#).expect("parsed");
        assert_eq!(doc["id"], 1);
    }

    /// Streamable HTTP wraps the reply in an event; a gateway that only read
    /// `application/json` would fail against a conforming server.
    #[test]
    fn an_event_stream_reply_parses() {
        let doc =
            parse_reply("event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}\n\n")
                .expect("parsed");
        assert_eq!(doc["id"], 1);
    }

    #[test]
    fn a_multi_line_data_payload_is_reassembled() {
        let doc = parse_reply("data: {\"jsonrpc\":\"2.0\",\ndata: \"id\":7}\n\n").expect("parsed");
        assert_eq!(doc["id"], 7);
    }

    /// The error names what came back, truncated, because "not JSON" alone
    /// sends an operator to the wrong place.
    #[test]
    fn a_non_json_reply_is_reported_with_a_preview() {
        let err = parse_reply("<html>gateway timeout</html>").expect_err("should fail");
        assert!(format!("{err}").contains("<html>"), "{err}");
    }

    #[test]
    fn the_initialize_body_announces_the_protocol_version() {
        let b = initialize_body();
        assert_eq!(b["method"], "initialize");
        assert_eq!(b["params"]["protocolVersion"], PROTOCOL_VERSION);
    }

    /// The upstream is told the client can do nothing, so a conforming
    /// server sends no sampling, elicitation or roots request the gateway
    /// could not route back.
    #[test]
    fn the_initialize_body_declares_no_client_capabilities() {
        let b = initialize_body();
        assert_eq!(b["params"]["capabilities"], serde_json::json!({}));
    }

    #[test]
    fn a_client_on_a_served_revision_is_answered_with_its_own() {
        for v in ["2025-03-26", "2025-06-18", "2025-11-25", "2026-07-28"] {
            assert_eq!(negotiated_version(Some(v)), v);
        }
        assert_eq!(negotiated_version(Some("2024-11-05")), PROTOCOL_VERSION);
        assert_eq!(negotiated_version(Some("nonsense")), PROTOCOL_VERSION);
        assert_eq!(negotiated_version(None), PROTOCOL_VERSION);
    }

    #[test]
    fn discover_lists_the_served_revisions_newest_first() {
        let r = discover_result(&Value::from(3));
        assert_eq!(r["id"], 3);
        assert_eq!(r["result"]["resultType"], "complete");
        assert_eq!(r["result"]["supportedVersions"][0], PROTOCOL_VERSION);
        assert_eq!(
            r["result"]["supportedVersions"]
                .as_array()
                .expect("array")
                .len(),
            1 + crate::agentic::mcp::EARLIER_REVISIONS.len()
        );
        assert!(r["result"]["capabilities"].get("resources").is_none());
    }

    fn legacy(revision: &str, session: Option<&str>) -> UpstreamState {
        UpstreamState {
            revision: revision.to_string(),
            session: session.map(str::to_string),
        }
    }

    #[test]
    fn an_upstream_state_round_trips_through_its_encoding() {
        for s in [
            legacy("2025-06-18", Some("abc-123")),
            legacy("2025-11-25", None),
            UpstreamState::modern(),
        ] {
            assert_eq!(UpstreamState::decode(&s.encode()), Some(s));
        }
    }

    /// A first-format token held a bare session ID, which is not a revision.
    #[test]
    fn a_bare_session_id_is_not_an_upstream_state() {
        assert_eq!(UpstreamState::decode("sess-a1"), None);
        assert_eq!(UpstreamState::decode("2025-06-18 a b"), None);
        assert_eq!(UpstreamState::decode(""), None);
    }

    /// A 2025 upstream gets its agreed revision and its session, and none of
    /// the headers 2026-07-28 added.
    #[test]
    fn a_legacy_upstream_is_sent_its_revision_and_session() {
        let body = serde_json::json!({"jsonrpc":"2.0","id":1,"method":"tools/call",
            "params":{"name":"search"}});
        let h = request_headers(&body, &legacy("2025-06-18", Some("s1")));
        assert_eq!(
            h,
            vec![
                (mcp::HEADER_PROTOCOL_VERSION, "2025-06-18".to_string()),
                (SESSION_HEADER, "s1".to_string()),
            ]
        );
        let mut b = body.clone();
        prepare_request(&mut b, &legacy("2025-06-18", Some("s1")));
        assert_eq!(b, body, "a 2025 request is left as it is");
    }

    /// A 2026-07-28 upstream gets `_meta` and the mirrored headers, which
    /// agree with the body.
    #[test]
    fn a_modern_upstream_is_sent_meta_and_mirrored_headers() {
        let mut body = serde_json::json!({"jsonrpc":"2.0","id":1,"method":"tools/call",
            "params":{"name":"wetter-für-morgen"}});
        let state = UpstreamState::modern();
        prepare_request(&mut body, &state);
        let meta = &body["params"]["_meta"];
        assert_eq!(meta[META_PROTOCOL_VERSION], PROTOCOL_VERSION);
        assert_eq!(meta[META_CLIENT_CAPABILITIES], serde_json::json!({}));
        assert_eq!(meta[META_CLIENT_INFO]["name"], "zentinel-gateway");
        let h = request_headers(&body, &state);
        assert!(h.contains(&(mcp::HEADER_PROTOCOL_VERSION, PROTOCOL_VERSION.to_string())));
        assert!(h.contains(&(mcp::HEADER_METHOD, "tools/call".to_string())));
        let name = h
            .iter()
            .find(|(k, _)| *k == mcp::HEADER_NAME)
            .map(|(_, v)| v.clone())
            .expect("Mcp-Name");
        assert_eq!(
            mcp::decode_header_value(&name).as_deref(),
            Some("wetter-für-morgen")
        );
        assert!(!h.iter().any(|(k, _)| *k == SESSION_HEADER));
    }

    /// `Mcp-Name` mirrors the member the upstream reads: the `uri` of a
    /// resource, whatever a `name` next to it says, and nothing when the
    /// member is missing.
    #[test]
    fn the_mirrored_name_of_a_resource_is_its_uri() {
        let name_for = |method: &str, params: Value| {
            let body = serde_json::json!({"jsonrpc":"2.0","id":1,"method":method,"params":params});
            request_headers(&body, &UpstreamState::modern())
                .into_iter()
                .find(|(k, _)| *k == mcp::HEADER_NAME)
                .map(|(_, v)| v)
        };
        let both = serde_json::json!({"name":"docs://a","uri":"docs://b"});
        assert_eq!(
            name_for("resources/read", both.clone()).as_deref(),
            Some("docs://b")
        );
        assert_eq!(name_for("tools/call", both).as_deref(), Some("docs://a"));
        assert_eq!(
            name_for("resources/read", serde_json::json!({"name":"docs://a"})),
            None
        );
    }

    /// A 2026-07-28 client's own capabilities are kept; its version is set to
    /// the upstream's.
    #[test]
    fn a_clients_own_capabilities_are_kept() {
        let mut body = serde_json::json!({"jsonrpc":"2.0","id":1,"method":"tools/call",
            "params":{"name":"x","_meta":{META_CLIENT_CAPABILITIES:{"elicitation":{}}}}});
        prepare_request(&mut body, &UpstreamState::modern());
        assert_eq!(
            body["params"]["_meta"][META_CLIENT_CAPABILITIES],
            serde_json::json!({"elicitation": {}})
        );
    }

    #[test]
    fn the_probe_is_read_as_the_backward_compatibility_section_says() {
        let err = |code: i64| serde_json::json!({"jsonrpc":"2.0","id":1,"error":{"code":code,"message":"m"}});
        let ok = serde_json::json!({"jsonrpc":"2.0","id":1,"result":{"resultType":"complete"}});
        assert_eq!(classify_probe(200, Some(&ok)).ok(), Some(Era::Modern));
        assert_eq!(
            classify_probe(400, Some(&err(-32020))).ok(),
            Some(Era::Modern)
        );
        assert_eq!(
            classify_probe(400, Some(&err(-32021))).ok(),
            Some(Era::Modern)
        );
        assert_eq!(
            classify_probe(404, Some(&err(-32601))).ok(),
            Some(Era::Modern)
        );
        // A 2025 server: an unknown method in a 200, a session-less 400, a
        // 404 or 405 without a modern error, or no body at all.
        assert_eq!(
            classify_probe(200, Some(&err(-32601))).ok(),
            Some(Era::Legacy)
        );
        assert_eq!(
            classify_probe(400, Some(&err(-32000))).ok(),
            Some(Era::Legacy)
        );
        assert_eq!(classify_probe(404, None).ok(), Some(Era::Legacy));
        assert_eq!(classify_probe(405, None).ok(), Some(Era::Legacy));
        // Nothing learned from a server error.
        assert!(classify_probe(503, None).is_err());
    }

    #[test]
    fn an_unsupported_version_is_read_by_what_the_server_supports() {
        let unsupported = |supported: Value| {
            serde_json::json!({"jsonrpc":"2.0","id":1,"error":{"code":-32022,"message":"m",
                "data":{"supported":supported,"requested":PROTOCOL_VERSION}}})
        };
        let both = unsupported(serde_json::json!([PROTOCOL_VERSION, "2025-11-25"]));
        assert_eq!(classify_probe(400, Some(&both)).ok(), Some(Era::Modern));
        let earlier = unsupported(serde_json::json!(["2025-11-25"]));
        assert_eq!(classify_probe(400, Some(&earlier)).ok(), Some(Era::Legacy));
        let future = unsupported(serde_json::json!(["2027-01-01"]));
        assert!(classify_probe(400, Some(&future)).is_err());
    }

    #[test]
    fn stale_state_is_recognised_but_a_missing_method_is_not() {
        let refused = |status: u16, code: Option<i64>| GatewayError::Refused {
            status,
            error: code.map(|c| serde_json::json!({"code": c, "message": "m"})),
        };
        assert!(refused(404, Some(-32001)).warrants_reconnect());
        assert!(refused(400, None).warrants_reconnect());
        assert!(!refused(404, Some(-32601)).warrants_reconnect());
        assert!(refused(404, Some(-32601)).is_method_not_found());
        assert!(!refused(500, None).warrants_reconnect());
        assert!(!GatewayError::Unreachable("x".into()).warrants_reconnect());
    }

    #[test]
    fn an_error_response_carries_the_requests_id() {
        let r = error_response(&Value::from("req-3"), -32601, "no such tool");
        assert_eq!(r["id"], "req-3");
        assert_eq!(r["error"]["code"], -32601);
        assert_eq!(r["error"]["message"], "no such tool");
    }
}
