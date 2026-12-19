//! MCP-specific health check for Model Context Protocol upstreams.
//!
//! A TCP check proves a socket is open. An HTTP check proves something answered
//! 200. Neither says the thing behind it still speaks MCP, and many MCP servers
//! expose no `/health` at all -- so for a route whose whole purpose is calling
//! tools, the usual checks confirm the least interesting property available.
//!
//! This one speaks the protocol instead, on whichever revision the server does:
//!
//! - 2026-07-28 has no handshake, and every server must answer
//!   `server/discover`. A result is proof of life.
//! - Earlier revisions start with `initialize`, the one method a server must
//!   answer without an established session. There a result carrying a
//!   `protocolVersion` is proof of life.
//!
//! Given `expected-tools` it goes further and asks `tools/list`, so a server
//! that is up but has lost the backend behind its tools is marked unhealthy
//! rather than left in rotation to fail real calls.
//!
//! The requests are the ones the gateway sends
//! ([`crate::agentic::gateway`]), so the probe is as conforming as the
//! traffic it stands for.
//!
//! # Example
//!
//! ```kdl
//! upstream "mcp-pool" {
//!     target "mcp-1:8090" weight=1
//!     target "mcp-2:8090" weight=1
//!     health-check {
//!         type "mcp" {
//!             path "/mcp"
//!             expected-tools "search_docs" "get_weather"
//!         }
//!         interval-secs 30
//!     }
//! }
//! ```

use async_trait::async_trait;
use pingora_core::{Error, ErrorType::CustomCode, Result};
use pingora_load_balancing::health_check::HealthCheck as PingoraHealthCheck;
use pingora_load_balancing::Backend;
use serde_json::Value;
use std::collections::HashSet;
use std::sync::Mutex;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tracing::{debug, trace};

use crate::agentic::gateway::{self, UpstreamState};
use crate::agentic::mcp;

/// How the probe names itself to a server.
const CLIENT_NAME: &str = "zentinel-healthcheck";

/// Most backends remembered as speaking an earlier revision. Bounded because
/// service discovery can keep producing new addresses.
const MAX_REMEMBERED: usize = 4096;

/// Largest response the probe will read. A `tools/list` from a server with a
/// very large surface can be sizeable, and truncating it would look like a
/// missing tool.
const MAX_RESPONSE_BYTES: usize = 256 * 1024;

/// Health check that speaks MCP to the backend.
pub struct McpHealthCheck {
    /// Path to POST to.
    path: String,
    /// Tools that must be present for the backend to be healthy. Empty means
    /// the check stops once the server has shown that it speaks MCP.
    expected_tools: Vec<String>,
    /// Connection and response timeout, applied per request.
    timeout: Duration,
    /// Backends known to speak an earlier revision, which are sent `initialize`
    /// at once instead of a `server/discover` they refuse every time.
    earlier: Mutex<HashSet<String>>,
    /// Consecutive successes needed to mark healthy.
    pub consecutive_success: usize,
    /// Consecutive failures needed to mark unhealthy.
    pub consecutive_failure: usize,
}

impl McpHealthCheck {
    /// Create a new MCP health check.
    pub fn new(path: String, expected_tools: Vec<String>, timeout: Duration) -> Self {
        Self {
            path: if path.is_empty() {
                "/".to_string()
            } else {
                path
            },
            expected_tools,
            timeout,
            earlier: Mutex::default(),
            consecutive_success: 1,
            consecutive_failure: 1,
        }
    }

    /// Run the probe against one address.
    ///
    /// Public because the proxy carries two health-check subsystems -- this
    /// one implements Pingora's trait, `crate::health` implements its own --
    /// and two divergent implementations of the same protocol probe is exactly
    /// the defect shape that keeps a feature working in one place and silently
    /// not in the other. Both call this.
    pub async fn check_backend(&self, addr: &str) -> std::result::Result<(), String> {
        let state = self.greet(addr).await?;

        if self.expected_tools.is_empty() {
            trace!(addr = %addr, path = %self.path, revision = %state.revision, "MCP health check passed (no tools expected)");
            return Ok(());
        }

        // With the session, when the server issued one. A server that requires
        // a session and was not given one answers with an error, which surfaces
        // as an unhealthy backend and the reason why.
        let list = serde_json::json!({"jsonrpc":"2.0","id":2,"method":"tools/list"});
        let (doc, _) = self.request(addr, list, Some(&state)).await?;
        let tools = result_of(&doc)?
            .get("tools")
            .and_then(Value::as_array)
            .ok_or_else(|| "tools/list result carries no tools array".to_string())?;

        let available: Vec<&str> = tools
            .iter()
            .filter_map(|t| t.get("name").and_then(Value::as_str))
            .collect();

        let missing: Vec<&str> = self
            .expected_tools
            .iter()
            .map(String::as_str)
            .filter(|want| !available.contains(want))
            .collect();

        if !missing.is_empty() {
            return Err(format!(
                "missing tools: {}. Available: {:?}",
                missing.join(", "),
                available
            ));
        }

        trace!(
            addr = %addr,
            path = %self.path,
            tool_count = available.len(),
            "MCP health check passed"
        );
        Ok(())
    }

    /// Have the server show that it speaks MCP, and return how to talk to it.
    ///
    /// A server that answers `server/discover` speaks 2026-07-28. Any other
    /// answer, or none, is followed by an `initialize`: what servers of
    /// earlier revisions do with a method they do not know, sent without a
    /// session, varies too much to read anything into it.
    async fn greet(&self, addr: &str) -> std::result::Result<UpstreamState, Failure> {
        let refusal = if self.is_earlier(addr) {
            None
        } else {
            let modern = UpstreamState::modern();
            match self
                .request(addr, gateway::discover_request(), Some(&modern))
                .await
                .and_then(|(doc, _)| Ok(result_of(&doc).map(drop)?))
            {
                Ok(()) => return Ok(modern),
                Err(Failure::Unreachable(e)) => return Err(Failure::Unreachable(e)),
                Err(Failure::Answer(e)) => Some(e),
            }
        };

        match self.initialize(addr).await {
            Ok(state) => {
                self.set_earlier(addr, true);
                Ok(state)
            }
            Err(e) => {
                // It may have been replaced by a server of a later revision.
                self.set_earlier(addr, false);
                Err(match refusal {
                    Some(refusal) => Failure::Answer(format!(
                        "server/discover (2026-07-28): {refusal}; initialize (earlier revisions): {e}"
                    )),
                    None => e,
                })
            }
        }
    }

    /// The handshake of 2025-11-25 and earlier.
    async fn initialize(&self, addr: &str) -> std::result::Result<UpstreamState, Failure> {
        let mut body = gateway::initialize_body();
        body["params"]["clientInfo"]["name"] = Value::from(CLIENT_NAME);
        // No revision header: the body is where the revision is agreed on.
        let (doc, session) = self.request(addr, body, None).await?;
        let revision = result_of(&doc)?
            .get("protocolVersion")
            .and_then(Value::as_str)
            .ok_or_else(|| "initialize result carries no protocolVersion".to_string())?;

        let state = UpstreamState {
            // It goes into a header, so only what looks like a revision.
            revision: if mcp::looks_dated(revision) {
                revision.to_string()
            } else {
                mcp::EARLIER_REVISIONS[mcp::EARLIER_REVISIONS.len() - 1].to_string()
            },
            session: session.filter(|s| gateway::is_session_id(s)),
        };
        if !self.expected_tools.is_empty() {
            // Completes the handshake: a server may refuse requests until it
            // arrives. If it was not delivered, the next request says so.
            let _ = self
                .post(addr, gateway::initialized_notification(), Some(&state))
                .await;
        }
        Ok(state)
    }

    fn is_earlier(&self, addr: &str) -> bool {
        self.earlier.lock().is_ok_and(|m| m.contains(addr))
    }

    fn set_earlier(&self, addr: &str, earlier: bool) {
        let Ok(mut m) = self.earlier.lock() else {
            return;
        };
        if !earlier {
            m.remove(addr);
        } else if !m.contains(addr) {
            if m.len() >= MAX_REMEMBERED {
                m.clear();
            }
            m.insert(addr.to_string());
        }
    }

    /// Send one JSON-RPC request and return its reply, plus any session id.
    async fn request(
        &self,
        addr: &str,
        body: Value,
        state: Option<&UpstreamState>,
    ) -> std::result::Result<(Value, Option<String>), Failure> {
        let response = self.post(addr, body, state).await?;
        let text = String::from_utf8_lossy(&response);
        let status = status_code(&text)?;
        if status != 200 {
            // The reason, if the server gave one.
            let reason = body_of(&response)
                .and_then(|b| parse_jsonrpc(&b))
                .and_then(|doc| result_of(&doc).map(drop))
                .err()
                .filter(|e| e.starts_with(JSONRPC_ERROR))
                .map(|e| format!(": {e}"))
                .unwrap_or_default();
            return Err(Failure::Answer(format!(
                "HTTP {status} (expected 200){reason}"
            )));
        }
        let session_id = header_value(&text, "mcp-session-id");
        Ok((parse_jsonrpc(&body_of(&response)?)?, session_id))
    }

    /// POST one JSON-RPC message, completed for the revision agreed on, and
    /// return the raw response.
    async fn post(
        &self,
        addr: &str,
        mut body: Value,
        state: Option<&UpstreamState>,
    ) -> std::result::Result<Vec<u8>, Failure> {
        let mut headers = String::new();
        if let Some(state) = state {
            gateway::prepare_request(&mut body, state);
            if let Some(info) = body.pointer_mut("/params/_meta") {
                info[gateway::META_CLIENT_INFO]["name"] = Value::from(CLIENT_NAME);
            }
            for (name, value) in gateway::request_headers(&body, state) {
                headers.push_str(&format!("{name}: {value}\r\n"));
            }
        }
        let body = body.to_string();

        let socket_addr: std::net::SocketAddr = addr
            .parse()
            .map_err(|e| Failure::Unreachable(format!("invalid address '{addr}': {e}")))?;

        let mut stream = tokio::time::timeout(self.timeout, TcpStream::connect(socket_addr))
            .await
            .map_err(|_| {
                Failure::Unreachable(format!("connection timeout after {:?}", self.timeout))
            })?
            .map_err(|e| Failure::Unreachable(format!("connection failed: {e}")))?;

        // Both framings are advertised because a Streamable HTTP server may
        // answer either, and a probe that accepted only one would report a
        // conforming server as unhealthy.
        let request = format!(
            "POST {} HTTP/1.1\r\n\
             Host: {}\r\n\
             User-Agent: Zentinel-HealthCheck/1.0\r\n\
             Content-Type: application/json\r\n\
             Accept: application/json, text/event-stream\r\n\
             {}\
             Content-Length: {}\r\n\
             Connection: close\r\n\r\n{}",
            self.path,
            addr,
            headers,
            body.len(),
            body
        );

        stream
            .write_all(request.as_bytes())
            .await
            .map_err(|e| format!("failed to send request: {e}"))?;

        // Read until the message is complete by its own framing, not until
        // the peer closes.
        //
        // `Connection: close` asks the server to close, but a server may keep
        // the connection open anyway -- and reading to EOF against one that
        // does means every probe blocks for the full timeout and the backend
        // is reported unhealthy while serving perfectly well. Length and
        // chunked framing both say where the body ends; only a response with
        // neither needs EOF to delimit it.
        let mut response = Vec::new();
        let mut buf = [0u8; 8192];
        loop {
            let n = tokio::time::timeout(self.timeout, stream.read(&mut buf))
                .await
                .map_err(|_| "response timeout".to_string())?
                .map_err(|e| format!("failed to read response: {e}"))?;
            if n == 0 {
                break;
            }
            response.extend_from_slice(&buf[..n]);
            if response.len() >= MAX_RESPONSE_BYTES || is_complete(&response) {
                break;
            }
        }

        if response.is_empty() {
            return Err("empty response".to_string().into());
        }
        Ok(response)
    }
}

/// Why a request got no usable answer.
enum Failure {
    /// There is no connection, so asking in another way is no use either.
    Unreachable(String),
    /// The answer was missing, an error or not MCP.
    Answer(String),
}

impl From<String> for Failure {
    fn from(e: String) -> Self {
        Self::Answer(e)
    }
}

impl From<Failure> for String {
    fn from(f: Failure) -> Self {
        match f {
            Failure::Unreachable(e) | Failure::Answer(e) => e,
        }
    }
}

impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (Self::Unreachable(e) | Self::Answer(e)) = self;
        f.write_str(e)
    }
}

/// Whether `buf` holds a complete HTTP response, by the response's own framing.
///
/// Returns false while the headers are still arriving, and for a response that
/// announces neither a length nor chunked encoding -- there, only the peer
/// closing marks the end.
pub(super) fn is_complete(buf: &[u8]) -> bool {
    let text = String::from_utf8_lossy(buf);
    let Some(head_end) = text.find("\r\n\r\n") else {
        return false;
    };
    let head = &text[..head_end];
    let body = &text[head_end + 4..];

    for line in head.lines().skip(1) {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim().to_ascii_lowercase();
        let value = value.trim();

        if name == "content-length" {
            return match value.parse::<usize>() {
                Ok(len) => body.len() >= len,
                Err(_) => false,
            };
        }
        if name == "transfer-encoding" && value.to_ascii_lowercase().contains("chunked") {
            return body.ends_with("0\r\n\r\n") || body.ends_with("0\r\n");
        }
    }

    false
}

/// The status code from a response's first line.
pub(super) fn status_code(response: &str) -> std::result::Result<u16, String> {
    response
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok())
        .ok_or_else(|| "failed to parse HTTP status".to_string())
}

/// A response header's value, matched case-insensitively.
fn header_value(response: &str, name: &str) -> Option<String> {
    let head = response.split("\r\n\r\n").next()?;
    head.lines().skip(1).find_map(|line| {
        let (k, v) = line.split_once(':')?;
        k.trim()
            .eq_ignore_ascii_case(name)
            .then(|| v.trim().to_string())
    })
}

/// The body, with chunked framing and SSE framing removed.
///
/// The probe sends `Connection: close` and HTTP/1.1, so a server may still
/// answer chunked; and a Streamable HTTP server may wrap the response in an
/// SSE event. Both are unwrapped here so the caller sees JSON either way.
///
/// Framing is read from the raw bytes: chunk sizes count bytes, and a
/// multi-byte character may be split across two chunks. The body becomes text
/// only once it has been reassembled.
fn body_of(response: &[u8]) -> std::result::Result<String, String> {
    let head_end =
        find(response, b"\r\n\r\n").ok_or_else(|| "could not find response body".to_string())?;
    let body = &response[head_end + 4..];

    let head = String::from_utf8_lossy(&response[..head_end]);
    let chunked = head
        .lines()
        .any(|l| l.to_ascii_lowercase().starts_with("transfer-encoding:") && l.contains("chunked"));

    let unchunked = if chunked {
        String::from_utf8_lossy(&dechunk(body)).into_owned()
    } else {
        String::from_utf8_lossy(body).into_owned()
    };

    // SSE: the JSON-RPC response is the payload of a `data:` field.
    if unchunked.contains("data:") {
        let joined: String = unchunked
            .lines()
            .filter_map(|l| l.strip_prefix("data:"))
            .map(|l| l.strip_prefix(' ').unwrap_or(l))
            .collect::<Vec<_>>()
            .join("\n");
        if !joined.trim().is_empty() {
            return Ok(joined);
        }
    }

    Ok(unchunked)
}

/// The offset of the first occurrence of `needle` in `haystack`.
pub(super) fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// Reassemble a chunked body.
///
/// A chunk that is cut short, or a size line that is not a hexadecimal number,
/// ends the body there.
pub(super) fn dechunk(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut rest = body;
    while let Some(line_end) = find(rest, b"\r\n") {
        let (size_line, tail) = (&rest[..line_end], &rest[line_end + 2..]);
        let size = std::str::from_utf8(size_line).ok().and_then(|line| {
            usize::from_str_radix(line.trim().split(';').next().unwrap_or(""), 16).ok()
        });
        let Some(size @ 1..) = size else {
            break;
        };
        let Some(chunk) = tail.get(..size) else {
            out.extend_from_slice(tail);
            break;
        };
        out.extend_from_slice(chunk);
        let after = &tail[size..];
        rest = after.strip_prefix(b"\r\n").unwrap_or(after);
    }
    out
}

/// Parse a JSON-RPC document.
fn parse_jsonrpc(body: &str) -> std::result::Result<Value, String> {
    serde_json::from_str(body.trim())
        .map_err(|e| format!("response is not valid JSON ({e}): {}", preview(body)))
}

/// How [`result_of`] begins when the server sent an error.
const JSONRPC_ERROR: &str = "server returned JSON-RPC error";

/// The `result` object, or the server's error rendered for an operator.
fn result_of(doc: &Value) -> std::result::Result<&Value, String> {
    if let Some(error) = doc.get("error") {
        let message = error
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("unspecified");
        let code = error.get("code").and_then(Value::as_i64).unwrap_or(0);
        return Err(format!("{JSONRPC_ERROR} {code}: {message}"));
    }
    doc.get("result")
        .ok_or_else(|| "response carries neither result nor error".to_string())
}

pub(super) fn preview(body: &str) -> String {
    let trimmed = body.trim();
    let end = trimmed
        .char_indices()
        .nth(200)
        .map(|(i, _)| i)
        .unwrap_or(trimmed.len());
    trimmed[..end].to_string()
}

#[async_trait]
impl PingoraHealthCheck for McpHealthCheck {
    async fn check(&self, backend: &Backend) -> Result<()> {
        let addr = backend.addr.to_string();

        match self.check_backend(&addr).await {
            Ok(()) => Ok(()),
            Err(error) => {
                debug!(
                    addr = %addr,
                    path = %self.path,
                    expected_tools = ?self.expected_tools,
                    error = %error,
                    "MCP health check failed"
                );
                Err(Error::explain(CustomCode("mcp health check", 1), error))
            }
        }
    }

    fn health_threshold(&self, success: bool) -> usize {
        if success {
            self.consecutive_success
        } else {
            self.consecutive_failure
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    fn check(expected: &[&str]) -> McpHealthCheck {
        McpHealthCheck::new(
            "/mcp".to_string(),
            expected.iter().map(|s| s.to_string()).collect(),
            Duration::from_secs(2),
        )
    }

    /// Serve canned responses in order, one per connection, and return the
    /// address to probe.
    async fn serve(responses: Vec<String>) -> String {
        serve_bytes(responses.into_iter().map(String::into_bytes).collect()).await
    }

    /// As [`serve`], for responses that are not necessarily valid UTF-8.
    async fn serve_bytes(responses: Vec<Vec<u8>>) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr").to_string();

        tokio::spawn(async move {
            for body in responses {
                let Ok((mut sock, _)) = listener.accept().await else {
                    return;
                };
                // Read the request head so the client's write completes.
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                let _ = sock.write_all(&body).await;
                let _ = sock.shutdown().await;
            }
        });

        addr
    }

    fn http(body: &str) -> String {
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        )
    }

    const INIT_OK: &str = r#"{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2026-07-28","capabilities":{},"serverInfo":{"name":"t","version":"1"}}}"#;

    fn listing(names: &[&str]) -> String {
        let entries: Vec<String> = names
            .iter()
            .map(|n| format!(r#"{{"name":"{n}"}}"#))
            .collect();
        format!(
            r#"{{"jsonrpc":"2.0","id":2,"result":{{"tools":[{}]}}}}"#,
            entries.join(",")
        )
    }

    // === The probe against a real socket ===

    #[tokio::test]
    async fn a_server_that_answers_is_healthy() {
        let addr = serve(vec![http(INIT_OK)]).await;
        assert_eq!(check(&[]).check_backend(&addr).await, Ok(()));
    }

    /// The point of the check: listening is not the same as working. A server
    /// answering but no longer offering the tools a route depends
    /// on is unhealthy, and a TCP or plain HTTP check would call it fine.
    #[tokio::test]
    async fn a_server_missing_an_expected_tool_is_unhealthy() {
        let addr = serve(vec![http(INIT_OK), http(&listing(&["search_docs"]))]).await;
        let err = check(&["search_docs", "get_weather"])
            .check_backend(&addr)
            .await
            .expect_err("should be unhealthy");
        assert!(err.contains("missing tools: get_weather"), "{err}");
    }

    #[tokio::test]
    async fn a_server_offering_every_expected_tool_is_healthy() {
        let addr = serve(vec![
            http(INIT_OK),
            http(&listing(&["search_docs", "get_weather", "extra"])),
        ])
        .await;
        assert_eq!(
            check(&["search_docs", "get_weather"])
                .check_backend(&addr)
                .await,
            Ok(())
        );
    }

    /// A JSON-RPC error is a 200 at the HTTP layer. Reporting healthy here is
    /// exactly the failure this check exists to catch.
    #[tokio::test]
    async fn a_jsonrpc_error_is_unhealthy_despite_http_200() {
        let body =
            r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32600,"message":"session required"}}"#;
        let addr = serve(vec![http(body)]).await;
        let err = check(&[])
            .check_backend(&addr)
            .await
            .expect_err("should be unhealthy");
        assert!(err.contains("-32600"), "{err}");
        assert!(err.contains("session required"), "{err}");
    }

    #[tokio::test]
    async fn a_non_200_is_unhealthy() {
        let addr = serve(vec![
            "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n".to_string(),
        ])
        .await;
        let err = check(&[])
            .check_backend(&addr)
            .await
            .expect_err("should be unhealthy");
        assert!(err.contains("HTTP 503"), "{err}");
    }

    /// A server may answer Streamable HTTP with an event stream. Reading only
    /// `application/json` would report a conforming server as unhealthy.
    #[tokio::test]
    async fn an_event_stream_response_is_understood() {
        let framed = format!("event: message\ndata: {INIT_OK}\n\n");
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            framed.len(),
            framed
        );
        let addr = serve(vec![response]).await;
        assert_eq!(check(&[]).check_backend(&addr).await, Ok(()));
    }

    #[tokio::test]
    async fn a_chunked_response_is_reassembled() {
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{}\r\n0\r\n\r\n",
            INIT_OK.len(),
            INIT_OK
        );
        let addr = serve(vec![response]).await;
        assert_eq!(check(&[]).check_backend(&addr).await, Ok(()));
    }

    #[tokio::test]
    async fn a_backend_that_is_not_listening_is_unhealthy() {
        // Port 1 on loopback, reserved and not bound.
        let err = check(&[])
            .check_backend("127.0.0.1:1")
            .await
            .expect_err("should be unhealthy");
        assert!(
            err.contains("connection failed") || err.contains("timeout"),
            "{err}"
        );
    }

    #[tokio::test]
    async fn a_body_that_is_not_json_is_unhealthy() {
        let addr = serve(vec![http("<html>not mcp</html>")]).await;
        let err = check(&[])
            .check_backend(&addr)
            .await
            .expect_err("should be unhealthy");
        assert!(err.contains("not valid JSON"), "{err}");
    }

    // === Servers that hold the probe to the specification ===

    /// A request as a server sees it: its head in lower case, and its body.
    #[derive(Clone, Debug)]
    struct Seen {
        head: String,
        body: Value,
    }

    impl Seen {
        fn method(&self) -> &str {
            self.body["method"].as_str().unwrap_or_default()
        }

        fn has(&self, header: &str) -> bool {
            self.head.lines().any(|l| l == header)
        }
    }

    type Log = std::sync::Arc<Mutex<Vec<Seen>>>;

    /// A server that answers each request with `answer`'s status, headers and
    /// body, and records it.
    async fn strict(answer: fn(&Seen) -> (u16, &'static str, String)) -> (String, Log) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr").to_string();
        let log = Log::default();
        let record = log.clone();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let mut raw = Vec::new();
                let mut buf = [0u8; 4096];
                while !is_complete(&raw) {
                    match sock.read(&mut buf).await {
                        Ok(n) if n > 0 => raw.extend_from_slice(&buf[..n]),
                        _ => break,
                    }
                }
                let text = String::from_utf8(raw).expect("utf-8");
                let (head, body) = text.split_once("\r\n\r\n").expect("head");
                let seen = Seen {
                    head: head.to_ascii_lowercase(),
                    body: serde_json::from_str(body).expect("json"),
                };
                let (status, headers, body) = answer(&seen);
                record.lock().expect("log").push(seen);
                let response = format!(
                    "HTTP/1.1 {status} X\r\n{headers}Content-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(response.as_bytes()).await;
            }
        });
        (addr, log)
    }

    fn methods(log: &Log) -> Vec<String> {
        let log = log.lock().expect("log");
        log.iter().map(|s| s.method().to_string()).collect()
    }

    fn error(code: i64) -> String {
        format!(r#"{{"jsonrpc":"2.0","id":1,"error":{{"code":{code},"message":"no"}}}}"#)
    }

    /// 2026-07-28 only: the metadata must be there and match the headers, and
    /// there is no `initialize`.
    fn modern(r: &Seen) -> (u16, &'static str, String) {
        let meta = &r.body["params"]["_meta"];
        if !r.has("mcp-protocol-version: 2026-07-28")
            || !r.has(&format!("mcp-method: {}", r.method()))
            || meta["io.modelcontextprotocol/protocolVersion"] != "2026-07-28"
            || !meta["io.modelcontextprotocol/clientCapabilities"].is_object()
        {
            return (400, "", error(-32020));
        }
        match r.method() {
            "server/discover" => (
                200,
                "",
                r#"{"jsonrpc":"2.0","id":1,"result":{"resultType":"complete","supportedVersions":["2026-07-28"]}}"#.into(),
            ),
            "tools/list" => (200, "", listing(&["get_item"])),
            _ => (404, "", error(-32601)),
        }
    }

    /// 2025-06-18 only: refuses a revision it does not know, and anything but
    /// `initialize` without its session or before the handshake's end.
    fn earlier(r: &Seen) -> (u16, &'static str, String) {
        let in_session = r.has("mcp-session-id: s1") && r.has("mcp-protocol-version: 2025-06-18");
        match r.method() {
            "initialize" if !r.head.contains("mcp-protocol-version") => (
                200,
                "Mcp-Session-Id: s1\r\n",
                INIT_OK.replace("2026-07-28", "2025-06-18"),
            ),
            "notifications/initialized" if in_session => (202, "", String::new()),
            "tools/list" if in_session => (200, "", listing(&["get_item"])),
            _ => (400, "", error(-32000)),
        }
    }

    /// The bug this guards against: the probe announced 2026-07-28 and sent
    /// `initialize` without the metadata that revision requires, so a server
    /// that held it to that was marked unhealthy while serving perfectly well.
    #[tokio::test]
    async fn a_strict_server_of_the_current_revision_is_healthy() {
        let (addr, log) = strict(modern).await;
        assert_eq!(check(&[]).check_backend(&addr).await, Ok(()));
        assert_eq!(methods(&log), ["server/discover"]);

        let check = check(&["get_item"]);
        assert_eq!(check.check_backend(&addr).await, Ok(()));
        assert_eq!(methods(&log)[1..], ["server/discover", "tools/list"]);
        let last = log.lock().expect("log").last().cloned().expect("request");
        assert_eq!(
            last.body["params"]["_meta"]["io.modelcontextprotocol/clientInfo"]["name"],
            CLIENT_NAME
        );
    }

    #[tokio::test]
    async fn a_strict_server_of_an_earlier_revision_is_healthy() {
        let (addr, log) = strict(earlier).await;
        let check = check(&["get_item"]);
        let handshake = ["initialize", "notifications/initialized", "tools/list"];
        assert_eq!(check.check_backend(&addr).await, Ok(()));
        assert_eq!(methods(&log)[0], "server/discover");
        assert_eq!(methods(&log)[1..], handshake);
        // Known from then on, so it is not asked again what it refuses.
        assert_eq!(check.check_backend(&addr).await, Ok(()));
        assert_eq!(methods(&log)[4..], handshake);
    }

    /// Earlier servers answer an unknown method in their own ways. None of
    /// them says anything about `initialize`.
    #[tokio::test]
    async fn no_refusal_of_discover_decides_the_matter() {
        for (status, body) in [
            (200, error(-32601)),
            (404, error(-32601)),
            (405, String::new()),
            (500, "oops".to_string()),
            (200, String::new()),
        ] {
            let name = format!("{status} {body}");
            let refusal = format!(
                "HTTP/1.1 {status} X\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            let init = http(&INIT_OK.replace("2026-07-28", "2025-11-25"));
            let addr = serve(vec![refusal, init]).await;
            assert_eq!(check(&[]).check_backend(&addr).await, Ok(()), "{name}");
        }
    }

    /// A backend replaced by a server of the current revision on the same
    /// address is recognised after one failed check.
    #[tokio::test]
    async fn a_backend_that_moved_to_the_current_revision_is_recognised() {
        let (addr, _) = strict(modern).await;
        let check = check(&["get_item"]);
        check.set_earlier(&addr, true);
        assert!(check.check_backend(&addr).await.is_err());
        assert_eq!(check.check_backend(&addr).await, Ok(()));
    }

    #[tokio::test]
    async fn a_server_that_answers_neither_is_unhealthy_and_both_reasons_are_given() {
        let (addr, log) = strict(|_| (400, "", error(-32000))).await;
        let err = check(&[])
            .check_backend(&addr)
            .await
            .expect_err("should be unhealthy");
        assert_eq!(err.matches("HTTP 400").count(), 2, "{err}");
        assert!(
            err.contains("server/discover") && err.contains("-32000: no"),
            "{err}"
        );
        assert_eq!(methods(&log), ["server/discover", "initialize"]);
    }

    /// A server that cannot be reached is not asked twice.
    #[tokio::test]
    async fn an_unreachable_server_is_reported_once() {
        let err = check(&[])
            .check_backend("127.0.0.1:1")
            .await
            .expect_err("should be unhealthy");
        assert!(!err.contains("initialize"), "{err}");
    }

    // === Response parsing ===

    #[test]
    fn a_session_id_is_read_case_insensitively() {
        let r = "HTTP/1.1 200 OK\r\nMCP-Session-Id: abc123\r\n\r\n{}";
        assert_eq!(header_value(r, "mcp-session-id").as_deref(), Some("abc123"));
        assert_eq!(header_value(r, "nope"), None);
    }

    #[test]
    fn chunked_bodies_reassemble() {
        assert_eq!(dechunk(b"5\r\nhello\r\n0\r\n\r\n"), b"hello");
        assert_eq!(dechunk(b"3\r\nfoo\r\n3\r\nbar\r\n0\r\n\r\n"), b"foobar");
        assert_eq!(dechunk(b"3;name=value\r\nfoo\r\n0\r\n\r\n"), b"foo");
    }

    #[test]
    fn a_result_is_distinguished_from_an_error() {
        let ok: Value = serde_json::from_str(INIT_OK).expect("json");
        assert!(result_of(&ok).is_ok());

        let bad: Value =
            serde_json::from_str(r#"{"jsonrpc":"2.0","id":1,"error":{"code":-1,"message":"x"}}"#)
                .expect("json");
        assert!(result_of(&bad).is_err());

        let neither: Value = serde_json::from_str(r#"{"jsonrpc":"2.0","id":1}"#).expect("json");
        assert!(result_of(&neither).is_err());
    }

    /// A multi-byte character straddling the preview boundary must not panic.
    #[test]
    fn the_error_preview_does_not_split_a_character() {
        let body = "天".repeat(300);
        assert!(!preview(&body).is_empty());
    }

    // === Chunk framing is read from bytes ===

    fn chunked_response(body: &[u8]) -> Vec<u8> {
        [
            &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"[..],
            body,
        ]
        .concat()
    }

    #[test]
    fn a_character_split_across_chunks_is_restored() {
        // The two bytes of "\u{e9}" (C3 A9) arrive in separate chunks.
        let response = chunked_response(b"4\r\ncaf\xC3\r\n1\r\n\xA9\r\n0\r\n\r\n");
        assert_eq!(body_of(&response), Ok("caf\u{e9}".to_string()));
    }

    #[test]
    fn a_chunk_holding_whole_multi_byte_characters_reassembles() {
        // "caf\u{e9}" is five bytes, so the chunk size is 5.
        assert_eq!(
            body_of(&chunked_response("5\r\ncaf\u{e9}\r\n0\r\n\r\n".as_bytes())),
            Ok("caf\u{e9}".to_string())
        );
        assert_eq!(
            body_of(&chunked_response(
                "2\r\n\u{e9}\r\n3\r\nabc\r\n0\r\n\r\n".as_bytes()
            )),
            Ok("\u{e9}abc".to_string())
        );
    }

    #[test]
    fn a_chunk_size_that_does_not_match_the_body_does_not_panic() {
        // Larger than what follows: what is there is kept.
        assert_eq!(
            body_of(&chunked_response(b"ff\r\nabc")),
            Ok("abc".to_string())
        );
        // Not a number, or too large for a number: the body ends there.
        assert_eq!(
            body_of(&chunked_response(b"zz\r\nabc\r\n0\r\n\r\n")),
            Ok(String::new())
        );
        assert_eq!(
            body_of(&chunked_response(b"ffffffffffffffffffff\r\nabc")),
            Ok(String::new())
        );
        assert_eq!(body_of(&chunked_response(b"\r\nabc")), Ok(String::new()));
        // A size that stops after the first byte of "\u{e9}" cuts there.
        assert_eq!(
            body_of(&chunked_response(b"3\r\nabc\r\n1\r\n\xC3\xA9\r\n0\r\n\r\n")),
            Ok("abc\u{fffd}".to_string())
        );
    }

    #[tokio::test]
    async fn a_probe_answered_with_a_character_split_across_chunks_is_healthy() {
        let init = INIT_OK.replace(r#""name":"t""#, "\"name\":\"caf\u{e9}\"");
        let bytes = init.as_bytes();
        let split = init.find('\u{e9}').expect("character") + 1;
        let (first, second) = bytes.split_at(split);

        let mut response = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n".to_vec();
        response.extend_from_slice(format!("{:x}\r\n", first.len()).as_bytes());
        response.extend_from_slice(first);
        response.extend_from_slice(format!("\r\n{:x}\r\n", second.len()).as_bytes());
        response.extend_from_slice(second);
        response.extend_from_slice(b"\r\n0\r\n\r\n");

        let addr = serve_bytes(vec![response]).await;
        assert_eq!(check(&[]).check_backend(&addr).await, Ok(()));
    }
}
