//! HTTP request and response helpers for Zentinel proxy
//!
//! This module provides utilities for:
//! - Extracting request information from Pingora sessions
//! - Writing HTTP responses to Pingora sessions
//! - Trace ID extraction from headers
//! - Converting header values to the text agents are sent
//!
//! These helpers reduce boilerplate in the main proxy logic and ensure
//! consistent handling of HTTP operations.

use bytes::Bytes;
use http::{HeaderValue, Response};
use http_body_util::{BodyExt, Full};
use pingora::http::{RequestHeader, ResponseHeader};
use pingora::prelude::*;
use pingora::proxy::Session;
use std::borrow::Cow;
use std::collections::HashMap;

use crate::routing::RequestInfo;
use crate::trace_id::{generate_for_format, TraceIdFormat};

// ============================================================================
// Request Helpers
// ============================================================================

/// Owned request information for external use (non-hot-path)
///
/// This struct owns its data and is used when lifetime management of
/// `RequestInfo<'a>` is impractical (e.g., storing beyond request scope).
#[derive(Debug, Clone)]
pub struct OwnedRequestInfo {
    pub method: String,
    pub path: String,
    pub host: String,
    pub headers: HashMap<String, String>,
    pub query_params: HashMap<String, String>,
}

/// Extract the request host from a Pingora `RequestHeader`.
///
/// Resolves the host using a protocol-aware fallback chain so route matching
/// works consistently for HTTP/1.1, HTTP/2, and absolute-URI requests:
///
/// 1. `uri.host()` — populated by Pingora from the HTTP/2 `:authority`
///    pseudo-header and from absolute-form HTTP/1.1 request URIs.
/// 2. The `Host` header — used by HTTP/1.1 requests with a relative URI.
///
/// Returns `""` if neither source provides a host. Any port suffix is left
/// intact; downstream matchers (e.g. `HostMatcher::matches`) are responsible
/// for stripping it per Gateway API semantics.
pub fn extract_request_host(req_header: &RequestHeader) -> &str {
    if let Some(host) = req_header.uri.host() {
        return host;
    }
    req_header
        .headers
        .get("host")
        .and_then(|h| h.to_str().ok())
        .unwrap_or("")
}

/// The text an agent is sent for a header value.
///
/// A header value is bytes, not necessarily text, and `HeaderValue::to_str`
/// fails on any byte outside visible ASCII. A value that is valid UTF-8 is
/// returned as it is. Any other value is returned with each byte as the
/// Unicode code point of the same value (U+0000..=U+00FF, as if read as
/// ISO-8859-1), so that no byte is lost or replaced by a placeholder.
/// The choice is made for the value as a whole: a value that mixes valid
/// UTF-8 sequences with a stray byte is converted byte by byte.
///
/// Values that are visible ASCII, nearly all of them, are borrowed as they
/// are, so a caller that needs a `String` allocates exactly once.
pub(crate) fn header_value_to_string(value: &HeaderValue) -> Cow<'_, str> {
    let bytes = value.as_bytes();
    match std::str::from_utf8(bytes) {
        Ok(text) => Cow::Borrowed(text),
        Err(_) => Cow::Owned(bytes.iter().map(|&byte| char::from(byte)).collect()),
    }
}

/// The protocol label an access log entry carries for a request's HTTP version.
///
/// Matches the form `http::Version` prints (`HTTP/1.1`, `HTTP/2.0`), which is
/// also what the Combined Log Format's request line uses. A version this crate
/// does not know is labelled `HTTP/unknown` rather than guessed.
pub(crate) fn protocol_label(version: http::Version) -> &'static str {
    match version {
        http::Version::HTTP_09 => "HTTP/0.9",
        http::Version::HTTP_10 => "HTTP/1.0",
        http::Version::HTTP_11 => "HTTP/1.1",
        http::Version::HTTP_2 => "HTTP/2.0",
        http::Version::HTTP_3 => "HTTP/3.0",
        _ => "HTTP/unknown",
    }
}

/// Extract request info from a Pingora session
///
/// Builds an `OwnedRequestInfo` struct from the session's request headers.
/// This function allocates all fields.
///
/// For the hot path, use `RequestInfo::new()` with
/// `with_headers()`/`with_query_params()` only when needed.
///
/// # Example
///
/// ```ignore
/// let request_info = extract_request_info(session);
/// ```
pub fn extract_request_info(session: &Session) -> OwnedRequestInfo {
    let req_header = session.req_header();

    let headers = RequestInfo::build_headers(req_header.headers.iter());
    let host = extract_request_host(req_header).to_string();
    let path = req_header.uri.path().to_string();
    let method = req_header.method.as_str().to_string();
    // `path` carries no query string; the parameters come from the query.
    let query_params = RequestInfo::parse_query_string(req_header.uri.query().unwrap_or(""));

    OwnedRequestInfo {
        method,
        path,
        host,
        headers,
        query_params,
    }
}

/// Extract or generate a trace ID from request headers
///
/// Looks for existing trace ID headers in order of preference:
/// 1. `X-Trace-Id`
/// 2. `X-Correlation-Id`
/// 3. `X-Request-Id`
///
/// A header's value is taken only if [`is_acceptable_trace_id`] accepts it;
/// one that does not is skipped and the next header tried. If none is found,
/// generates a new trace ID in the configured format.
/// See [`crate::trace_id`] module for TinyFlake format details.
///
/// # Example
///
/// ```ignore
/// let trace_id = get_or_create_trace_id(session, TraceIdFormat::TinyFlake);
/// tracing::info!(trace_id = %trace_id, "Processing request");
/// ```
pub fn get_or_create_trace_id(session: &Session, format: TraceIdFormat) -> String {
    let req_header = session.req_header();

    // Check for existing trace ID headers (in order of preference)
    const TRACE_HEADERS: [&str; 3] = ["x-trace-id", "x-correlation-id", "x-request-id"];

    for header_name in &TRACE_HEADERS {
        if let Some(value) = req_header.headers.get(*header_name) {
            if let Ok(id) = value.to_str() {
                if is_acceptable_trace_id(id) {
                    return id.to_string();
                }
                if !id.is_empty() {
                    tracing::debug!(
                        header = header_name,
                        length = id.len(),
                        "Ignoring an incoming trace ID that is too long or has characters \
                         outside [A-Za-z0-9-._:+/=@]"
                    );
                }
            }
        }
    }

    // Generate new trace ID using configured format
    generate_for_format(format)
}

/// The longest incoming trace ID the proxy takes over, in bytes.
pub const MAX_INCOMING_TRACE_ID_LEN: usize = 128;

/// Whether a client's trace ID may be used as the request's trace ID.
///
/// The trace ID is written unquoted into the `combined` access log, sent back
/// in `X-Correlation-Id`, and passed to agents and audit events, so it is
/// taken over only when it is 1 to [`MAX_INCOMING_TRACE_ID_LEN`] bytes of
/// ASCII letters, digits and `-._:+/=@`. That covers UUIDs, W3C trace and
/// span IDs, TinyFlake IDs, base64 and the usual vendor formats, and keeps
/// out spaces, quotes, backslashes and control characters, which could
/// otherwise shift the columns of a log line.
pub fn is_acceptable_trace_id(id: &str) -> bool {
    (1..=MAX_INCOMING_TRACE_ID_LEN).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._:+/=@".contains(&b))
}

/// Extract or generate a trace ID (convenience function using TinyFlake default)
///
/// This is a convenience wrapper around [`get_or_create_trace_id`] that uses
/// the default TinyFlake format.
#[inline]
pub fn get_or_create_trace_id_default(session: &Session) -> String {
    get_or_create_trace_id(session, TraceIdFormat::default())
}

// ============================================================================
// Response Helpers
// ============================================================================

/// Write an HTTP response to a Pingora session
///
/// Handles the conversion from `http::Response<Full<Bytes>>` to Pingora's
/// format and writes it to the session.
///
/// # Arguments
///
/// * `session` - The Pingora session to write to
/// * `response` - The HTTP response to write
/// * `keepalive_secs` - Keepalive timeout in seconds (None = disable keepalive)
///
/// # Returns
///
/// Returns `Ok(())` on success or an error if writing fails.
///
/// # Example
///
/// ```ignore
/// let response = Response::builder()
///     .status(200)
///     .body(Full::new(Bytes::from("OK")))?;
/// write_response(session, response, Some(60)).await?;
/// ```
pub async fn write_response(
    session: &mut Session,
    response: Response<Full<Bytes>>,
    keepalive_secs: Option<u64>,
) -> Result<(), Box<Error>> {
    let status = response.status().as_u16();

    // Collect headers to owned strings to avoid lifetime issues
    let headers_owned: Vec<(String, String)> = response
        .headers()
        .iter()
        .map(|(k, v)| (k.as_str().to_string(), v.to_str().unwrap_or("").to_string()))
        .collect();

    // Extract body bytes
    let full_body = response.into_body();
    let body_bytes: Bytes = BodyExt::collect(full_body)
        .await
        .map(|collected| collected.to_bytes())
        .unwrap_or_default();

    // Build Pingora response header
    let mut resp_header = ResponseHeader::build(status, None)?;
    for (key, value) in headers_owned {
        resp_header.insert_header(key, &value)?;
    }

    // Write response to session
    session.set_keepalive(keepalive_secs);
    session
        .write_response_header(Box::new(resp_header), false)
        .await?;
    session.write_response_body(Some(body_bytes), true).await?;

    Ok(())
}

/// Write an error response to a Pingora session
///
/// Convenience wrapper for error responses with status code, body, and content type.
///
/// # Arguments
///
/// * `session` - The Pingora session to write to
/// * `status` - HTTP status code
/// * `body` - Response body as string
/// * `content_type` - Content-Type header value
pub async fn write_error(
    session: &mut Session,
    status: u16,
    body: &str,
    content_type: &str,
) -> Result<(), Box<Error>> {
    let mut resp_header = ResponseHeader::build(status, None)?;
    resp_header.insert_header("Content-Type", content_type)?;
    resp_header.insert_header("Content-Length", body.len().to_string())?;

    session.set_keepalive(None);
    session
        .write_response_header(Box::new(resp_header), false)
        .await?;
    session
        .write_response_body(Some(Bytes::copy_from_slice(body.as_bytes())), true)
        .await?;

    Ok(())
}

/// Write a plain text error response
///
/// Shorthand for `write_error` with `text/plain; charset=utf-8` content type.
pub async fn write_text_error(
    session: &mut Session,
    status: u16,
    message: &str,
) -> Result<(), Box<Error>> {
    write_error(session, status, message, "text/plain; charset=utf-8").await
}

/// Write a JSON error response
///
/// Creates a JSON object with `error` and optional `message` fields.
///
/// # Example
///
/// ```ignore
/// // Produces: {"error":"not_found","message":"Resource does not exist"}
/// write_json_error(session, 404, "not_found", Some("Resource does not exist")).await?;
/// ```
pub async fn write_json_error(
    session: &mut Session,
    status: u16,
    error: &str,
    message: Option<&str>,
) -> Result<(), Box<Error>> {
    let body = match message {
        Some(msg) => format!(r#"{{"error":"{}","message":"{}"}}"#, error, msg),
        None => format!(r#"{{"error":"{}"}}"#, error),
    };
    write_error(session, status, &body, "application/json").await
}

/// Write a rate limit error response with standard rate limit headers
///
/// Includes the following headers:
/// - `X-RateLimit-Limit`: Maximum requests per window
/// - `X-RateLimit-Remaining`: Remaining requests in current window
/// - `X-RateLimit-Reset`: Unix timestamp when the window resets
/// - `Retry-After`: Seconds until the client should retry (for 429 responses)
///
/// # Arguments
///
/// * `session` - The Pingora session to write to
/// * `status` - HTTP status code (typically 429)
/// * `body` - Response body as string
/// * `limit` - Maximum requests allowed per window
/// * `remaining` - Remaining requests in current window
/// * `reset_at` - Unix timestamp when the window resets
/// * `retry_after` - Seconds until client should retry
pub async fn write_rate_limit_error(
    session: &mut Session,
    status: u16,
    body: &str,
    limit: u32,
    remaining: u32,
    reset_at: u64,
    retry_after: u64,
) -> Result<(), Box<Error>> {
    let mut resp_header = ResponseHeader::build(status, None)?;
    resp_header.insert_header("Content-Type", "text/plain; charset=utf-8")?;
    resp_header.insert_header("Content-Length", body.len().to_string())?;

    // Add standard rate limit headers
    resp_header.insert_header("X-RateLimit-Limit", limit.to_string())?;
    resp_header.insert_header("X-RateLimit-Remaining", remaining.to_string())?;
    resp_header.insert_header("X-RateLimit-Reset", reset_at.to_string())?;

    // Add Retry-After header (seconds until reset)
    if retry_after > 0 {
        resp_header.insert_header("Retry-After", retry_after.to_string())?;
    }

    session.set_keepalive(None);
    session
        .write_response_header(Box::new(resp_header), false)
        .await?;
    session
        .write_response_body(Some(Bytes::copy_from_slice(body.as_bytes())), true)
        .await?;

    Ok(())
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn req(uri: &str, host_header: Option<&str>) -> RequestHeader {
        let mut h = RequestHeader::build("GET", b"/", None).unwrap();
        h.set_uri(uri.parse().unwrap());
        if let Some(v) = host_header {
            h.insert_header("host", v).unwrap();
        }
        h
    }

    #[test]
    fn extract_host_prefers_uri_host_for_absolute_uri() {
        // HTTP/1.1 absolute-form request — uri.host() is populated.
        let h = req("http://example.com/path", Some("other.example.org"));
        assert_eq!(extract_request_host(&h), "example.com");
    }

    #[test]
    fn extract_host_falls_back_to_header_for_relative_uri() {
        // HTTP/1.1 relative-form — uri.host() is None, must use Host header.
        let h = req(
            "/_matrix/federation/v1/send/123",
            Some("im.example.com:443"),
        );
        assert_eq!(extract_request_host(&h), "im.example.com:443");
    }

    #[test]
    fn extract_host_returns_empty_when_no_host_anywhere() {
        let h = req("/path", None);
        assert_eq!(extract_request_host(&h), "");
    }

    #[test]
    fn extract_host_uses_uri_when_header_missing() {
        // Simulates the HTTP/2 case where Pingora parses :authority into uri.
        let h = req("http://api.example.com/v1", None);
        assert_eq!(extract_request_host(&h), "api.example.com");
    }

    fn value(bytes: &[u8]) -> HeaderValue {
        HeaderValue::from_bytes(bytes).unwrap()
    }

    #[test]
    fn header_value_to_string_borrows_visible_ascii() {
        let v = value(b"text/html; charset=utf-8");
        let text = header_value_to_string(&v);
        assert_eq!(text, "text/html; charset=utf-8");
        assert!(matches!(text, Cow::Borrowed(_)));
    }

    #[test]
    fn header_value_to_string_keeps_tab_and_spaces() {
        assert_eq!(header_value_to_string(&value(b"a \tb")), "a \tb");
    }

    #[test]
    fn header_value_to_string_returns_empty_for_empty_value() {
        let v = value(b"");
        let text = header_value_to_string(&v);
        assert_eq!(text, "");
        assert!(matches!(text, Cow::Borrowed(_)));
    }

    #[test]
    fn header_value_to_string_keeps_valid_utf8_as_text() {
        let v = value("caf\u{e9}".as_bytes());
        let text = header_value_to_string(&v);
        assert_eq!(text, "caf\u{e9}");
        assert!(matches!(text, Cow::Borrowed(_)));
        assert_eq!(
            header_value_to_string(&value("\u{65e5}\u{672c}".as_bytes())),
            "\u{65e5}\u{672c}"
        );
    }

    #[test]
    fn header_value_to_string_maps_invalid_utf8_byte_by_byte() {
        // 0xE9 alone is not UTF-8: it becomes U+00E9.
        assert_eq!(header_value_to_string(&value(b"caf\xe9")), "caf\u{e9}");
        // Every byte keeps its own value; none collapses into a placeholder.
        assert_eq!(header_value_to_string(&value(b"a\xffb")), "a\u{ff}b");
        assert_eq!(header_value_to_string(&value(b"\x80\xff")), "\u{80}\u{ff}");
        // A truncated UTF-8 sequence.
        assert_eq!(header_value_to_string(&value(b"\xc3(")), "\u{c3}(");
    }

    #[test]
    fn header_value_to_string_converts_a_mixed_value_as_a_whole() {
        // "caf" + UTF-8 for U+00E9 + a stray 0xFF is not valid UTF-8, so the
        // two bytes of the valid sequence are mapped one by one as well.
        assert_eq!(
            header_value_to_string(&value(b"caf\xc3\xa9\xff")),
            "caf\u{c3}\u{a9}\u{ff}"
        );
    }

    #[test]
    fn protocol_label_names_each_http_version() {
        assert_eq!(protocol_label(http::Version::HTTP_09), "HTTP/0.9");
        assert_eq!(protocol_label(http::Version::HTTP_10), "HTTP/1.0");
        assert_eq!(protocol_label(http::Version::HTTP_11), "HTTP/1.1");
        assert_eq!(protocol_label(http::Version::HTTP_2), "HTTP/2.0");
        assert_eq!(protocol_label(http::Version::HTTP_3), "HTTP/3.0");
    }

    #[test]
    fn protocol_label_matches_the_debug_form_of_the_version() {
        for version in [
            http::Version::HTTP_09,
            http::Version::HTTP_10,
            http::Version::HTTP_11,
            http::Version::HTTP_2,
            http::Version::HTTP_3,
        ] {
            assert_eq!(protocol_label(version), format!("{version:?}"));
        }
    }

    #[test]
    fn common_trace_id_formats_are_acceptable() {
        for id in [
            "550e8400-e29b-41d4-a716-446655440000",
            "4bf92f3577b34da6a3ce929d0e0e4736",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
            "fTWzEZmv58m",
            "1-5759e988-bd862e3fe1be46a994272793",
            "dGVzdA==",
            "req_01HZX+abc/def",
            "svc@host:1234",
        ] {
            assert!(is_acceptable_trace_id(id), "{id}");
        }
    }

    #[test]
    fn trace_ids_that_could_shift_a_log_line_are_not_acceptable() {
        let too_long = "a".repeat(MAX_INCOMING_TRACE_ID_LEN + 1);
        for id in [
            "",
            "a b",
            "a\"b",
            "a\\b",
            "a\tb",
            "caf\u{e9}",
            "a;b",
            "<script>",
            too_long.as_str(),
        ] {
            assert!(!is_acceptable_trace_id(id), "{id:?}");
        }
        assert!(is_acceptable_trace_id(
            &"a".repeat(MAX_INCOMING_TRACE_ID_LEN)
        ));
    }

    // Trace ID generation tests are in crate::trace_id module.
    // Integration tests for get_or_create_trace_id require mocking Pingora session.
    // See crates/proxy/tests/ for integration test examples.
}
