//! The audit record of one MCP call (#794).
//!
//! Every `tools/call`, `resources/read` and `prompts/get` that reaches a
//! decision on an MCP route -- forwarded, refused by the route's policy, over
//! a rate limit, refused by an agent, or not routable on a multiplexing route
//! -- gets one `mcp_call` event in the audit log. The event is written once,
//! in the `logging` hook at the end of the request, so it carries the status
//! the client got and how long the call took; a retried call is still one
//! request, and one event.
//!
//! What is recorded is bounded, and never secret:
//!
//! - names (tool, resource URI, prompt) are the client's and are cut to
//!   [`MAX_FIELD_BYTES`];
//! - the session is a digest of the `Mcp-Session-Id` the client presented
//!   ([`session_ref`]), never the token itself, which on a multiplexing route
//!   carries the upstream sessions;
//! - the caller is the `sub`, `client_id` and `iss` of a validated access
//!   token, never the token;
//! - arguments and results are not recorded. A route may opt in to the size
//!   of the arguments, or their size and SHA-256 ([`digest_arguments`]).
//!
//! A request whose call could not be read from its body is not recorded
//! here: there is no method or name to attribute it to. That covers a request
//! refused by the route's `authorization` (decided from the headers, before
//! the body is read), by a header agent, or by a header-keyed rate limit; each
//! of those has its own log line, metric or audit event.

use serde::Serialize;
use sha2::{Digest, Sha256};
use std::time::Duration;
use zentinel_config::agentic::McpAuditArguments;

use super::oauth::CallerIdentity;

/// Longest string an MCP audit record carries, in bytes. Anything a client
/// sent is cut to this, on a character boundary.
pub const MAX_FIELD_BYTES: usize = 256;

/// The MCP methods a call is recorded for.
pub const AUDITED_METHODS: &[&str] = &["tools/call", "resources/read", "prompts/get"];

/// Whether `method` is one a call is recorded for.
pub fn is_audited(method: &str) -> bool {
    AUDITED_METHODS.contains(&method)
}

/// What became of a call.
///
/// `allowed`, `denied`, `rate_limited` and `insufficient_scope` are
/// decisions of `zentinel_mcp_calls_total` too; the others name what that
/// metric does not count separately.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// Forwarded to the upstream.
    Allowed,
    /// Refused by the route's `mcp` policy (methods, tools, protocol version,
    /// mirrored headers, an uninspectable body).
    Denied,
    /// Over a rate limit keyed on the tool.
    RateLimited,
    /// Refused by one of the route's agents after the call was read.
    AgentRefused,
    /// Within the route's policy, but not allowed by the grants of the
    /// caller's access token.
    InsufficientScope,
    /// On a multiplexing route: the name carries no upstream's prefix, or the
    /// method cannot be served there.
    Unroutable,
    /// On a multiplexing route: the upstream the name belongs to could not be
    /// reached to open its session.
    UpstreamUnavailable,
}

impl Decision {
    /// The decision as recorded.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Allowed => "allowed",
            Self::Denied => "denied",
            Self::RateLimited => "rate_limited",
            Self::AgentRefused => "agent_refused",
            Self::InsufficientScope => "insufficient_scope",
            Self::Unroutable => "unroutable",
            Self::UpstreamUnavailable => "upstream_unavailable",
        }
    }
}

/// What a route's `audit { arguments }` records of a call's arguments.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ArgumentsDigest {
    /// Bytes of the canonical JSON of `params.arguments`; 0 without any.
    pub size: usize,
    /// SHA-256 of that JSON, hex. Only with `arguments "hash"`, and only for
    /// a call that has arguments.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

/// A call the request has reached a decision on, kept in the request context
/// until the request ends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingCall {
    /// The MCP method.
    pub method: String,
    /// The tool, resource URI or prompt, as the client sent it.
    pub name: Option<String>,
    /// The same, as the upstream knows it: without the prefix on a
    /// multiplexing route.
    pub upstream_name: Option<String>,
    /// The `upstreams` entry a multiplexing route sends the call to. A plain
    /// route's upstream is taken from the request when it ends.
    pub upstream: Option<String>,
    /// The address of the peer a multiplexing route sent the call to. A
    /// plain route's target is taken from the request when it ends.
    pub target: Option<String>,
    /// [`session_ref`] of the `Mcp-Session-Id` presented.
    pub session: Option<String>,
    /// What the route records of the arguments.
    pub arguments: Option<ArgumentsDigest>,
    /// The decision.
    pub decision: Decision,
    /// Why, for a call that was not allowed.
    pub reason: Option<String>,
    /// The status of the upstream's response, once there is one.
    pub upstream_status: Option<u16>,
}

impl PendingCall {
    /// A call to `method` on `name`, bounded.
    pub fn new(method: &str, name: Option<&str>, decision: Decision) -> Self {
        let name = name.map(bounded);
        Self {
            method: bounded(method),
            upstream_name: name.clone(),
            name,
            upstream: None,
            target: None,
            session: None,
            arguments: None,
            decision,
            reason: None,
            upstream_status: None,
        }
    }

    /// Change the decision, keeping the rest.
    pub fn decide(&mut self, decision: Decision, reason: Option<&str>) {
        self.decision = decision;
        self.reason = reason.map(bounded);
    }

    /// The record written for this call once the request has ended.
    pub fn finish(self, end: &End<'_>) -> McpCallRecord {
        let decision = if end.refused_by_agent && self.decision == Decision::Allowed {
            Decision::AgentRefused
        } else {
            self.decision
        };
        McpCallRecord {
            method: self.method,
            name: self.name,
            upstream_name: self.upstream_name,
            upstream: self.upstream.or_else(|| end.upstream.map(bounded)),
            // Only for a call that was sent: a call refused in the request
            // body phase may have had a peer selected, and was not sent to
            // it.
            target: (decision == Decision::Allowed)
                .then(|| self.target.or_else(|| end.target.map(bounded)))
                .flatten(),
            decision: decision.as_str(),
            reason: self.reason,
            upstream_status: self.upstream_status,
            duration_ms: end.duration.as_millis().min(u128::from(u64::MAX)) as u64,
            caller: end.identity.map(Caller::of),
            arguments: self.arguments,
        }
    }
}

/// What is known of a request when it ends.
#[derive(Debug, Default)]
pub struct End<'a> {
    /// The upstream pool the request was sent to (or would have been).
    pub upstream: Option<&'a str>,
    /// The target of that pool that was selected.
    pub target: Option<&'a str>,
    /// Since the request arrived.
    pub duration: Duration,
    /// The caller, on a route with `authorization`.
    pub identity: Option<&'a CallerIdentity>,
    /// An agent refused the request.
    pub refused_by_agent: bool,
}

/// The `mcp` object of an `mcp_call` audit event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct McpCallRecord {
    /// `tools/call`, `resources/read` or `prompts/get`.
    pub method: String,
    /// The tool, resource URI or prompt, as the client sent it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The same, as the upstream knows it (without the prefix on a
    /// multiplexing route).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upstream_name: Option<String>,
    /// The upstream the call went to, or was meant for.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upstream: Option<String>,
    /// The upstream's target the call was sent to, as configured. Only for
    /// an allowed call.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    /// See [`Decision`].
    pub decision: &'static str,
    /// Why, for a call that was not allowed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// The status the upstream answered with, when it answered.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upstream_status: Option<u16>,
    /// Since the request arrived.
    pub duration_ms: u64,
    /// The caller, from a validated access token.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub caller: Option<Caller>,
    /// What the route records of the arguments.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub arguments: Option<ArgumentsDigest>,
}

/// Who made a call, as their access token says. Never the token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Caller {
    /// `sub`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    /// `client_id`, or `azp`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    /// `iss`.
    pub issuer: String,
}

impl Caller {
    fn of(identity: &CallerIdentity) -> Self {
        Self {
            subject: identity.subject.as_deref().map(bounded),
            client_id: identity.client_id.as_deref().map(bounded),
            issuer: bounded(&identity.issuer),
        }
    }
}

/// `value`, cut to at most [`MAX_FIELD_BYTES`] on a character boundary.
pub fn bounded(value: &str) -> String {
    if value.len() <= MAX_FIELD_BYTES {
        return value.to_string();
    }
    let mut end = MAX_FIELD_BYTES;
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    value[..end].to_string()
}

/// A stable reference to an MCP session that does not reveal it.
///
/// The first 128 bits of SHA-256 over a fixed label and the session id, in
/// hex. The same session gives the same reference on every instance and
/// across restarts, so its calls can be followed in the audit log; the
/// session id cannot be read back from it. On a multiplexing route the
/// session id is the gateway's token, which carries every upstream session,
/// so writing it down would let a reader of the log resume them.
pub fn session_ref(session_id: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"zentinel-mcp-session\0");
    hasher.update(session_id.as_bytes());
    hex::encode(&hasher.finalize()[..16])
}

/// What `mode` records of the arguments of the JSON-RPC request `body`.
///
/// `None` for [`McpAuditArguments::None`], and for a body that is not a JSON
/// object. Arguments are measured and hashed as canonical JSON
/// ([`canonical_json`]), so the same arguments written with other spacing or
/// key order give the same size and digest.
pub fn digest_arguments(body: &[u8], mode: McpAuditArguments) -> Option<ArgumentsDigest> {
    if mode == McpAuditArguments::None {
        return None;
    }
    let value: serde_json::Value = serde_json::from_slice(body).ok()?;
    let object = value.as_object()?;
    let Some(arguments) = object
        .get("params")
        .and_then(|p| p.get("arguments"))
        .filter(|a| !a.is_null())
    else {
        return Some(ArgumentsDigest {
            size: 0,
            sha256: None,
        });
    };
    let canonical = canonical_json(arguments);
    Some(ArgumentsDigest {
        size: canonical.len(),
        sha256: (mode == McpAuditArguments::Hash).then(|| hex::encode(Sha256::digest(&canonical))),
    })
}

/// `value` as compact JSON with the keys of every object sorted by their
/// bytes.
pub fn canonical_json(value: &serde_json::Value) -> Vec<u8> {
    let mut out = Vec::new();
    write_canonical(value, &mut out);
    out
}

fn write_canonical(value: &serde_json::Value, out: &mut Vec<u8>) {
    match value {
        serde_json::Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort_unstable();
            out.push(b'{');
            for (i, key) in keys.into_iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                // Serializing a string cannot fail.
                let _ = serde_json::to_writer(&mut *out, key);
                out.push(b':');
                write_canonical(&map[key], out);
            }
            out.push(b'}');
        }
        serde_json::Value::Array(items) => {
            out.push(b'[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write_canonical(item, out);
            }
            out.push(b']');
        }
        scalar => {
            let _ = serde_json::to_writer(&mut *out, scalar);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn identity() -> CallerIdentity {
        CallerIdentity {
            subject: Some("user-1".into()),
            client_id: Some("client-9".into()),
            issuer: "https://auth.example.com".into(),
            scopes: vec!["mcp:call".into()],
            jti: Some("token-id".into()),
            expires_at: 0,
        }
    }

    #[test]
    fn only_calls_are_audited() {
        for method in ["tools/call", "resources/read", "prompts/get"] {
            assert!(is_audited(method), "{method}");
        }
        for method in ["tools/list", "initialize", "notifications/initialized", ""] {
            assert!(!is_audited(method), "{method}");
        }
    }

    #[test]
    fn long_values_are_cut_on_a_character_boundary() {
        assert_eq!(bounded("search"), "search");
        let long = "é".repeat(MAX_FIELD_BYTES);
        let cut = bounded(&long);
        assert!(cut.len() <= MAX_FIELD_BYTES);
        assert_eq!(cut.len(), MAX_FIELD_BYTES, "é is two bytes; 256 is even");
        let odd = format!("x{long}");
        let cut = bounded(&odd);
        assert_eq!(cut.len(), MAX_FIELD_BYTES - 1);
        assert!(odd.starts_with(&cut));
    }

    #[test]
    fn a_pending_call_bounds_what_the_client_sent() {
        let name = "t".repeat(10_000);
        let call = PendingCall::new("tools/call", Some(&name), Decision::Allowed);
        assert_eq!(call.name.as_deref().map(str::len), Some(MAX_FIELD_BYTES));
        assert_eq!(call.upstream_name, call.name);
        let mut call = call;
        call.decide(Decision::Denied, Some(&"r".repeat(1000)));
        assert_eq!(call.reason.as_deref().map(str::len), Some(MAX_FIELD_BYTES));
    }

    #[test]
    fn the_session_reference_is_stable_and_hides_the_session() {
        let token = "v1.some-gateway-token-with-upstream-sessions";
        let a = session_ref(token);
        assert_eq!(a, session_ref(token));
        assert_ne!(a, session_ref("another"));
        assert_eq!(a.len(), 32);
        assert!(a.bytes().all(|b| b.is_ascii_hexdigit()));
        assert!(!a.contains(token));
    }

    #[test]
    fn arguments_are_left_out_unless_the_route_asks() {
        let body = br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"x","arguments":{"q":"secret"}}}"#;
        assert_eq!(digest_arguments(body, McpAuditArguments::None), None);
    }

    #[test]
    fn size_and_hash_are_of_the_canonical_arguments() {
        let a =
            br#"{"method":"tools/call","params":{"name":"x","arguments":{"b":[1, 2],"a":"z"}}}"#;
        let b = br#"{"method":"tools/call","params":{"arguments":{ "a" : "z", "b" : [1,2] },"name":"x"}}"#;
        let canonical = br#"{"a":"z","b":[1,2]}"#;

        let size = digest_arguments(a, McpAuditArguments::Size).unwrap();
        assert_eq!(size.size, canonical.len());
        assert_eq!(size.sha256, None);

        let hash_a = digest_arguments(a, McpAuditArguments::Hash).unwrap();
        let hash_b = digest_arguments(b, McpAuditArguments::Hash).unwrap();
        assert_eq!(hash_a, hash_b, "spacing and key order do not matter");
        assert_eq!(
            hash_a.sha256.as_deref(),
            Some(hex::encode(Sha256::digest(canonical)).as_str())
        );

        let other =
            br#"{"method":"tools/call","params":{"name":"x","arguments":{"a":"y","b":[1,2]}}}"#;
        assert_ne!(
            digest_arguments(other, McpAuditArguments::Hash),
            Some(hash_a)
        );
    }

    #[test]
    fn a_call_without_arguments_has_size_zero_and_no_hash() {
        for body in [
            &br#"{"method":"resources/read","params":{"uri":"file:///a"}}"#[..],
            br#"{"method":"tools/call","params":{"name":"x","arguments":null}}"#,
        ] {
            assert_eq!(
                digest_arguments(body, McpAuditArguments::Hash),
                Some(ArgumentsDigest {
                    size: 0,
                    sha256: None
                })
            );
        }
        assert_eq!(digest_arguments(b"[1]", McpAuditArguments::Hash), None);
        assert_eq!(digest_arguments(b"not json", McpAuditArguments::Size), None);
    }

    #[test]
    fn canonical_json_sorts_nested_keys() {
        let value = json!({"z": {"b": 1, "a": [{"d": true, "c": null}]}, "y": "\u{e9}\"q"});
        assert_eq!(
            String::from_utf8(canonical_json(&value)).unwrap(),
            r#"{"y":"é\"q","z":{"a":[{"c":null,"d":true}],"b":1}}"#
        );
    }

    #[test]
    fn the_record_has_the_fields_of_the_call() {
        let mut call = PendingCall::new("tools/call", Some("a__search"), Decision::Allowed);
        call.upstream_name = Some("search".into());
        call.upstream = Some("mux-a".into());
        call.target = Some("127.0.0.1:9002".into());
        call.session = Some(session_ref("tok"));
        call.upstream_status = Some(200);
        call.arguments = Some(ArgumentsDigest {
            size: 2,
            sha256: None,
        });
        let identity = identity();
        let record = call.finish(&End {
            upstream: Some("route-upstream"),
            target: Some("127.0.0.1:9001"),
            duration: Duration::from_millis(42),
            identity: Some(&identity),
            refused_by_agent: false,
        });
        let json = serde_json::to_value(&record).unwrap();
        assert_eq!(
            json,
            json!({
                "method": "tools/call",
                "name": "a__search",
                "upstream_name": "search",
                "upstream": "mux-a",
                "target": "127.0.0.1:9002",
                "decision": "allowed",
                "upstream_status": 200,
                "duration_ms": 42,
                "caller": {
                    "subject": "user-1",
                    "client_id": "client-9",
                    "issuer": "https://auth.example.com",
                },
                "arguments": { "size": 2 },
            })
        );
        let text = json.to_string();
        assert!(!text.contains("token-id"), "the jti is not recorded");
        assert!(!text.contains("mcp:call"), "nor the scopes");
    }

    #[test]
    fn a_plain_route_takes_the_upstream_of_the_request() {
        let call = PendingCall::new("prompts/get", Some("greet"), Decision::Denied);
        let record = call.finish(&End {
            upstream: Some("tools"),
            target: Some("10.0.0.1:80"),
            ..End::default()
        });
        assert_eq!(record.upstream.as_deref(), Some("tools"));
        assert_eq!(record.target, None, "a refused call was not sent");
        assert_eq!(record.decision, "denied");
        assert_eq!(record.caller, None);
        assert_eq!(record.upstream_status, None);
    }

    #[test]
    fn an_allowed_call_an_agent_refused_is_recorded_as_such() {
        let call = PendingCall::new("tools/call", Some("x"), Decision::Allowed);
        let end = End {
            refused_by_agent: true,
            ..End::default()
        };
        assert_eq!(call.clone().finish(&end).decision, "agent_refused");

        // A call the route refused first stays refused by the route.
        let mut denied = call;
        denied.decide(Decision::RateLimited, Some("over"));
        assert_eq!(denied.finish(&end).decision, "rate_limited");
    }

    #[test]
    fn every_decision_has_its_name() {
        let names: Vec<&str> = [
            Decision::Allowed,
            Decision::Denied,
            Decision::RateLimited,
            Decision::AgentRefused,
            Decision::InsufficientScope,
            Decision::Unroutable,
            Decision::UpstreamUnavailable,
        ]
        .iter()
        .map(|d| d.as_str())
        .collect();
        assert_eq!(
            names,
            [
                "allowed",
                "denied",
                "rate_limited",
                "agent_refused",
                "insufficient_scope",
                "unroutable",
                "upstream_unavailable"
            ]
        );
    }
}
