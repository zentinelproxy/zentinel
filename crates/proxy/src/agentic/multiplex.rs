//! Presenting several MCP upstreams to a client as one server.
//!
//! A multiplexing route answers `tools/list` by asking each upstream and
//! merging what comes back, with every tool name carrying its upstream's
//! prefix. A `tools/call` then arrives naming one of those prefixed tools, and
//! is routed to the upstream that prefix belongs to with the prefix stripped.
//!
//! The pieces this composes are deliberately separate and separately tested:
//! [`super::namespace`] owns the name mapping, [`super::session`] owns the
//! per-client session state, and [`super::listing`] owns filtering a listing to
//! what a route permits. This module is the part that knows they go together.
//!
//! # Order of operations, and why it is this way
//!
//! Merge and namespace **before** filtering. The route's `allow`/`deny` lists
//! name tools as a client sees them — `docs.search`, not `search` — because
//! that is the only name an operator can write down when two upstreams both
//! offer `search`. Filtering first would apply the list to bare names, and a
//! rule meant for one upstream would silently apply to every upstream offering
//! the same tool.

use std::collections::BTreeMap;

use serde_json::Value;
use zentinel_config::agentic::{McpConfig, McpUpstream};

use super::gateway::UpstreamState;
use super::namespace;
use super::session::{is_encodable, SessionCodec, SessionError};

/// A route's multiplexing configuration, once validated.
///
/// Its [`std::fmt::Debug`] omits the codec, which holds key material.
pub struct Multiplexer {
    upstreams: Vec<McpUpstream>,
    codec: SessionCodec,
}

impl std::fmt::Debug for Multiplexer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Multiplexer")
            .field("upstreams", &self.upstreams)
            .finish_non_exhaustive()
    }
}

/// Why a route's multiplexing configuration cannot be used.
#[derive(Debug, PartialEq, Eq)]
pub enum ConfigError {
    /// More than one upstream but no `session-key`.
    MissingSessionKey,
    /// The key was not 64 hex characters.
    BadSessionKey(String),
}

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MissingSessionKey => write!(
                f,
                "an mcp block with more than one upstream needs `session-key`, because a client \
                 session then spans several upstream sessions"
            ),
            Self::BadSessionKey(why) => write!(f, "mcp session-key is unusable: {why}"),
        }
    }
}

impl std::error::Error for ConfigError {}

impl Multiplexer {
    /// Build a multiplexer from a route's `mcp` block, or `None` when the route
    /// does not multiplex.
    ///
    /// A single upstream needs no session token: there is exactly one upstream
    /// session and the client's own `Mcp-Session-Id` can be passed straight
    /// through. The key only becomes necessary at two.
    pub fn from_config(cfg: &McpConfig) -> Result<Option<Self>, ConfigError> {
        if cfg.upstreams.len() < 2 {
            return Ok(None);
        }

        let key_hex = cfg
            .session_key
            .as_deref()
            .ok_or(ConfigError::MissingSessionKey)?;
        let key = decode_key(key_hex)?;
        let codec =
            SessionCodec::new(&key).map_err(|e| ConfigError::BadSessionKey(e.to_string()))?;

        Ok(Some(Self {
            upstreams: cfg.upstreams.clone(),
            codec,
        }))
    }

    /// The upstreams this route fans out to.
    pub fn upstreams(&self) -> &[McpUpstream] {
        &self.upstreams
    }

    /// The configured prefixes, in declaration order.
    pub fn prefixes(&self) -> Vec<String> {
        self.upstreams.iter().map(|u| u.prefix.clone()).collect()
    }

    /// Which upstream a call to `qualified` belongs to, and its name there.
    pub fn route(&self, qualified: &str) -> Option<(&McpUpstream, String)> {
        let (prefix, bare) = namespace::split(qualified)?;
        self.upstreams
            .iter()
            .find(|u| u.prefix == prefix)
            .map(|u| (u, bare.to_string()))
    }

    /// Read what the gateway agreed with each upstream out of a client's
    /// `Mcp-Session-Id`, keyed by prefix.
    ///
    /// A token that does not decrypt yields an empty map rather than an error:
    /// to a client that is the same as not having a session yet, which is a
    /// state MCP already requires servers to handle. Returning an error would
    /// turn a rotated key into a wall of failures rather than a wave of
    /// re-initialisations.
    ///
    /// The same goes for a token in the first format, which held a bare
    /// session ID per upstream and no revision: without the revision the
    /// upstream agreed to, the gateway cannot send the `MCP-Protocol-Version`
    /// a strict server requires, so those upstreams are initialised again.
    /// See [`TOKEN_ENTRY_PREFIX`].
    ///
    /// On a route with `authorization`, `caller` is the [`caller_binding`] of
    /// the request's access token, and the token is read only if it was
    /// issued to that same caller. A token bound to another caller, or to
    /// none (issued before the route had `authorization`, or by a gateway
    /// from before tokens were bound), yields no sessions, as an unreadable
    /// one does: the caller gets upstream sessions of its own, and never
    /// another caller's. The [`Ownership`] says which it was, for the log.
    pub fn sessions(
        &self,
        token: Option<&str>,
        caller: Option<&str>,
    ) -> (BTreeMap<String, UpstreamState>, Ownership) {
        let Some(map) = token.and_then(|t| self.codec.decode(t).ok()) else {
            return (BTreeMap::new(), Ownership::None);
        };
        let ownership = match (caller, map.get(BINDING_KEY)) {
            (None, _) => Ownership::Own,
            (Some(want), Some(have)) if want == have => Ownership::Own,
            (Some(_), Some(_)) => Ownership::Foreign,
            (Some(_), None) => Ownership::Unbound,
        };
        if ownership != Ownership::Own {
            return (BTreeMap::new(), ownership);
        }
        let sessions = map
            .iter()
            .filter_map(|(k, v)| {
                let prefix = k.strip_prefix(TOKEN_ENTRY_PREFIX)?;
                Some((prefix.to_string(), UpstreamState::decode(v)?))
            })
            .collect();
        (sessions, ownership)
    }

    /// Build the `Mcp-Session-Id` to hand back to the client, bound to
    /// `caller` ([`caller_binding`]) on a route with `authorization`.
    ///
    /// An upstream whose session ID cannot be carried is left out, and is
    /// initialised again on its next use.
    pub fn token(
        &self,
        sessions: &BTreeMap<String, UpstreamState>,
        caller: Option<&str>,
    ) -> Result<String, SessionError> {
        let mut map: BTreeMap<String, String> = sessions
            .iter()
            .filter(|(_, s)| s.session.as_deref().is_none_or(is_encodable))
            .map(|(k, s)| (format!("{TOKEN_ENTRY_PREFIX}{k}"), s.encode()))
            .collect();
        if let Some(caller) = caller {
            map.insert(BINDING_KEY.to_string(), caller.to_string());
        }
        self.codec.encode(&map)
    }
}

/// Whose a session token was, as [`Multiplexer::sessions`] read it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ownership {
    /// No token, or one that does not decrypt.
    None,
    /// The caller's own, or the route authenticates nobody.
    Own,
    /// Bound to a different caller: possibly a replayed token.
    Foreign,
    /// Bound to no caller, on a route that authenticates.
    Unbound,
}

/// The token entry naming the caller a session token was issued to.
///
/// Its `.` keeps it apart from every upstream entry: a prefix cannot contain
/// one, and it does not start with [`TOKEN_ENTRY_PREFIX`].
pub const BINDING_KEY: &str = "caller.";

/// What a session token records of the caller it was issued to: a digest
/// of the access token's `iss`, `sub` and `client_id`, so the token stays
/// small whatever the claims hold, and the claims cannot collide with the
/// token's own separators. Only ever compared, inside the encrypted token.
pub fn caller_binding(identity: &super::oauth::CallerIdentity) -> String {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    use sha2::{Digest, Sha256};

    let mut hash = Sha256::new();
    hash.update(b"zentinel-mcp-session-caller\0");
    // Each field length-prefixed, and absence distinct from empty.
    for field in [
        Some(identity.issuer.as_str()),
        identity.subject.as_deref(),
        identity.client_id.as_deref(),
    ] {
        match field {
            None => hash.update([0u8]),
            Some(v) => {
                hash.update([1u8]);
                hash.update((v.len() as u64).to_be_bytes());
                hash.update(v.as_bytes());
            }
        }
    }
    URL_SAFE_NO_PAD.encode(&hash.finalize()[..16])
}

/// What every entry's key in a session token starts with: the token format.
///
/// The first format mapped each prefix to the upstream's bare session ID.
/// The second maps `2.<prefix>` to [`UpstreamState::encode`]: the revision
/// the upstream agreed to, then its session if it has one. The `.` keeps the
/// two apart in both directions, because configuration refuses a prefix
/// containing one (it separates the prefix from a tool name). This gateway
/// ignores first-format entries, and a gateway still on the first format
/// finds no entry under any of its prefixes in a second-format token; either
/// way the upstreams are initialised again, so mixed versions during a
/// rolling upgrade cost a handshake, not a failed call.
pub const TOKEN_ENTRY_PREFIX: &str = "2.";

/// Decode a 64-character hex key into 32 bytes.
fn decode_key(hex: &str) -> Result<Vec<u8>, ConfigError> {
    if hex.len() != 64 {
        return Err(ConfigError::BadSessionKey(format!(
            "expected 64 hex characters (32 bytes), got {}",
            hex.len()
        )));
    }
    (0..64)
        .step_by(2)
        .map(|i| {
            u8::from_str_radix(&hex[i..i + 2], 16)
                .map_err(|_| ConfigError::BadSessionKey("expected hex characters only".to_string()))
        })
        .collect()
}

/// Merge one upstream's listing into an accumulating result.
///
/// Entries are namespaced on the way in, so what the client is shown is what
/// [`Multiplexer::route`] can route back.
pub fn merge_listing(into: &mut Vec<Value>, mut entries: Vec<Value>, prefix: &str) {
    namespace::qualify_listing(&mut entries, prefix);
    into.append(&mut entries);
}

/// A tool call being forwarded to one upstream rather than answered here.
///
/// Multiplexing otherwise originates: the gateway makes its own request and
/// composes the reply. That is unavoidable for a listing, which is several
/// answers merged into one, but a tool call goes to exactly one upstream and
/// there is no reason it cannot be proxied — which is what gets it Pingora's
/// connection pool, the route's retry policy, and the upstream's own TLS
/// settings.
#[derive(Debug, Clone)]
pub struct ProxiedCall {
    /// The `upstreams` entry to forward to.
    pub upstream: String,
    /// Path on that upstream.
    pub path: String,
    /// The upstream's own prefix, for putting its session back in the token.
    pub prefix: String,
    /// The tool name as the upstream knows it: the client's, without the
    /// prefix.
    pub name: String,
    /// The body to send, with the prefix stripped from the tool name and,
    /// on 2026-07-28, the request metadata completed.
    pub body: Vec<u8>,
    /// What was agreed with that upstream: the revision and its session.
    pub state: UpstreamState,
    /// The MCP headers the upstream is sent, replacing the client's
    /// ([`super::gateway::request_headers`]).
    pub headers: Vec<(&'static str, String)>,
    /// What was agreed with every upstream, so the reply can carry an
    /// updated token.
    pub sessions: BTreeMap<String, UpstreamState>,
}

/// Whether this method's entries can be merged across upstreams.
///
/// Tools and prompts carry bare names, which [`super::namespace`] prefixes so a
/// call can be routed back to the upstream it came from. **Resources cannot**:
/// they are identified by URI, and a URI is not namespaced — prefixing one
/// produces something that is not a URI at all.
///
/// Merging them anyway produces a listing that is actively wrong rather than
/// merely incomplete: two upstreams serving `file:///a.txt` appear as two
/// entries with the same URI and no way to tell them apart, and reading either
/// is refused, because the URI carries no prefix to route on. That is the
/// advertised-surface-disagrees-with-enforced-surface defect this proxy fixed
/// for tools, arriving by a different door.
///
/// So a multiplexing route does not serve resources at all, and says so.
pub fn can_merge(method: &str) -> bool {
    !method.starts_with("resources/")
}

/// What a client POSTed to a multiplexing route, by JSON-RPC shape.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientMessage {
    /// A request: a method and an id. Answered.
    Request,
    /// A notification: a method and no id. Answered `202 Accepted`.
    Notification,
    /// Anything without a method: in practice a client's *response* to a
    /// request a server sent it (2025-11-25 and earlier). Refused with `400`,
    /// because the gateway cannot tell which upstream asked: the request
    /// reached the client on an upstream's stream, under that upstream's id.
    Response,
}

impl ClientMessage {
    /// Classify a parsed envelope.
    pub fn of(envelope: &super::jsonrpc::Envelope) -> Self {
        match (&envelope.method, envelope.is_notification) {
            (None, _) => Self::Response,
            (Some(_), true) => Self::Notification,
            (Some(_), false) => Self::Request,
        }
    }
}

/// Whether a client notification is forwarded to the upstreams.
///
/// Only `notifications/cancelled`: on 2025-11-25 and earlier, disconnecting
/// "SHOULD NOT be interpreted as the client cancelling its request", so this
/// notification is the only way a client cancels a call the gateway proxied.
/// It goes to every upstream the client holds a session with, since the call
/// it names kept the client's own id and the gateway keeps no record of which
/// upstream that was; a receiver "MAY ignore" a cancellation for a request it
/// does not know, and a client never reuses an id within its session.
///
/// Everything else is the gateway's own business (`notifications/initialized`
/// completes a handshake the gateway answered itself) or about a capability
/// the gateway never declared upstream (`notifications/roots/list_changed`),
/// and is accepted without being forwarded.
pub fn forwards_notification(method: &str) -> bool {
    method == "notifications/cancelled"
}

/// Remove from a merged listing the entries a call would be refused.
///
/// The route's allow/deny lists name tools as the client sees them —
/// `docs.search`, not `search` — so this runs **after** merging and
/// namespacing. Filtering each upstream's listing before the prefix was applied
/// would match rules against bare names, and a rule meant for one upstream
/// would silently apply to every upstream offering the same tool.
///
/// Returns how many entries were removed.
pub fn filter_merged(
    entries: &mut Vec<Value>,
    allowed: &std::collections::HashSet<String>,
    denied: &std::collections::HashSet<String>,
) -> usize {
    if allowed.is_empty() && denied.is_empty() {
        return 0;
    }
    filter_merged_with(entries, &|name| {
        super::mcp::permitted(name, allowed, denied)
    })
}

/// [`filter_merged`] with any rule: remove the entries `keep` refuses.
///
/// Used where the caller's grants narrow the route's lists.
pub fn filter_merged_with(entries: &mut Vec<Value>, keep: &dyn Fn(&str) -> bool) -> usize {
    let before = entries.len();
    entries.retain(|e| match e.get("name").and_then(Value::as_str) {
        Some(name) => keep(name),
        // Kept: the enforcer would not refuse a call it cannot name either.
        None => true,
    });
    before - entries.len()
}

/// Extract the entry array of a listing response, if it has one.
pub fn entries_of(doc: &Value, field: &str) -> Option<Vec<Value>> {
    doc.get("result")
        .and_then(|r| r.get(field))
        .and_then(Value::as_array)
        .cloned()
}

/// Build a JSON-RPC response carrying a merged listing.
///
/// With the fields 2026-07-28 requires of it. "The `result` MUST include a
/// `resultType` field" (Base Protocol, Result Responses), `"complete"` here.
/// And "Servers MUST include caching hints on results with `resultType:
/// "complete"` returned by" `tools/list` and `prompts/list` (Caching,
/// Cacheable Results), `ttlMs` and `cacheScope`. Both are the conservative
/// choice: `ttlMs: 0` ("the response SHOULD be considered immediately
/// stale"), because the merged list follows the route's configuration and
/// every upstream's own list, none of which the gateway is told about when
/// they change; and `cacheScope: "private"`, because the list is filtered by
/// the route's policy and depends on what each upstream returns to this
/// caller ("`private` is appropriate [...] for filtered list results that
/// vary per user"). A client on an earlier revision ignores the extra fields:
/// a result there "MAY follow any JSON object structure".
pub fn listing_response(id: &Value, field: &str, entries: Vec<Value>) -> Value {
    serde_json::json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": {
            "resultType": "complete",
            field: entries,
            "ttlMs": 0,
            "cacheScope": "private",
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn upstream(name: &str, prefix: &str) -> McpUpstream {
        McpUpstream {
            upstream: name.to_string(),
            prefix: prefix.to_string(),
            path: "/".to_string(),
            credentials: None,
        }
    }

    fn cfg(upstreams: Vec<McpUpstream>, key: Option<&str>) -> McpConfig {
        McpConfig {
            upstreams,
            session_key: key.map(str::to_string),
            ..McpConfig::default()
        }
    }

    /// The ordinary route: no upstreams declared, nothing multiplexes, and no
    /// session key is demanded of anyone who is not using the feature.
    #[test]
    fn a_route_with_no_upstreams_does_not_multiplex() {
        assert!(Multiplexer::from_config(&cfg(vec![], None))
            .expect("ok")
            .is_none());
    }

    /// One upstream needs no token: there is a single upstream session and the
    /// client's own header can pass straight through.
    #[test]
    fn a_single_upstream_needs_no_session_key() {
        let c = cfg(vec![upstream("docs", "docs")], None);
        assert!(Multiplexer::from_config(&c).expect("ok").is_none());
    }

    /// Two upstreams without a key is a configuration error, not a silent
    /// fallback to something that half works.
    #[test]
    fn two_upstreams_without_a_key_are_refused() {
        let c = cfg(vec![upstream("a", "a"), upstream("b", "b")], None);
        assert_eq!(
            Multiplexer::from_config(&c).unwrap_err(),
            ConfigError::MissingSessionKey
        );
    }

    #[test]
    fn a_malformed_key_is_refused_with_the_reason() {
        let c = cfg(vec![upstream("a", "a"), upstream("b", "b")], Some("abc"));
        let err = Multiplexer::from_config(&c).unwrap_err();
        assert!(format!("{err}").contains("got 3"), "{err}");

        let c = cfg(
            vec![upstream("a", "a"), upstream("b", "b")],
            Some(&"z".repeat(64)),
        );
        let err = Multiplexer::from_config(&c).unwrap_err();
        assert!(format!("{err}").contains("hex characters only"), "{err}");
    }

    #[test]
    fn a_call_routes_by_its_prefix() {
        let c = cfg(
            vec![upstream("docs", "docs"), upstream("wh", "warehouse")],
            Some(KEY),
        );
        let m = Multiplexer::from_config(&c)
            .expect("ok")
            .expect("multiplexer");

        let (up, bare) = m.route("warehouse.query").expect("routed");
        assert_eq!(up.upstream, "wh");
        assert_eq!(bare, "query");

        assert!(m.route("unknown.thing").is_none());
        assert!(m.route("unqualified").is_none());
    }

    #[test]
    fn sessions_round_trip_through_the_token() {
        let c = cfg(
            vec![upstream("docs", "docs"), upstream("wh", "warehouse")],
            Some(KEY),
        );
        let m = Multiplexer::from_config(&c)
            .expect("ok")
            .expect("multiplexer");

        let mut s = BTreeMap::new();
        s.insert(
            "docs".to_string(),
            UpstreamState {
                revision: "2025-06-18".to_string(),
                session: Some("sess-a1".to_string()),
            },
        );
        s.insert("warehouse".to_string(), UpstreamState::modern());
        let token = m.token(&s, None).expect("encoded");
        assert_eq!(m.sessions(Some(&token), None).0, s);
    }

    /// A token from before revisions were recorded holds bare session IDs.
    /// Read without a revision they would be sent with the wrong
    /// `MCP-Protocol-Version`, so they read as nothing and the upstreams are
    /// initialised again.
    #[test]
    fn a_first_format_token_reads_as_no_sessions() {
        let c = cfg(
            vec![upstream("docs", "docs"), upstream("wh", "warehouse")],
            Some(KEY),
        );
        let m = Multiplexer::from_config(&c)
            .expect("ok")
            .expect("multiplexer");
        let codec = SessionCodec::new(&decode_key(KEY).expect("key")).expect("codec");
        let mut old = BTreeMap::new();
        old.insert("docs".to_string(), "sess-a1".to_string());
        let token = codec.encode(&old).expect("encoded");
        assert!(m.sessions(Some(&token), None).0.is_empty());
    }

    /// A gateway on the first format looks entries up by bare prefix and
    /// finds none in a second-format token, so it initialises again rather
    /// than sending a revision as a session ID.
    #[test]
    fn a_second_format_token_has_no_entry_under_a_bare_prefix() {
        let c = cfg(
            vec![upstream("docs", "docs"), upstream("wh", "warehouse")],
            Some(KEY),
        );
        let m = Multiplexer::from_config(&c)
            .expect("ok")
            .expect("multiplexer");
        let mut s = BTreeMap::new();
        s.insert(
            "docs".to_string(),
            UpstreamState {
                revision: "2025-06-18".to_string(),
                session: Some("sess-a1".to_string()),
            },
        );
        let token = m.token(&s, None).expect("encoded");
        let codec = SessionCodec::new(&decode_key(KEY).expect("key")).expect("codec");
        let raw = codec.decode(&token).expect("decoded");
        assert!(!raw.contains_key("docs") && !raw.contains_key("warehouse"));
    }

    #[test]
    fn an_absent_or_unreadable_token_reads_as_no_sessions() {
        let c = cfg(
            vec![upstream("docs", "docs"), upstream("wh", "warehouse")],
            Some(KEY),
        );
        let m = Multiplexer::from_config(&c)
            .expect("ok")
            .expect("multiplexer");

        assert!(m.sessions(None, None).0.is_empty());
        assert_eq!(m.sessions(Some("nonsense"), None).1, Ownership::None);
        assert!(m.sessions(Some("nonsense"), None).0.is_empty());
    }

    fn identity(sub: Option<&str>, client: Option<&str>) -> super::super::oauth::CallerIdentity {
        super::super::oauth::CallerIdentity {
            subject: sub.map(str::to_string),
            client_id: client.map(str::to_string),
            issuer: "https://auth.example.com".to_string(),
            scopes: vec![],
            jti: None,
            expires_at: 0,
        }
    }

    /// On a route with `authorization` a token is read only by the caller
    /// it was issued to; anyone else, and a token bound to no caller, gets
    /// no sessions.
    #[test]
    fn a_bound_token_is_read_only_by_its_caller() {
        let c = cfg(
            vec![upstream("docs", "docs"), upstream("wh", "warehouse")],
            Some(KEY),
        );
        let m = Multiplexer::from_config(&c)
            .expect("ok")
            .expect("multiplexer");
        let mut s = BTreeMap::new();
        s.insert(
            "docs".to_string(),
            UpstreamState {
                revision: "2025-06-18".to_string(),
                session: Some("sess-a1".to_string()),
            },
        );
        let alice = caller_binding(&identity(Some("alice"), Some("app")));
        let bob = caller_binding(&identity(Some("bob"), Some("app")));
        let token = m.token(&s, Some(&alice)).expect("encoded");

        assert_eq!(
            m.sessions(Some(&token), Some(&alice)),
            (s.clone(), Ownership::Own)
        );
        assert_eq!(
            m.sessions(Some(&token), Some(&bob)),
            (BTreeMap::new(), Ownership::Foreign)
        );
        // A route without authorization reads it as before.
        assert_eq!(m.sessions(Some(&token), None).0, s);

        let unbound = m.token(&s, None).expect("encoded");
        assert_eq!(
            m.sessions(Some(&unbound), Some(&alice)),
            (BTreeMap::new(), Ownership::Unbound)
        );
    }

    #[test]
    fn callers_differ_by_subject_client_and_issuer() {
        let base = caller_binding(&identity(Some("alice"), Some("app")));
        assert_eq!(base, caller_binding(&identity(Some("alice"), Some("app"))));
        assert_ne!(
            base,
            caller_binding(&identity(Some("alice"), Some("other")))
        );
        assert_ne!(base, caller_binding(&identity(Some("alice"), None)));
        assert_ne!(base, caller_binding(&identity(None, Some("app"))));
        // Fields cannot run into one another.
        assert_ne!(
            caller_binding(&identity(Some("ab"), Some("c"))),
            caller_binding(&identity(Some("a"), Some("bc")))
        );
        let mut other_issuer = identity(Some("alice"), Some("app"));
        other_issuer.issuer = "https://other.example.com".to_string();
        assert_ne!(base, caller_binding(&other_issuer));
        assert!(is_encodable(&base));
        assert!(!base.contains('.'));
    }

    #[test]
    fn merging_namespaces_each_upstreams_entries() {
        let mut merged = Vec::new();
        merge_listing(
            &mut merged,
            serde_json::from_str(r#"[{"name":"search"}]"#).expect("json"),
            "docs",
        );
        merge_listing(
            &mut merged,
            serde_json::from_str(r#"[{"name":"search"},{"name":"query"}]"#).expect("json"),
            "warehouse",
        );

        let names: Vec<&str> = merged
            .iter()
            .map(|e| e["name"].as_str().expect("name"))
            .collect();
        assert_eq!(
            names,
            ["docs.search", "warehouse.search", "warehouse.query"]
        );
    }

    /// The collision that motivates the whole feature: both upstreams offer
    /// `search`, and after merging the client can still reach either.
    #[test]
    fn a_collision_survives_the_merge_and_still_routes() {
        let c = cfg(
            vec![upstream("docs", "docs"), upstream("wh", "warehouse")],
            Some(KEY),
        );
        let m = Multiplexer::from_config(&c)
            .expect("ok")
            .expect("multiplexer");

        let mut merged = Vec::new();
        merge_listing(
            &mut merged,
            serde_json::from_str(r#"[{"name":"search"}]"#).expect("json"),
            "docs",
        );
        merge_listing(
            &mut merged,
            serde_json::from_str(r#"[{"name":"search"}]"#).expect("json"),
            "warehouse",
        );

        for entry in &merged {
            let advertised = entry["name"].as_str().expect("name");
            assert!(m.route(advertised).is_some(), "cannot route {advertised}");
        }
        assert_eq!(m.route("docs.search").expect("routed").0.upstream, "docs");
        assert_eq!(
            m.route("warehouse.search").expect("routed").0.upstream,
            "wh"
        );
    }

    /// The route's lists name tools as the client sees them, so filtering
    /// happens after the prefix is applied.
    #[test]
    fn a_merged_listing_is_filtered_on_namespaced_names() {
        let mut merged = Vec::new();
        merge_listing(
            &mut merged,
            serde_json::from_str(r#"[{"name":"search"},{"name":"execute_sql"}]"#).expect("json"),
            "docs",
        );
        merge_listing(
            &mut merged,
            serde_json::from_str(r#"[{"name":"execute_sql"}]"#).expect("json"),
            "warehouse",
        );

        let denied: std::collections::HashSet<String> =
            ["docs.execute_sql".to_string()].into_iter().collect();
        let hidden = filter_merged(&mut merged, &Default::default(), &denied);

        assert_eq!(hidden, 1);
        let names: Vec<&str> = merged
            .iter()
            .map(|e| e["name"].as_str().expect("name"))
            .collect();
        // Only the one that was named: the other upstream's identically-named
        // tool is untouched, which is the whole reason rules name the prefix.
        assert_eq!(names, ["docs.search", "warehouse.execute_sql"]);
    }

    #[test]
    fn a_route_naming_no_tools_filters_nothing() {
        let mut merged: Vec<Value> =
            serde_json::from_str(r#"[{"name":"docs.search"}]"#).expect("json");
        assert_eq!(
            filter_merged(&mut merged, &Default::default(), &Default::default()),
            0
        );
        assert_eq!(merged.len(), 1);
    }

    /// Tools and prompts namespace cleanly; resources do not, so they are not
    /// merged rather than being merged into something unusable.
    #[test]
    fn resources_are_not_mergeable() {
        assert!(can_merge("tools/list"));
        assert!(can_merge("tools/call"));
        assert!(can_merge("prompts/list"));
        assert!(can_merge("prompts/get"));
        assert!(!can_merge("resources/list"));
        assert!(!can_merge("resources/read"));
        assert!(!can_merge("resources/templates/list"));
    }

    #[test]
    fn client_messages_are_classified_by_shape() {
        let of = |b: &str| ClientMessage::of(&super::super::jsonrpc::parse(b.as_bytes()).unwrap());
        assert_eq!(
            of(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#),
            ClientMessage::Request
        );
        assert_eq!(
            of(r#"{"jsonrpc":"2.0","method":"notifications/cancelled"}"#),
            ClientMessage::Notification
        );
        assert_eq!(
            of(r#"{"jsonrpc":"2.0","id":"srv-1","result":{}}"#),
            ClientMessage::Response
        );
        assert_eq!(of(r#"{"jsonrpc":"2.0"}"#), ClientMessage::Response);
    }

    #[test]
    fn only_cancellation_is_forwarded() {
        assert!(forwards_notification("notifications/cancelled"));
        assert!(!forwards_notification("notifications/initialized"));
        assert!(!forwards_notification("notifications/roots/list_changed"));
        assert!(!forwards_notification("notifications/progress"));
    }

    #[test]
    fn entries_are_read_out_of_a_listing_response() {
        let doc: Value =
            serde_json::from_str(r#"{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"a"}]}}"#)
                .expect("json");
        assert_eq!(entries_of(&doc, "tools").expect("entries").len(), 1);
        assert!(entries_of(&doc, "prompts").is_none());

        let err: Value =
            serde_json::from_str(r#"{"jsonrpc":"2.0","id":1,"error":{"code":-1}}"#).expect("json");
        assert!(entries_of(&err, "tools").is_none());
    }

    #[test]
    fn a_merged_response_keeps_the_requests_id() {
        let r = listing_response(&Value::from("req-7"), "tools", vec![]);
        assert_eq!(r["id"], "req-7");
        assert_eq!(r["jsonrpc"], "2.0");
        assert!(r["result"]["tools"].as_array().expect("array").is_empty());
    }

    /// 2026-07-28 requires `resultType` on every result and caching hints
    /// on a complete `tools/list` or `prompts/list`.
    #[test]
    fn a_merged_response_carries_the_fields_2026_07_28_requires() {
        let r = listing_response(&Value::from(1), "prompts", vec![]);
        assert_eq!(r["result"]["resultType"], "complete");
        assert_eq!(r["result"]["ttlMs"], 0);
        assert_eq!(r["result"]["cacheScope"], "private");
    }
}
