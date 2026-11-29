//! Agent2Agent protocol awareness.
//!
//! Implements per-method policy for A2A traffic against the v1.0 JSON-RPC
//! binding.
//!
//! # How this differs from MCP
//!
//! A2A defines `A2A-Version` and `A2A-Extensions` as service parameters, but
//! does not mirror the RPC method into a header. So there is no header/body
//! agreement to verify — the body is the only statement of what is being
//! invoked, and policy resolves against it directly.
//!
//! That makes A2A *simpler* to police than MCP, not harder. MCP's header
//! mirroring creates an evasion surface precisely because it gives a proxy a
//! second, cheaper source of truth that an attacker can desynchronise from the
//! first. A2A has one source of truth.
//!
//! # Agent cards
//!
//! An agent publishes a capability manifest at `/.well-known/agent-card.json`,
//! listing its skills, endpoints and accepted authentication. That is a
//! discovery document, and exposing it decides who can enumerate an agent's
//! capabilities — so it is treated as its own policy surface rather than an
//! ordinary path.
//!
//! A `GET` of the card is not a JSON-RPC call and is not judged as one. Its
//! response is rewritten instead ([`rewrite_card`]): capabilities the route
//! refuses are turned off, and the JSON-RPC interface URL can be pointed at the
//! gateway, so the card does not advertise what the gateway will refuse or an
//! address that goes around it. The result of `GetExtendedAgentCard` is the
//! same document and gets the same treatment.
//!
//! # Streaming
//!
//! `SendStreamingMessage` and `SubscribeToTask` answer with an event stream
//! that can stay open for as long as the task runs. Policy and the rate limits
//! keyed on the method are decided on the request, before anything is
//! forwarded, so they apply to a stream exactly as to any other call; a stream
//! that was let through is not cut later by a limit. The upstream read timeout
//! is per read, not per response: a stream stays open while the agent sends
//! something at least that often.
//!
//! An agent that stays silent for longer than the read timeout is cut off; the
//! listener's request timeout bounds reading the request, not the stream.
//!
//! # Skills
//!
//! There is no per-skill policy, limit or metric, because an A2A v1.0 request
//! does not name a skill. Skills are declared only in the agent card
//! (`AgentSkill`, spec section 4.4.5); neither `SendMessageRequest` (3.2.1) nor
//! `Message` (4.1.4) has a field that selects one, and the agent decides which
//! skill handles a message. A skill id carried in free-form `metadata` would be
//! one agent's convention, and keying on it would let a client choose its own
//! bucket.
//!
//! # One agent per route
//!
//! Unlike an `mcp` block, an `a2a` block fronts one agent, and fronting several
//! is out of scope. An endpoint is one agent with one card; several agents
//! behind one would need the gateway to compose one card out of several, and
//! to own task ids (a task id is only meaningful to the agent that issued it,
//! and `GetTask` names nothing else to route by). Each agent gets its own route
//! and its own card instead.

use std::collections::HashSet;

use serde_json::Value;

use super::jsonrpc::{self, ParseError};

/// Header carrying the protocol version.
pub const HEADER_VERSION: &str = "a2a-version";
/// Header carrying comma-separated extension URIs in use.
pub const HEADER_EXTENSIONS: &str = "a2a-extensions";

/// Well-known path for an agent's capability manifest (RFC 8615).
pub const AGENT_CARD_PATH: &str = "/.well-known/agent-card.json";

/// Registered media type for A2A content.
pub const MEDIA_TYPE: &str = "application/a2a+json";

/// Methods defined by A2A v1.0.
///
/// Held as data rather than an enum so that an unrecognised method is a value
/// this proxy can still name in a log line and a policy can still refuse. A
/// closed enum would force every spec addition to become a parse failure —
/// exactly the brittleness a proxy should not impose on traffic it forwards.
pub const KNOWN_METHODS: &[&str] = &[
    "SendMessage",
    "SendStreamingMessage",
    "GetTask",
    "ListTasks",
    "CancelTask",
    "SubscribeToTask",
    "CreateTaskPushNotificationConfig",
    "GetTaskPushNotificationConfig",
    "ListTaskPushNotificationConfigs",
    "DeleteTaskPushNotificationConfig",
    "GetExtendedAgentCard",
];

/// Methods that cause an agent to do work on the caller's behalf.
///
/// Offered as a named group so a policy can say "reading task state is fine,
/// starting new work is not" without enumerating method names — and without
/// that meaning silently drifting when the group is extended.
pub const WORK_INITIATING_METHODS: &[&str] = &["SendMessage", "SendStreamingMessage"];

/// What the proxy decided about an A2A request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    /// Forward it.
    Allow {
        /// Method resolved from the body, for metrics and audit.
        method: Option<String>,
    },
    /// Reject it.
    Deny {
        /// Why.
        reason: DenyReason,
    },
}

/// Why an A2A request was denied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DenyReason {
    /// The method is not permitted on this route.
    MethodNotAllowed {
        /// The method that was refused.
        method: String,
    },
    /// The method is not one this proxy knows, and the route refuses unknowns.
    UnknownMethod {
        /// The method that was refused.
        method: String,
    },
    /// The body could not be inspected and the route requires inspection.
    Unparseable {
        /// What went wrong.
        error: String,
    },
}

impl DenyReason {
    /// The method the refusal concerned, where the body named one.
    pub fn method(&self) -> Option<&str> {
        match self {
            Self::MethodNotAllowed { method } | Self::UnknownMethod { method } => Some(method),
            Self::Unparseable { .. } => None,
        }
    }

    /// The JSON-RPC error code to refuse with.
    ///
    /// The same codes a multiplexing MCP route answers a refusal with: a body
    /// that is not JSON-RPC is a parse error, anything else an invalid request.
    pub fn jsonrpc_code(&self) -> i64 {
        match self {
            Self::Unparseable { .. } => -32700,
            Self::MethodNotAllowed { .. } | Self::UnknownMethod { .. } => -32600,
        }
    }
}

impl std::fmt::Display for DenyReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MethodNotAllowed { method } => {
                write!(f, "A2A method {method:?} is not permitted on this route")
            }
            Self::UnknownMethod { method } => write!(
                f,
                "A2A method {method:?} is not one this proxy recognises, and this route \
                 refuses methods it cannot classify"
            ),
            Self::Unparseable { error } => write!(
                f,
                "request body could not be inspected ({error}) and this route requires \
                 inspection to apply its policy"
            ),
        }
    }
}

/// What to do with a method outside [`KNOWN_METHODS`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum UnknownMethods {
    /// Forward it. The right default: A2A is young, and a proxy that refuses
    /// every method added after it was compiled becomes an obstacle to
    /// upgrading the agents behind it.
    #[default]
    Allow,
    /// Refuse it, for deployments that would rather fail than forward
    /// something they cannot classify.
    Deny,
}

/// Per-route A2A policy.
#[derive(Debug, Clone, Default)]
pub struct Policy {
    /// Methods permitted. Empty means all.
    pub allowed_methods: HashSet<String>,
    /// Methods refused, applied after `allowed_methods`.
    pub denied_methods: HashSet<String>,
    /// What to do with methods this proxy does not recognise.
    pub unknown_methods: UnknownMethods,
    /// Whether a body that cannot be inspected is refused.
    pub deny_uninspectable: bool,
}

/// Whether a method is one this proxy recognises.
pub fn is_known_method(method: &str) -> bool {
    KNOWN_METHODS.contains(&method)
}

/// Whether a method causes the agent to begin work.
pub fn is_work_initiating(method: &str) -> bool {
    WORK_INITIATING_METHODS.contains(&method)
}

/// Whether a request path is the agent card.
///
/// Compared against the path only; a caller holding a full URI should strip
/// the query first. Trailing slashes are not accepted, because the well-known
/// path is exact.
pub fn is_agent_card_path(path: &str) -> bool {
    path == AGENT_CARD_PATH
}

impl Policy {
    /// Whether a call to `method` would get past this policy.
    pub fn permits(&self, method: &str) -> bool {
        if self.unknown_methods == UnknownMethods::Deny && !is_known_method(method) {
            return false;
        }
        (self.allowed_methods.is_empty() || self.allowed_methods.contains(method))
            && !self.denied_methods.contains(method)
    }

    /// Whether the policy refuses any method at all by name.
    fn names_methods(&self) -> bool {
        !self.allowed_methods.is_empty() || !self.denied_methods.is_empty()
    }
}

/// Placeholder for a method that is neither an A2A method nor one the route
/// names, so a client cannot mint metric series with made-up method names.
pub const METHOD_OTHER: &str = "<other>";

/// Reduce a client-supplied method to something safe to use as a metric label.
///
/// A2A's methods are a short fixed list, so unlike MCP's tool names they can
/// all be labels: a method in [`KNOWN_METHODS`], or one the route's own
/// configuration names (`declared`), is reported as itself; anything else as
/// [`METHOD_OTHER`]. The series a route can produce is bounded by the
/// specification plus its config, not by traffic.
pub fn method_label<'a>(method: &str, declared: &'a [String]) -> &'a str {
    if let Some(known) = KNOWN_METHODS.iter().find(|m| **m == method) {
        return known;
    }
    declared
        .iter()
        .find(|d| d.as_str() == method)
        .map(String::as_str)
        .unwrap_or(METHOD_OTHER)
}

/// Which document an agent-card rewrite is applied to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CardDocument {
    /// The body is the card: `GET /.well-known/agent-card.json`.
    Card,
    /// The body is a JSON-RPC response whose `result` is the card:
    /// `GetExtendedAgentCard`.
    ExtendedCardResult,
}

/// What a route asks of the agent cards it serves.
#[derive(Debug, Clone, Default)]
pub struct CardRewrite {
    /// The route's method policy, for turning off refused capabilities.
    /// `None` leaves capabilities alone.
    pub policy: Option<Policy>,
    /// URL to advertise for the JSON-RPC interface. `None` leaves URLs alone.
    pub url: Option<String>,
}

impl CardRewrite {
    /// The rewrite a route asks for, or `None` when it asks for nothing.
    ///
    /// Costs nothing on a route that names no methods and sets no URL, which
    /// is every route that has not asked for this.
    pub fn for_route(cfg: &zentinel_config::agentic::A2aConfig) -> Option<Self> {
        let policy = Policy::from(cfg);
        let policy = (cfg.filter_agent_card && policy.names_methods()).then_some(policy);
        if policy.is_none() && cfg.agent_card_url.is_none() {
            return None;
        }
        Some(Self {
            policy,
            url: cfg.agent_card_url.clone(),
        })
    }
}

/// Outcome of rewriting an agent card.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CardRewritten {
    /// Nothing needed changing; forward the original bytes.
    Unchanged,
    /// The rewritten document.
    Rewritten {
        /// The new body.
        body: Vec<u8>,
        /// Capabilities turned off.
        hidden: usize,
    },
    /// The body could not be read as the expected document.
    Unrewritable(&'static str),
}

/// Capabilities tied to a method: the card advertises the capability, the
/// method is how a client uses it.
const CAPABILITY_METHODS: &[(&str, &str)] = &[
    ("streaming", "SendStreamingMessage"),
    ("pushNotifications", "CreateTaskPushNotificationConfig"),
    ("extendedAgentCard", "GetExtendedAgentCard"),
];

/// Rewrite an agent card as a route asks.
///
/// Handles both the v1.0 shape (`supportedInterfaces[]` with a
/// `protocolBinding`, `capabilities.extendedAgentCard`) and the v0.3 one still
/// in the field (top-level `url` with `preferredTransport`,
/// `additionalInterfaces[]` with a `transport`,
/// `supportsAuthenticatedExtendedCard`). Only JSON-RPC interfaces are pointed
/// at the gateway: this route polices the JSON-RPC binding, and a gRPC or
/// HTTP+JSON address is left as the agent published it.
///
/// A card carrying `signatures` that had to change has them removed, because
/// they no longer verify; forwarding a signature the client will reject is
/// worse than forwarding none.
pub fn rewrite_card(body: &[u8], document: CardDocument, rewrite: &CardRewrite) -> CardRewritten {
    let Ok(mut doc) = serde_json::from_slice::<Value>(body) else {
        return CardRewritten::Unrewritable("the body is not JSON");
    };
    if document == CardDocument::ExtendedCardResult && doc.get("result").is_none() {
        // A JSON-RPC error carries no card to rewrite.
        return if doc.get("error").is_some() {
            CardRewritten::Unchanged
        } else {
            CardRewritten::Unrewritable("the response carries no result")
        };
    }
    let card = match document {
        CardDocument::Card => &mut doc,
        CardDocument::ExtendedCardResult => &mut doc["result"],
    };
    let Some(card) = card.as_object_mut() else {
        return CardRewritten::Unrewritable("the agent card is not a JSON object");
    };

    let mut changed = false;
    let mut hidden = 0;

    if let Some(policy) = rewrite.policy.as_ref() {
        if let Some(caps) = card.get_mut("capabilities").and_then(Value::as_object_mut) {
            for (capability, method) in CAPABILITY_METHODS {
                if !policy.permits(method) && caps.get(*capability) == Some(&Value::Bool(true)) {
                    caps.insert((*capability).to_string(), Value::Bool(false));
                    hidden += 1;
                }
            }
        }
        if !policy.permits("GetExtendedAgentCard")
            && card.get("supportsAuthenticatedExtendedCard") == Some(&Value::Bool(true))
        {
            card.insert(
                "supportsAuthenticatedExtendedCard".to_string(),
                Value::Bool(false),
            );
            hidden += 1;
        }
        changed |= hidden > 0;
    }

    if let Some(url) = rewrite.url.as_deref() {
        let is_jsonrpc = |v: Option<&Value>| {
            v.and_then(Value::as_str)
                .is_some_and(|t| t.eq_ignore_ascii_case("JSONRPC"))
        };
        // v0.3: the top-level URL is the preferred transport's, JSON-RPC
        // when none is named.
        let preferred = card.get("preferredTransport");
        let top_is_jsonrpc = preferred.is_none() || is_jsonrpc(preferred);
        if top_is_jsonrpc
            && card.get("url").is_some_and(Value::is_string)
            && card.get("url").and_then(Value::as_str) != Some(url)
        {
            card.insert("url".to_string(), Value::String(url.to_string()));
            changed = true;
        }
        for (list, binding) in [
            ("supportedInterfaces", "protocolBinding"),
            ("additionalInterfaces", "transport"),
        ] {
            let Some(entries) = card.get_mut(list).and_then(Value::as_array_mut) else {
                continue;
            };
            for entry in entries.iter_mut().filter_map(Value::as_object_mut) {
                if is_jsonrpc(entry.get(binding))
                    && entry.get("url").and_then(Value::as_str) != Some(url)
                {
                    entry.insert("url".to_string(), Value::String(url.to_string()));
                    changed = true;
                }
            }
        }
    }

    if !changed {
        return CardRewritten::Unchanged;
    }
    card.remove("signatures");
    match serde_json::to_vec(&doc) {
        Ok(body) => CardRewritten::Rewritten { body, hidden },
        Err(_) => CardRewritten::Unrewritable("the rewritten card could not be serialised"),
    }
}

/// Apply A2A policy to a request body.
pub fn evaluate(policy: &Policy, body: &[u8]) -> Decision {
    let envelope = match jsonrpc::parse(body) {
        Ok(envelope) => envelope,
        Err(error) => {
            return if policy.deny_uninspectable {
                Decision::Deny {
                    reason: DenyReason::Unparseable {
                        error: error.to_string(),
                    },
                }
            } else {
                Decision::Allow { method: None }
            };
        }
    };

    let Some(method) = envelope.method.as_deref() else {
        // No method at all is not an A2A request this proxy can classify. It
        // is left to the upstream, which owns the protocol.
        return Decision::Allow { method: None };
    };

    if policy.unknown_methods == UnknownMethods::Deny && !is_known_method(method) {
        return Decision::Deny {
            reason: DenyReason::UnknownMethod {
                method: method.to_string(),
            },
        };
    }

    let allowed = policy.allowed_methods.is_empty() || policy.allowed_methods.contains(method);
    if !allowed || policy.denied_methods.contains(method) {
        return Decision::Deny {
            reason: DenyReason::MethodNotAllowed {
                method: method.to_string(),
            },
        };
    }

    Decision::Allow {
        method: Some(method.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn permissive() -> Policy {
        Policy {
            allowed_methods: HashSet::new(),
            denied_methods: HashSet::new(),
            unknown_methods: UnknownMethods::Allow,
            deny_uninspectable: true,
        }
    }

    fn request(method: &str) -> Vec<u8> {
        format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{method}"}}"#).into_bytes()
    }

    #[test]
    fn a_permitted_method_is_allowed() {
        assert_eq!(
            evaluate(&permissive(), &request("GetTask")),
            Decision::Allow {
                method: Some("GetTask".to_string())
            }
        );
    }

    #[test]
    fn a_denied_method_is_refused() {
        let mut policy = permissive();
        policy.denied_methods = ["CancelTask".to_string()].into_iter().collect();
        assert!(matches!(
            evaluate(&policy, &request("CancelTask")),
            Decision::Deny {
                reason: DenyReason::MethodNotAllowed { .. }
            }
        ));
    }

    /// The read-only deployment: task state can be queried, but nothing may
    /// ask the agent to start working.
    #[test]
    fn work_initiating_methods_can_be_refused_as_a_group() {
        let mut policy = permissive();
        policy.denied_methods = WORK_INITIATING_METHODS
            .iter()
            .map(|m| (*m).to_string())
            .collect();

        for method in WORK_INITIATING_METHODS {
            assert!(
                matches!(
                    evaluate(&policy, &request(method)),
                    Decision::Deny {
                        reason: DenyReason::MethodNotAllowed { .. }
                    }
                ),
                "{method} should be refused"
            );
        }
        assert!(matches!(
            evaluate(&policy, &request("GetTask")),
            Decision::Allow { .. }
        ));
    }

    #[test]
    fn an_allowlist_refuses_everything_outside_it() {
        let mut policy = permissive();
        policy.allowed_methods = ["GetTask".to_string(), "ListTasks".to_string()]
            .into_iter()
            .collect();
        assert!(matches!(
            evaluate(&policy, &request("GetTask")),
            Decision::Allow { .. }
        ));
        assert!(matches!(
            evaluate(&policy, &request("SendMessage")),
            Decision::Deny {
                reason: DenyReason::MethodNotAllowed { .. }
            }
        ));
    }

    /// A2A is young; refusing every method added after this proxy was compiled
    /// would make the proxy an obstacle to upgrading agents behind it.
    #[test]
    fn unknown_methods_are_forwarded_by_default() {
        assert!(matches!(
            evaluate(&permissive(), &request("SomeMethodAddedLater")),
            Decision::Allow { .. }
        ));
    }

    #[test]
    fn unknown_methods_can_be_refused_deliberately() {
        let mut policy = permissive();
        policy.unknown_methods = UnknownMethods::Deny;
        assert!(matches!(
            evaluate(&policy, &request("SomeMethodAddedLater")),
            Decision::Deny {
                reason: DenyReason::UnknownMethod { .. }
            }
        ));
        assert!(matches!(
            evaluate(&policy, &request("GetTask")),
            Decision::Allow { .. }
        ));
    }

    #[test]
    fn an_uninspectable_body_is_refused_when_configured() {
        assert!(matches!(
            evaluate(&permissive(), b"{not json"),
            Decision::Deny {
                reason: DenyReason::Unparseable { .. }
            }
        ));
    }

    #[test]
    fn an_uninspectable_body_can_be_forwarded() {
        let mut policy = permissive();
        policy.deny_uninspectable = false;
        assert!(matches!(
            evaluate(&policy, b"{not json"),
            Decision::Allow { method: None }
        ));
    }

    /// A JSON-RPC response has no method. It is not this proxy's business to
    /// classify, so it passes to the upstream that owns the protocol.
    #[test]
    fn a_body_without_a_method_is_left_to_the_upstream() {
        let body = br#"{"jsonrpc":"2.0","id":1,"result":{}}"#;
        assert_eq!(
            evaluate(&permissive(), body),
            Decision::Allow { method: None }
        );
    }

    #[test]
    fn every_v1_method_is_recognised() {
        for method in KNOWN_METHODS {
            assert!(is_known_method(method), "{method} should be known");
        }
        assert!(
            !is_known_method("message/send"),
            "that is the v0.x spelling"
        );
    }

    #[test]
    fn work_initiating_methods_are_a_subset_of_known_methods() {
        for method in WORK_INITIATING_METHODS {
            assert!(
                KNOWN_METHODS.contains(method),
                "{method} is listed as work-initiating but is not a known method"
            );
        }
    }

    #[test]
    fn a_refusal_names_the_method_and_a_jsonrpc_code() {
        let mut policy = permissive();
        policy.denied_methods = ["CancelTask".to_string()].into_iter().collect();
        let Decision::Deny { reason } = evaluate(&policy, &request("CancelTask")) else {
            panic!("expected a refusal");
        };
        assert_eq!(reason.method(), Some("CancelTask"));
        assert_eq!(reason.jsonrpc_code(), -32600);

        let Decision::Deny { reason } = evaluate(&policy, b"{not json") else {
            panic!("expected a refusal");
        };
        assert_eq!(reason.method(), None, "an unreadable body names no method");
        assert_eq!(reason.jsonrpc_code(), -32700);
    }

    /// `permits` and `evaluate` must agree, or the card would advertise a
    /// different surface from the one enforced.
    #[test]
    fn permits_agrees_with_evaluate() {
        let mut policy = permissive();
        policy.allowed_methods = ["GetTask".to_string(), "SendMessage".to_string()]
            .into_iter()
            .collect();
        policy.denied_methods = ["SendMessage".to_string()].into_iter().collect();
        policy.unknown_methods = UnknownMethods::Deny;
        for method in KNOWN_METHODS.iter().copied().chain(["Later"]) {
            assert_eq!(
                policy.permits(method),
                matches!(evaluate(&policy, &request(method)), Decision::Allow { .. }),
                "{method}"
            );
        }
    }

    mod labels {
        use super::*;

        #[test]
        fn a2a_methods_are_their_own_labels() {
            assert_eq!(method_label("SendMessage", &[]), "SendMessage");
        }

        #[test]
        fn a_made_up_method_is_other_unless_the_route_names_it() {
            assert_eq!(method_label("x-random-123", &[]), METHOD_OTHER);
            let declared = vec!["VendorMethod".to_string()];
            assert_eq!(method_label("VendorMethod", &declared), "VendorMethod");
            assert_eq!(method_label("VendorMethod2", &declared), METHOD_OTHER);
        }
    }

    mod card_rewrite {
        use super::*;
        use serde_json::json;

        fn denying(methods: &[&str]) -> CardRewrite {
            let mut policy = permissive();
            policy.denied_methods = methods.iter().map(|m| (*m).to_string()).collect();
            CardRewrite {
                policy: Some(policy),
                url: None,
            }
        }

        fn rewritten(card: &Value, rewrite: &CardRewrite) -> Value {
            match rewrite_card(card.to_string().as_bytes(), CardDocument::Card, rewrite) {
                CardRewritten::Rewritten { body, .. } => serde_json::from_slice(&body).unwrap(),
                other => panic!("expected a rewrite, got {other:?}"),
            }
        }

        #[test]
        fn refused_capabilities_are_turned_off() {
            let card = json!({
                "name": "a",
                "capabilities": {"streaming": true, "pushNotifications": true, "extendedAgentCard": true},
                "skills": []
            });
            let out = rewritten(
                &card,
                &denying(&["SendStreamingMessage", "CreateTaskPushNotificationConfig"]),
            );
            assert_eq!(out["capabilities"]["streaming"], false);
            assert_eq!(out["capabilities"]["pushNotifications"], false);
            assert_eq!(out["capabilities"]["extendedAgentCard"], true);
        }

        #[test]
        fn the_v0_3_extended_card_flag_is_turned_off() {
            let card = json!({"name": "a", "supportsAuthenticatedExtendedCard": true});
            let out = rewritten(&card, &denying(&["GetExtendedAgentCard"]));
            assert_eq!(out["supportsAuthenticatedExtendedCard"], false);
        }

        #[test]
        fn a_card_advertising_nothing_refused_is_forwarded_as_is() {
            let card = json!({"name": "a", "capabilities": {"streaming": true}});
            assert_eq!(
                rewrite_card(
                    card.to_string().as_bytes(),
                    CardDocument::Card,
                    &denying(&["CancelTask"])
                ),
                CardRewritten::Unchanged
            );
        }

        #[test]
        fn only_jsonrpc_interfaces_point_at_the_gateway() {
            let card = json!({
                "name": "a",
                "supportedInterfaces": [
                    {"url": "http://10.0.0.5:9999/a2a", "protocolBinding": "JSONRPC"},
                    {"url": "grpc://10.0.0.5:9000", "protocolBinding": "GRPC"}
                ],
                "url": "http://10.0.0.5:9999/a2a",
                "additionalInterfaces": [
                    {"url": "http://10.0.0.5:9999/a2a", "transport": "JSONRPC"},
                    {"url": "http://10.0.0.5:9999/rest", "transport": "HTTP+JSON"}
                ]
            });
            let out = rewritten(
                &card,
                &CardRewrite {
                    policy: None,
                    url: Some("https://gw.example.com/a2a".into()),
                },
            );
            assert_eq!(
                out["supportedInterfaces"][0]["url"],
                "https://gw.example.com/a2a"
            );
            assert_eq!(out["supportedInterfaces"][1]["url"], "grpc://10.0.0.5:9000");
            assert_eq!(out["url"], "https://gw.example.com/a2a");
            assert_eq!(
                out["additionalInterfaces"][0]["url"],
                "https://gw.example.com/a2a"
            );
            assert_eq!(
                out["additionalInterfaces"][1]["url"],
                "http://10.0.0.5:9999/rest"
            );
        }

        /// v0.3: the top-level URL belongs to the preferred transport.
        #[test]
        fn a_top_level_url_for_another_transport_is_left_alone() {
            let card = json!({"name": "a", "url": "grpc://x", "preferredTransport": "GRPC"});
            assert_eq!(
                rewrite_card(
                    card.to_string().as_bytes(),
                    CardDocument::Card,
                    &CardRewrite {
                        policy: None,
                        url: Some("https://gw/a2a".into())
                    }
                ),
                CardRewritten::Unchanged
            );
        }

        /// A signature over the original card no longer verifies.
        #[test]
        fn a_rewritten_card_loses_its_signatures() {
            let card = json!({
                "name": "a",
                "capabilities": {"streaming": true},
                "signatures": [{"protected": "x", "signature": "y"}]
            });
            let out = rewritten(&card, &denying(&["SendStreamingMessage"]));
            assert!(out.get("signatures").is_none());
        }

        #[test]
        fn the_extended_card_is_rewritten_inside_the_result() {
            let response = json!({
                "jsonrpc": "2.0", "id": 4,
                "result": {"name": "a", "capabilities": {"streaming": true}}
            });
            match rewrite_card(
                response.to_string().as_bytes(),
                CardDocument::ExtendedCardResult,
                &denying(&["SendStreamingMessage"]),
            ) {
                CardRewritten::Rewritten { body, hidden } => {
                    let out: Value = serde_json::from_slice(&body).unwrap();
                    assert_eq!(out["result"]["capabilities"]["streaming"], false);
                    assert_eq!(out["id"], 4);
                    assert_eq!(hidden, 1);
                }
                other => panic!("expected a rewrite, got {other:?}"),
            }
            let error = json!({"jsonrpc": "2.0", "id": 4, "error": {"code": -1, "message": "no"}});
            assert_eq!(
                rewrite_card(
                    error.to_string().as_bytes(),
                    CardDocument::ExtendedCardResult,
                    &denying(&["SendStreamingMessage"])
                ),
                CardRewritten::Unchanged
            );
        }

        #[test]
        fn a_body_that_is_not_a_card_is_unrewritable() {
            for body in [&b"<html>"[..], b"[1,2]"] {
                assert!(matches!(
                    rewrite_card(body, CardDocument::Card, &denying(&["SendMessage"])),
                    CardRewritten::Unrewritable(_)
                ));
            }
        }

        #[test]
        fn a_route_that_asks_for_nothing_plans_no_rewrite() {
            use zentinel_config::agentic::A2aConfig;
            assert!(CardRewrite::for_route(&A2aConfig::default()).is_none());
            let names = A2aConfig {
                denied_methods: vec!["SendMessage".into()],
                ..A2aConfig::default()
            };
            assert!(CardRewrite::for_route(&names).is_some());
            let off = A2aConfig {
                filter_agent_card: false,
                ..names.clone()
            };
            assert!(CardRewrite::for_route(&off).is_none());
            let url_only = A2aConfig {
                agent_card_url: Some("https://gw/a2a".into()),
                ..off
            };
            let plan = CardRewrite::for_route(&url_only).expect("a URL alone asks for a rewrite");
            assert!(plan.policy.is_none());
        }
    }

    mod agent_card {
        use super::*;

        #[test]
        fn the_well_known_path_is_recognised() {
            assert!(is_agent_card_path("/.well-known/agent-card.json"));
        }

        /// The well-known path is exact; near misses are ordinary paths and
        /// must not inherit agent-card policy.
        #[test]
        fn near_misses_are_not_the_agent_card() {
            assert!(!is_agent_card_path("/.well-known/agent-card.json/"));
            assert!(!is_agent_card_path("/.well-known/agent.json"));
            assert!(!is_agent_card_path("/agent-card.json"));
            assert!(!is_agent_card_path("/.well-known/agent-card.json?x=1"));
        }
    }
}
