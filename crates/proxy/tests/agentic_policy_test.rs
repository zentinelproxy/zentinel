//! MCP and A2A policy, driven from configuration.
//!
//! # Why this file exists
//!
//! `crates/proxy/src/agentic/` carries 73 unit tests and every one of them
//! builds a `Policy` by hand and calls `evaluate()`. All of them passed for a
//! full release during which **nothing in the proxy ever called `evaluate()`**:
//! `RouteConfig::mcp` was parsed, validated, and read by no one. A route saying
//! `tools { allow "get_weather" }` permitted every tool there is.
//!
//! That is the same shape as three other defects found the same week — a test
//! that constructs the object under test cannot notice that nothing constructs
//! it in production.
//!
//! So these tests start from KDL and end at a decision, crossing every boundary
//! the defect hid in: parse → `RouteConfig` → `Policy` → `Outcome`.

use zentinel_config::Config;
use zentinel_proxy::agentic::{decide, Outcome};

/// A config with one MCP route and one ordinary route.
fn config_with(mcp_block: &str) -> Config {
    let kdl = format!(
        r#"
        system {{
            worker-threads 2
        }}
        listeners {{
            listener "http" {{
                address "127.0.0.1:8080"
            }}
        }}
        upstreams {{
            upstream "backend" {{
                target "127.0.0.1:9000"
            }}
        }}
        routes {{
            route "mcp" {{
                matches {{
                    path-prefix "/mcp"
                }}
                upstream "backend"
{mcp_block}
            }}
            route "plain" {{
                matches {{
                    path-prefix "/"
                }}
                upstream "backend"
            }}
        }}
        "#
    );
    Config::from_kdl(&kdl).expect("config should parse")
}

fn route<'a>(config: &'a Config, id: &str) -> &'a zentinel_config::RouteConfig {
    config
        .routes
        .iter()
        .find(|r| r.id == id)
        .unwrap_or_else(|| panic!("route {id} should exist"))
}

const TOOLS_BLOCK: &str = r#"
                mcp {
                    tools {
                        allow "get_weather"
                        deny "execute_sql"
                    }
                }
"#;

fn call(tool: &str) -> Vec<u8> {
    format!(r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"{tool}"}}}}"#)
        .into_bytes()
}

fn mcp_headers(name: &str) -> Vec<(String, String)> {
    vec![
        ("mcp-protocol-version".to_string(), "2026-07-28".to_string()),
        ("mcp-method".to_string(), "tools/call".to_string()),
        ("mcp-name".to_string(), name.to_string()),
    ]
}

/// The headline case. Before the wiring existed this returned `Allow`, because
/// nothing consulted the route's policy at all.
#[test]
fn a_tool_outside_the_allowlist_is_denied_from_config() {
    let config = config_with(TOOLS_BLOCK);
    let outcome = decide(
        route(&config, "mcp"),
        &mcp_headers("delete_everything"),
        &call("delete_everything"),
    );

    match outcome {
        Some(Outcome::Deny { reason, kind, .. }) => {
            assert_eq!(kind, "mcp_policy");
            assert!(
                reason.contains("delete_everything"),
                "reason should name the tool, got: {reason}"
            );
        }
        other => panic!("expected Deny, got {other:?}"),
    }
}

#[test]
fn an_allowlisted_tool_is_permitted_and_reports_what_the_body_said() {
    let config = config_with(TOOLS_BLOCK);
    let outcome = decide(
        route(&config, "mcp"),
        &mcp_headers("get_weather"),
        &call("get_weather"),
    );

    match outcome {
        Some(Outcome::Allow {
            mcp_method,
            mcp_target,
            ..
        }) => {
            assert_eq!(mcp_method.as_deref(), Some("tools/call"));
            assert_eq!(mcp_target.as_deref(), Some("get_weather"));
        }
        other => panic!("expected Allow, got {other:?}"),
    }
}

/// The desync the module exists for: a header naming a permitted tool over a
/// body calling a denied one. Resolving policy from the header would forward
/// this.
#[test]
fn a_header_that_disagrees_with_the_body_is_denied() {
    let config = config_with(TOOLS_BLOCK);
    let outcome = decide(
        route(&config, "mcp"),
        &mcp_headers("get_weather"),
        &call("execute_sql"),
    );

    match outcome {
        Some(Outcome::Deny { reason, kind, .. }) => {
            assert_eq!(kind, "mcp_policy");
            assert!(
                reason.contains("get_weather") && reason.contains("execute_sql"),
                "reason should name both sides, got: {reason}"
            );
        }
        other => panic!("expected Deny, got {other:?}"),
    }
}

/// The earlier published revisions are accepted by default and held to the
/// same body-based policy: the allowed tool passes, the denied one does not.
#[test]
fn an_earlier_protocol_version_is_accepted_by_default_with_the_same_policy() {
    let config = config_with(TOOLS_BLOCK);
    for version in ["2025-03-26", "2025-06-18", "2025-11-25"] {
        let headers = vec![("mcp-protocol-version".to_string(), version.to_string())];

        let outcome = decide(route(&config, "mcp"), &headers, &call("get_weather"));
        assert!(
            matches!(outcome, Some(Outcome::Allow { .. })),
            "{version}: expected Allow, got {outcome:?}"
        );

        let outcome = decide(route(&config, "mcp"), &headers, &call("execute_sql"));
        assert!(
            matches!(outcome, Some(Outcome::Deny { .. })),
            "{version}: expected Deny, got {outcome:?}"
        );
    }

    // No header at all is taken as 2025-03-26.
    let outcome = decide(route(&config, "mcp"), &[], &call("execute_sql"));
    assert!(
        matches!(outcome, Some(Outcome::Deny { .. })),
        "expected Deny, got {outcome:?}"
    );
}

/// Claiming an earlier revision does not let a spoofed header through.
#[test]
fn an_earlier_protocol_version_does_not_excuse_a_disagreeing_header() {
    let config = config_with(TOOLS_BLOCK);
    let mut headers = mcp_headers("get_weather");
    headers[0].1 = "2025-06-18".to_string();

    let outcome = decide(route(&config, "mcp"), &headers, &call("delete_everything"));
    assert!(
        matches!(outcome, Some(Outcome::Deny { .. })),
        "expected Deny, got {outcome:?}"
    );
}

#[test]
fn an_unknown_protocol_version_is_denied_by_default() {
    let config = config_with(TOOLS_BLOCK);
    let mut headers = mcp_headers("get_weather");
    headers[0].1 = "2026-01-01".to_string();

    let outcome = decide(route(&config, "mcp"), &headers, &call("get_weather"));
    match outcome {
        Some(Outcome::Deny { reason, .. }) => {
            assert!(reason.contains("not a known MCP revision"), "{reason}");
        }
        other => panic!("expected Deny, got {other:?}"),
    }
}

/// `require-validated-version #true` keeps the strict behaviour: a revision
/// predating mandatory header/body agreement is refused.
#[test]
fn require_validated_version_true_refuses_earlier_revisions() {
    let config = config_with(
        r#"
                mcp {
                    require-validated-version #true
                    tools {
                        allow "get_weather"
                    }
                }
"#,
    );
    let mut headers = mcp_headers("get_weather");
    headers[0].1 = "2025-06-18".to_string();

    let outcome = decide(route(&config, "mcp"), &headers, &call("get_weather"));
    assert!(
        matches!(outcome, Some(Outcome::Deny { .. })),
        "expected Deny, got {outcome:?}"
    );
    let outcome = decide(route(&config, "mcp"), &[], &call("get_weather"));
    assert!(
        matches!(outcome, Some(Outcome::Deny { .. })),
        "expected Deny, got {outcome:?}"
    );
    let outcome = decide(
        route(&config, "mcp"),
        &mcp_headers("get_weather"),
        &call("get_weather"),
    );
    assert!(
        matches!(outcome, Some(Outcome::Allow { .. })),
        "expected Allow, got {outcome:?}"
    );
}

/// `require-validated-version #false` has to actually reach the evaluator —
/// asserting the default would prove nothing about the config boundary.
#[test]
fn require_validated_version_false_reaches_the_evaluator() {
    let config = config_with(
        r#"
                mcp {
                    require-validated-version #false
                    tools {
                        allow "get_weather"
                    }
                }
"#,
    );
    let mut headers = mcp_headers("get_weather");
    headers[0].1 = "2026-01-01".to_string();

    let outcome = decide(route(&config, "mcp"), &headers, &call("get_weather"));
    assert!(
        matches!(outcome, Some(Outcome::Allow { .. })),
        "an unknown version should be accepted once the check is off, got {outcome:?}"
    );
}

/// A body that cannot be parsed cannot be checked against an allowlist, so the
/// default refuses it.
#[test]
fn an_unparseable_body_is_denied_by_default() {
    let config = config_with(TOOLS_BLOCK);
    let outcome = decide(
        route(&config, "mcp"),
        &mcp_headers("get_weather"),
        b"this is not json",
    );
    assert!(
        matches!(outcome, Some(Outcome::Deny { .. })),
        "expected Deny, got {outcome:?}"
    );
}

#[test]
fn on_uninspectable_body_allow_reaches_the_evaluator() {
    let config = config_with(
        r#"
                mcp {
                    on-uninspectable-body "allow"
                }
"#,
    );
    let outcome = decide(
        route(&config, "mcp"),
        &mcp_headers("get_weather"),
        b"this is not json",
    );
    assert!(
        matches!(outcome, Some(Outcome::Allow { .. })),
        "expected Allow once the route opts in, got {outcome:?}"
    );
}

/// The common case has to stay free: a route with neither block is not
/// inspected at all.
#[test]
fn a_route_without_an_agentic_block_is_not_evaluated() {
    let config = config_with(TOOLS_BLOCK);
    let outcome = decide(
        route(&config, "plain"),
        &mcp_headers("anything"),
        &call("anything"),
    );
    assert_eq!(outcome, None);
}

// ============================================================================
// A2A
// ============================================================================

fn a2a_config(block: &str) -> Config {
    config_with(block)
}

fn a2a_call(method: &str) -> Vec<u8> {
    format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{method}"}}"#).into_bytes()
}

#[test]
fn a_denied_a2a_method_is_refused_from_config() {
    let config = a2a_config(
        r#"
                a2a {
                    methods {
                        deny "SendMessage"
                    }
                }
"#,
    );
    let outcome = decide(route(&config, "mcp"), &[], &a2a_call("SendMessage"));

    match outcome {
        Some(Outcome::Deny { reason, kind, .. }) => {
            assert_eq!(kind, "a2a_policy");
            assert!(reason.contains("SendMessage"), "got: {reason}");
        }
        other => panic!("expected Deny, got {other:?}"),
    }
}

#[test]
fn a_permitted_a2a_method_reports_what_the_body_said() {
    let config = a2a_config(
        r#"
                a2a {
                    methods {
                        deny "SendMessage"
                    }
                }
"#,
    );
    let outcome = decide(route(&config, "mcp"), &[], &a2a_call("GetTask"));

    match outcome {
        Some(Outcome::Allow { a2a_method, .. }) => {
            assert_eq!(a2a_method.as_deref(), Some("GetTask"));
        }
        other => panic!("expected Allow, got {other:?}"),
    }
}

/// A2A is young; refusing every method added after this proxy was built would
/// make it an obstacle to upgrading agents. The default forwards them.
#[test]
fn unknown_a2a_methods_are_forwarded_by_default() {
    let config = a2a_config(
        r#"
                a2a {
                    methods {
                        deny "SendMessage"
                    }
                }
"#,
    );
    let outcome = decide(route(&config, "mcp"), &[], &a2a_call("SomeFutureMethod"));
    assert!(
        matches!(outcome, Some(Outcome::Allow { .. })),
        "expected Allow, got {outcome:?}"
    );
}

#[test]
fn unknown_methods_deny_reaches_the_evaluator() {
    let config = a2a_config(
        r#"
                a2a {
                    unknown-methods "deny"
                }
"#,
    );
    let outcome = decide(route(&config, "mcp"), &[], &a2a_call("SomeFutureMethod"));
    assert!(
        matches!(outcome, Some(Outcome::Deny { .. })),
        "expected Deny once the route opts in, got {outcome:?}"
    );
}

/// A denial should say *what* was refused, not only that something was.
///
/// The evaluator resolves the method and tool from the body in order to decide,
/// then used to discard both into a formatted string. Metrics need them back:
/// counting `mcp_policy` denials without naming the tool tells an operator that
/// something is being refused and nothing about what.
#[test]
fn a_denial_names_the_call_it_refused() {
    let config = config_with(TOOLS_BLOCK);
    let outcome = decide(
        route(&config, "mcp"),
        &mcp_headers("delete_everything"),
        &call("delete_everything"),
    );

    match outcome {
        Some(Outcome::Deny { method, target, .. }) => {
            assert_eq!(method.as_deref(), Some("tools/call"));
            assert_eq!(target.as_deref(), Some("delete_everything"));
        }
        other => panic!("expected Deny, got {other:?}"),
    }
}

/// When a mirrored header disagrees with the body, neither value is trustworthy
/// enough to attribute the denial to.
///
/// Reporting the header would let a client choose which metric series its
/// traffic lands in; reporting the body would imply a confidence the mismatch
/// itself disproves. So the refusal is counted without a call attached.
#[test]
fn a_spoofed_header_denial_attributes_no_call() {
    let config = config_with(TOOLS_BLOCK);
    let outcome = decide(
        route(&config, "mcp"),
        // header says an allowed tool, body calls a different one
        &mcp_headers("get_weather"),
        &call("delete_everything"),
    );

    match outcome {
        Some(Outcome::Deny { method, target, .. }) => {
            assert_eq!(method, None, "a spoofed header must not name a method");
            assert_eq!(target, None, "a spoofed header must not name a target");
        }
        other => panic!("expected Deny, got {other:?}"),
    }
}

/// An A2A refusal names the method it refused and is answered as a JSON-RPC
/// error, which is where an A2A client looks for one.
#[test]
fn an_a2a_denial_names_the_method_and_answers_in_jsonrpc() {
    let config = a2a_config(
        r#"
                a2a {
                    methods {
                        deny "SendMessage"
                    }
                }
"#,
    );
    match decide(route(&config, "mcp"), &[], &a2a_call("SendMessage")) {
        Some(Outcome::Deny {
            method,
            target,
            jsonrpc_code,
            ..
        }) => {
            assert_eq!(method.as_deref(), Some("SendMessage"));
            assert_eq!(target, None);
            assert_eq!(jsonrpc_code, Some(-32600));
        }
        other => panic!("expected Deny, got {other:?}"),
    }
}

/// A plain MCP route keeps its HTTP refusal.
#[test]
fn an_mcp_denial_is_not_answered_in_jsonrpc() {
    let config = config_with(TOOLS_BLOCK);
    match decide(
        route(&config, "mcp"),
        &mcp_headers("delete_everything"),
        &call("delete_everything"),
    ) {
        Some(Outcome::Deny { jsonrpc_code, .. }) => assert_eq!(jsonrpc_code, None),
        other => panic!("expected Deny, got {other:?}"),
    }
}

/// `on-uninspectable-body` is spelt and defaulted as on an `mcp` block.
#[test]
fn a2a_on_uninspectable_body_reaches_the_evaluator() {
    let denied = a2a_config(
        r#"
                a2a {
                    methods {
                        deny "SendMessage"
                    }
                }
"#,
    );
    match decide(route(&denied, "mcp"), &[], b"{not json") {
        Some(Outcome::Deny { jsonrpc_code, .. }) => assert_eq!(jsonrpc_code, Some(-32700)),
        other => panic!("expected Deny by default, got {other:?}"),
    }

    let allowed = a2a_config(
        r#"
                a2a {
                    on-uninspectable-body "allow"
                }
"#,
    );
    assert!(
        matches!(
            decide(route(&allowed, "mcp"), &[], b"{not json"),
            Some(Outcome::Allow { .. })
        ),
        "on-uninspectable-body \"allow\" must forward an unreadable body"
    );
}
