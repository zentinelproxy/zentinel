//! What each caller of an MCP route may use, from its access token.
//!
//! A route with `authorization` knows who is calling ([`CallerIdentity`]).
//! Its `grant` entries say what each caller is given, by a scope its token
//! carries, the client it was issued to, or its subject. This module turns the
//! grants a caller matches into the methods and tools it may use, and works
//! out which scopes would let a refused request through, for the
//! `insufficient_scope` challenge.
//!
//! Grants only narrow. They are applied after the route's own `methods` and
//! `tools` lists ([`super::mcp`]), so a request those refuse is refused as it
//! always was, and a grant cannot give what the route does not allow.
//!
//! # How grants combine
//!
//! Grant by grant, never as a pool. A request is allowed when **one** grant
//! the caller matches allows both its method and its target
//! ([`McpGrant::allows`]):
//!
//! - a grant with a tool allow list allows those tools, with the methods its
//!   method allow list names, or with every method when it has none, and
//!   those methods on requests that name no target;
//! - a grant with only a method allow list allows those methods on requests
//!   that name no tool, resource or prompt (listings, `initialize`, ...).
//!
//! Then every deny list of every matching grant is applied, and no grant can
//! give back what one denies. A caller holding two scopes cannot use one
//! grant's method with another grant's tool: least privilege, grant by grant.
//!
//! A caller that matches no grant gets nothing, except the methods any client
//! needs to connect ([`always_granted`]).

use std::collections::HashSet;

use zentinel_config::agentic::{McpGrant, ALWAYS_GRANTED_METHODS};

use super::oauth::CallerIdentity;

/// Whether `method` is open to every authenticated caller of a route with
/// grants: the handshake, `ping`, discovery and notifications.
pub fn always_granted(method: &str) -> bool {
    ALWAYS_GRANTED_METHODS.contains(&method) || method.starts_with("notifications/")
}

/// Whether `grant` applies to `caller`.
///
/// `scope` matches one entry of the token's `scope`; `client` its
/// `client_id` (or `azp`, as [`CallerIdentity`] resolves it); `subject` its
/// `sub`. All exact.
pub fn matches(grant: &McpGrant, caller: &CallerIdentity) -> bool {
    if let Some(scope) = &grant.scope {
        return caller.scopes.iter().any(|s| s == scope);
    }
    if let Some(client) = &grant.client {
        return caller.client_id.as_deref() == Some(client.as_str());
    }
    if let Some(subject) = &grant.subject {
        return caller.subject.as_deref() == Some(subject.as_str());
    }
    false
}

/// The method a listing's entries are used with.
pub fn call_method(listing: &str) -> Option<&'static str> {
    match listing {
        "tools/list" => Some("tools/call"),
        "resources/list" => Some("resources/read"),
        "prompts/list" => Some("prompts/get"),
        _ => None,
    }
}

/// What one caller was granted on one route.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Granted {
    /// The grants the caller matched, each judged on its own.
    matched: Vec<McpGrant>,
    /// The deny lists of all of them.
    denied_methods: HashSet<String>,
    denied_targets: HashSet<String>,
}

impl Granted {
    /// What `caller` is given by `grants`. A caller that is not known (which
    /// a route with grants never lets through) is given nothing.
    pub fn for_caller(grants: &[McpGrant], caller: Option<&CallerIdentity>) -> Self {
        let Some(caller) = caller else {
            return Self::from_matching(std::iter::empty());
        };
        Self::from_matching(grants.iter().filter(|g| matches(g, caller)))
    }

    /// Combine the grants a caller matched.
    fn from_matching<'a>(grants: impl Iterator<Item = &'a McpGrant>) -> Self {
        let mut out = Self::default();
        for grant in grants {
            out.denied_methods
                .extend(grant.denied_methods.iter().cloned());
            out.denied_targets
                .extend(grant.denied_tools.iter().cloned());
            out.matched.push(grant.clone());
        }
        out
    }

    /// Whether a request for `method` naming `target` is within the grant.
    ///
    /// A message without a method (a client's JSON-RPC response) or one the
    /// route could not read is left to the route's own policy, which has
    /// already decided on it.
    pub fn permits(&self, method: Option<&str>, target: Option<&str>) -> bool {
        let Some(method) = method else {
            return true;
        };
        if always_granted(method) {
            return true;
        }
        if self.denied_methods.contains(method)
            || target.is_some_and(|t| self.denied_targets.contains(t))
        {
            return false;
        }
        // A grant covers "requests that name none", such as a listing. A call
        // that must name something and does not is not one of them.
        if target.is_none() && super::jsonrpc::target_member(method).is_some() {
            return false;
        }
        self.matched.iter().any(|g| g.allows(method, target))
    }

    /// Whether an entry named `name` of a response to the listing `method`
    /// may be shown: one grant lets the caller use it with the method it is
    /// listed for, and no deny removes it.
    pub fn lists(&self, method: &str, name: &str) -> bool {
        match call_method(method) {
            Some(call) => self.permits(Some(call), Some(name)),
            None => true,
        }
    }
}

/// The scopes to name in the `insufficient_scope` challenge for a request
/// `caller` was refused, or nothing when no scope on this route would let it
/// through (a deny list refuses it, or no grant gives it).
///
/// A scope would let the request through when its grant on its own allows
/// it and no deny of the caller's grants (or of that grant) refuses it. The
/// caller's own scopes that grants on this route name come first, so that a
/// client asking for a new token with the challenge's `scope` keeps what it
/// had (MCP "Scope Challenge Handling", recommended approach), then each
/// scope that would let it through.
pub fn challenge_scopes(
    grants: &[McpGrant],
    caller: Option<&CallerIdentity>,
    method: &str,
    target: Option<&str>,
) -> Vec<String> {
    let held: Vec<&str> = caller.map_or(Vec::new(), |c| {
        c.scopes.iter().map(String::as_str).collect()
    });
    let granting: Vec<&str> = {
        let mut seen = Vec::new();
        for scope in grants.iter().filter_map(|g| g.scope.as_deref()) {
            if !seen.contains(&scope) {
                seen.push(scope);
            }
        }
        seen
    };
    let with = |extra: &[&str]| {
        let applies = |g: &&McpGrant| match &g.scope {
            Some(scope) if extra.contains(&scope.as_str()) => true,
            _ => caller.is_some_and(|c| matches(g, c)),
        };
        Granted::from_matching(grants.iter().filter(applies)).permits(Some(method), target)
    };

    let missing: Vec<&str> = granting
        .iter()
        .copied()
        .filter(|s| !held.contains(s) && with(&[s]))
        .collect();
    if missing.is_empty() {
        return Vec::new();
    }
    granting
        .iter()
        .copied()
        .filter(|s| held.contains(s))
        .chain(missing)
        .map(str::to_string)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn grant(selector: (&str, &str), methods: &[&str], tools: &[&str], deny: &[&str]) -> McpGrant {
        let v = |items: &[&str]| items.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let mut g = McpGrant {
            allowed_methods: v(methods),
            allowed_tools: v(tools),
            denied_tools: v(deny),
            ..McpGrant::default()
        };
        let value = Some(selector.1.to_string());
        match selector.0 {
            "scope" => g.scope = value,
            "client" => g.client = value,
            _ => g.subject = value,
        }
        g
    }

    /// The design's example: read lists, call uses two tools, deploy one
    /// more, and one client may never deploy.
    fn example() -> Vec<McpGrant> {
        vec![
            grant(
                ("scope", "mcp:read"),
                &["initialize", "tools/list", "ping"],
                &[],
                &[],
            ),
            grant(("scope", "mcp:call"), &[], &["search", "fetch"], &[]),
            grant(("scope", "ops:deploy"), &[], &["deploy"], &[]),
            grant(("client", "app"), &[], &[], &["deploy"]),
        ]
    }

    fn caller(scopes: &[&str], client: Option<&str>) -> CallerIdentity {
        CallerIdentity {
            subject: Some("alice".into()),
            client_id: client.map(str::to_string),
            issuer: "https://auth.example.com".into(),
            scopes: scopes.iter().map(|s| s.to_string()).collect(),
            jti: None,
            expires_at: 0,
        }
    }

    fn granted(scopes: &[&str], client: Option<&str>) -> Granted {
        Granted::for_caller(&example(), Some(&caller(scopes, client)))
    }

    #[test]
    fn a_tool_grant_gives_its_tools_with_every_method() {
        let g = granted(&["mcp:call"], None);
        assert!(g.permits(Some("tools/call"), Some("search")));
        assert!(g.permits(Some("tools/list"), None));
        assert!(!g.permits(Some("tools/call"), Some("deploy")));
        assert!(g.lists("tools/list", "fetch"));
        assert!(!g.lists("tools/list", "deploy"));
    }

    #[test]
    fn a_method_grant_gives_no_tool() {
        let g = granted(&["mcp:read"], None);
        assert!(g.permits(Some("tools/list"), None));
        assert!(!g.permits(Some("tools/call"), Some("search")));
        assert!(!g.permits(Some("resources/list"), None));
        // Listed only what the caller may call: nothing.
        assert!(!g.lists("tools/list", "search"));
    }

    #[test]
    fn grants_add_up() {
        let g = granted(&["mcp:read", "mcp:call", "ops:deploy"], None);
        for tool in ["search", "fetch", "deploy"] {
            assert!(g.permits(Some("tools/call"), Some(tool)), "{tool}");
        }
    }

    #[test]
    fn a_client_deny_overrides_a_scope_allow() {
        let g = granted(&["mcp:call", "ops:deploy"], Some("app"));
        assert!(g.permits(Some("tools/call"), Some("search")));
        assert!(!g.permits(Some("tools/call"), Some("deploy")));
        assert!(!g.lists("tools/list", "deploy"));
        // Another client keeps it.
        let g = granted(&["mcp:call", "ops:deploy"], Some("other"));
        assert!(g.permits(Some("tools/call"), Some("deploy")));
    }

    #[test]
    fn a_deny_only_grant_gives_nothing() {
        let g = granted(&[], Some("app"));
        assert!(!g.permits(Some("tools/list"), None));
        assert!(!g.permits(Some("logging/setLevel"), None));
    }

    #[test]
    fn a_caller_matching_no_grant_can_still_connect() {
        for g in [
            granted(&["unrelated"], None),
            Granted::for_caller(&example(), None),
        ] {
            for method in [
                "initialize",
                "ping",
                "server/discover",
                "notifications/initialized",
                "notifications/cancelled",
            ] {
                assert!(g.permits(Some(method), None), "{method}");
            }
            assert!(!g.permits(Some("tools/list"), None));
            assert!(!g.permits(Some("tools/call"), Some("search")));
            assert!(!g.permits(Some("prompts/get"), Some("search")));
            // A message without a method is the route's to judge.
            assert!(g.permits(None, None));
        }
    }

    #[test]
    fn the_subject_selects_too() {
        let grants = vec![grant(("subject", "alice"), &[], &["deploy"], &[])];
        let g = Granted::for_caller(&grants, Some(&caller(&[], None)));
        assert!(g.permits(Some("tools/call"), Some("deploy")));
        let mut bob = caller(&[], None);
        bob.subject = Some("bob".into());
        assert!(
            !Granted::for_caller(&grants, Some(&bob)).permits(Some("tools/call"), Some("deploy"))
        );
    }

    #[test]
    fn a_method_deny_beats_every_allow() {
        let grants = vec![
            grant(("scope", "a"), &[], &["search"], &[]),
            McpGrant {
                scope: Some("b".into()),
                denied_methods: vec!["tools/call".into()],
                ..McpGrant::default()
            },
        ];
        let g = Granted::for_caller(&grants, Some(&caller(&["a", "b"], None)));
        assert!(!g.permits(Some("tools/call"), Some("search")));
        assert!(g.permits(Some("tools/list"), None));
    }

    #[test]
    fn the_challenge_names_held_scopes_then_those_that_would_allow_it() {
        let c = caller(&["mcp:read", "mcp:call"], None);
        assert_eq!(
            challenge_scopes(&example(), Some(&c), "tools/call", Some("deploy")),
            ["mcp:read", "mcp:call", "ops:deploy"]
        );
        // A scope the route never grants by is not named.
        let c = caller(&["unrelated"], None);
        assert_eq!(
            challenge_scopes(&example(), Some(&c), "tools/call", Some("search")),
            ["mcp:call"]
        );
        // Listing: any of the grants would do.
        assert_eq!(
            challenge_scopes(&example(), Some(&c), "tools/list", None),
            ["mcp:read", "mcp:call", "ops:deploy"]
        );
    }

    #[test]
    fn the_challenge_names_nothing_when_no_scope_would_help() {
        // The client may never deploy, whatever scope it gets.
        let c = caller(&["mcp:call"], Some("app"));
        assert!(challenge_scopes(&example(), Some(&c), "tools/call", Some("deploy")).is_empty());
        // No grant gives this tool.
        assert!(challenge_scopes(&example(), Some(&c), "tools/call", Some("nope")).is_empty());
    }

    /// Two grants are never combined: B's tool cannot be called with A's
    /// method, nor listed, by a caller holding both.
    #[test]
    fn one_grant_method_cannot_be_used_with_another_grant_tool() {
        let grants = vec![
            grant(("scope", "a"), &["tools/call"], &["search"], &[]),
            grant(("scope", "b"), &["tools/list"], &["deploy"], &[]),
        ];
        let g = Granted::for_caller(&grants, Some(&caller(&["a", "b"], None)));
        assert!(g.permits(Some("tools/list"), None));
        assert!(g.permits(Some("tools/call"), Some("search")));
        assert!(g.lists("tools/list", "search"));
        assert!(!g.permits(Some("tools/call"), Some("deploy")));
        assert!(!g.lists("tools/list", "deploy"));
        // And no scope on this route would let it through.
        let c = caller(&["a", "b"], None);
        assert!(challenge_scopes(&grants, Some(&c), "tools/call", Some("deploy")).is_empty());
    }

    /// A method-only grant allows its methods on requests naming no target,
    /// and nothing that names one.
    #[test]
    fn a_method_only_grant_allows_only_targetless_requests() {
        let grants = vec![grant(
            ("scope", "r"),
            &["tools/list", "prompts/get"],
            &[],
            &[],
        )];
        let g = Granted::for_caller(&grants, Some(&caller(&["r"], None)));
        assert!(g.permits(Some("tools/list"), None));
        assert!(!g.permits(Some("prompts/get"), Some("greet")));
        assert!(!g.permits(Some("resources/list"), None));
    }

    /// A grant covers requests that name nothing, such as a listing, but not a
    /// call that should name something and does not.
    #[test]
    fn a_call_that_names_nothing_is_not_granted() {
        let granted =
            Granted::from_matching([grant(("scope", "a"), &[], &["docs://a"], &[])].iter());
        assert!(granted.permits(Some("resources/read"), Some("docs://a")));
        assert!(!granted.permits(Some("resources/read"), Some("docs://b")));
        for method in ["resources/read", "tools/call", "prompts/get"] {
            assert!(!granted.permits(Some(method), None), "{method}");
        }
        assert!(granted.permits(Some("resources/list"), None));
    }
}
