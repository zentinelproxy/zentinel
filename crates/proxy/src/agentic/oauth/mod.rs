//! MCP routes as OAuth 2.1 protected resources.
//!
//! A route whose `mcp` block has an `authorization` block:
//!
//! - publishes its Protected Resource Metadata (RFC 9728) at
//!   `/.well-known/oauth-protected-resource<path of resource>`;
//! - answers a request without a bearer token with `401` and a
//!   `WWW-Authenticate` challenge that points at that document, so an MCP
//!   client can discover the authorization server on its own;
//! - accepts only JWT access tokens (RFC 9068) signed by the configured
//!   issuer's keys, issued for this resource (`aud`), and within their
//!   validity period;
//! - never passes the client's token on to an upstream (see
//!   `upstream_request_filter`).
//!
//! Validation reads headers only, and happens before the request body is read
//! or any upstream is contacted. The proxy is a resource server here and
//! nothing more: it does not introspect tokens, register clients or issue
//! anything.

pub mod jwks;
pub mod jwt;

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use bytes::Bytes;
use tracing::{info, warn};
use zentinel_common::observability::RequestMetrics;
use zentinel_config::agentic::{canonical_resource, McpAuthorization};
use zentinel_config::Config;

use jwks::{JwksCache, Keys};
use jwt::Alg;

/// Who a request was made by, as its access token says.
///
/// Set on the request context by a route with `authorization`, before any
/// policy runs, so every later decision (and the access log) can see it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallerIdentity {
    /// `sub`: the resource owner, or the client itself for a
    /// `client_credentials` token.
    pub subject: Option<String>,
    /// `client_id` (RFC 9068 §2.2), or `azp` from servers that write that
    /// instead.
    pub client_id: Option<String>,
    /// `iss`, which is the route's configured issuer.
    pub issuer: String,
    /// The scopes granted (`scope`).
    pub scopes: Vec<String>,
    /// `jti`.
    pub jti: Option<String>,
    /// `exp`, in seconds since the epoch.
    pub expires_at: i64,
}

/// Why a request was not authenticated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Failure {
    /// No bearer token. Not an error in the RFC 6750 sense: the client is
    /// told where to get one.
    Missing,
    /// The `Authorization` header is malformed or written more than once.
    InvalidRequest(&'static str),
    /// The token is not one this route accepts.
    Invalid(&'static str),
    /// The token has expired.
    Expired,
    /// The token was not issued for this resource.
    Audience,
    /// The token was not issued by the configured issuer.
    Issuer,
    /// The issuer's keys are not available, so no token can be checked.
    Unavailable { retry_after: Duration },
}

impl Failure {
    /// The `outcome` label of `zentinel_mcp_auth_decisions_total`.
    pub fn outcome(&self) -> &'static str {
        match self {
            Self::Missing => "missing",
            Self::InvalidRequest(_) | Self::Invalid(_) => "invalid",
            Self::Expired => "expired",
            Self::Audience => "audience",
            Self::Issuer => "issuer",
            Self::Unavailable { .. } => "unavailable",
        }
    }

    /// The HTTP status of the refusal.
    pub fn status(&self) -> u16 {
        match self {
            Self::InvalidRequest(_) => 400,
            Self::Unavailable { .. } => 503,
            _ => 401,
        }
    }

    /// Written for an operator and for the client's `error_description`.
    pub fn description(&self) -> &'static str {
        match self {
            Self::Missing => "authentication required",
            Self::InvalidRequest(d) | Self::Invalid(d) => d,
            Self::Expired => "token expired",
            Self::Audience => "token audience does not include this resource",
            Self::Issuer => "token issuer is not accepted",
            Self::Unavailable { .. } => "authorization server keys are unavailable",
        }
    }
}

/// A refused request: why, and what the token said about itself (unverified,
/// for the log only).
#[derive(Debug, Clone)]
pub struct Rejection {
    pub failure: Failure,
    pub kid: Option<String>,
    pub claimed_issuer: Option<String>,
}

impl From<Failure> for Rejection {
    fn from(failure: Failure) -> Self {
        Self {
            failure,
            kid: None,
            claimed_issuer: None,
        }
    }
}

/// The response to a refused request.
pub struct Refusal {
    pub status: u16,
    pub headers: Vec<(&'static str, String)>,
    pub body: Bytes,
    pub content_type: &'static str,
}

/// One route's authorization: its settings, derived values and key cache.
pub struct RouteAuth {
    route_id: String,
    config: McpAuthorization,
    /// `resource` in the form audiences are compared in.
    canonical_resource: String,
    /// Where the metadata document is.
    metadata_url: String,
    algorithms: Vec<Alg>,
    /// `leeway-secs`, bounded again here whatever reached the proxy.
    leeway: i64,
    jwks: Arc<JwksCache>,
    metrics: Option<Arc<RequestMetrics>>,
}

impl RouteAuth {
    fn new(
        route_id: &str,
        config: &McpAuthorization,
        metrics: Option<Arc<RequestMetrics>>,
    ) -> Option<Self> {
        // Checked at load; checked again before anything is fetched, so a
        // configuration that reached here unvalidated cannot send the
        // proxy to a plain-http key set.
        let jwks_uri = url::Url::parse(&config.jwks_uri).ok()?;
        if !zentinel_config::agentic::is_secure_or_loopback(&jwks_uri) {
            return None;
        }
        Some(Self {
            route_id: route_id.to_string(),
            leeway: config
                .leeway_secs
                .min(zentinel_config::agentic::MAX_AUTH_LEEWAY_SECS) as i64,
            canonical_resource: canonical_resource(&config.resource)?,
            metadata_url: config.metadata_url()?,
            algorithms: config
                .algorithms
                .iter()
                .filter_map(|a| Alg::parse(a))
                .collect(),
            jwks: JwksCache::start(route_id, &config.jwks_uri, metrics.clone()),
            config: config.clone(),
            metrics,
        })
    }

    /// The settings this was built from.
    pub fn config(&self) -> &McpAuthorization {
        &self.config
    }

    /// Authenticate a request from its headers, and count the decision.
    pub async fn authenticate(
        &self,
        headers: &http::HeaderMap,
    ) -> Result<CallerIdentity, Rejection> {
        let result = self.check(headers, now()).await;
        if let Some(m) = &self.metrics {
            let outcome = match &result {
                Ok(_) => "allowed",
                Err(r) => r.failure.outcome(),
            };
            m.record_mcp_auth_decision(&self.route_id, outcome);
        }
        result
    }

    async fn check(
        &self,
        headers: &http::HeaderMap,
        now: i64,
    ) -> Result<CallerIdentity, Rejection> {
        let token = bearer_token(headers)?;
        let token = jwt::decode(token).map_err(Failure::Invalid)?;
        let rejection = |failure| Rejection {
            failure,
            kid: token.kid.clone(),
            claimed_issuer: jwt::string_claim(&token.claims, "iss"),
        };

        let Some(alg) = Alg::parse(&token.alg).filter(|a| self.algorithms.contains(a)) else {
            return Err(rejection(Failure::Invalid(
                "token algorithm is not accepted",
            )));
        };
        if self.config.require_at_jwt_typ && !jwt::is_access_token_typ(token.typ.as_deref()) {
            return Err(rejection(Failure::Invalid(
                "token is not a JWT access token (typ)",
            )));
        }

        let mut keys = match self.jwks.keys().await {
            Keys::Ready(keys) => keys,
            Keys::Unavailable { retry_after } => {
                return Err(rejection(Failure::Unavailable { retry_after }))
            }
        };
        if let Some(kid) = token.kid.as_deref() {
            if !keys.keys.has_kid(kid) {
                // Perhaps the issuer rotated its keys since the last refresh.
                if let Some(fresh) = self.jwks.refresh_for_unknown_kid().await {
                    keys = fresh;
                }
                if !keys.keys.has_kid(kid) {
                    return Err(rejection(Failure::Invalid(
                        "token signed by an unknown key",
                    )));
                }
            }
        }
        let verified = keys.keys.candidates(token.kid.as_deref(), alg).any(|k| {
            k.material
                .verify(alg, token.signing_input, &token.signature)
        });
        if !verified {
            return Err(rejection(Failure::Invalid(
                "token signature does not verify",
            )));
        }

        // Signed by the issuer's key: the claims can now be believed.
        let claims = &token.claims;
        if jwt::string_claim(claims, "iss").as_deref() != Some(self.config.issuer.as_str()) {
            return Err(rejection(Failure::Issuer));
        }
        let leeway = self.leeway;
        let Ok(Some(exp)) = jwt::numeric_date(claims, "exp") else {
            return Err(rejection(Failure::Invalid("token has no valid exp")));
        };
        if now >= exp.saturating_add(leeway) {
            return Err(rejection(Failure::Expired));
        }
        match jwt::numeric_date(claims, "nbf") {
            Ok(Some(nbf)) if now.saturating_add(leeway) < nbf => {
                return Err(rejection(Failure::Invalid("token is not yet valid")))
            }
            Err(jwt::InvalidDate) => {
                return Err(rejection(Failure::Invalid("token has an invalid nbf")))
            }
            _ => {}
        }
        match jwt::numeric_date(claims, "iat") {
            Ok(Some(iat)) if iat > now.saturating_add(leeway) => {
                return Err(rejection(Failure::Invalid(
                    "token was issued in the future",
                )))
            }
            Err(jwt::InvalidDate) => {
                return Err(rejection(Failure::Invalid("token has an invalid iat")))
            }
            _ => {}
        }
        let for_us = jwt::audiences(claims)
            .into_iter()
            .filter_map(canonical_resource)
            .any(|aud| aud == self.canonical_resource);
        if !for_us {
            return Err(rejection(Failure::Audience));
        }

        Ok(CallerIdentity {
            subject: jwt::string_claim(claims, "sub"),
            client_id: jwt::string_claim(claims, "client_id")
                .or_else(|| jwt::string_claim(claims, "azp")),
            issuer: self.config.issuer.clone(),
            scopes: jwt::scopes(claims),
            jti: jwt::string_claim(claims, "jti"),
            expires_at: exp,
        })
    }

    /// The `WWW-Authenticate` challenge for `failure`, if it carries one.
    pub fn challenge(&self, failure: &Failure) -> Option<String> {
        let metadata = format!("resource_metadata=\"{}\"", self.metadata_url);
        match failure {
            // RFC 6750 §3.1: no error code when the request had no token.
            Failure::Missing => Some(match &self.config.challenge_scope {
                Some(scope) => format!("Bearer {metadata}, scope=\"{scope}\""),
                None => format!("Bearer {metadata}"),
            }),
            Failure::InvalidRequest(_) => Some(format!(
                "Bearer error=\"invalid_request\", error_description=\"{}\", {metadata}",
                failure.description()
            )),
            Failure::Invalid(_) | Failure::Expired | Failure::Audience | Failure::Issuer => {
                Some(format!(
                    "Bearer error=\"invalid_token\", error_description=\"{}\", {metadata}",
                    failure.description()
                ))
            }
            // Not the client's fault, and nothing it can do with a token.
            Failure::Unavailable { .. } => None,
        }
    }

    /// The response for `failure`: plain text, or a JSON-RPC error document
    /// when the route answers JSON-RPC itself (a multiplexing route).
    pub fn refusal(&self, failure: &Failure, jsonrpc: bool) -> Refusal {
        let mut headers = Vec::new();
        if let Some(challenge) = self.challenge(failure) {
            headers.push(("WWW-Authenticate", challenge));
        }
        if let Failure::Unavailable { retry_after } = failure {
            headers.push(("Retry-After", retry_after.as_secs().max(1).to_string()));
        }
        let (body, content_type) = if jsonrpc {
            let code = match failure {
                Failure::InvalidRequest(_) => -32600,
                Failure::Unavailable { .. } => -32000,
                _ => -32001,
            };
            let doc = super::gateway::error_response(
                &serde_json::Value::Null,
                code,
                failure.description(),
            );
            (Bytes::from(doc.to_string()), "application/json")
        } else {
            (
                Bytes::from_static(failure.description().as_bytes()),
                "text/plain; charset=utf-8",
            )
        };
        Refusal {
            status: failure.status(),
            headers,
            body,
            content_type,
        }
    }
}

/// The `WWW-Authenticate` challenge for a request the caller's grants do not
/// cover (RFC 6750 §3.1, MCP "Scope Challenge Handling"): `scopes` are the
/// scopes that would let it through, and are left out when none would.
pub fn insufficient_scope_challenge(auth: &McpAuthorization, scopes: &[String]) -> String {
    let mut challenge = "Bearer error=\"insufficient_scope\"".to_string();
    // Grant scopes are checked to be scope tokens at load, so they are safe
    // to quote; one that somehow is not is left out rather than break the
    // header.
    let scopes: Vec<&str> = scopes
        .iter()
        .map(String::as_str)
        .filter(|s| zentinel_config::agentic::is_scope_token(s))
        .collect();
    if !scopes.is_empty() {
        challenge.push_str(&format!(", scope=\"{}\"", scopes.join(" ")));
    }
    if let Some(metadata) = auth.metadata_url() {
        challenge.push_str(&format!(", resource_metadata=\"{metadata}\""));
    }
    challenge
}

/// The bearer token of a request (RFC 6750 §2.1).
///
/// A request with no `Authorization`, or one for another scheme, has no
/// bearer token. One with the header twice, or a bearer credential that is not
/// a single token68, is malformed.
fn bearer_token(headers: &http::HeaderMap) -> Result<&str, Failure> {
    let mut values = headers.get_all(http::header::AUTHORIZATION).iter();
    let Some(value) = values.next() else {
        return Err(Failure::Missing);
    };
    if values.next().is_some() {
        return Err(Failure::InvalidRequest(
            "more than one Authorization header",
        ));
    }
    let value = value
        .to_str()
        .map_err(|_| Failure::InvalidRequest("malformed Authorization header"))?;
    let (scheme, credentials) = value.trim().split_once(' ').unwrap_or((value.trim(), ""));
    if !scheme.eq_ignore_ascii_case("bearer") {
        return Err(Failure::Missing);
    }
    let token = credentials.trim_start_matches(' ');
    let body = token.trim_end_matches('=');
    let token68 = !body.is_empty()
        && body.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b'+' | b'/')
        });
    if !token68 {
        return Err(Failure::InvalidRequest("malformed bearer token"));
    }
    Ok(token)
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// The routes with `authorization`, and the metadata documents they publish.
#[derive(Default)]
struct Table {
    routes: HashMap<String, Arc<RouteAuth>>,
    /// Keyed on the host (lowercase, no port) and path of the document.
    metadata: HashMap<(String, String), Bytes>,
}

/// Every route's authorization, rebuilt from each configuration.
pub struct McpAuth {
    table: ArcSwap<Table>,
    metrics: Option<Arc<RequestMetrics>>,
}

impl McpAuth {
    pub fn new(metrics: Option<Arc<RequestMetrics>>) -> Self {
        Self {
            table: ArcSwap::from_pointee(Table::default()),
            metrics,
        }
    }

    /// Bring the table up to date with `config`.
    ///
    /// A route whose `authorization` is unchanged keeps its key cache, so a
    /// reload does not send every route back to the authorization server; a
    /// new or changed one starts fetching in the background. Never waits.
    pub fn reconcile(&self, config: &Config) {
        let old = self.table.load_full();
        let mut table = Table::default();
        for route in &config.routes {
            let Some(auth) = route.mcp.as_ref().and_then(|m| m.authorization.as_ref()) else {
                continue;
            };
            let entry = match old.routes.get(&route.id) {
                Some(existing) if existing.config == *auth => Arc::clone(existing),
                _ => match RouteAuth::new(&route.id, auth, self.metrics.clone()) {
                    Some(new) => {
                        info!(
                            route_id = %route.id,
                            resource = %auth.resource,
                            issuer = %auth.issuer,
                            jwks_uri = %auth.jwks_uri,
                            "MCP route is an OAuth protected resource"
                        );
                        Arc::new(new)
                    }
                    None => {
                        warn!(route_id = %route.id, resource = %auth.resource,
                            "MCP authorization resource or jwks-uri is not usable; route \
                             left out, and its requests are refused");
                        continue;
                    }
                },
            };

            if let (Some(host), Some(path)) = (auth.resource_host(), auth.metadata_path()) {
                let doc = Bytes::from(metadata_document(auth).to_string());
                match table.metadata.get(&(host.clone(), path.clone())) {
                    Some(existing) if *existing != doc => warn!(
                        route_id = %route.id,
                        resource = %auth.resource,
                        "Another route already publishes different metadata for this resource; \
                         the first one is served"
                    ),
                    Some(_) => {}
                    None => {
                        table.metadata.insert((host, path), doc);
                    }
                }
            }
            table.routes.insert(route.id.clone(), entry);
        }
        self.table.store(Arc::new(table));
    }

    /// The authorization of route `route_id`, if it has any.
    pub fn route(&self, route_id: &str) -> Option<Arc<RouteAuth>> {
        self.table.load().routes.get(route_id).cloned()
    }

    /// The metadata document published at `path` on `host`, if any.
    ///
    /// `host` may carry a port, which is ignored: the proxy is often reached
    /// on another port than the one clients use.
    pub fn metadata(&self, host: &str, path: &str) -> Option<Bytes> {
        let table = self.table.load();
        if table.metadata.is_empty() || !path.starts_with("/.well-known/oauth-protected-resource") {
            return None;
        }
        table
            .metadata
            .get(&(host_without_port(host), path.to_string()))
            .cloned()
    }
}

/// The Protected Resource Metadata document (RFC 9728 §2) of a route.
pub fn metadata_document(auth: &McpAuthorization) -> serde_json::Value {
    let mut doc = serde_json::json!({
        "resource": auth.resource,
        "authorization_servers": auth.authorization_servers,
        "bearer_methods_supported": ["header"],
    });
    if !auth.scopes_supported.is_empty() {
        doc["scopes_supported"] = serde_json::json!(auth.scopes_supported);
    }
    doc
}

/// `host`, lowercased, without a `:port`; IPv6 brackets are dropped.
fn host_without_port(host: &str) -> String {
    let host = host.trim();
    let bare = if let Some(rest) = host.strip_prefix('[') {
        rest.split(']').next().unwrap_or(rest)
    } else {
        host.rsplit_once(':')
            .filter(|(_, port)| port.bytes().all(|b| b.is_ascii_digit()))
            .map_or(host, |(h, _)| h)
    };
    bare.to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::jwt::test_keys::{b64, Rsa};
    use super::*;
    use serde_json::json;

    fn auth(resource: &str) -> McpAuthorization {
        McpAuthorization {
            resource: resource.to_string(),
            authorization_servers: vec!["https://auth.example.com".into()],
            issuer: "https://auth.example.com".into(),
            jwks_uri: "http://127.0.0.1:9/jwks".into(),
            algorithms: vec!["RS256".into(), "ES256".into()],
            leeway_secs: 60,
            scopes_supported: vec!["mcp:read".into()],
            challenge_scope: Some("mcp:read".into()),
            require_at_jwt_typ: true,
        }
    }

    fn headers(value: &[&str]) -> http::HeaderMap {
        let mut h = http::HeaderMap::new();
        for v in value {
            h.append(http::header::AUTHORIZATION, v.parse().unwrap());
        }
        h
    }

    #[test]
    fn the_bearer_token_is_read_from_one_header() {
        assert_eq!(
            bearer_token(&headers(&["Bearer abc.def-_~+/=="])),
            Ok("abc.def-_~+/==")
        );
        assert_eq!(bearer_token(&headers(&["bearer  abc"])), Ok("abc"));
        assert_eq!(bearer_token(&headers(&[])), Err(Failure::Missing));
        assert_eq!(
            bearer_token(&headers(&["Basic dXNlcjpwYXNz"])),
            Err(Failure::Missing)
        );
        for bad in [
            "Bearer",
            "Bearer ",
            "Bearer a b",
            "Bearer a\"b",
            "Bearer ===",
        ] {
            assert!(
                matches!(
                    bearer_token(&headers(&[bad])),
                    Err(Failure::InvalidRequest(_))
                ),
                "{bad}"
            );
        }
        assert!(matches!(
            bearer_token(&headers(&["Bearer a", "Bearer b"])),
            Err(Failure::InvalidRequest(_))
        ));
    }

    #[test]
    fn hosts_are_compared_without_ports_or_case() {
        assert_eq!(host_without_port("GW.example.com:8443"), "gw.example.com");
        assert_eq!(host_without_port("gw.example.com"), "gw.example.com");
        assert_eq!(host_without_port("[::1]:8080"), "::1");
        assert_eq!(host_without_port("127.0.0.1"), "127.0.0.1");
    }

    #[test]
    fn the_metadata_document_names_the_resource_and_its_servers() {
        let doc = metadata_document(&auth("https://gw.example.com/mcp"));
        assert_eq!(
            doc,
            json!({
                "resource": "https://gw.example.com/mcp",
                "authorization_servers": ["https://auth.example.com"],
                "scopes_supported": ["mcp:read"],
                "bearer_methods_supported": ["header"],
            })
        );
    }

    fn route_auth(resource: &str) -> RouteAuth {
        let config = auth(resource);
        RouteAuth {
            route_id: "r".into(),
            canonical_resource: canonical_resource(&config.resource).unwrap(),
            leeway: 60,
            metadata_url: config.metadata_url().unwrap(),
            algorithms: vec![Alg::RS256],
            jwks: JwksCache::start("r", &config.jwks_uri, None),
            config,
            metrics: None,
        }
    }

    #[tokio::test]
    async fn the_challenges_follow_rfc_6750() {
        let r = route_auth("https://gw.example.com/mcp");
        assert_eq!(
            r.challenge(&Failure::Missing).unwrap(),
            "Bearer resource_metadata=\"https://gw.example.com/.well-known/oauth-protected-resource/mcp\", scope=\"mcp:read\""
        );
        assert_eq!(
            r.challenge(&Failure::Expired).unwrap(),
            "Bearer error=\"invalid_token\", error_description=\"token expired\", resource_metadata=\"https://gw.example.com/.well-known/oauth-protected-resource/mcp\""
        );
        assert!(r
            .challenge(&Failure::InvalidRequest("x"))
            .unwrap()
            .starts_with("Bearer error=\"invalid_request\""));
        assert!(r
            .challenge(&Failure::Unavailable {
                retry_after: Duration::from_secs(3)
            })
            .is_none());
        let refusal = r.refusal(
            &Failure::Unavailable {
                retry_after: Duration::from_secs(3),
            },
            true,
        );
        assert_eq!(refusal.status, 503);
        assert!(refusal.headers.contains(&("Retry-After", "3".to_string())));
        let doc: serde_json::Value = serde_json::from_slice(&refusal.body).unwrap();
        assert_eq!(doc["id"], serde_json::Value::Null);
        assert!(doc["error"]["code"].is_i64());
    }

    /// The claim checks, with the key set filled in directly.
    #[tokio::test]
    async fn claims_are_checked_after_the_signature() {
        let key = Rsa::generate();
        let r = route_auth("https://GW.example.com/mcp/");
        // Seed the cache as a fetch would have.
        let set =
            jwt::KeySet::parse(json!({"keys":[key.jwk("k")]}).to_string().as_bytes()).unwrap();
        r.jwks.seed(set);

        let now = 1_000_000;
        let base = json!({
            "iss": "https://auth.example.com",
            "aud": "https://gw.example.com/mcp",
            "exp": now + 600, "iat": now, "sub": "alice", "azp": "app",
            "scope": "mcp:read mcp:call", "jti": "j1",
        });
        let check = |claims: serde_json::Value| {
            let token = key.sign(&json!({"alg":"RS256","kid":"k","typ":"at+jwt"}), &claims);
            let h = headers(&[&format!("Bearer {token}")]);
            let r = &r;
            async move { r.check(&h, now).await.map_err(|e| e.failure) }
        };
        let with = |k: &str, v: serde_json::Value| {
            let mut c = base.clone();
            c[k] = v;
            c
        };

        let id = check(base.clone()).await.expect("accepted");
        assert_eq!(id.subject.as_deref(), Some("alice"));
        assert_eq!(
            id.client_id.as_deref(),
            Some("app"),
            "azp when no client_id"
        );
        assert_eq!(id.scopes, ["mcp:read", "mcp:call"]);
        assert_eq!(id.expires_at, now + 600);

        assert_eq!(
            check(with("iss", json!("https://evil.example.com"))).await,
            Err(Failure::Issuer)
        );
        assert_eq!(
            check(with("aud", json!("https://gw.example.com/other"))).await,
            Err(Failure::Audience)
        );
        assert!(
            check(with("aud", json!(["x", "HTTPS://gw.example.com/mcp/"])))
                .await
                .is_ok()
        );
        assert_eq!(
            check(with("exp", json!(now - 61))).await,
            Err(Failure::Expired)
        );
        assert!(
            check(with("exp", json!(now - 30))).await.is_ok(),
            "within leeway"
        );
        assert!(matches!(
            check(with("nbf", json!(now + 120))).await,
            Err(Failure::Invalid(_))
        ));
        assert!(check(with("nbf", json!(now + 30))).await.is_ok());
        assert!(matches!(
            check(with("iat", json!(now + 120))).await,
            Err(Failure::Invalid(_))
        ));
        let mut no_exp = base.clone();
        no_exp.as_object_mut().unwrap().remove("exp");
        assert!(matches!(check(no_exp).await, Err(Failure::Invalid(_))));

        // An algorithm the route does not accept, whatever the signature.
        let unsigned = format!(
            "{}.{}.",
            b64(br#"{"alg":"none"}"#),
            b64(base.to_string().as_bytes())
        );
        assert!(matches!(
            r.check(&headers(&[&format!("Bearer {unsigned}x")]), now)
                .await
                .map_err(|e| e.failure),
            Err(Failure::Invalid(_))
        ));
    }

    /// RFC 9068 §4: with `require-at-jwt-typ` (the default) a token must say
    /// it is an access token; turned off, any `typ` (or none) is accepted.
    #[tokio::test]
    async fn the_typ_header_is_checked_unless_turned_off() {
        let key = Rsa::generate();
        let now = 1_000_000;
        let claims = json!({
            "iss": "https://auth.example.com", "aud": "https://gw.example.com/mcp",
            "exp": now + 600,
        });
        let set =
            || jwt::KeySet::parse(json!({"keys":[key.jwk("k")]}).to_string().as_bytes()).unwrap();
        let token = |typ: Option<&str>| {
            let mut header = json!({"alg":"RS256","kid":"k"});
            if let Some(t) = typ {
                header["typ"] = json!(t);
            }
            let token = key.sign(&header, &claims);
            headers(&[&format!("Bearer {token}")])
        };

        let strict = route_auth("https://gw.example.com/mcp");
        strict.jwks.seed(set());
        for ok in ["at+jwt", "AT+JWT", "application/at+jwt"] {
            assert!(strict.check(&token(Some(ok)), now).await.is_ok(), "{ok}");
        }
        for bad in [Some("JWT"), Some("jwt"), None] {
            assert!(
                matches!(
                    strict.check(&token(bad), now).await.map_err(|e| e.failure),
                    Err(Failure::Invalid(_))
                ),
                "{bad:?}"
            );
        }

        let mut lenient = route_auth("https://gw.example.com/mcp");
        lenient.config.require_at_jwt_typ = false;
        lenient.jwks.seed(set());
        for any in [Some("JWT"), None, Some("at+jwt")] {
            assert!(lenient.check(&token(any), now).await.is_ok(), "{any:?}");
        }
    }
}
