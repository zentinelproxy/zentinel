//! Configuration for agentic protocol awareness (MCP, A2A).
//!
//! These types are the config-side mirror of `zentinel_proxy::agentic`. They
//! deliberately carry no behaviour: the proxy owns enforcement, this crate owns
//! only what an operator wrote down.

use serde::{Deserialize, Serialize};

/// What to do with a request body the proxy could not inspect.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum UninspectableBody {
    /// Refuse it.
    ///
    /// The default, because the feature exists to enforce an allowlist and a
    /// body that cannot be read cannot be checked against one. Failing open
    /// here would mean an oversized or malformed body is a way around policy.
    #[default]
    Deny,
    /// Forward it.
    Allow,
}

/// Per-route Model Context Protocol policy.
///
/// `Debug` and serialization show `session_key` as [`REDACTED`], so the key
/// does not end up in logs or in a dumped configuration.
#[derive(Clone, Serialize, Deserialize)]
pub struct McpConfig {
    /// JSON-RPC methods permitted. Empty means all.
    #[serde(default)]
    pub allowed_methods: Vec<String>,
    /// JSON-RPC methods refused, applied after `allowed_methods`.
    #[serde(default)]
    pub denied_methods: Vec<String>,
    /// Tools and resources permitted. Empty means all.
    #[serde(default)]
    pub allowed_tools: Vec<String>,
    /// Tools and resources refused, applied after `allowed_tools`.
    #[serde(default)]
    pub denied_tools: Vec<String>,
    /// Which `MCP-Protocol-Version` values the route accepts.
    ///
    /// Three states, so unset is not the same as either value:
    ///
    /// - unset (the default): `2026-07-28` and later, the earlier published
    ///   revisions `2025-03-26`, `2025-06-18` and `2025-11-25`, and no header
    ///   (taken as `2025-03-26`, as the specification says). Any other value
    ///   is refused.
    /// - `true`: only `2026-07-28` and later, the revisions that themselves
    ///   require mirrored headers to match the body. A missing header is
    ///   refused.
    /// - `false`: any value, or none.
    ///
    /// In every state the method and tool policy is resolved from the body,
    /// and an `Mcp-Method`, `Mcp-Name` or `Mcp-Param-*` header that is present
    /// is checked against it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub require_validated_version: Option<bool>,
    /// Check `Mcp-Param-*` headers against the tool arguments they mirror.
    ///
    /// Defaults to true. Only headers whose suffix matches an argument name
    /// can be checked — the label comes from the tool's schema, which the proxy
    /// never sees — so keep `x-mcp-header` labels equal to their property names
    /// if you route on these headers.
    #[serde(default = "default_true")]
    pub validate_param_headers: bool,
    /// What to do with a body that cannot be inspected.
    #[serde(default)]
    pub on_uninspectable_body: UninspectableBody,
    /// Remove entries a call would be refused from `tools/list`,
    /// `resources/list` and `prompts/list` responses.
    ///
    /// Defaults to true, and does nothing at all unless a tool allow or deny
    /// list is set. Without it the advertised surface and the enforced one
    /// disagree: the proxy refuses a call to a tool the route forbids, having
    /// let the upstream advertise it. That costs a wasted round trip, spends
    /// the model's context on tools it may not call, and hands every client an
    /// inventory of the upstream's capabilities.
    ///
    /// A listing that cannot be rewritten -- compressed, oversized, or not
    /// parseable -- is refused rather than forwarded, on the grounds that
    /// forwarding it would advertise what the route forbids. Set this to false
    /// on a route where that trade is the wrong way round.
    ///
    /// Only the route's own tool lists are governed by this: a route's
    /// `grants` filter listings whether it is set or not.
    #[serde(default = "default_true")]
    pub filter_tool_list: bool,
    /// Upstream MCP servers presented to the client as one endpoint.
    ///
    /// Empty is the ordinary case: the route forwards to its own `upstream` and
    /// nothing here applies. With entries, the route becomes a multiplexer —
    /// `tools/list` is merged across them and a call is routed by the prefix on
    /// its tool name.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub upstreams: Vec<McpUpstream>,
    /// Key for the session token, hex-encoded, 32 bytes.
    ///
    /// Required once `upstreams` has more than one entry, because a client
    /// session then spans several upstream sessions and the mapping between
    /// them travels in the token rather than in the proxy.
    ///
    /// It must be configured rather than generated: a per-process key would
    /// rotate on every reload and drop every live session, and two gateway
    /// instances could not read each other's tokens — which is what would force
    /// session affinity back onto the load balancer.
    ///
    /// Shown as [`REDACTED`] by `Debug` and when serialized.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "serialize_redacted"
    )]
    pub session_key: Option<String>,
    /// Treat the route as an OAuth 2.1 protected resource.
    ///
    /// Unset, the route authenticates nobody, as before. Set, every request
    /// must carry a bearer access token (a JWT, RFC 9068) issued for
    /// `resource` by the configured issuer; the route's other policy applies
    /// to every caller with a valid token, narrowed by `grants` when there
    /// are any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorization: Option<McpAuthorization>,
    /// What the audit record of a call says about its arguments.
    ///
    /// Every `tools/call`, `resources/read` and `prompts/get` on an MCP route
    /// is written to the audit log (when one is configured) without its
    /// arguments or result. This only adds a size or a digest of the
    /// arguments; the arguments themselves are never written.
    #[serde(default, skip_serializing_if = "McpAudit::is_default")]
    pub audit: McpAudit,
    /// What each caller may use, by the scopes, client or subject of its
    /// access token. See [`McpGrant`].
    ///
    /// Empty (the default), every caller with a valid token gets the route's
    /// policy. With entries, a caller may make a request only if one grant it
    /// matches allows it (and no grant it matches denies it), within the
    /// route's policy; a caller matching none gets only
    /// [`ALWAYS_GRANTED_METHODS`]. Needs `authorization`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub grants: Vec<McpGrant>,
    /// The credential the proxy sends to the route's upstream, on a route
    /// without `upstreams`. See [`McpCredentials`].
    ///
    /// On a route with `upstreams` each entry carries its own
    /// ([`McpUpstream::credentials`]), and this is refused.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credentials: Option<McpCredentials>,
}

/// Where the proxy gets the credential it sends an upstream MCP server.
///
/// Exactly one of `bearer_env`, `bearer_file` and `client_credentials` is
/// set. A static token (`bearer_env`, `bearer_file`) is read when the
/// configuration is loaded, and again on every reload. With
/// `client_credentials` the proxy obtains an access token from an
/// authorization server itself (OAuth 2.1 `client_credentials` grant) and
/// keeps it fresh. Either way the token is sent as
/// `Authorization: Bearer <token>` on every request to that upstream,
/// proxied or originated by the gateway, in place of any `Authorization`
/// the client sent.
///
/// This holds only where secrets are, never a secret itself, so it can be
/// logged, compared and serialized like the rest of the configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpCredentials {
    /// The environment variable holding the token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bearer_env: Option<String>,
    /// The file holding the token. Surrounding whitespace (a trailing
    /// newline) is ignored.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bearer_file: Option<std::path::PathBuf>,
    /// Obtain tokens with the OAuth `client_credentials` grant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_credentials: Option<McpClientCredentials>,
}

/// How the proxy authenticates itself to the token endpoint.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum McpClientAuth {
    /// `client_secret_basic`: HTTP Basic authentication (RFC 6749 §2.3.1).
    /// The default, as the one every authorization server must support.
    #[default]
    Basic,
    /// `client_secret_post`: `client_id` and `client_secret` in the form
    /// body.
    Post,
}

impl McpClientAuth {
    /// How it is written in configuration.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Basic => "basic",
            Self::Post => "post",
        }
    }
}

/// An OAuth `client_credentials` grant the proxy runs against an
/// authorization server to get tokens for an upstream MCP server.
///
/// The client secret is read from an environment variable or a file, when
/// the configuration is loaded and on every reload, like a static token.
/// Tokens are requested when first needed, cached until shortly before they
/// expire, and never written to configuration, logs or audit records.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpClientCredentials {
    /// The authorization server's token endpoint: `https`, or `http` to a
    /// loopback host.
    pub token_endpoint: String,
    /// The proxy's client id at the authorization server.
    pub client_id: String,
    /// The environment variable holding the client secret.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_secret_env: Option<String>,
    /// The file holding the client secret. Surrounding whitespace is ignored.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_secret_file: Option<std::path::PathBuf>,
    /// Scopes to ask for, sent space-separated as `scope`. Empty sends none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scopes: Vec<String>,
    /// The RFC 8707 resource indicator to ask a token for, normally the
    /// upstream's canonical MCP URL. Unset, none is sent: the proxy does not
    /// derive one, because the address it connects to (a peer, often an IP
    /// and port) is not the URL the authorization server knows the upstream
    /// by.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
    /// How the client authenticates to the token endpoint.
    #[serde(default, skip_serializing_if = "is_default_client_auth")]
    pub client_auth: McpClientAuth,
}

fn is_default_client_auth(auth: &McpClientAuth) -> bool {
    *auth == McpClientAuth::Basic
}

impl McpClientCredentials {
    /// Where the client secret is read from, for messages.
    pub fn secret_source(&self) -> String {
        match (&self.client_secret_env, &self.client_secret_file) {
            (Some(var), _) => format!("client-secret-env \"{var}\""),
            (_, Some(path)) => format!("client-secret-file \"{}\"", path.display()),
            _ => "no client secret".to_string(),
        }
    }

    /// Check the block: a usable token endpoint, client id, exactly one
    /// secret source, valid scopes and resource.
    pub fn validate(&self) -> Result<(), String> {
        let ctx = "mcp credentials client-credentials";
        if self.token_endpoint.is_empty() {
            return Err(format!("{ctx} needs a token-endpoint"));
        }
        credential_url(ctx, "token-endpoint", &self.token_endpoint, true)?;
        if self.client_id.is_empty() {
            return Err(format!("{ctx} needs a client-id"));
        }
        if self.client_id.chars().any(char::is_control) {
            return Err(format!("{ctx} client-id holds a control character"));
        }
        match (&self.client_secret_env, &self.client_secret_file) {
            (Some(_), Some(_)) | (None, None) => {
                return Err(format!(
                    "{ctx} takes exactly one of client-secret-env and client-secret-file"
                ))
            }
            (Some(var), None) => check_env_name(&format!("{ctx} client-secret-env"), var)?,
            (None, Some(path)) => {
                if path.as_os_str().is_empty() {
                    return Err(format!("{ctx} client-secret-file names no file"));
                }
            }
        }
        for scope in &self.scopes {
            if !is_scope_token(scope) {
                return Err(format!(
                    "{ctx} scope '{scope}' is not a valid scope: one word of visible ASCII \
                     without '\"' or '\\'"
                ));
            }
        }
        if let Some(resource) = &self.resource {
            credential_url(ctx, "resource", resource, false)?;
        }
        Ok(())
    }
}

/// Check a URL of a `client-credentials` block: absolute, with a host, no
/// fragment and no user information; when `fetched`, also `https` or `http`
/// to a loopback host.
fn credential_url(ctx: &str, name: &str, value: &str, fetched: bool) -> Result<(), String> {
    let url = url::Url::parse(value)
        .map_err(|e| format!("{ctx} {name} '{value}' is not an absolute URL: {e}"))?;
    if url.host_str().is_none_or(str::is_empty) {
        return Err(format!("{ctx} {name} '{value}' has no host"));
    }
    if fetched && !is_secure_or_loopback(&url) {
        return Err(format!(
            "{ctx} {name} '{value}' must be an https:// URL (http:// is accepted only for a \
             loopback host such as 127.0.0.1 or localhost)"
        ));
    }
    if url.fragment().is_some() {
        return Err(format!("{ctx} {name} '{value}' must not have a fragment"));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(format!(
            "{ctx} {name} '{value}' must not carry a user name or password"
        ));
    }
    Ok(())
}

/// Check the name of an environment variable a secret is read from.
pub(crate) fn check_env_name(setting: &str, var: &str) -> Result<(), String> {
    if var.is_empty() {
        Err(format!("{setting} names no variable"))
    } else if var.contains('=') || var.contains('\0') {
        Err(format!(
            "{setting} \"{var}\" is not a variable name: it contains '=' or a NUL character"
        ))
    } else {
        Ok(())
    }
}

impl McpCredentials {
    /// Where the secret is read from, for messages: `bearer-env "X"`,
    /// `bearer-file "/p"` or `client-credentials "<token endpoint>"`. Never
    /// the secret.
    pub fn source(&self) -> String {
        match (
            &self.bearer_env,
            &self.bearer_file,
            &self.client_credentials,
        ) {
            (Some(var), _, _) => format!("bearer-env \"{var}\""),
            (_, Some(path), _) => format!("bearer-file \"{}\"", path.display()),
            (_, _, Some(cc)) => format!("client-credentials \"{}\"", cc.token_endpoint),
            _ => "no source".to_string(),
        }
    }

    /// Check the block, whatever format the configuration was read from:
    /// exactly one source, and a usable variable name, path or grant.
    pub fn validate(&self) -> Result<(), String> {
        let sources = usize::from(self.bearer_env.is_some())
            + usize::from(self.bearer_file.is_some())
            + usize::from(self.client_credentials.is_some());
        if sources != 1 {
            return Err(
                "mcp credentials take exactly one of bearer-env, bearer-file and \
                 client-credentials"
                    .to_string(),
            );
        }
        if let Some(var) = &self.bearer_env {
            check_env_name("mcp credentials bearer-env", var)?;
        }
        if let Some(path) = &self.bearer_file {
            if path.as_os_str().is_empty() {
                return Err("mcp credentials bearer-file names no file".to_string());
            }
        }
        if let Some(cc) = &self.client_credentials {
            cc.validate()?;
        }
        Ok(())
    }
}

/// Methods every authenticated caller of a route with `grants` may use,
/// whatever it was granted: what a client needs to connect, negotiate and
/// keep its session. Notifications (`notifications/...`) are not refused by
/// grants either. The route's own `methods` still apply to all of them.
pub const ALWAYS_GRANTED_METHODS: &[&str] = &["initialize", "ping", "server/discover"];

/// One `grant` of an `mcp` block: the methods and tools a caller is given
/// because its access token carries a scope, or was issued to a client or for
/// a subject.
///
/// Exactly one of `scope`, `client` and `subject` is set. Each grant is
/// judged on its own: it allows a request whose method its `allowed_methods`
/// names (or any method, when it has `allowed_tools` but no
/// `allowed_methods`) and which names one of its `allowed_tools`, or no
/// target at all. A caller's request is allowed when one grant it matches
/// allows it and no grant it matches denies its method or target; two
/// grants are never combined into a third.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpGrant {
    /// Matches a token whose `scope` contains this scope.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    /// Matches a token whose `client_id` (or, without one, `azp`) is this.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client: Option<String>,
    /// Matches a token whose `sub` is this.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    /// Methods this grant allows. Empty allows every method when
    /// `allowed_tools` is set, and none otherwise.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_methods: Vec<String>,
    /// Methods refused to whoever matches, whatever another grant allows.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub denied_methods: Vec<String>,
    /// Tools, resources and prompts this grant allows, by the name (or URI)
    /// a call names. Empty allows only requests that name none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_tools: Vec<String>,
    /// Tools, resources and prompts refused to whoever matches, whatever
    /// another grant allows.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub denied_tools: Vec<String>,
}

impl McpGrant {
    /// How the grant is written in KDL, for messages: `scope="mcp:call"`.
    pub fn selector(&self) -> String {
        match (&self.scope, &self.client, &self.subject) {
            (Some(s), _, _) => format!("scope=\"{s}\""),
            (_, Some(c), _) => format!("client=\"{c}\""),
            (_, _, Some(s)) => format!("subject=\"{s}\""),
            _ => "without a selector".to_string(),
        }
    }

    /// Whether this grant, on its own, allows a request for `method` naming
    /// `target`. Deny lists are not consulted here: a deny applies across
    /// every grant a caller matches.
    pub fn allows(&self, method: &str, target: Option<&str>) -> bool {
        let method_ok = if self.allowed_methods.is_empty() {
            !self.allowed_tools.is_empty()
        } else {
            self.allowed_methods.iter().any(|m| m == method)
        };
        method_ok && target.is_none_or(|t| self.allowed_tools.iter().any(|a| a == t))
    }
}

impl McpConfig {
    /// Check the `grant` entries, whatever format the configuration was read
    /// from.
    pub fn validate_grants(&self) -> Result<(), String> {
        if self.grants.is_empty() {
            return Ok(());
        }
        let Some(auth) = &self.authorization else {
            return Err(
                "mcp 'grant' needs an 'authorization' block on the same route: a grant is \
                 given by what a caller's access token says, and without authorization no \
                 token is read"
                    .to_string(),
            );
        };
        for (i, grant) in self.grants.iter().enumerate() {
            let selectors = [&grant.scope, &grant.client, &grant.subject]
                .iter()
                .filter(|s| s.is_some())
                .count();
            if selectors != 1 {
                return Err(
                    "each mcp grant matches by exactly one of scope=, client= or subject="
                        .to_string(),
                );
            }
            let selector = grant.selector();
            if [&grant.scope, &grant.client, &grant.subject]
                .iter()
                .any(|s| s.as_deref() == Some(""))
            {
                return Err(format!(
                    "mcp grant {selector} matches nothing: the value is empty"
                ));
            }
            if let Some(scope) = &grant.scope {
                if !is_scope_token(scope) {
                    return Err(format!(
                        "mcp grant scope '{scope}' is not a valid scope: one word of visible \
                         ASCII without '\"' or '\\'"
                    ));
                }
                if !auth.scopes_supported.is_empty() && !auth.scopes_supported.contains(scope) {
                    return Err(format!(
                        "mcp grant {selector} names a scope that is not in the authorization's \
                         scopes-supported, so no client would know to ask for it"
                    ));
                }
            }
            if self.grants[..i].iter().any(|g| {
                g.scope == grant.scope && g.client == grant.client && g.subject == grant.subject
            }) {
                return Err(format!(
                    "mcp grant {selector} is written twice; put its lists in one grant"
                ));
            }
            if grant.allowed_methods.is_empty()
                && grant.denied_methods.is_empty()
                && grant.allowed_tools.is_empty()
                && grant.denied_tools.is_empty()
            {
                return Err(format!(
                    "mcp grant {selector} gives and refuses nothing; give it a 'tools' or \
                     'methods' list, or remove it"
                ));
            }
        }
        Ok(())
    }

    /// Check the `credentials` blocks of the route and of its `upstreams`
    /// entries, whatever format the configuration was read from.
    ///
    /// Each block must be valid on its own ([`McpCredentials::validate`]).
    /// A route that multiplexes (two or more `upstreams` entries) sends each
    /// upstream its own credential, so a route-level block is refused there;
    /// a single entry does not multiplex (the route forwards to its own
    /// `upstream`), so a credential on it would never be sent and is refused
    /// too.
    pub fn validate_credentials(&self) -> Result<(), String> {
        if let Some(creds) = &self.credentials {
            creds.validate()?;
            if !self.upstreams.is_empty() {
                return Err(
                    "mcp credentials on a route with upstreams belong on each upstream entry: \
                     upstream \"<id>\" prefix=\"<p>\" { credentials { ... } }"
                        .to_string(),
                );
            }
        }
        for entry in &self.upstreams {
            let Some(creds) = &entry.credentials else {
                continue;
            };
            creds
                .validate()
                .map_err(|e| format!("mcp upstream '{}': {e}", entry.upstream))?;
            if self.upstreams.len() < 2 {
                return Err(format!(
                    "mcp upstream '{}' has credentials, but a single upstreams entry does not \
                     multiplex: the route forwards to its own upstream. Put the credentials on \
                     the mcp block instead",
                    entry.upstream
                ));
            }
        }
        Ok(())
    }

    /// Whether the route or any of its `upstreams` entries has credentials.
    pub fn has_credentials(&self) -> bool {
        self.credentials.is_some() || self.upstreams.iter().any(|u| u.credentials.is_some())
    }
}

/// The `audit` block of an `mcp` route.
///
/// Unknown fields are refused, so a misspelt setting in a JSON or TOML
/// configuration is an error rather than an audit trail that quietly records
/// less than the operator asked for.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpAudit {
    /// What the record says about a call's arguments.
    #[serde(default)]
    pub arguments: McpAuditArguments,
}

impl McpAudit {
    /// Whether nothing was configured.
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// What an MCP audit record says about a call's arguments.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum McpAuditArguments {
    /// Nothing. The default: arguments carry whatever the model put in them,
    /// personal data included.
    #[default]
    None,
    /// Their size in bytes, as canonical JSON.
    Size,
    /// Their size and the SHA-256 of their canonical JSON (keys sorted, no
    /// whitespace). Lets two records be compared for the same arguments; it
    /// does not hide arguments that are easy to guess.
    Hash,
}

impl McpAuditArguments {
    /// Every value, as written in a configuration.
    pub const VALUES: &'static [&'static str] = &["none", "size", "hash"];

    /// The value as written in a configuration.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Size => "size",
            Self::Hash => "hash",
        }
    }
}

impl std::str::FromStr for McpAuditArguments {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "none" => Ok(Self::None),
            "size" => Ok(Self::Size),
            "hash" => Ok(Self::Hash),
            other => Err(format!(
                "Unknown mcp audit arguments '{other}'. Valid values: {}",
                Self::VALUES.join(", ")
            )),
        }
    }
}

/// JWT signature algorithms the proxy can verify, in the order they are
/// accepted when `algorithms` is not written.
///
/// `none` and the HMAC family (`HS256`, ...) are absent on purpose: a token
/// signed with a shared secret could be minted by anyone holding the secret,
/// and `HS256` keyed with an RSA public key is the classic algorithm
/// confusion attack.
pub const SUPPORTED_JWT_ALGORITHMS: &[&str] = &[
    "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "EdDSA",
];

/// Default for `leeway-secs`.
pub const DEFAULT_AUTH_LEEWAY_SECS: u64 = 60;

/// Largest `leeway-secs` accepted.
pub const MAX_AUTH_LEEWAY_SECS: u64 = 300;

/// The `authorization` block of an `mcp` route: the route is an OAuth
/// protected resource (RFC 9728) and takes JWT access tokens (RFC 9068).
///
/// The KDL parser fills every defaulted field. A configuration read from JSON
/// or TOML gets the serde defaults below. Either way, [`Self::validate`] is
/// run on it when the configuration is validated, so what reaches the proxy
/// has passed the same checks whatever format it was written in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpAuthorization {
    /// The protected resource identifier: the `resource` of the metadata
    /// document, and the value a token's `aud` must contain.
    pub resource: String,
    /// Authorization servers advertised in the metadata document. At least
    /// one.
    pub authorization_servers: Vec<String>,
    /// The `iss` every token must carry. The KDL parser defaults it to the
    /// only authorization server; it is required when there are several.
    pub issuer: String,
    /// Where the issuer's signing keys are published.
    pub jwks_uri: String,
    /// Signature algorithms accepted. Defaults to
    /// [`SUPPORTED_JWT_ALGORITHMS`].
    #[serde(default = "default_jwt_algorithms")]
    pub algorithms: Vec<String>,
    /// Clock skew allowed on `exp`, `nbf` and `iat`, in seconds.
    #[serde(default = "default_auth_leeway_secs")]
    pub leeway_secs: u64,
    /// Scopes advertised in the metadata document.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scopes_supported: Vec<String>,
    /// Scope named in the challenge sent to a request without a token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub challenge_scope: Option<String>,
    /// Require the JWT header `typ` to be `at+jwt` (RFC 9068 §4).
    ///
    /// Defaults to true, as RFC 9068 requires of a resource server. Many
    /// authorization servers send `JWT` (or nothing) on their access tokens;
    /// a route in front of one needs this set to false.
    #[serde(default = "default_true")]
    pub require_at_jwt_typ: bool,
}

fn default_jwt_algorithms() -> Vec<String> {
    SUPPORTED_JWT_ALGORITHMS
        .iter()
        .map(|a| a.to_string())
        .collect()
}

fn default_auth_leeway_secs() -> u64 {
    DEFAULT_AUTH_LEEWAY_SECS
}

/// An absolute URL for the `authorization` setting `name`, which must be
/// `https`, or `http` to a loopback host, and has no fragment.
fn auth_url(name: &str, value: &str) -> Result<url::Url, String> {
    let url = url::Url::parse(value)
        .map_err(|e| format!("mcp authorization {name} '{value}' is not an absolute URL: {e}"))?;
    if url.host_str().is_none_or(str::is_empty) {
        return Err(format!("mcp authorization {name} '{value}' has no host"));
    }
    if !is_secure_or_loopback(&url) {
        return Err(format!(
            "mcp authorization {name} '{value}' must be an https:// URL (http:// is accepted \
             only for a loopback host such as 127.0.0.1 or localhost)"
        ));
    }
    if url.fragment().is_some() {
        return Err(format!(
            "mcp authorization {name} '{value}' must not have a fragment"
        ));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(format!(
            "mcp authorization {name} '{value}' must not carry a user name or password"
        ));
    }
    Ok(url)
}

/// Whether `scope` is a valid OAuth scope token (RFC 6749 §3.3): visible
/// ASCII other than `"` and `\`, which also keeps it safe to quote in a
/// `WWW-Authenticate` header.
pub fn is_scope_token(scope: &str) -> bool {
    !scope.is_empty()
        && scope
            .bytes()
            .all(|b| matches!(b, 0x21 | 0x23..=0x5B | 0x5D..=0x7E))
}

impl McpAuthorization {
    /// Check every setting, whatever format the configuration was read from.
    ///
    /// Everything an operator could get wrong in a way that would leave the
    /// route open, or unusable, is refused here rather than discovered in
    /// traffic.
    pub fn validate(&self) -> Result<(), String> {
        let resource = auth_url("resource", &self.resource)?;
        if resource.query().is_some() {
            return Err(format!(
                "mcp authorization resource '{}' must not have a query: the metadata \
                 document is found by inserting a path, which a query would not survive",
                self.resource
            ));
        }
        if canonical_resource(&self.resource).is_none() {
            return Err(format!(
                "mcp authorization resource '{}' is not a usable resource identifier",
                self.resource
            ));
        }

        if self.authorization_servers.is_empty() {
            return Err("mcp authorization needs at least one authorization-server".to_string());
        }
        for (i, server) in self.authorization_servers.iter().enumerate() {
            auth_url("authorization-server", server)?;
            if self.authorization_servers[..i].contains(server) {
                return Err(format!(
                    "mcp authorization lists authorization-server '{server}' twice"
                ));
            }
        }

        if self.issuer.is_empty() {
            return Err(
                "mcp authorization needs an issuer: the 'iss' every token must carry".to_string(),
            );
        }

        auth_url("jwks-uri", &self.jwks_uri)?;

        if self.algorithms.is_empty() {
            return Err(
                "mcp authorization 'algorithms' with no entries would accept no token; \
                 remove the line to accept every supported algorithm"
                    .to_string(),
            );
        }
        for alg in &self.algorithms {
            if alg.eq_ignore_ascii_case("none") || alg.to_ascii_uppercase().starts_with("HS") {
                return Err(format!(
                    "mcp authorization algorithm '{alg}' is refused: 'none' accepts unsigned \
                     tokens and the HMAC algorithms let whoever holds the key (or, with \
                     algorithm confusion, the public key) mint tokens. Use one of: {}",
                    SUPPORTED_JWT_ALGORITHMS.join(", ")
                ));
            }
            if !SUPPORTED_JWT_ALGORITHMS.contains(&alg.as_str()) {
                return Err(format!(
                    "Unknown mcp authorization algorithm '{alg}'. Supported: {}",
                    SUPPORTED_JWT_ALGORITHMS.join(", ")
                ));
            }
        }

        if self.leeway_secs > MAX_AUTH_LEEWAY_SECS {
            return Err(format!(
                "mcp authorization leeway-secs {} is more than {MAX_AUTH_LEEWAY_SECS}",
                self.leeway_secs
            ));
        }

        for scope in &self.scopes_supported {
            if !is_scope_token(scope) {
                return Err(format!(
                    "mcp authorization scope '{scope}' is not a valid scope: one word of \
                     visible ASCII without '\"' or '\\'"
                ));
            }
        }
        if let Some(scope) = &self.challenge_scope {
            let parts: Vec<&str> = scope.split(' ').collect();
            if parts.iter().any(|p| !is_scope_token(p)) {
                return Err(format!(
                    "mcp authorization challenge-scope '{scope}' is not a space-separated \
                     list of valid scopes"
                ));
            }
            if !self.scopes_supported.is_empty() {
                if let Some(unknown) = parts
                    .iter()
                    .find(|p| !self.scopes_supported.iter().any(|s| s == *p))
                {
                    return Err(format!(
                        "mcp authorization challenge-scope names '{unknown}', which is not in \
                         scopes-supported"
                    ));
                }
            }
        }
        Ok(())
    }

    /// The URL of this resource's metadata document (RFC 9728 §3.1):
    /// `/.well-known/oauth-protected-resource` inserted between the host and
    /// the path of `resource`.
    ///
    /// `None` only for a `resource` that is not an absolute URL, which the
    /// parser refuses.
    pub fn metadata_url(&self) -> Option<String> {
        let url = url::Url::parse(&self.resource).ok()?;
        let mut origin = format!("{}://{}", url.scheme(), url.host_str()?);
        if let Some(port) = url.port() {
            origin.push_str(&format!(":{port}"));
        }
        Some(format!("{origin}{}", self.metadata_path()?))
    }

    /// The path of the metadata document: the well-known prefix followed by
    /// the path of `resource`, without a terminating slash.
    pub fn metadata_path(&self) -> Option<String> {
        let url = url::Url::parse(&self.resource).ok()?;
        let path = url.path().trim_end_matches('/');
        Some(format!("/.well-known/oauth-protected-resource{path}"))
    }

    /// The host of `resource`, lowercased, without a port.
    pub fn resource_host(&self) -> Option<String> {
        let url = url::Url::parse(&self.resource).ok()?;
        url.host_str().map(|h| h.to_ascii_lowercase())
    }
}

/// A resource identifier in the form audiences are compared in.
///
/// The MCP specification's canonical server URI: scheme and host lowercased,
/// the default port dropped, and one trailing slash removed. The path keeps
/// its case. `None` for a value that is not an absolute URL, or that carries a
/// user name, password or fragment, which then matches nothing.
pub fn canonical_resource(value: &str) -> Option<String> {
    let url = url::Url::parse(value.trim()).ok()?;
    if url.cannot_be_a_base()
        || url.fragment().is_some()
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return None;
    }
    let host = url.host_str()?.to_ascii_lowercase();
    let mut out = format!("{}://{host}", url.scheme().to_ascii_lowercase());
    if let Some(port) = url.port() {
        out.push_str(&format!(":{port}"));
    }
    let path = url.path();
    out.push_str(path.strip_suffix('/').unwrap_or(path));
    if let Some(query) = url.query() {
        out.push('?');
        out.push_str(query);
    }
    Some(out)
}

/// Whether `url` may be fetched or advertised: `https`, or `http` to a
/// loopback host (for development and tests).
pub fn is_secure_or_loopback(url: &url::Url) -> bool {
    match url.scheme() {
        "https" => true,
        "http" => match url.host() {
            Some(url::Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
            Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
            Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
            None => false,
        },
        _ => false,
    }
}

/// One upstream MCP server behind a multiplexing route.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct McpUpstream {
    /// The `upstreams` entry to forward to.
    pub upstream: String,
    /// Prefix applied to every tool this upstream offers.
    ///
    /// Declared rather than derived. A tool's name is what a model reasons
    /// about, so it must not change because an unrelated upstream was added, or
    /// because this one was renamed.
    pub prefix: String,
    /// Path to send MCP requests to on this upstream.
    #[serde(default = "default_mcp_path")]
    pub path: String,
    /// The credential the proxy sends to this upstream. See
    /// [`McpCredentials`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credentials: Option<McpCredentials>,
}

fn default_mcp_path() -> String {
    "/".to_string()
}

/// What `Debug` and serialization show in place of a secret.
pub const REDACTED: &str = "***";

/// Serializes a secret that is set as [`REDACTED`].
fn serialize_redacted<S: serde::Serializer>(
    value: &Option<String>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    match value {
        Some(_) => serializer.serialize_some(REDACTED),
        None => serializer.serialize_none(),
    }
}

impl std::fmt::Debug for McpConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Exhaustive on purpose: a new field does not compile until it is
        // shown here, or redacted like the session key.
        let Self {
            allowed_methods,
            denied_methods,
            allowed_tools,
            denied_tools,
            require_validated_version,
            validate_param_headers,
            on_uninspectable_body,
            filter_tool_list,
            upstreams,
            session_key,
            authorization,
            audit,
            grants,
            credentials,
        } = self;
        f.debug_struct("McpConfig")
            .field("allowed_methods", allowed_methods)
            .field("denied_methods", denied_methods)
            .field("allowed_tools", allowed_tools)
            .field("denied_tools", denied_tools)
            .field("require_validated_version", require_validated_version)
            .field("validate_param_headers", validate_param_headers)
            .field("on_uninspectable_body", on_uninspectable_body)
            .field("filter_tool_list", filter_tool_list)
            .field("upstreams", upstreams)
            .field("session_key", &session_key.as_ref().map(|_| REDACTED))
            .field("authorization", authorization)
            .field("audit", audit)
            .field("grants", grants)
            .field("credentials", credentials)
            .finish()
    }
}

impl Default for McpConfig {
    fn default() -> Self {
        Self {
            allowed_methods: Vec::new(),
            denied_methods: Vec::new(),
            allowed_tools: Vec::new(),
            denied_tools: Vec::new(),
            require_validated_version: None,
            validate_param_headers: true,
            on_uninspectable_body: UninspectableBody::Deny,
            filter_tool_list: true,
            upstreams: Vec::new(),
            session_key: None,
            authorization: None,
            audit: McpAudit::default(),
            grants: Vec::new(),
            credentials: None,
        }
    }
}

/// What to do with an A2A method the proxy does not recognise.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum UnknownMethods {
    /// Forward it.
    ///
    /// The default: A2A is young, and refusing every method added after this
    /// proxy was built would make upgrading the agents behind it require
    /// upgrading the proxy first.
    #[default]
    Allow,
    /// Refuse it.
    Deny,
}

/// Per-route Agent2Agent policy.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct A2aConfig {
    /// Methods permitted. Empty means all.
    #[serde(default)]
    pub allowed_methods: Vec<String>,
    /// Methods refused, applied after `allowed_methods`.
    #[serde(default)]
    pub denied_methods: Vec<String>,
    /// What to do with methods the proxy does not recognise.
    #[serde(default)]
    pub unknown_methods: UnknownMethods,
    /// What to do with a body that cannot be inspected.
    ///
    /// The same setting, with the same default, as on an `mcp` block. The
    /// KDL spelling `deny-uninspectable-body #true|#false` is still read and
    /// sets this.
    #[serde(default)]
    pub on_uninspectable_body: UninspectableBody,
    /// Rewrite the agent card so it does not advertise what the route refuses.
    ///
    /// Defaults to true, and does nothing unless a method allow or deny list
    /// is set. The card at `/.well-known/agent-card.json`, and the result of
    /// `GetExtendedAgentCard`, have the capabilities the route refuses turned
    /// off: `streaming` when `SendStreamingMessage` is refused,
    /// `pushNotifications` when `CreateTaskPushNotificationConfig` is, and the
    /// extended card when `GetExtendedAgentCard` is.
    ///
    /// As with `filter-tool-list` on an `mcp` route, a card that cannot be
    /// rewritten (compressed, oversized, not JSON) is refused rather than
    /// forwarded.
    #[serde(default = "default_true")]
    pub filter_agent_card: bool,
    /// The URL the agent card advertises for the JSON-RPC interface.
    ///
    /// Unset leaves the card's URLs alone. Set, every JSON-RPC interface the
    /// card lists (and its top-level `url`, where the card's preferred
    /// transport is JSON-RPC) is rewritten to this, so a client that read the
    /// card through the gateway keeps talking through the gateway instead of
    /// going around it to the agent's own address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_card_url: Option<String>,
}

impl Default for A2aConfig {
    fn default() -> Self {
        Self {
            allowed_methods: Vec::new(),
            denied_methods: Vec::new(),
            unknown_methods: UnknownMethods::Allow,
            on_uninspectable_body: UninspectableBody::Deny,
            filter_agent_card: true,
            agent_card_url: None,
        }
    }
}

fn default_true() -> bool {
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

    fn with_session_key() -> McpConfig {
        McpConfig {
            session_key: Some(KEY.to_string()),
            ..Default::default()
        }
    }

    #[test]
    fn debug_output_does_not_show_the_session_key() {
        let shown = format!("{:?}", with_session_key());
        assert!(!shown.contains(KEY), "{shown}");
        assert!(shown.contains(r#"session_key: Some("***")"#), "{shown}");
        let pretty = format!("{:#?}", with_session_key());
        assert!(!pretty.contains(KEY), "{pretty}");
        assert!(format!("{:?}", McpConfig::default()).contains("session_key: None"));
    }

    #[test]
    fn serialized_output_does_not_show_the_session_key() {
        let value = serde_json::to_value(with_session_key()).unwrap();
        assert!(!value.to_string().contains(KEY), "{value}");
        assert_eq!(value["session_key"], REDACTED);
        let unset = serde_json::to_value(McpConfig::default()).unwrap();
        assert!(unset.get("session_key").is_none(), "{unset}");
    }

    #[test]
    fn scheme_and_host_are_lowercased_and_a_trailing_slash_dropped() {
        assert_eq!(
            canonical_resource("HTTPS://GW.Example.COM/mcp/").as_deref(),
            Some("https://gw.example.com/mcp")
        );
    }

    #[test]
    fn the_path_keeps_its_case() {
        assert_eq!(
            canonical_resource("https://gw.example.com/MCP").as_deref(),
            Some("https://gw.example.com/MCP")
        );
        assert_ne!(
            canonical_resource("https://gw.example.com/MCP"),
            canonical_resource("https://gw.example.com/mcp")
        );
    }

    #[test]
    fn a_root_resource_has_no_path() {
        assert_eq!(
            canonical_resource("https://gw.example.com/").as_deref(),
            Some("https://gw.example.com")
        );
        assert_eq!(
            canonical_resource("https://gw.example.com"),
            canonical_resource("https://gw.example.com/")
        );
    }

    #[test]
    fn the_default_port_is_dropped_and_another_kept() {
        assert_eq!(
            canonical_resource("https://gw.example.com:443/mcp"),
            canonical_resource("https://gw.example.com/mcp")
        );
        assert_eq!(
            canonical_resource("http://127.0.0.1:8080/mcp").as_deref(),
            Some("http://127.0.0.1:8080/mcp")
        );
    }

    #[test]
    fn a_value_that_is_not_a_url_matches_nothing() {
        assert_eq!(canonical_resource("gw.example.com/mcp"), None);
        assert_eq!(canonical_resource("urn:example:mcp"), None);
        assert_eq!(canonical_resource(""), None);
    }

    fn auth(resource: &str) -> McpAuthorization {
        McpAuthorization {
            resource: resource.to_string(),
            authorization_servers: vec!["https://auth.example.com".into()],
            issuer: "https://auth.example.com".into(),
            jwks_uri: "https://auth.example.com/jwks.json".into(),
            algorithms: vec!["RS256".into()],
            leeway_secs: DEFAULT_AUTH_LEEWAY_SECS,
            scopes_supported: Vec::new(),
            challenge_scope: None,
            require_at_jwt_typ: true,
        }
    }

    #[test]
    fn userinfo_and_fragments_are_not_resource_identifiers() {
        assert_eq!(canonical_resource("https://user@gw.example.com/mcp"), None);
        assert_eq!(canonical_resource("https://u:p@gw.example.com/mcp"), None);
        assert_eq!(canonical_resource("https://gw.example.com/mcp#x"), None);
    }

    #[test]
    fn only_one_trailing_slash_is_dropped() {
        assert_eq!(
            canonical_resource("https://gw.example.com/mcp//").as_deref(),
            Some("https://gw.example.com/mcp/")
        );
        assert_ne!(
            canonical_resource("https://gw.example.com/mcp//"),
            canonical_resource("https://gw.example.com/mcp")
        );
    }

    #[test]
    fn validate_refuses_what_would_leave_the_route_open() {
        assert_eq!(auth("https://gw.example.com/mcp").validate(), Ok(()));
        let with = |f: &dyn Fn(&mut McpAuthorization)| {
            let mut a = auth("https://gw.example.com/mcp");
            f(&mut a);
            a.validate().expect_err("should refuse")
        };
        assert!(with(&|a| a.jwks_uri = "http://auth.example.com/j".into()).contains("jwks-uri"));
        assert!(with(&|a| a.leeway_secs = u64::MAX).contains("leeway-secs"));
        assert!(with(&|a| a.algorithms = vec![]).contains("no entries"));
        assert!(with(&|a| a.algorithms = vec!["HS256".into()]).contains("is refused"));
        assert!(with(&|a| a.algorithms = vec!["none".into()]).contains("is refused"));
        assert!(with(&|a| a.challenge_scope = Some("a\"b".into())).contains("challenge-scope"));
        assert!(with(&|a| a.resource = "/mcp".into()).contains("resource"));
        assert!(
            with(&|a| a.resource = "https://u@gw.example.com/mcp".into()).contains("user name")
        );
        assert!(with(&|a| a.issuer = String::new()).contains("issuer"));
        assert!(with(&|a| a.authorization_servers = vec![]).contains("authorization-server"));
    }

    #[test]
    fn the_metadata_url_inserts_the_well_known_prefix_before_the_path() {
        assert_eq!(
            auth("https://gw.example.com/mcp").metadata_url().as_deref(),
            Some("https://gw.example.com/.well-known/oauth-protected-resource/mcp")
        );
        assert_eq!(
            auth("http://127.0.0.1:8080/a/b/").metadata_url().as_deref(),
            Some("http://127.0.0.1:8080/.well-known/oauth-protected-resource/a/b")
        );
        assert_eq!(
            auth("https://gw.example.com/").metadata_url().as_deref(),
            Some("https://gw.example.com/.well-known/oauth-protected-resource")
        );
    }

    #[test]
    fn only_https_and_loopback_http_are_secure_enough() {
        let ok = |s: &str| is_secure_or_loopback(&url::Url::parse(s).unwrap());
        assert!(ok("https://auth.example.com/jwks"));
        assert!(ok("http://127.0.0.1:9000/jwks"));
        assert!(ok("http://localhost/jwks"));
        assert!(ok("http://[::1]:9000/jwks"));
        assert!(!ok("http://auth.example.com/jwks"));
        assert!(!ok("http://10.0.0.1/jwks"));
        assert!(!ok("ftp://auth.example.com/jwks"));
    }
}
