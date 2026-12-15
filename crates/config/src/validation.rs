//! Configuration validation functions
//!
//! This module contains all validation logic for the configuration,
//! including semantic validation and cross-reference checking.
//!
//! # Scoped Validation
//!
//! The [`ValidationContext`] provides scope-aware validation for namespaced
//! configurations. It tracks resources by scope and validates cross-references
//! using the resolution rules (local → parent → exported → global).

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use tracing::{debug, trace, warn};

use crate::{
    BuiltinHandler, Config, Filter, FilterConfig, ListenerProtocol, NamespaceConfig, PurgeScope,
    RouteConfig, ServiceConfig, ServiceType, WafMode,
};
use zentinel_common::ids::{QualifiedId, Scope};
use zentinel_common::types::Priority;

/// Whether checks that look at the local disk can run.
///
/// The playground builds this crate for `wasm32-unknown-unknown`, where there
/// is no filesystem and every path reports as missing. Skipping those checks
/// there lets the rest of the semantic validation run in the browser instead
/// of failing every config that names a path.
pub(crate) const HAS_FILESYSTEM: bool = !cfg!(all(target_arch = "wasm32", target_os = "unknown"));

// ============================================================================
// Field Validators
// ============================================================================

/// Validate socket address format
pub fn validate_socket_addr(addr: &str) -> Result<(), validator::ValidationError> {
    check_listen_address(addr).map_err(|message| {
        let mut err = validator::ValidationError::new("invalid_socket_address");
        err.message = Some(std::borrow::Cow::Owned(message));
        err
    })
}

/// Check that `addr` is a literal socket address a listener can bind to.
///
/// Returns a human-readable message on failure. Values containing `${` get an
/// extra hint, because the docs once advertised environment-variable
/// substitution that the config loader does not perform (#520).
pub fn check_listen_address(addr: &str) -> Result<(), String> {
    if addr.parse::<SocketAddr>().is_ok() {
        return Ok(());
    }
    let mut message = format!(
        "invalid socket address '{}'. Expected format: IP:PORT (e.g., '127.0.0.1:8080' or '0.0.0.0:443')",
        addr
    );
    if addr.contains("${") {
        message.push_str("; ");
        message.push_str(NO_ENV_SUBSTITUTION);
    }
    Err(message)
}

/// Hint for a value containing `${`: there is no substitution step.
pub const NO_ENV_SUBSTITUTION: &str =
    "contains '${...}', but environment variables are not substituted in configuration values";

// ============================================================================
// Validation Context
// ============================================================================

/// Context for scope-aware configuration validation.
///
/// This struct tracks all resources by scope and enables validation of
/// cross-references between scopes following the resolution rules.
#[derive(Debug, Default)]
pub struct ValidationContext {
    /// All canonical IDs for duplicate detection (e.g., "api:payments:checkout")
    pub all_ids: HashSet<String>,

    /// Upstreams indexed by scope
    upstreams_by_scope: HashMap<Scope, HashSet<String>>,

    /// Agents indexed by scope
    agents_by_scope: HashMap<Scope, HashSet<String>>,

    /// Filters indexed by scope
    filters_by_scope: HashMap<Scope, HashSet<String>>,

    /// Routes indexed by scope
    routes_by_scope: HashMap<Scope, HashSet<String>>,

    /// Exported upstream names (local name only)
    exported_upstreams: HashSet<String>,

    /// Exported agent names (local name only)
    exported_agents: HashSet<String>,

    /// Exported filter names (local name only)
    exported_filters: HashSet<String>,
}

impl ValidationContext {
    /// Create a new validation context from a configuration.
    pub fn from_config(config: &Config) -> Self {
        let mut ctx = Self::default();

        // Register global resources
        ctx.register_global_resources(config);

        // Register namespace and service resources
        for ns in &config.namespaces {
            ctx.register_namespace_resources(ns);
        }

        ctx
    }

    fn register_global_resources(&mut self, config: &Config) {
        let scope = Scope::Global;

        // Global upstreams
        for id in config.upstreams.keys() {
            self.upstreams_by_scope
                .entry(scope.clone())
                .or_default()
                .insert(id.clone());
            self.all_ids.insert(id.clone());
        }

        // Global agents
        for agent in &config.agents {
            self.agents_by_scope
                .entry(scope.clone())
                .or_default()
                .insert(agent.id.clone());
            self.all_ids.insert(agent.id.clone());
        }

        // Global filters
        for id in config.filters.keys() {
            self.filters_by_scope
                .entry(scope.clone())
                .or_default()
                .insert(id.clone());
            self.all_ids.insert(id.clone());
        }

        // Global routes
        for route in &config.routes {
            self.routes_by_scope
                .entry(scope.clone())
                .or_default()
                .insert(route.id.clone());
            self.all_ids.insert(route.id.clone());
        }
    }

    fn register_namespace_resources(&mut self, ns: &NamespaceConfig) {
        let scope = Scope::Namespace(ns.id.clone());

        // Namespace upstreams
        for id in ns.upstreams.keys() {
            self.upstreams_by_scope
                .entry(scope.clone())
                .or_default()
                .insert(id.clone());
            self.all_ids.insert(format!("{}:{}", ns.id, id));

            // Track exports
            if ns.exports.upstreams.contains(id) {
                self.exported_upstreams.insert(id.clone());
            }
        }

        // Namespace agents
        for agent in &ns.agents {
            self.agents_by_scope
                .entry(scope.clone())
                .or_default()
                .insert(agent.id.clone());
            self.all_ids.insert(format!("{}:{}", ns.id, agent.id));

            // Track exports
            if ns.exports.agents.contains(&agent.id) {
                self.exported_agents.insert(agent.id.clone());
            }
        }

        // Namespace filters
        for id in ns.filters.keys() {
            self.filters_by_scope
                .entry(scope.clone())
                .or_default()
                .insert(id.clone());
            self.all_ids.insert(format!("{}:{}", ns.id, id));

            // Track exports
            if ns.exports.filters.contains(id) {
                self.exported_filters.insert(id.clone());
            }
        }

        // Namespace routes
        for route in &ns.routes {
            self.routes_by_scope
                .entry(scope.clone())
                .or_default()
                .insert(route.id.clone());
            self.all_ids.insert(format!("{}:{}", ns.id, route.id));
        }

        // Register services within namespace
        for svc in &ns.services {
            self.register_service_resources(&ns.id, svc);
        }
    }

    fn register_service_resources(&mut self, ns_id: &str, svc: &ServiceConfig) {
        let scope = Scope::Service {
            namespace: ns_id.to_string(),
            service: svc.id.clone(),
        };

        // Service upstreams
        for id in svc.upstreams.keys() {
            self.upstreams_by_scope
                .entry(scope.clone())
                .or_default()
                .insert(id.clone());
            self.all_ids.insert(format!("{}:{}:{}", ns_id, svc.id, id));
        }

        // Service agents
        for agent in &svc.agents {
            self.agents_by_scope
                .entry(scope.clone())
                .or_default()
                .insert(agent.id.clone());
            self.all_ids
                .insert(format!("{}:{}:{}", ns_id, svc.id, agent.id));
        }

        // Service filters
        for id in svc.filters.keys() {
            self.filters_by_scope
                .entry(scope.clone())
                .or_default()
                .insert(id.clone());
            self.all_ids.insert(format!("{}:{}:{}", ns_id, svc.id, id));
        }

        // Service routes
        for route in &svc.routes {
            self.routes_by_scope
                .entry(scope.clone())
                .or_default()
                .insert(route.id.clone());
            self.all_ids
                .insert(format!("{}:{}:{}", ns_id, svc.id, route.id));
        }
    }

    /// Check if an upstream reference can be resolved from the given scope.
    ///
    /// Resolution order: local scope → parent scope → exported → global.
    /// A qualified reference (`ns:name`, `ns:svc:name`) must name an upstream
    /// defined in that scope, as lowering resolves it.
    pub fn can_resolve_upstream(&self, reference: &str, from_scope: &Scope) -> bool {
        Self::can_resolve(
            &self.upstreams_by_scope,
            &self.exported_upstreams,
            reference,
            from_scope,
        )
    }

    /// Check if an agent reference can be resolved from the given scope.
    ///
    /// A qualified reference (`ns:name`, `ns:svc:name`) must name an agent
    /// defined in that scope, as lowering resolves it.
    pub fn can_resolve_agent(&self, reference: &str, from_scope: &Scope) -> bool {
        Self::can_resolve(
            &self.agents_by_scope,
            &self.exported_agents,
            reference,
            from_scope,
        )
    }

    /// Check if a filter reference can be resolved from the given scope.
    ///
    /// A qualified reference (`ns:name`, `ns:svc:name`) must name a filter
    /// defined in that scope, as lowering resolves it.
    pub fn can_resolve_filter(&self, reference: &str, from_scope: &Scope) -> bool {
        Self::can_resolve(
            &self.filters_by_scope,
            &self.exported_filters,
            reference,
            from_scope,
        )
    }

    /// Whether `reference` names a resource of one kind, as lowering resolves
    /// it. `ids_by_scope` and `exported` hold the ids of that kind only.
    ///
    /// A qualified reference (`ns:name`, `ns:svc:name`) names that resource
    /// exactly: it must be defined in the scope the reference points at,
    /// exported or not. `all_ids` also holds the ids of the other kinds of
    /// resource, which a reference of this kind cannot name. An unqualified
    /// one is looked up in the scope chain, then in the exports.
    ///
    /// A reference that contains `:` may also be the whole id of a top-level
    /// resource of this kind. A lowered configuration holds the resources of
    /// namespaces and services there, under ids such as `api:backend`, and its
    /// routes name them so; only the ids of namespaces and services may not
    /// contain `:`, so a top-level resource may have one too.
    fn can_resolve(
        ids_by_scope: &HashMap<Scope, HashSet<String>>,
        exported: &HashSet<String>,
        reference: &str,
        from_scope: &Scope,
    ) -> bool {
        let defined_in = |scope: &Scope, name: &str| {
            ids_by_scope
                .get(scope)
                .is_some_and(|ids| ids.contains(name))
        };

        if reference.contains(':') {
            let qualified = QualifiedId::parse(reference);
            return defined_in(&qualified.scope, &qualified.name)
                || defined_in(&Scope::Global, reference);
        }

        from_scope
            .chain()
            .iter()
            .any(|scope| defined_in(scope, reference))
            || exported.contains(reference)
    }

    /// Get all upstreams available from a given scope.
    pub fn available_upstreams(&self, from_scope: &Scope) -> HashSet<String> {
        let mut available = HashSet::new();

        for scope in from_scope.chain() {
            if let Some(upstreams) = self.upstreams_by_scope.get(&scope) {
                available.extend(upstreams.iter().cloned());
            }
        }

        available.extend(self.exported_upstreams.iter().cloned());
        available
    }

    /// Get all agents available from a given scope.
    pub fn available_agents(&self, from_scope: &Scope) -> HashSet<String> {
        let mut available = HashSet::new();

        for scope in from_scope.chain() {
            if let Some(agents) = self.agents_by_scope.get(&scope) {
                available.extend(agents.iter().cloned());
            }
        }

        available.extend(self.exported_agents.iter().cloned());
        available
    }

    /// Get all filters available from a given scope.
    pub fn available_filters(&self, from_scope: &Scope) -> HashSet<String> {
        let mut available = HashSet::new();

        for scope in from_scope.chain() {
            if let Some(filters) = self.filters_by_scope.get(&scope) {
                available.extend(filters.iter().cloned());
            }
        }

        available.extend(self.exported_filters.iter().cloned());
        available
    }
}

// ============================================================================
// Semantic Validation
// ============================================================================

/// Comprehensive semantic validation for the entire configuration
pub fn validate_config_semantics(config: &Config) -> Result<(), validator::ValidationError> {
    trace!(
        routes = config.routes.len(),
        upstreams = config.upstreams.len(),
        agents = config.agents.len(),
        filters = config.filters.len(),
        listeners = config.listeners.len(),
        "Starting semantic validation"
    );

    let mut errors: Vec<String> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();

    // Collect IDs for cross-reference validation
    let route_ids: HashSet<_> = config.routes.iter().map(|r| r.id.as_str()).collect();
    let upstream_ids: HashSet<_> = config.upstreams.keys().map(|s| s.as_str()).collect();
    let agent_ids: HashSet<_> = config.agents.iter().map(|a| a.id.as_str()).collect();
    let filter_ids: HashSet<_> = config.filters.keys().map(|s| s.as_str()).collect();

    trace!(
        route_count = route_ids.len(),
        upstream_count = upstream_ids.len(),
        agent_count = agent_ids.len(),
        filter_count = filter_ids.len(),
        "Collected IDs for cross-reference validation"
    );

    // Validate server-wide settings
    if config.server.route_cache_size == 0 {
        errors.push(
            "server.route-cache-size must be greater than 0 (the route cache cannot be disabled \
             by setting it to zero)"
                .to_string(),
        );
    }

    // Validate routes
    trace!("Validating routes");
    validate_routes(config, &route_ids, &upstream_ids, &filter_ids, &mut errors);

    // Validate inline API schemas compile
    #[cfg(feature = "runtime")]
    validate_api_schemas(config, &mut errors);

    // Validate listeners
    trace!("Validating listeners");
    validate_listeners(config, &route_ids, &mut errors);

    // Validate listener TLS version ranges
    trace!("Validating TLS version ranges");
    validate_tls_version_ranges(config, &mut errors);

    // Validate ACME domains (global uniqueness)
    trace!("Validating ACME domains");
    validate_acme_domains(config, &mut errors);

    // Validate filters
    trace!("Validating filters");
    validate_filters(config, &agent_ids, &mut errors);

    // Validate upstreams
    trace!("Validating upstreams");
    validate_upstreams(config, &mut errors);

    // Validate agents
    trace!("Validating agents");
    validate_agents(config, &mut errors);

    // Validate the transports agents are served over
    trace!("Validating agent transports");
    validate_agent_transports(config, &mut errors);

    // Validate which agents may subscribe to WebSocket frames
    trace!("Validating WebSocket frame subscriptions");
    validate_websocket_frame_transports(config, &mut errors);

    // Validate which agents may serve a guardrail
    trace!("Validating guardrail agent transports");
    validate_guardrail_agent_transports(config, &mut errors);

    // Validate duplicates
    trace!("Checking for duplicates");
    validate_duplicates(config, &mut errors);

    // MCP routes that are OAuth protected resources
    trace!("Validating MCP authorization");
    validate_mcp_authorization(config, &mut errors);
    mcp_audit_warnings(config);
    mcp_credentials_warnings(config);

    // Cache purge routes
    trace!("Validating cache purge routes");
    validate_purge_scopes(config, &mut errors);
    cache_purge_warnings(config);

    // Virtual keys of inference routes
    trace!("Validating inference keys");
    validate_inference_keys(config, &mut errors);

    // Exact-match response caching of inference routes
    trace!("Validating inference response caches");
    validate_inference_response_cache(config, &mut errors);

    // Validate namespaces and services
    trace!("Validating namespaces");
    let ctx = ValidationContext::from_config(config);
    for route in &config.routes {
        validate_route_references(route, &Scope::Global, &ctx, &mut errors);
    }
    validate_namespaces(config, &ctx, &mut errors);

    // Warn about orphaned upstreams
    warn_orphaned_upstreams(config, &upstream_ids);

    // Validate implementation status (detect configured-but-unwired features)
    trace!("Validating implementation status");
    validate_implementation_status(config, &mut errors, &mut warnings);

    // Emit warnings for partially-implemented features
    for warning in &warnings {
        warn!("Unwired feature: {}", warning);
    }

    // Build final error
    if errors.is_empty() {
        debug!("Semantic validation passed");
    } else {
        debug!(
            error_count = errors.len(),
            "Semantic validation found errors"
        );
    }

    build_validation_result(errors)
}

/// Every route of the configuration, in every scope, with how to name it in
/// a message.
fn routes_in_every_scope(config: &Config) -> Vec<(String, &RouteConfig)> {
    scoped_routes(config)
        .into_iter()
        .map(|(scope, route)| (route_place(&scope, route), route))
        .collect()
}

/// A route, for the start of a message: `Route 'users' in namespace 'api'`.
fn route_place(scope: &Scope, route: &RouteConfig) -> String {
    format!("Route '{}'{}", route.id, location(scope))
}

/// Warn about an MCP route whose `audit { arguments }` asks for more than the
/// audit log will record: without an audit log, or with `log-mcp-calls
/// #false`, no `mcp_call` event is written at all.
///
/// The values themselves are checked where they are read: by the KDL parser,
/// and by deserialization for JSON and TOML (`McpAudit` refuses unknown
/// fields, `McpAuditArguments` unknown values), with the same set of values.
/// Returns the warnings, which are also logged.
pub(crate) fn mcp_audit_warnings(config: &Config) -> Vec<String> {
    let audit_log = config.observability.logging.audit_log.as_ref();
    let written = audit_log.is_some_and(|a| a.enabled && a.log_mcp_calls);
    if written {
        return Vec::new();
    }
    let why = match audit_log {
        Some(a) if a.enabled => "the audit log has log-mcp-calls #false",
        _ => "no audit log is configured",
    };
    let mut warnings = Vec::new();
    for (place, route) in routes_in_every_scope(config) {
        let Some(mcp) = route.mcp.as_ref() else {
            continue;
        };
        if mcp.audit.arguments != crate::agentic::McpAuditArguments::None {
            let warning = format!(
                "{place} sets mcp audit arguments '{}', but {why}: no MCP call is recorded",
                mcp.audit.arguments.as_str()
            );
            warn!("{warning}");
            warnings.push(warning);
        }
    }
    warnings
}

/// Warn about an MCP route that sends its upstreams a configured credential
/// but authenticates nobody itself.
///
/// Allowed, because something in front of the proxy (a private network,
/// mTLS, an agent) may be what decides who reaches the route. But without
/// `authorization` on the route, any client that reaches it uses the
/// upstream with the operator's credential, which is worth saying out loud.
/// The configured credential still replaces the client's own
/// `Authorization`. Returns the warnings, which are also logged.
pub(crate) fn mcp_credentials_warnings(config: &Config) -> Vec<String> {
    let mut warnings = Vec::new();
    for (place, route) in routes_in_every_scope(config) {
        let Some(mcp) = route.mcp.as_ref() else {
            continue;
        };
        if mcp.has_credentials() && mcp.authorization.is_none() {
            let warning = format!(
                "{place} sends its MCP upstream a configured credential but has no mcp \
                 'authorization': any client that can reach the route uses the upstream with \
                 that credential"
            );
            warn!("{warning}");
            warnings.push(warning);
        }
    }
    warnings
}

/// Whether the cache purge handler answers the requests of `route`.
///
/// The handler alone does not say so: only a `builtin` route is answered by
/// its handler. KDL infers that type from `builtin-handler`, unless the route
/// also has `static-files`; JSON and TOML have to set it.
fn is_cache_purge_route(route: &RouteConfig) -> bool {
    route.service_type == ServiceType::Builtin
        && route.builtin_handler == Some(BuiltinHandler::CachePurge)
}

/// Check that only `cache-purge` routes have a `purge-scope`.
///
/// On any other route it would say nothing, and a `cache-purge` route whose
/// `builtin-handler` is misspelled is served as a plain web route.
fn validate_purge_scopes(config: &Config, errors: &mut Vec<String>) {
    for (place, route) in routes_in_every_scope(config) {
        if route.purge_scope.is_some() && !is_cache_purge_route(route) {
            errors.push(format!(
                "{place} has a purge-scope but is not served by builtin-handler \
                 \"cache-purge\".\n\
                 Hint: purge-scope says what the purges of a cache-purge route cover. Remove it, \
                 or fix the route's builtin-handler (in JSON and TOML, such a route also needs \
                 service_type \"builtin\")."
            ));
        }
    }
}

/// Warn about a `cache-purge` route whose purges cover nothing, because no
/// route in its scope stores responses.
///
/// Such a route answers every `PURGE` with 200. The usual one is in a
/// namespace of its own, with a listener only operators can reach, and is
/// meant to purge the rest of the configuration: that takes
/// `purge-scope "all"`. Returns the warnings, which are also logged.
pub(crate) fn cache_purge_warnings(config: &Config) -> Vec<String> {
    let routes = scoped_routes(config);
    // The scopes of the routes the cache can hold responses of.
    let cached: Vec<&Scope> = routes
        .iter()
        .filter(|(_, route)| route.stores_responses())
        .map(|(scope, _)| scope)
        .collect();

    let mut warnings = Vec::new();
    for (scope, route) in &routes {
        if !is_cache_purge_route(route) {
            continue;
        }
        let purged = match route.purge_scope.unwrap_or_default() {
            PurgeScope::Namespace => scope,
            PurgeScope::All => &Scope::Global,
        };
        // A namespace covers its services, and the top level everything.
        if cached.iter().any(|stored| stored.chain().contains(purged)) {
            continue;
        }
        let place = route_place(scope, route);
        let warning = if !cached.is_empty() {
            format!(
                "{place} purges the responses of the routes{} only, and none of them has a cache \
                 (cache {{ enabled #true }}): its purges cover nothing. Set purge-scope \"all\" on \
                 the route for them to cover every namespace and the top level",
                location(purged)
            )
        } else {
            format!(
                "{place} is a cache-purge route, and no route has a cache (cache {{ enabled \
                 #true }}): its purges cover nothing"
            )
        };
        warn!("{warning}");
        warnings.push(warning);
    }
    warnings
}

/// Every route of the configuration with the scope it belongs to, whether or
/// not the configuration has been lowered (see [`Config::lower_scopes`]).
fn scoped_routes(config: &Config) -> Vec<(Scope, &RouteConfig)> {
    let mut routes: Vec<(Scope, &RouteConfig)> = config
        .routes
        .iter()
        .map(|route| (config.route_scope(&route.id), route))
        .collect();
    for ns in &config.namespaces {
        let scope = Scope::Namespace(ns.id.clone());
        routes.extend(ns.routes.iter().map(|route| (scope.clone(), route)));
        for svc in &ns.services {
            let scope = Scope::Service {
                namespace: ns.id.clone(),
                service: svc.id.clone(),
            };
            routes.extend(svc.routes.iter().map(|route| (scope.clone(), route)));
        }
    }
    routes
}

/// Every agent of the configuration with the scope it belongs to.
///
/// In a configuration as written, the agents of namespaces and services are
/// found in the namespaces and services. In a lowered one (see
/// [`Config::lower_scopes`]) they are found at the top level under their
/// qualified ids, such as `api:users:scan`, and the namespaces and services no
/// longer hold them: the scope is then the top level, and the qualified id is
/// what names the agent. Either way, an agent is listed once.
fn scoped_agents(config: &Config) -> Vec<(Scope, &crate::AgentConfig)> {
    let mut agents: Vec<(Scope, &crate::AgentConfig)> = config
        .agents
        .iter()
        .map(|agent| (Scope::Global, agent))
        .collect();
    for ns in &config.namespaces {
        let scope = Scope::Namespace(ns.id.clone());
        agents.extend(ns.agents.iter().map(|agent| (scope.clone(), agent)));
        for svc in &ns.services {
            let scope = Scope::Service {
                namespace: ns.id.clone(),
                service: svc.id.clone(),
            };
            agents.extend(svc.agents.iter().map(|agent| (scope.clone(), agent)));
        }
    }
    agents
}

/// Check the virtual `keys` of every inference route, in every scope
/// ([`crate::InferenceConfig::validate_keys`]), and where they may be used.
///
/// - `keys` and `unknown-key` are only taken on a route with
///   `service-type "inference"`.
/// - A key's credential is for the route's provider. A route with keys whose
///   `fallback` upstreams or `model-routing` rules name another provider is
///   refused: that upstream would be sent a credential for a different
///   provider, in that provider's header.
///
/// Warns about `unknown-key "pass"`, which forwards clients' own
/// credentials. The KDL parser reads the same blocks; these checks are shared
/// with JSON and TOML configurations.
fn validate_inference_keys(config: &Config, errors: &mut Vec<String>) {
    for (place, route) in routes_in_every_scope(config) {
        let Some(inference) = route.inference.as_ref() else {
            continue;
        };
        let has_keys = !inference.keys.is_empty();
        if (has_keys || inference.unknown_key != crate::UnknownKeyAction::default())
            && route.service_type != ServiceType::Inference
        {
            errors.push(format!(
                "{place} has inference 'keys' but is not an inference route: set \
                 service-type \"inference\""
            ));
            continue;
        }
        for e in inference.validate_keys() {
            errors.push(format!("{place}: {e}"));
        }
        if !has_keys {
            continue;
        }
        let provider = inference.provider;
        let fallback_providers = route
            .fallback
            .iter()
            .flat_map(|f| f.upstreams.iter())
            .filter_map(|u| {
                u.provider
                    .map(|p| ("fallback-upstream", u.upstream.as_str(), p))
            });
        let model_providers = inference
            .model_routing
            .iter()
            .flat_map(|m| m.mappings.iter())
            .filter_map(|m| {
                m.provider
                    .map(|p| ("model-routing", m.upstream.as_str(), p))
            });
        for (block, upstream, other) in fallback_providers.chain(model_providers) {
            if other != provider {
                errors.push(format!(
                    "{place} has inference 'keys' and its {block} '{upstream}' speaks provider \
                     '{}', not the route's '{}': a key's credential is for the route's \
                     provider and would be sent there. Per-provider key credentials are not \
                     supported yet; use a separate route for that provider",
                    other.as_str(),
                    provider.as_str()
                ));
            }
        }
        if inference.unknown_key == crate::UnknownKeyAction::Pass {
            warn!(
                "{place} has inference 'unknown-key \"pass\"': a request without one of its \
                 keys is forwarded with the client's own credential. Use it only while \
                 moving clients to virtual keys"
            );
        }
    }
}

/// Check the `response-cache` of every inference route, in every scope, and
/// the top-level `inference-cache` (#941).
///
/// - `response-cache` is only taken on a route with `service-type
///   "inference"`, with a non-zero `ttl-seconds` and `max-entry-bytes` no
///   larger than the store's `max-size-bytes`.
/// - A route with a `response-cache` whose filters send request bodies to
///   agents is refused unless every such agent has `request-body-mode
///   "inspect-first"`. In the other modes the body reaches the agents only
///   as it is forwarded upstream, which a cache hit never is: the hit would
///   skip them. With `inspect-first` they decide on the whole body before the
///   hit is served.
fn validate_inference_response_cache(config: &Config, errors: &mut Vec<String>) {
    let store = config.inference_cache.clone().unwrap_or_default();
    if store.max_size_bytes == 0 {
        errors
            .push("inference-cache 'max-size-bytes' is 0: no response could be stored".to_string());
    }
    // Whether bodies reach agents at all: `waf { body-inspection {
    // inspect-request-body #false } }` turns it off for every route.
    let bodies_inspected = config
        .waf
        .as_ref()
        .map(|w| w.body_inspection.inspect_request_body)
        .unwrap_or(true);
    for (place, route, filters, agents) in routes_with_their_filters(config) {
        let Some(cache) = route
            .inference
            .as_ref()
            .and_then(|i| i.response_cache.as_ref())
        else {
            continue;
        };
        if route.service_type != ServiceType::Inference {
            errors.push(format!(
                "{place} has an inference 'response-cache' but is not an inference route: set \
                 service-type \"inference\""
            ));
            continue;
        }
        for e in cache.validate() {
            errors.push(format!("{place}: {e}"));
        }
        if store.max_size_bytes > 0 && cache.max_entry_bytes > store.max_size_bytes {
            errors.push(format!(
                "{place}: inference response-cache 'max-entry-bytes' ({}) is larger than \
                 inference-cache 'max-size-bytes' ({}): a response that size could not be \
                 stored",
                cache.max_entry_bytes, store.max_size_bytes
            ));
        }
        if !bodies_inspected {
            continue;
        }
        for filter_id in &route.filters {
            let Some(crate::Filter::Agent(agent_filter)) = filters
                .iter()
                .find_map(|f| f.get(filter_id))
                .map(|f| &f.filter)
            else {
                continue;
            };
            if !agent_filter.sends_request_body() {
                continue;
            }
            let Some(agent) = agents
                .iter()
                .flat_map(|a| a.iter())
                .find(|a| a.id == agent_filter.agent)
            else {
                continue;
            };
            if agent.events.contains(&crate::AgentEvent::RequestBody)
                && agent.request_body_mode != crate::BodyStreamingMode::InspectFirst
            {
                errors.push(format!(
                    "{place} has an inference 'response-cache' and its filter '{filter_id}' sends \
                     request bodies to agent '{}', whose request-body-mode is not \
                     \"inspect-first\": a cache hit is answered before any body is forwarded, so \
                     the agent would not see it. Set request-body-mode \"inspect-first\" on the \
                     agent, or 'inspect-body #false' on the filter",
                    agent.id
                ));
            }
        }
    }
}

/// Every route of the configuration, in every scope, with how to name it in
/// a message, and the filters and agents its filter ids may name: those of
/// its service, its namespace and the top level, innermost first.
#[allow(clippy::type_complexity)]
fn routes_with_their_filters(
    config: &Config,
) -> Vec<(
    String,
    &RouteConfig,
    Vec<&HashMap<String, crate::FilterConfig>>,
    Vec<&Vec<crate::AgentConfig>>,
)> {
    let mut routes = Vec::new();
    for r in &config.routes {
        routes.push((
            format!("Route '{}'", r.id),
            r,
            vec![&config.filters],
            vec![&config.agents],
        ));
    }
    for ns in &config.namespaces {
        for r in &ns.routes {
            routes.push((
                format!("Route '{}' in namespace '{}'", r.id, ns.id),
                r,
                vec![&ns.filters, &config.filters],
                vec![&ns.agents, &config.agents],
            ));
        }
        for svc in &ns.services {
            for r in &svc.routes {
                routes.push((
                    format!("Route '{}' in service '{}:{}'", r.id, ns.id, svc.id),
                    r,
                    vec![&svc.filters, &ns.filters, &config.filters],
                    vec![&svc.agents, &ns.agents, &config.agents],
                ));
            }
        }
    }
    routes
}

/// Check the `authorization` block, the `grant` entries and the
/// `credentials` blocks of every MCP route, in every scope.
///
/// The KDL parser runs the same checks on the block it reads; a JSON or TOML
/// configuration is only checked here. Also refuses two routes with the same
/// `resource`: a resource identifier names one protected resource, its
/// metadata document and the audience of its tokens, so a token for one route
/// would be good on the other.
fn validate_mcp_authorization(config: &Config, errors: &mut Vec<String>) {
    let routes = routes_in_every_scope(config);

    let mut seen: HashMap<String, String> = HashMap::new();
    for (place, route) in routes {
        let Some(mcp) = route.mcp.as_ref() else {
            continue;
        };
        if let Err(e) = mcp.validate_grants() {
            errors.push(format!("{place}: {e}"));
        }
        if let Err(e) = mcp.validate_credentials() {
            errors.push(format!("{place}: {e}"));
        }
        let Some(auth) = mcp.authorization.as_ref() else {
            continue;
        };
        if let Err(e) = auth.validate() {
            errors.push(format!("{place}: {e}"));
            continue;
        }
        if let Some(canonical) = crate::agentic::canonical_resource(&auth.resource) {
            if let Some(first) = seen.get(&canonical) {
                errors.push(format!(
                    "{place} has mcp authorization resource '{}', the same resource as \
                     {first}. One resource identifies one route: a token issued for it would \
                     be accepted by both.",
                    auth.resource
                ));
            } else {
                seen.insert(canonical, place);
            }
        }
    }
}

/// Check every `api-schema` as far as can be done without reading files.
///
/// - Every inline `request-schema` / `response-schema` must compile the way
///   the proxy will compile it. The proxy compiles them when it builds a
///   route, and a schema that did not compile used to cost only a startup
///   warning: the route then ran with no validation at all, while `zentinel
///   test` reported the file fine (#524).
/// - An inline OpenAPI document (`schema-content`) must parse, as JSON or
///   YAML, and be an OpenAPI 3 document with `paths`.
/// - `validate-responses #true` is refused: responses are not validated, and
///   a setting that reads as if they were is worse than none.
///
/// A `schema-file` is read, and every schema in an OpenAPI document compiled,
/// where the proxy builds its validators: at startup, on reload and in
/// `zentinel test`, each of which refuses a configuration where that fails.
#[cfg(feature = "runtime")]
fn validate_api_schemas(config: &Config, errors: &mut Vec<String>) {
    for route in &config.routes {
        let Some(api_schema) = &route.api_schema else {
            continue;
        };
        for (kind, schema) in [
            ("request-schema", &api_schema.request_schema),
            ("response-schema", &api_schema.response_schema),
        ] {
            if let Some(schema) = schema {
                if let Err(e) = jsonschema::draft7::new(schema) {
                    errors.push(format!(
                        "Route '{}' {} is not a valid JSON Schema: {}. \
                         The route would run without validation.",
                        route.id, kind, e
                    ));
                }
            }
        }
        if let Some(content) = &api_schema.schema_content {
            if let Err(e) = check_openapi_document(content) {
                errors.push(format!(
                    "Route '{}' api-schema schema-content is not usable: {}.",
                    route.id, e
                ));
            }
        }
        if api_schema.schema_file.is_some() && api_schema.schema_content.is_some() {
            errors.push(format!(
                "Route '{}' api-schema has both schema-file and schema-content; use one.",
                route.id
            ));
        }
        if api_schema.validate_responses {
            errors.push(format!(
                "Route '{}' api-schema sets validate-responses #true, which is not supported \
                 yet: responses are not validated. Remove it or set it to #false.",
                route.id
            ));
        }
    }
}

/// Whether `content` is an OpenAPI 3 document (JSON or YAML) with a `paths`
/// mapping.
#[cfg(feature = "runtime")]
fn check_openapi_document(content: &str) -> Result<(), String> {
    let document: serde_yaml::Value = match serde_json::from_str::<serde_json::Value>(content) {
        Ok(json) => serde_yaml::to_value(json).map_err(|e| e.to_string())?,
        Err(_) => {
            serde_yaml::from_str(content).map_err(|e| format!("not valid JSON or YAML: {e}"))?
        }
    };
    let version = document
        .get("openapi")
        .and_then(serde_yaml::Value::as_str)
        .ok_or("it has no 'openapi' version")?;
    if !version.starts_with("3.") {
        return Err(format!(
            "OpenAPI version '{version}' is not supported; use OpenAPI 3.0 or 3.1"
        ));
    }
    if !document
        .get("paths")
        .is_some_and(serde_yaml::Value::is_mapping)
    {
        return Err("it has no 'paths' mapping".to_string());
    }
    Ok(())
}

fn validate_routes(
    config: &Config,
    _route_ids: &HashSet<&str>,
    upstream_ids: &HashSet<&str>,
    filter_ids: &HashSet<&str>,
    errors: &mut Vec<String>,
) {
    trace!(
        route_count = config.routes.len(),
        "Validating route configurations"
    );

    // Routes needing upstreams
    let routes_needing_upstreams: Vec<_> = config
        .routes
        .iter()
        .filter(|r| r.service_type != ServiceType::Static && r.upstream.is_some())
        .collect();

    let routes_missing_upstream_config: Vec<_> = config
        .routes
        .iter()
        .filter(|r| {
            r.service_type != ServiceType::Static
                && r.service_type != ServiceType::Builtin
                && r.upstream.is_none()
                && r.static_files.is_none()
                // Routes with redirect/rewrite filters don't need an upstream
                // (the filter short-circuits before upstream selection)
                && !r.filters.iter().any(|fid| {
                    config.filters.get(fid).is_some_and(|fc| {
                        matches!(
                            fc.filter,
                            crate::Filter::Redirect(_) | crate::Filter::UrlRewrite(_)
                        )
                    })
                })
        })
        .collect();

    trace!(
        routes_with_upstreams = routes_needing_upstreams.len(),
        routes_missing_config = routes_missing_upstream_config.len(),
        "Categorized routes for validation"
    );

    // Validate routes have valid upstream references
    for route in &routes_needing_upstreams {
        if let Some(ref upstream_id) = route.upstream {
            if !upstream_ids.contains(upstream_id.as_str()) {
                errors.push(format!(
                    "Route '{}' references upstream '{}' which doesn't exist.\n\
                     Available upstreams: {}\n\
                     Hint: Add an upstream block or fix the reference.",
                    route.id,
                    upstream_id,
                    format_available(upstream_ids)
                ));
            }
        }
    }

    // Warn about non-static routes without upstream or static-files.
    // These routes are valid in Gateway API mode (e.g. invalid backend refs
    // that should return 500), so we only warn rather than error.
    for route in &routes_missing_upstream_config {
        warn!(
            route_id = %route.id,
            "Route has no upstream and no static-files configuration (will return 500)"
        );
    }

    // Validate filter references in routes
    for route in &config.routes {
        for filter_id in &route.filters {
            if !filter_ids.contains(filter_id.as_str()) {
                errors.push(format!(
                    "Route '{}' references filter '{}' which doesn't exist.\n\
                     Available filters: {}",
                    route.id,
                    filter_id,
                    format_available(filter_ids)
                ));
            }
        }
    }

    // The frame size limit must leave room for a frame and stay bounded: a
    // frame is buffered whole before it is inspected.
    for route in &config.routes {
        let size = route.websocket_max_frame_size;
        if size == 0 || size > crate::routes::MAX_WEBSOCKET_MAX_FRAME_SIZE {
            errors.push(format!(
                "Route '{}' has websocket-max-frame-size {} bytes, which must be between 1 and {} bytes.\n\
                 Hint: the default is {} bytes (1MB).",
                route.id,
                size,
                crate::routes::MAX_WEBSOCKET_MAX_FRAME_SIZE,
                crate::routes::DEFAULT_WEBSOCKET_MAX_FRAME_SIZE
            ));
        }
    }

    // Validate routes have at least one match condition
    for route in &config.routes {
        if route.matches.is_empty() && route.priority != Priority::LOW {
            errors.push(format!(
                "Route '{}' has no match conditions.\n\
                 Add at least one match condition or set priority to \"low\" for catch-all routes.",
                route.id
            ));
        }
    }

    // Validate static file configurations
    for route in &config.routes {
        if let Some(ref static_config) = route.static_files {
            if !HAS_FILESYSTEM {
                // No disk to check the root against.
            } else if !static_config.root.exists() {
                errors.push(format!(
                    "Route '{}' static files root directory '{}' does not exist.",
                    route.id,
                    static_config.root.display()
                ));
            } else if !static_config.root.is_dir() {
                errors.push(format!(
                    "Route '{}' static files root '{}' exists but is not a directory.",
                    route.id,
                    static_config.root.display()
                ));
            }

            if route.upstream.is_some() {
                errors.push(format!(
                    "Route '{}' has both 'upstream' and 'static-files' configured.\n\
                     A route can only serve one type of content.",
                    route.id
                ));
            }
        }
    }
}

/// Whether two bind addresses contend for the same socket.
///
/// Compares parsed addresses rather than strings: `0.0.0.0:9090` and
/// `127.0.0.1:9090` are different strings that cannot both be bound, because a
/// wildcard bind covers every interface on that port. Unparseable addresses are
/// treated as non-colliding — they are rejected elsewhere with a better message.
pub(crate) fn addresses_collide(a: &str, b: &str) -> bool {
    use std::net::SocketAddr;

    let (Ok(a), Ok(b)) = (a.parse::<SocketAddr>(), b.parse::<SocketAddr>()) else {
        return false;
    };
    if a.port() != b.port() {
        return false;
    }
    a.ip() == b.ip() || a.ip().is_unspecified() || b.ip().is_unspecified()
}

/// Upper bound for a listener's `header-timeout-secs` and `h2-idle-timeout-secs`.
const MAX_LISTENER_CONNECTION_TIMEOUT_SECS: u64 = 86_400;

fn validate_listeners(config: &Config, route_ids: &HashSet<&str>, errors: &mut Vec<String>) {
    trace!(
        listener_count = config.listeners.len(),
        "Validating listener configurations"
    );

    for listener in &config.listeners {
        trace!(listener_id = %listener.id, "Validating listener");
        for (key, value) in [
            ("header-timeout-secs", listener.header_timeout_secs),
            ("h2-idle-timeout-secs", listener.h2_idle_timeout_secs),
        ] {
            if value > MAX_LISTENER_CONNECTION_TIMEOUT_SECS {
                errors.push(format!(
                    "Listener '{}' sets {} to {}, above the maximum of {} (one day). \
                     Use 0 to disable the limit.",
                    listener.id, key, value, MAX_LISTENER_CONNECTION_TIMEOUT_SECS
                ));
            }
        }
        if let Some(ref default_route) = listener.default_route {
            if !route_ids.contains(default_route.as_str()) {
                warn!(
                    listener_id = %listener.id,
                    default_route = %default_route,
                    "Listener references non-existent default route"
                );
                errors.push(format!(
                    "Listener '{}' references default-route '{}' which doesn't exist.\n\
                     Available routes: {}",
                    listener.id,
                    default_route,
                    format_available(route_ids)
                ));
            }
        }

        if let Some(ref namespace) = listener.namespace {
            if !config.namespaces.iter().any(|ns| &ns.id == namespace) {
                warn!(
                    listener_id = %listener.id,
                    namespace = %namespace,
                    "Listener references non-existent namespace route set"
                );
                let available: Vec<&str> =
                    config.namespaces.iter().map(|ns| ns.id.as_str()).collect();
                errors.push(format!(
                    "Listener '{}' references namespace '{}' which doesn't exist.\n\
                     Define a `namespace \"{}\" {{ routes {{ ... }} }}` block, \
                     or remove the reference to serve the global routes.\n\
                     Available namespaces: {}",
                    listener.id,
                    namespace,
                    namespace,
                    if available.is_empty() {
                        "(none)".to_string()
                    } else {
                        available.join(", ")
                    }
                ));
            }
        }
    }
}

/// A `min-version` above the `max-version` leaves no TLS version to serve.
///
/// The proxy used to log a warning and enable both TLS 1.2 and 1.3. KDL stops
/// at parse time; this covers a config built from JSON, TOML or code.
fn validate_tls_version_ranges(config: &Config, errors: &mut Vec<String>) {
    for listener in &config.listeners {
        if let Some(message) = listener
            .tls
            .as_ref()
            .and_then(|tls| tls.version_range_error(&listener.id))
        {
            errors.push(message);
        }
    }
}

/// Validate ACME domains across all configurations (global uniqueness)
fn validate_acme_domains(config: &Config, errors: &mut Vec<String>) {
    let mut domain_source: HashMap<String, String> = HashMap::new();

    for listener in &config.listeners {
        // Mutual TLS with nothing to verify against is not mutual TLS. The
        // proxy used to log a warning and serve without client
        // authentication, so an operator could configure mTLS, pass
        // `zentinel validate`, start the proxy, and be accepting
        // unauthenticated clients while believing otherwise. Rejecting here
        // means the mistake surfaces before traffic does.
        // HTTP/3 parses but there is no QUIC in the runtime. This used to fall
        // through to a catch-all that logged a warning and bound no socket, so
        // the proxy started, reported healthy, and served nothing on that
        // address (#377). A config naming a transport the proxy does not have
        // should fail before it is deployed, not after.
        if listener.protocol == ListenerProtocol::Http3 {
            errors.push(format!(
                "Listener '{}' requests protocol \"h3\", which is not implemented — \
                 there is no QUIC support in the proxy. Previously this bound no \
                 socket at all. Use \"https\", which negotiates HTTP/2 via ALPN.",
                listener.id
            ));
        }

        if let Some(ref tls) = listener.tls {
            if tls.client_auth && tls.ca_file.is_none() {
                errors.push(format!(
                    "Listener '{}' sets client-auth but no ca-file. Client certificates \
                     cannot be verified without a CA to verify them against, so this would \
                     serve ordinary TLS while appearing to require client certificates. \
                     Add ca-file, or remove client-auth.",
                    listener.id
                ));
            }
        }

        // 1. Root-level ACME for listener
        if let Some(ref tls) = listener.tls {
            if let Some(ref acme) = tls.acme {
                for domain in &acme.domains {
                    let domain_lower = domain.to_lowercase();
                    let source = format!("listener '{}' (root acme)", listener.id);
                    if let Some(prev_source) = domain_source.insert(domain_lower, source.clone()) {
                        errors.push(format!(
                            "Domain '{}' is configured in multiple ACME blocks: {} and {}.\n\
                             Each domain must be managed by exactly one ACME block to avoid conflicts.",
                            domain, prev_source, source
                        ));
                    }
                }
            }

            // 2. SNI-level ACME certificates
            for (i, sni) in tls.additional_certs.iter().enumerate() {
                if let Some(ref acme) = sni.acme {
                    for domain in &acme.domains {
                        let domain_lower = domain.to_lowercase();
                        let source = format!("listener '{}' (sni cert #{})", listener.id, i);
                        if let Some(prev_source) =
                            domain_source.insert(domain_lower, source.clone())
                        {
                            errors.push(format!(
                                "Domain '{}' is configured in multiple ACME blocks: {} and {}.\n\
                                 Each domain must be managed by exactly one ACME block to avoid conflicts.",
                                domain, prev_source, source
                            ));
                        }
                    }
                }
            }
        }
    }
}

fn validate_filters(config: &Config, agent_ids: &HashSet<&str>, errors: &mut Vec<String>) {
    trace!(
        filter_count = config.filters.len(),
        "Validating filter configurations"
    );

    for (filter_id, filter_config) in &config.filters {
        trace!(filter_id = %filter_id, "Validating filter");
        if let Filter::Compress(compress) = &filter_config.filter {
            if let Err(e) = compress.validate() {
                errors.push(format!("Filter '{}': {}", filter_id, e));
            }
        }
        if let Filter::Geo(geo) = &filter_config.filter {
            if let Err(e) = geo.validate() {
                errors.push(format!("Filter '{}': {}", filter_id, e));
            }
        }
        if let Filter::Redirect(redirect) = &filter_config.filter {
            if let Err(e) = redirect.validate() {
                errors.push(format!("Filter '{}': {}", filter_id, e));
            }
        }
        if let Filter::Agent(agent_filter) = &filter_config.filter {
            if !agent_ids.contains(agent_filter.agent.as_str()) {
                warn!(
                    filter_id = %filter_id,
                    agent_id = %agent_filter.agent,
                    "Filter references non-existent agent"
                );
                errors.push(format!(
                    "Filter '{}' references agent '{}' which doesn't exist.\n\
                     Available agents: {}",
                    filter_id,
                    agent_filter.agent,
                    format_available(agent_ids)
                ));
            }
        }
    }
}

fn validate_upstreams(config: &Config, errors: &mut Vec<String>) {
    trace!(
        upstream_count = config.upstreams.len(),
        "Validating upstream configurations"
    );

    for (upstream_id, upstream) in &config.upstreams {
        trace!(
            upstream_id = %upstream_id,
            target_count = upstream.targets.len(),
            "Validating upstream"
        );

        // An upstream backed by service discovery gets its targets at runtime,
        // so an empty list here is expected rather than a misconfiguration.
        if upstream.targets.is_empty() && upstream.discovery.is_none() {
            warn!(upstream_id = %upstream_id, "Upstream has no targets");
            errors.push(format!(
                "Upstream '{}' has no targets defined.\n\
                 Each upstream must have at least one target, or a discovery \
                 block that supplies them.",
                upstream_id
            ));
        }

        for (i, target) in upstream.targets.iter().enumerate() {
            if target.address.parse::<SocketAddr>().is_err() {
                let parts: Vec<&str> = target.address.rsplitn(2, ':').collect();
                if parts.len() != 2 || parts[0].parse::<u16>().is_err() {
                    warn!(
                        upstream_id = %upstream_id,
                        target_index = i,
                        address = %target.address,
                        "Invalid target address format"
                    );
                    errors.push(format!(
                        "Upstream '{}' target #{} has invalid address '{}'.\n\
                         Expected format: HOST:PORT",
                        upstream_id,
                        i + 1,
                        target.address
                    ));
                }
            }
        }
    }
}

fn validate_agents(config: &Config, errors: &mut Vec<String>) {
    trace!(agent_count = config.agents.len(), "Validating agents");

    for agent in &config.agents {
        if agent.timeout_ms == 0 {
            warn!(agent_id = %agent.id, "Agent has zero timeout");
            errors.push(format!(
                "Agent '{}' has timeout_ms 0. Timeouts must be greater than 0.",
                agent.id
            ));
        }

        if agent.connect_timeout_ms == Some(0) {
            errors.push(format!(
                "Agent '{}' has connect-timeout-ms 0. Timeouts must be greater than 0; \
                 omit the field for the default of 5000.",
                agent.id
            ));
        }

        if agent.chunk_timeout_ms == 0 {
            warn!(agent_id = %agent.id, "Agent has zero chunk timeout");
            errors.push(format!(
                "Agent '{}' has chunk_timeout_ms 0. Timeouts must be greater than 0.",
                agent.id
            ));
        }

        if agent.body_agent_time_ms == Some(0) {
            errors.push(format!(
                "Agent '{}' has body-agent-time-ms 0. Timeouts must be greater than 0.",
                agent.id
            ));
        }

        if agent.max_request_body_bytes == Some(0) {
            warn!(agent_id = %agent.id, "Agent has zero request body limit");
            errors.push(format!(
                "Agent '{}' has max_request_body_bytes 0. Use a positive limit, or omit the field for the default.",
                agent.id
            ));
        }

        if agent.max_response_body_bytes == Some(0) {
            warn!(agent_id = %agent.id, "Agent has zero response body limit");
            errors.push(format!(
                "Agent '{}' has max_response_body_bytes 0. Use a positive limit, or omit the field for the default.",
                agent.id
            ));
        }
    }
}

/// Refuse an agent served over the `http` transport, in every scope.
///
/// Agent protocol v2 has no HTTP transport: the proxy reaches agents over a
/// Unix socket or gRPC only, and it never connects to an `http` agent
/// (`AgentV2::get_endpoint` in `crates/proxy/src/agents/agent_v2.rs` fails
/// for it; change both together). Left alone, the configuration loads, the
/// proxy logs `Failed to initialize agent` once, at startup or at a reload
/// that adds or changes the agent, and every call to the agent then fails with
/// `Agent <id> not found` and follows the agent filter's `failure-mode`:
/// `"closed"` refuses every request of the routes that use it, and `"open"`
/// passes them all on without the agent.
///
/// The transport alone is refused, wherever the agent is used. An agent that
/// no filter uses does not fail any request today, but it can never be used.
fn validate_agent_transports(config: &Config, errors: &mut Vec<String>) {
    for (scope, agent) in scoped_agents(config) {
        // One arm for each transport, so a new one has to be considered.
        match &agent.transport {
            crate::AgentTransport::UnixSocket { .. } | crate::AgentTransport::Grpc { .. } => {}
            crate::AgentTransport::Http { .. } => errors.push(format!(
                "Agent '{}'{} uses the http transport, which the agent protocol does not \
                 provide: the proxy never connects to the agent, so every call to it would \
                 fail and follow the agent filter's failure-mode (requests are refused under \
                 \"closed\" and go on without the agent under \"open\"). Serve the agent over \
                 a unix-socket or grpc transport.",
                agent.id,
                location(&scope)
            )),
        }
    }
}

/// Refuse a gRPC agent that subscribes to `websocket-frame`, in every scope.
///
/// The proxy does not send WebSocket frames to a gRPC agent: the gRPC
/// `AgentResponse` message has no WebSocket decision, so an agent's answer to
/// a frame could not be carried back, and the agent pool fails every frame
/// call to it (`V2Transport::send_websocket_frame` in
/// `crates/agent-protocol/src/v2/pool.rs`, which refuses gRPC; relax both
/// together). Left alone, every frame of an inspected route is a failed call:
/// the agent filter's `failure-mode "closed"` closes the connection at the
/// first frame, and `"open"` forwards every frame without the agent seeing
/// it. Nothing is logged when the configuration loads, so the agent looks
/// attached.
///
/// A `grpc` address that the pool uses as a Unix socket is not refused: the
/// pool connects such an agent over a Unix socket and sends it frames (see
/// [`grpc_address_is_a_unix_socket`]). That spelling is not documented, and
/// `zentinel validate` rejects it as an invalid gRPC address, which expects
/// `http://` or `https://`; with a `tls` block, the pool refuses to register
/// the agent at all. Operators should use a `unix-socket` agent.
///
/// The subscription alone is refused, wherever the agent is used. An agent
/// that no route inspecting frames uses does not fail today, but setting
/// `websocket-inspection` on a route that uses it would start the failure
/// above, again with nothing logged when the configuration loads.
fn validate_websocket_frame_transports(config: &Config, errors: &mut Vec<String>) {
    for (scope, agent) in scoped_agents(config) {
        if !agent.events.contains(&crate::AgentEvent::WebSocketFrame) {
            continue;
        }
        // One arm for each transport, so a new one has to be considered.
        let refused = match &agent.transport {
            crate::AgentTransport::Grpc { address, .. } => !grpc_address_is_a_unix_socket(address),
            // A `unix-socket` agent is sent frames.
            crate::AgentTransport::UnixSocket { .. } => false,
            // An `http` agent is refused for its transport alone
            // (`validate_agent_transports`).
            crate::AgentTransport::Http { .. } => false,
        };
        if !refused {
            continue;
        }
        errors.push(format!(
            "Agent '{}'{} subscribes to websocket-frame, but the proxy does not send \
             WebSocket frames over a grpc transport (an agent's answer to a frame could \
             not be carried back): every frame would be a failed call to the agent (the \
             connection closes under the agent filter's failure-mode \"closed\", and the \
             frame goes through unseen under \"open\"). Remove websocket-frame from its \
             events, or serve the agent over a unix-socket.",
            agent.id,
            location(&scope)
        ));
    }
}

/// Refuse an enabled guardrail whose agent is served over `grpc`, in every
/// scope.
///
/// The proxy does not send guardrail inspections to a gRPC agent: the gRPC
/// `AgentResponse` message has no field for the guardrail's answer, and the
/// agent pool fails every inspection sent to one
/// (`V2Transport::send_guardrail_inspect` in
/// `crates/agent-protocol/src/v2/pool.rs`, which refuses gRPC; relax both
/// together). Left alone, every call is a failed call, and the guardrail's
/// `failure-mode` decides each request the guardrail checks: `"closed"`
/// refuses it with `503` and `"open"` forwards it without the check. Nothing is reported when the
/// configuration loads, only the failed call of each request, so the
/// guardrail looks attached.
///
/// The agent is found as the proxy finds it: from the route's scope, as
/// lowering resolves a name (see [`crate::scopes::resolve_agent`]), or, in a
/// lowered configuration, at the top level under its qualified id. A name
/// that resolves to no agent is reported by [`validate_route_references`].
///
/// Each reference is reported, so the message can say which guardrail of which
/// route fails and what happens to its requests, which depends on that
/// guardrail's setting. An agent that several guardrails name is reported once
/// for each; one change of its transport clears them all.
///
/// A `grpc` address that the pool uses as a Unix socket is not refused, as for
/// [`validate_websocket_frame_transports`] (see [`grpc_address_is_a_unix_socket`]),
/// and neither is an agent that only a filter uses: a filter's events can be
/// sent over gRPC. A guardrail that is not enabled never calls its agent, so it
/// is not checked.
fn validate_guardrail_agent_transports(config: &Config, errors: &mut Vec<String>) {
    for (scope, route) in scoped_routes(config) {
        for guardrail in route_guardrail_agents(route) {
            let agent = crate::scopes::resolve_agent(config, guardrail.agent, &scope)
                // A lowered configuration has the agents of namespaces and
                // services at the top level, under the qualified ids its
                // routes name them by.
                .or_else(|| config.agents.iter().find(|a| a.id == guardrail.agent));
            let Some(agent) = agent else {
                continue;
            };
            // One arm for each transport, so a new one has to be considered.
            let refused = match &agent.transport {
                crate::AgentTransport::Grpc { address, .. } => {
                    !grpc_address_is_a_unix_socket(address)
                }
                // A `unix-socket` agent is sent guardrail inspections.
                crate::AgentTransport::UnixSocket { .. } => false,
                // An `http` agent is refused for its transport alone
                // (`validate_agent_transports`).
                crate::AgentTransport::Http { .. } => false,
            };
            if !refused {
                continue;
            }
            let effect = if guardrail.failure_mode_applies {
                "each request the guardrail checks would follow its failure-mode (refused \
                 with 503 under \"closed\", sent on unchecked under \"open\")"
            } else {
                "no streamed response of the route would be checked (a failed check is \
                 only logged, and the guardrail's failure-mode does not apply to it)"
            };
            errors.push(format!(
                "{} enables the `{}` guardrail with agent '{}', which is served over a grpc \
                 transport: the proxy does not send guardrail inspections over grpc (the \
                 answer could not be carried back), so every call to the agent would fail and \
                 {effect}. Serve the agent over a unix-socket.",
                route_place(&scope, route),
                guardrail.name,
                guardrail.agent,
            ));
        }
    }
}

/// Whether the agent pool uses a `grpc` agent's `address` as a Unix socket,
/// and not as a gRPC endpoint: it starts with `unix:` or `/`, or ends with
/// `.sock`.
///
/// This is the rule of `is_uds_endpoint` in
/// `crates/agent-protocol/src/v2/pool.rs`, repeated because this crate does
/// not depend on the agent protocol; change both together. The proxy passes
/// the address of a `grpc` agent to the pool as it is written.
fn grpc_address_is_a_unix_socket(address: &str) -> bool {
    address.starts_with("unix:") || address.starts_with('/') || address.ends_with(".sock")
}

fn validate_duplicates(config: &Config, errors: &mut Vec<String>) {
    trace!("Checking for duplicate identifiers");

    // Duplicate route IDs
    let mut seen_routes = HashSet::new();
    for route in &config.routes {
        if !seen_routes.insert(&route.id) {
            warn!(route_id = %route.id, "Duplicate route ID found");
            errors.push(format!(
                "Duplicate route ID '{}'. Each route must have a unique identifier.",
                route.id
            ));
        }
    }

    // Duplicate agent IDs
    let mut seen_agents = HashSet::new();
    for agent in &config.agents {
        if !seen_agents.insert(&agent.id) {
            warn!(agent_id = %agent.id, "Duplicate agent ID found");
            errors.push(format!(
                "Duplicate agent ID '{}'. Each agent must have a unique identifier.",
                agent.id
            ));
        }
    }

    // Duplicate listener IDs
    let mut seen_listeners = HashSet::new();
    for listener in &config.listeners {
        if !seen_listeners.insert(&listener.id) {
            warn!(listener_id = %listener.id, "Duplicate listener ID found");
            errors.push(format!(
                "Duplicate listener ID '{}'. Each listener must have a unique identifier.",
                listener.id
            ));
        }
    }

    // Duplicate listener addresses
    let mut seen_addresses = HashSet::new();
    for listener in &config.listeners {
        if !seen_addresses.insert(&listener.address) {
            warn!(address = %listener.address, "Duplicate listener address found");
            errors.push(format!(
                "Duplicate listener address '{}'. Multiple listeners cannot bind to the same address.",
                listener.address
            ));
        }
    }

    // The standalone metrics server binds its own socket, outside Pingora's
    // listeners, so a collision with one is not caught as a duplicate listener
    // address. It is not reported as an error at bind time either: the metrics
    // server wins the race and Pingora retries the listener forever, logging
    // "address is in use, will try again" once a second and never starting.
    // That was zentinelproxy/zentinel#432, hit by simply running with no config.
    if config.observability.metrics.enabled {
        let metrics_addr = &config.observability.metrics.address;
        for listener in &config.listeners {
            if addresses_collide(&listener.address, metrics_addr) {
                warn!(
                    listener_id = %listener.id,
                    address = %listener.address,
                    metrics_address = %metrics_addr,
                    "Listener collides with the metrics server address"
                );
                errors.push(format!(
                    "Listener '{}' binds '{}', which the metrics server also binds \
                     (observability.metrics.address = '{}').\n\
                     Both cannot have the port: the metrics server binds first and the \
                     listener retries forever.\n\
                     Give the metrics server a port of its own, or set \
                     observability.metrics.enabled to #false if a route already serves \
                     /metrics on this listener.",
                    listener.id, listener.address, metrics_addr
                ));
            }
        }
    }

    trace!(
        unique_routes = seen_routes.len(),
        unique_listeners = seen_listeners.len(),
        unique_addresses = seen_addresses.len(),
        "Duplicate check complete"
    );
}

/// The upstreams `route` names: where it sends traffic, and where it can send
/// it instead or in addition (its shadow, its fallback upstreams, the upstreams
/// of its model routing, and the servers behind an MCP route; see
/// `route_upstream_references`).
fn upstreams_named_by(route: &RouteConfig) -> Vec<&str> {
    let mut named: Vec<&str> = route.upstream.iter().map(String::as_str).collect();
    named.extend(
        route_upstream_references(route)
            .into_iter()
            .map(|(_, upstream)| upstream),
    );
    named
}

/// The ids in `upstream_ids` that no route names, in order. Routes of
/// namespaces and services count too.
fn orphaned_upstreams<'a>(config: &Config, upstream_ids: &HashSet<&'a str>) -> Vec<&'a str> {
    let scoped_routes = config.namespaces.iter().flat_map(|ns| {
        ns.routes
            .iter()
            .chain(ns.services.iter().flat_map(|svc| svc.routes.iter()))
    });
    let referenced: HashSet<&str> = config
        .routes
        .iter()
        .chain(scoped_routes)
        .flat_map(upstreams_named_by)
        .collect();

    let mut orphaned: Vec<&str> = upstream_ids
        .iter()
        .copied()
        .filter(|id| !referenced.contains(id))
        .collect();
    orphaned.sort_unstable();
    orphaned
}

/// Warnings for the values of a `Config` that was read from JSON or TOML and
/// that the proxy does not apply: a listener's `max_concurrent_streams`, and
/// the `logging` level and format, when they differ from the default.
///
/// A KDL file is reported from its source instead (`kdl::unapplied`), which can
/// tell a value that was written from the default; a `Config` cannot, so these
/// are the values that are certainly not the default.
pub(crate) fn unapplied_value_warnings(config: &Config) -> Vec<String> {
    let mut warnings = Vec::new();

    for listener in &config.listeners {
        if listener.max_concurrent_streams != crate::server::default_max_concurrent_streams() {
            warnings.push(format!(
                "Listener '{}' has max_concurrent_streams={} but Pingora's H2 settings \
                 do not yet support per-listener configuration.",
                listener.id, listener.max_concurrent_streams
            ));
        }
    }

    let logging = &config.observability.logging;
    if logging.level != "info" || logging.format != "json" {
        warnings.push(format!(
            "Logging level='{}' and format='{}' are configured but the tracing subscriber uses \
             RUST_LOG env var and --verbose flag instead. Set RUST_LOG={} as a workaround.",
            logging.level, logging.format, logging.level
        ));
    }

    warnings
}

fn warn_orphaned_upstreams(config: &Config, upstream_ids: &HashSet<&str>) {
    for upstream_id in orphaned_upstreams(config, upstream_ids) {
        tracing::warn!(
            upstream_id = %upstream_id,
            "Upstream '{}' is defined but not referenced by any route.",
            upstream_id
        );
    }
}

fn format_available(ids: &HashSet<&str>) -> String {
    if ids.is_empty() {
        "(none defined)".to_string()
    } else {
        ids.iter()
            .map(|s| format!("'{}'", s))
            .collect::<Vec<_>>()
            .join(", ")
    }
}

// ============================================================================
// Namespace Validation
// ============================================================================

fn validate_namespaces(config: &Config, ctx: &ValidationContext, errors: &mut Vec<String>) {
    trace!(
        namespace_count = config.namespaces.len(),
        "Validating namespace configurations"
    );

    // Check for duplicate namespace IDs
    let mut seen_ns_ids = HashSet::new();
    for ns in &config.namespaces {
        if !seen_ns_ids.insert(&ns.id) {
            errors.push(format!(
                "Duplicate namespace ID '{}'. Each namespace must have a unique identifier.",
                ns.id
            ));
        }

        // Validate IDs don't contain reserved ':' character
        if ns.id.contains(':') {
            errors.push(format!(
                "Namespace ID '{}' contains reserved character ':'. \
                 The colon is reserved for qualified references.",
                ns.id
            ));
        }

        validate_namespace_resources(ns, ctx, errors);
    }
}

fn validate_namespace_resources(
    ns: &NamespaceConfig,
    ctx: &ValidationContext,
    errors: &mut Vec<String>,
) {
    let scope = Scope::Namespace(ns.id.clone());

    // Validate namespace routes reference valid upstreams/filters
    for route in &ns.routes {
        if let Some(ref upstream) = route.upstream {
            if !ctx.can_resolve_upstream(upstream, &scope) {
                let available = ctx.available_upstreams(&scope);
                errors.push(format!(
                    "Route '{}' in namespace '{}' references upstream '{}' which cannot be resolved.\n\
                     Available upstreams: {}",
                    route.id,
                    ns.id,
                    upstream,
                    format_available_owned(&available)
                ));
            }
        }

        for filter_id in &route.filters {
            if !ctx.can_resolve_filter(filter_id, &scope) {
                let available = ctx.available_filters(&scope);
                errors.push(format!(
                    "Route '{}' in namespace '{}' references filter '{}' which cannot be resolved.\n\
                     Available filters: {}",
                    route.id,
                    ns.id,
                    filter_id,
                    format_available_owned(&available)
                ));
            }
        }

        validate_route_references(route, &scope, ctx, errors);
    }

    validate_scoped_filters(&ns.filters, &scope, ctx, errors);

    // Validate exports reference existing resources
    for export_name in &ns.exports.upstreams {
        if !ns.upstreams.contains_key(export_name) {
            errors.push(format!(
                "Namespace '{}' exports upstream '{}' which doesn't exist in this namespace.",
                ns.id, export_name
            ));
        }
    }

    for export_name in &ns.exports.agents {
        if !ns.agents.iter().any(|a| &a.id == export_name) {
            errors.push(format!(
                "Namespace '{}' exports agent '{}' which doesn't exist in this namespace.",
                ns.id, export_name
            ));
        }
    }

    for export_name in &ns.exports.filters {
        if !ns.filters.contains_key(export_name) {
            errors.push(format!(
                "Namespace '{}' exports filter '{}' which doesn't exist in this namespace.",
                ns.id, export_name
            ));
        }
    }

    // Validate services within namespace
    let mut seen_svc_ids = HashSet::new();
    for svc in &ns.services {
        if !seen_svc_ids.insert(&svc.id) {
            errors.push(format!(
                "Duplicate service ID '{}' in namespace '{}'. Each service must have a unique identifier.",
                svc.id, ns.id
            ));
        }

        if svc.id.contains(':') {
            errors.push(format!(
                "Service ID '{}' in namespace '{}' contains reserved character ':'.",
                svc.id, ns.id
            ));
        }

        validate_service_resources(&ns.id, svc, ctx, errors);
    }
}

fn validate_service_resources(
    ns_id: &str,
    svc: &ServiceConfig,
    ctx: &ValidationContext,
    errors: &mut Vec<String>,
) {
    let scope = Scope::Service {
        namespace: ns_id.to_string(),
        service: svc.id.clone(),
    };

    // Validate service routes reference valid upstreams/filters
    for route in &svc.routes {
        if let Some(ref upstream) = route.upstream {
            if !ctx.can_resolve_upstream(upstream, &scope) {
                let available = ctx.available_upstreams(&scope);
                errors.push(format!(
                    "Route '{}' in service '{}:{}' references upstream '{}' which cannot be resolved.\n\
                     Available upstreams: {}",
                    route.id,
                    ns_id,
                    svc.id,
                    upstream,
                    format_available_owned(&available)
                ));
            }
        }

        for filter_id in &route.filters {
            if !ctx.can_resolve_filter(filter_id, &scope) {
                let available = ctx.available_filters(&scope);
                errors.push(format!(
                    "Route '{}' in service '{}:{}' references filter '{}' which cannot be resolved.\n\
                     Available filters: {}",
                    route.id,
                    ns_id,
                    svc.id,
                    filter_id,
                    format_available_owned(&available)
                ));
            }
        }

        validate_route_references(route, &scope, ctx, errors);
    }

    validate_scoped_filters(&svc.filters, &scope, ctx, errors);
}

/// Where a scope is, for the end of an error message: nothing for the top
/// level, ` in namespace 'api'`, ` in service 'api:users'`.
fn location(scope: &Scope) -> String {
    match scope {
        Scope::Global => String::new(),
        Scope::Namespace(ns_id) => format!(" in namespace '{ns_id}'"),
        Scope::Service { namespace, service } => format!(" in service '{namespace}:{service}'"),
    }
}

/// The upstreams a route names besides its `upstream`, each with what it is
/// for. These are the upstream references lowering resolves in a route.
fn route_upstream_references(route: &RouteConfig) -> Vec<(&'static str, &str)> {
    let mut references = Vec::new();
    if let Some(shadow) = &route.shadow {
        references.push(("shadow upstream", shadow.upstream.as_str()));
    }
    if let Some(fallback) = &route.fallback {
        for entry in &fallback.upstreams {
            references.push(("fallback upstream", entry.upstream.as_str()));
        }
    }
    if let Some(mcp) = &route.mcp {
        for entry in &mcp.upstreams {
            references.push(("mcp upstream", entry.upstream.as_str()));
        }
    }
    if let Some(model_routing) = route
        .inference
        .as_ref()
        .and_then(|inference| inference.model_routing.as_ref())
    {
        for mapping in &model_routing.mappings {
            references.push(("model-routing upstream", mapping.upstream.as_str()));
        }
        if let Some(default_upstream) = &model_routing.default_upstream {
            references.push(("model-routing default-upstream", default_upstream.as_str()));
        }
    }
    references
}

/// An enabled guardrail of a route and the agent it names.
struct GuardrailAgent<'a> {
    /// The guardrail, as the configuration names it.
    name: &'static str,
    /// The agent, as the route names it.
    agent: &'a str,
    /// Whether a failed call to the agent is decided by the guardrail's
    /// `failure-mode`. It is not for a `pii-detection` that only logs: that
    /// one checks streamed responses after they were sent, and logs a failed
    /// check.
    failure_mode_applies: bool,
}

/// The enabled guardrails of a route, each with its agent. A guardrail that is
/// not enabled never calls its agent.
fn route_guardrail_agents(route: &RouteConfig) -> Vec<GuardrailAgent<'_>> {
    let mut guardrail_agents = Vec::new();
    if let Some(guardrails) = route
        .inference
        .as_ref()
        .and_then(|inference| inference.guardrails.as_ref())
    {
        if let Some(prompt_injection) = guardrails.prompt_injection.as_ref() {
            if prompt_injection.enabled {
                guardrail_agents.push(GuardrailAgent {
                    name: "prompt-injection",
                    agent: prompt_injection.agent.as_str(),
                    failure_mode_applies: true,
                });
            }
        }
        if let Some(pii_detection) = guardrails.pii_detection.as_ref() {
            if pii_detection.enabled {
                guardrail_agents.push(GuardrailAgent {
                    name: "pii-detection",
                    agent: pii_detection.agent.as_str(),
                    failure_mode_applies: pii_detection.action == crate::PiiAction::Block,
                });
            }
        }
    }
    guardrail_agents
}

/// The agents a route names, each with what it is for: the guardrails that are
/// enabled. A guardrail that is not enabled never calls its agent.
fn route_agent_references(route: &RouteConfig) -> Vec<(&'static str, &str)> {
    route_guardrail_agents(route)
        .into_iter()
        .map(|guardrail| ("guardrails agent", guardrail.agent))
        .collect()
}

/// The upstreams and agents a route names besides its `upstream` and
/// `filters` must resolve from `scope`.
///
/// At the top level a reference resolves as lowering resolves it: to a
/// top-level id, to a qualified id (`ns:name`) or to an id a namespace
/// exports. The route's own `upstream` is stricter there: `validate_routes`
/// accepts only a literal top-level id. The message of a top-level route says
/// the id doesn't exist; a namespace or service route says it cannot be
/// resolved, as the checks of its `upstream` and `filters` do.
fn validate_route_references(
    route: &RouteConfig,
    scope: &Scope,
    ctx: &ValidationContext,
    errors: &mut Vec<String>,
) {
    let route_label = format!("Route '{}'{}", route.id, location(scope));
    let outcome = if scope.is_global() {
        "doesn't exist"
    } else {
        "cannot be resolved"
    };

    for (what, upstream) in route_upstream_references(route) {
        if !ctx.can_resolve_upstream(upstream, scope) {
            errors.push(format!(
                "{route_label} references {what} '{upstream}' which {outcome}.\n\
                 Available upstreams: {}",
                format_available_owned(&ctx.available_upstreams(scope))
            ));
        }
    }

    for (what, agent) in route_agent_references(route) {
        if !ctx.can_resolve_agent(agent, scope) {
            errors.push(format!(
                "{route_label} references {what} '{agent}' which {outcome}.\n\
                 Available agents: {}",
                format_available_owned(&ctx.available_agents(scope))
            ));
        }
    }
}

/// The agent of an agent filter of a namespace or service must resolve from
/// that scope. The filters of the top level are checked by
/// `validate_filters`.
fn validate_scoped_filters(
    filters: &HashMap<String, FilterConfig>,
    scope: &Scope,
    ctx: &ValidationContext,
    errors: &mut Vec<String>,
) {
    // Sorted, so the errors come in the same order on every run.
    let mut filter_ids: Vec<&String> = filters.keys().collect();
    filter_ids.sort();

    for filter_id in filter_ids {
        let Filter::Agent(agent_filter) = &filters[filter_id].filter else {
            continue;
        };
        if !ctx.can_resolve_agent(&agent_filter.agent, scope) {
            errors.push(format!(
                "Filter '{}'{} references agent '{}' which cannot be resolved.\n\
                 Available agents: {}",
                filter_id,
                location(scope),
                agent_filter.agent,
                format_available_owned(&ctx.available_agents(scope))
            ));
        }
    }
}

fn format_available_owned(ids: &HashSet<String>) -> String {
    if ids.is_empty() {
        "(none defined)".to_string()
    } else {
        let mut sorted: Vec<_> = ids.iter().collect();
        sorted.sort();
        sorted
            .iter()
            .map(|s| format!("'{}'", s))
            .collect::<Vec<_>>()
            .join(", ")
    }
}

// ============================================================================
// Implementation Status Validation
// ============================================================================

/// Validate that configured features are actually wired into the runtime.
///
/// Features that are parsed successfully but silently ignored at runtime are
/// dangerous — especially security features. This function produces:
///
/// - **Hard errors** for security-critical features (WAF mode) that would give
///   a false sense of protection if ignored.
/// - **Warnings** for convenience features (filters, policies, listener settings)
///   that won't cause security issues but may surprise operators.
///
/// An entry here must not outlive its feature: once a field is wired, its
/// warning becomes a false alarm. `unwired_fields_are_not_read_by_the_proxy`
/// checks the entries whose field names are distinctive enough to search for.
fn validate_implementation_status(
    config: &Config,
    errors: &mut Vec<String>,
    warnings: &mut Vec<String>,
) {
    // ========================================================================
    // Hard errors: Security-critical features that MUST NOT be silently ignored
    // ========================================================================

    // WAF mode: Detection/Prevention configured but WAF engine not consumed
    if let Some(ref waf) = config.waf {
        if waf.mode != WafMode::Off {
            let mode_str = match waf.mode {
                WafMode::Detection => "detection",
                WafMode::Prevention => "prevention",
                WafMode::Off => unreachable!(),
            };
            errors.push(format!(
                "WAF mode is set to '{}' but the WAF engine is not yet wired into the proxy runtime. \
                 Requests are NOT being inspected. \
                 Set waf mode to 'off' or remove the waf block until WAF support is implemented.",
                mode_str
            ));
        }
    }

    // Listener TLS `cipher-suite`, `min-version` and `max-version` used to be
    // warned about here as unwired. They reach the listener since #303
    // (`build_server_config`, applied through `TlsSettings::with_server_config`),
    // and the stale warning taught people to distrust lint's output (#526).

    // ========================================================================
    // Warnings: Convenience features that are configured but not yet wired
    // ========================================================================

    // Compress filter: Brotli is parsed but not produced (#591). Pingora's
    // Brotli encoder flushes instead of finishing its stream, so what it
    // sends cannot be decoded; the proxy skips Brotli instead.
    let mut compress_ids: Vec<&String> = config
        .filters
        .iter()
        .filter(|(_, fc)| {
            matches!(&fc.filter, Filter::Compress(c)
                if c.algorithms.contains(&crate::filters::CompressionAlgorithm::Brotli))
        })
        .map(|(id, _)| id)
        .collect();
    compress_ids.sort();
    for id in compress_ids {
        warnings.push(format!(
            "Compress filter '{}' lists br (brotli), which the proxy does not produce yet: \
             the encoder it uses does not finish the Brotli stream, so clients could not \
             decode it. The filter uses the next algorithm in its list that the client \
             accepts instead (gzip or zstd).",
            id
        ));
    }

    // A listener's `max-concurrent-streams` and the `level` and `format` of
    // `logging` are not checked here: a `Config` cannot tell a value that was
    // written from the default. For KDL they are reported from the source,
    // where the parser logs them as it reads them and `lint` and
    // `test --strict` report them (`kdl::unapplied`); JSON and TOML configs get
    // `unapplied_value_warnings` when they are read.

    // Logging: application log file routing is not wired.
    let logging = &config.observability.logging;
    if logging.file.is_some() {
        warnings.push(
            "logging.file is configured but application log file routing is not yet implemented. \
             Logs go to stdout/stderr. Use shell redirection as a workaround."
                .to_string(),
        );
    }
}

// ============================================================================
// Result Building
// ============================================================================

fn build_validation_result(errors: Vec<String>) -> Result<(), validator::ValidationError> {
    if errors.is_empty() {
        Ok(())
    } else {
        let mut err = validator::ValidationError::new("config_validation_failed");
        let error_summary = if errors.len() == 1 {
            errors[0].clone()
        } else {
            format!(
                "Configuration has {} issues:\n\n{}",
                errors.len(),
                errors
                    .iter()
                    .enumerate()
                    .map(|(i, e)| format!("{}. {}", i + 1, e))
                    .collect::<Vec<_>>()
                    .join("\n\n")
            )
        };
        err.message = Some(std::borrow::Cow::Owned(error_summary));
        Err(err)
    }
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    mod listener_connection_timeouts {
        use super::*;

        fn kdl_listener(settings: &str) -> String {
            format!(
                "system {{\n  worker-threads 1\n}}\n\
                 listeners {{\n  listener \"http\" {{\n    address \"127.0.0.1:8080\"\n\
                 \x20   protocol \"http\"\n{settings}\n  }}\n}}\n\
                 upstreams {{\n  upstream \"b\" {{\n    target \"127.0.0.1:9000\"\n  }}\n}}\n\
                 routes {{\n  route \"r\" {{\n    matches {{\n      path-prefix \"/\"\n    }}\n\
                 \x20   upstream \"b\"\n  }}\n}}\n"
            )
        }

        #[test]
        fn kdl_defaults() {
            let config = Config::from_kdl(&kdl_listener("")).expect("should parse");
            assert_eq!(config.listeners[0].header_timeout_secs, 30);
            assert_eq!(config.listeners[0].h2_idle_timeout_secs, 120);
            config.validate().expect("defaults validate");
        }

        #[test]
        fn kdl_values_are_read_and_zero_disables() {
            let config = Config::from_kdl(&kdl_listener(
                "    header-timeout-secs 5\n    h2-idle-timeout-secs 0",
            ))
            .expect("should parse");
            assert_eq!(config.listeners[0].header_timeout_secs, 5);
            assert_eq!(config.listeners[0].h2_idle_timeout_secs, 0);
            config.validate().expect("valid values");
        }

        #[test]
        fn kdl_value_above_maximum_is_rejected() {
            for key in ["header-timeout-secs", "h2-idle-timeout-secs"] {
                let config = Config::from_kdl(&kdl_listener(&format!("    {key} 86401")))
                    .expect("should parse");
                let message = config.validate().expect_err("too large").to_string();
                assert!(message.contains(key), "{message}");
            }
            let config = Config::from_kdl(&kdl_listener("    header-timeout-secs 86400"))
                .expect("should parse");
            config.validate().expect("the maximum itself is allowed");
        }

        #[test]
        fn kdl_negative_value_is_rejected() {
            assert!(Config::from_kdl(&kdl_listener("    header-timeout-secs -1")).is_err());
        }

        #[test]
        fn json_and_toml_defaults_and_values() {
            let mut value = serde_json::to_value(Config::default_for_testing()).unwrap();
            let listener = value["listeners"][0].as_object_mut().unwrap();
            listener.remove("header_timeout_secs");
            listener.remove("h2_idle_timeout_secs");
            let config = Config::from_json(&value.to_string()).expect("json loads");
            assert_eq!(config.listeners[0].header_timeout_secs, 30);
            assert_eq!(config.listeners[0].h2_idle_timeout_secs, 120);

            value["listeners"][0]["header_timeout_secs"] = 7.into();
            value["listeners"][0]["h2_idle_timeout_secs"] = 90_000.into();
            let config = Config::from_json(&value.to_string()).expect("json loads");
            assert_eq!(config.listeners[0].header_timeout_secs, 7);
            let message = config.validate().expect_err("too large").to_string();
            assert!(message.contains("h2-idle-timeout-secs"), "{message}");

            let mut config = Config::default_for_testing();
            config.listeners[0].header_timeout_secs = 9;
            config.listeners[0].h2_idle_timeout_secs = 60;
            let toml = toml::to_string(&config).expect("serializes to toml");
            let config = Config::from_toml(&toml).expect("toml loads");
            assert_eq!(config.listeners[0].header_timeout_secs, 9);
            assert_eq!(config.listeners[0].h2_idle_timeout_secs, 60);
        }
    }

    /// A listener's `max-concurrent-streams` and the `logging` level and format
    /// are reported from the source of a KDL file. A configuration read from
    /// JSON or TOML has no source to read, so it is told from its values.
    #[test]
    fn a_json_config_is_warned_about_unapplied_values() {
        let mut value = serde_json::to_value(Config::default_for_testing()).unwrap();
        value["listeners"][0]["max_concurrent_streams"] = 200.into();
        value["observability"]["logging"]["level"] = "debug".into();
        let json = value.to_string();

        let (loaded, warnings) = crate::test_log::warnings_logged_by(|| Config::from_json(&json));
        loaded.expect("the document should load");
        assert!(
            warnings
                .iter()
                .any(|w| w.contains("max_concurrent_streams")),
            "{warnings:#?}"
        );
        assert!(
            warnings.iter().any(|w| w.contains("Logging level")),
            "{warnings:#?}"
        );

        let (loaded, warnings) = crate::test_log::warnings_logged_by(|| {
            Config::from_json(&serde_json::to_string(&Config::default_for_testing()).unwrap())
        });
        loaded.expect("the default configuration should load");
        assert!(warnings.is_empty(), "{warnings:#?}");
    }

    fn mcp_auth_config(routes: &str) -> String {
        format!(
            r#"
            system {{ worker-threads 1 }}
            listeners {{ listener "l" {{ address "127.0.0.1:8080" }} }}
            upstreams {{ upstream "tools" {{ target "127.0.0.1:9001" }} }}
            routes {{ {routes} }}
            "#
        )
    }

    fn mcp_auth_route(id: &str, path: &str, resource: &str) -> String {
        format!(
            r#"route "{id}" {{
                matches {{ path "{path}" }}
                upstream "tools"
                mcp {{
                    authorization {{
                        resource "{resource}"
                        authorization-server "https://auth.example.com"
                        jwks-uri "https://auth.example.com/jwks.json"
                    }}
                }}
            }}"#
        )
    }

    /// The checks of the `authorization` block are not only the KDL parser's:
    /// a JSON configuration with a plain-http `jwks-uri`, or a leeway that
    /// would overflow, is refused when it is validated.
    #[test]
    fn a_json_config_gets_the_mcp_authorization_checks() {
        let kdl = mcp_auth_config(&mcp_auth_route(
            "tools",
            "/mcp",
            "https://gw.example.com/mcp",
        ));
        let config = Config::from_kdl(&kdl).expect("parses");
        config.validate().expect("the KDL config is valid");
        let value = serde_json::to_value(&config).unwrap();
        Config::from_json(&value.to_string())
            .expect("loads")
            .validate()
            .expect("the same config as JSON is valid");

        let mut bad = value.clone();
        bad["routes"][0]["mcp"]["authorization"]["jwks_uri"] =
            "http://auth.example.com/jwks.json".into();
        let err = Config::from_json(&bad.to_string())
            .expect("loads")
            .validate()
            .expect_err("an http jwks-uri must be refused")
            .to_string();
        assert!(err.contains("jwks-uri"), "{err}");

        let mut bad = value;
        bad["routes"][0]["mcp"]["authorization"]["leeway_secs"] = u64::MAX.into();
        let err = Config::from_json(&bad.to_string())
            .expect("loads")
            .validate()
            .expect_err("an unbounded leeway must be refused")
            .to_string();
        assert!(err.contains("leeway-secs"), "{err}");
    }

    fn mcp_audit_route(arguments: &str) -> String {
        format!(
            r#"route "tools" {{
                matches {{ path "/mcp" }}
                upstream "tools"
                mcp {{ audit {{ arguments "{arguments}" }} }}
            }}"#
        )
    }

    /// A JSON or TOML configuration gets the values the KDL parser accepts,
    /// and no others: an unknown value, or a misspelt setting, is refused
    /// rather than leaving the audit trail recording less than was asked.
    #[test]
    fn a_json_config_gets_the_mcp_audit_values_kdl_gets() {
        let kdl = mcp_auth_config(&mcp_audit_route("hash"));
        let config = Config::from_kdl(&kdl).expect("parses");
        config.validate().expect("the KDL config is valid");
        let value = serde_json::to_value(&config).unwrap();
        assert_eq!(value["routes"][0]["mcp"]["audit"]["arguments"], "hash");
        let loaded = Config::from_json(&value.to_string()).expect("loads");
        loaded.validate().expect("the same config as JSON is valid");
        assert_eq!(
            loaded.routes[0].mcp.as_ref().unwrap().audit.arguments,
            crate::agentic::McpAuditArguments::Hash
        );

        let mut bad = value.clone();
        bad["routes"][0]["mcp"]["audit"]["arguments"] = "full".into();
        let err = Config::from_json(&bad.to_string())
            .map(|_| ())
            .expect_err("an unknown value must be refused");
        let err = format!("{err:#}");
        assert!(err.contains("full"), "{err}");

        let mut bad = value.clone();
        bad["routes"][0]["mcp"]["audit"] = serde_json::json!({"argument": "hash"});
        let err = Config::from_json(&bad.to_string())
            .map(|_| ())
            .expect_err("an unknown setting must be refused");
        let err = format!("{err:#}");
        assert!(err.contains("argument"), "{err}");

        // Left out, nothing is recorded of the arguments.
        let mut plain = value;
        plain["routes"][0]["mcp"]
            .as_object_mut()
            .unwrap()
            .remove("audit");
        let loaded = Config::from_json(&plain.to_string()).expect("loads");
        assert_eq!(
            loaded.routes[0].mcp.as_ref().unwrap().audit.arguments,
            crate::agentic::McpAuditArguments::None
        );
    }

    /// Asking for argument digests with nothing to write them to is
    /// reported, not refused.
    #[test]
    fn mcp_audit_arguments_without_an_audit_log_are_reported() {
        let config = Config::from_kdl(&mcp_auth_config(&mcp_audit_route("size"))).unwrap();
        let warnings = mcp_audit_warnings(&config);
        assert_eq!(warnings.len(), 1, "{warnings:#?}");
        assert!(warnings[0].contains("no audit log"), "{warnings:#?}");

        let with_log = |extra: &str| {
            format!(
                "{}\nobservability {{ logging {{ audit-log {{ file \"/tmp/a.log\"\n{extra} }} }} }}",
                mcp_auth_config(&mcp_audit_route("size"))
            )
        };
        let config = Config::from_kdl(&with_log("")).unwrap();
        assert!(mcp_audit_warnings(&config).is_empty());

        let config = Config::from_kdl(&with_log("log-mcp-calls #false")).unwrap();
        let warnings = mcp_audit_warnings(&config);
        assert!(
            warnings[0].contains("log-mcp-calls #false"),
            "{warnings:#?}"
        );

        let config = Config::from_kdl(&mcp_auth_config(&mcp_audit_route("none"))).unwrap();
        assert!(mcp_audit_warnings(&config).is_empty());
    }

    /// A `grant` is checked on the shared path too: a JSON configuration with
    /// a grant on a route without `authorization`, or with a grant matching by
    /// no selector, is refused when it is validated.
    #[test]
    fn a_json_config_gets_the_mcp_grant_checks() {
        let kdl = mcp_auth_config(&mcp_auth_route(
            "tools",
            "/mcp",
            "https://gw.example.com/mcp",
        ));
        let mut value = serde_json::to_value(Config::from_kdl(&kdl).expect("parses")).unwrap();
        value["routes"][0]["mcp"]["grants"] =
            serde_json::json!([{"scope": "mcp:call", "allowed_tools": ["search"]}]);
        let config = Config::from_json(&value.to_string()).expect("loads");
        config
            .validate()
            .expect("a grant on a route with authorization");
        assert_eq!(
            config.routes[0].mcp.as_ref().unwrap().grants[0].allowed_tools,
            ["search"]
        );

        let mut bad = value.clone();
        bad["routes"][0]["mcp"]
            .as_object_mut()
            .unwrap()
            .remove("authorization");
        let err = Config::from_json(&bad.to_string())
            .expect("loads")
            .validate()
            .expect_err("a grant without authorization must be refused")
            .to_string();
        assert!(err.contains("needs an 'authorization' block"), "{err}");

        let mut bad = value;
        bad["routes"][0]["mcp"]["grants"] = serde_json::json!([{"allowed_tools": ["search"]}]);
        let err = Config::from_json(&bad.to_string())
            .expect("loads")
            .validate()
            .expect_err("a grant without a selector must be refused")
            .to_string();
        assert!(err.contains("exactly one of"), "{err}");
    }

    /// The checks of `credentials` are not only the KDL parser's: a JSON
    /// configuration gets them when it is validated, and an unknown field
    /// in the block is refused when it is read.
    #[test]
    fn a_json_config_gets_the_mcp_credentials_checks() {
        let kdl = mcp_auth_config(&mcp_auth_route(
            "tools",
            "/mcp",
            "https://gw.example.com/mcp",
        ));
        let mut value = serde_json::to_value(Config::from_kdl(&kdl).expect("parses")).unwrap();
        value["routes"][0]["mcp"]["credentials"] = serde_json::json!({"bearer_env": "TOOLS_TOKEN"});
        let config = Config::from_json(&value.to_string()).expect("loads");
        config.validate().expect("credentials on a plain route");
        assert_eq!(
            config.routes[0]
                .mcp
                .as_ref()
                .unwrap()
                .credentials
                .as_ref()
                .unwrap()
                .bearer_env
                .as_deref(),
            Some("TOOLS_TOKEN")
        );
        // Round-trips, holding the variable name and nothing more.
        let again = serde_json::to_value(&config).unwrap();
        assert_eq!(
            again["routes"][0]["mcp"]["credentials"],
            serde_json::json!({"bearer_env": "TOOLS_TOKEN"})
        );

        for (credentials, expected) in [
            (serde_json::json!({}), "exactly one of"),
            (
                serde_json::json!({"bearer_env": "A", "bearer_file": "/f"}),
                "exactly one of",
            ),
            (serde_json::json!({"bearer_env": ""}), "names no variable"),
            (serde_json::json!({"bearer_file": ""}), "names no file"),
        ] {
            let mut bad = value.clone();
            bad["routes"][0]["mcp"]["credentials"] = credentials.clone();
            let err = Config::from_json(&bad.to_string())
                .expect("loads")
                .validate()
                .expect_err("refused")
                .to_string();
            assert!(err.contains(expected), "{credentials}: {err}");
        }

        let mut bad = value.clone();
        bad["routes"][0]["mcp"]["credentials"] = serde_json::json!({"bearer": "A"});
        assert!(Config::from_json(&bad.to_string()).is_err());

        // A client-credentials grant, with the same checks as in KDL.
        let mut cc = value.clone();
        cc["routes"][0]["mcp"]["credentials"] = serde_json::json!({
            "client_credentials": {
                "token_endpoint": "https://auth.example.com/token",
                "client_id": "gw",
                "client_secret_env": "GW_SECRET",
                "scopes": ["mcp:call"],
                "client_auth": "post",
            }
        });
        let config = Config::from_json(&cc.to_string()).expect("loads");
        config.validate().expect("a client-credentials grant");
        for (grant, expected) in [
            (
                serde_json::json!({"token_endpoint": "http://auth.example.com/t",
                    "client_id": "gw", "client_secret_env": "S"}),
                "must be an https:// URL",
            ),
            (
                serde_json::json!({"token_endpoint": "https://auth.example.com/t",
                    "client_id": "", "client_secret_env": "S"}),
                "needs a client-id",
            ),
            (
                serde_json::json!({"token_endpoint": "https://auth.example.com/t",
                    "client_id": "gw"}),
                "exactly one of client-secret-env",
            ),
        ] {
            let mut bad = value.clone();
            bad["routes"][0]["mcp"]["credentials"] =
                serde_json::json!({ "client_credentials": grant });
            let err = Config::from_json(&bad.to_string())
                .expect("loads")
                .validate()
                .expect_err("refused")
                .to_string();
            assert!(err.contains(expected), "{grant}: {err}");
        }
        let mut bad = value.clone();
        bad["routes"][0]["mcp"]["credentials"] = serde_json::json!({
            "bearer_env": "A",
            "client_credentials": {"token_endpoint": "https://a.example/t",
                "client_id": "gw", "client_secret_env": "S"},
        });
        let err = Config::from_json(&bad.to_string())
            .expect("loads")
            .validate()
            .expect_err("two sources")
            .to_string();
        assert!(err.contains("exactly one of"), "{err}");

        // A route with upstreams takes them per entry only.
        let mut bad = value;
        bad["routes"][0]["mcp"]["upstreams"] = serde_json::json!([
            {"upstream": "tools", "prefix": "a"},
            {"upstream": "tools", "prefix": "b", "credentials": {"bearer_file": "/b"}},
        ]);
        bad["routes"][0]["mcp"]["session_key"] = "00".repeat(32).into();
        let err = Config::from_json(&bad.to_string())
            .expect("loads")
            .validate()
            .expect_err("route-level credentials with upstreams")
            .to_string();
        assert!(err.contains("belong on each upstream entry"), "{err}");
        bad["routes"][0]["mcp"]
            .as_object_mut()
            .unwrap()
            .remove("credentials");
        Config::from_json(&bad.to_string())
            .expect("loads")
            .validate()
            .expect("credentials on an entry of a multiplexing route");
    }

    /// A multiplexing route's session key loads and validates as before, and
    /// is kept out of the configuration's `Debug` and serialized output.
    #[test]
    fn the_session_key_loads_and_is_not_shown() {
        let key = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
        let kdl = mcp_auth_config(&mcp_auth_route(
            "tools",
            "/mcp",
            "https://gw.example.com/mcp",
        ));
        let mut value = serde_json::to_value(Config::from_kdl(&kdl).expect("parses")).unwrap();
        value["routes"][0]["mcp"]["upstreams"] = serde_json::json!([
            {"upstream": "tools", "prefix": "a"},
            {"upstream": "tools", "prefix": "b"},
        ]);
        value["routes"][0]["mcp"]["session_key"] = key.into();
        let config = Config::from_json(&value.to_string()).expect("loads");
        config.validate().expect("validates");
        let mcp = config.routes[0].mcp.as_ref().unwrap();
        assert_eq!(mcp.session_key.as_deref(), Some(key));

        assert!(!format!("{config:?}").contains(key));
        let shown = serde_json::to_string(&config).unwrap();
        assert!(!shown.contains(key));
        assert!(shown.contains(r#""session_key":"***""#), "{shown}");
    }

    /// Credentials on a route that authenticates nobody are allowed, and
    /// reported.
    #[test]
    fn mcp_credentials_without_authorization_are_reported() {
        let route = |mcp: &str| {
            format!(
                r#"route "tools" {{
                    matches {{ path "/mcp" }}
                    upstream "tools"
                    mcp {{ {mcp} }}
                }}"#
            )
        };
        let config = Config::from_kdl(&mcp_auth_config(&route(
            r#"credentials { bearer-env "T"; }"#,
        )))
        .unwrap();
        config.validate().expect("allowed");
        let warnings = mcp_credentials_warnings(&config);
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(
            warnings[0].contains("no mcp 'authorization'"),
            "{warnings:?}"
        );

        let config = Config::from_kdl(&mcp_auth_config(&route(""))).unwrap();
        assert!(mcp_credentials_warnings(&config).is_empty());
    }

    /// A configuration with `top`, `shop` and `api` written into the routes of
    /// the top level, of namespace `shop` and of its service `api`, and a
    /// cache purge route with `purge` in namespace `admin`.
    fn purge_config(top: &str, shop: &str, api: &str, purge: &str) -> String {
        format!(
            r#"
            system {{ worker-threads 1 }}
            listeners {{ listener "http" {{ address "127.0.0.1:8080" }} }}
            upstreams {{ upstream "app" {{ target "127.0.0.1:9001" }} }}
            routes {{
                route "home" {{ matches {{ path "/" }}; upstream "app"; }}
                {top}
            }}
            namespace "shop" {{
                routes {{ {shop} }}
                service "api" {{ routes {{ {api} }} }}
            }}
            namespace "admin" {{
                listeners {{ listener "http" {{ address "127.0.0.1:9091" }} }}
                routes {{
                    route "cache-purge" {{
                        matches {{ method "PURGE" }}
                        builtin-handler "cache-purge"
                        {purge}
                    }}
                }}
            }}
            "#
        )
    }

    const CACHED_ROUTE: &str = r#"
        route "cached" {
            matches { path-prefix "/c" }
            upstream "app"
            cache { enabled #true; }
        }"#;

    const PURGE_ROUTE: &str = r#"
        route "purge" {
            matches { method "PURGE" }
            builtin-handler "cache-purge"
        }"#;

    /// The warnings about cache purge routes that loading `kdl` logs. The
    /// lowered configuration, which a reload validates too, has as many.
    fn purge_warnings(kdl: &str) -> Vec<String> {
        let config = Config::from_kdl(kdl).expect("parses");
        let (valid, logged) = crate::test_log::warnings_logged_by(|| config.validate());
        valid.expect("a purge route that covers nothing is allowed");
        let about_purges = |warnings: Vec<String>| -> Vec<String> {
            let covers = |w: &String| w.contains("cover nothing");
            warnings.into_iter().filter(covers).collect()
        };
        let logged = about_purges(logged);
        assert_eq!(
            cache_purge_warnings(&config.lower_scopes()).len(),
            logged.len(),
            "{logged:?}"
        );
        logged
    }

    /// The layout the docs recommend, without `purge-scope "all"`: a purge
    /// route in a namespace of its own, and the cached routes elsewhere.
    #[test]
    fn a_purge_route_in_a_namespace_without_a_cached_route_is_reported() {
        for purge in ["", r#"purge-scope "namespace""#] {
            for kdl in [
                purge_config(CACHED_ROUTE, "", "", purge),
                purge_config("", CACHED_ROUTE, "", purge),
                purge_config("", "", CACHED_ROUTE, purge),
            ] {
                let warnings = purge_warnings(&kdl);
                assert_eq!(warnings.len(), 1, "{warnings:?}");
                for part in [
                    "Route 'cache-purge' in namespace 'admin'",
                    "the routes in namespace 'admin' only",
                    r#"Set purge-scope "all""#,
                ] {
                    assert!(warnings[0].contains(part), "{part}: {}", warnings[0]);
                }
            }
        }
    }

    #[test]
    fn a_purge_route_that_covers_a_cached_route_is_not_reported() {
        let all = r#"purge-scope "all""#;
        for kdl in [
            purge_config(CACHED_ROUTE, "", "", all),
            purge_config("", CACHED_ROUTE, "", all),
            purge_config("", "", CACHED_ROUTE, all),
            // The top level covers the namespaces, and a namespace its services.
            purge_config(PURGE_ROUTE, "", CACHED_ROUTE, all),
            purge_config("", PURGE_ROUTE, CACHED_ROUTE, all),
            purge_config("", "", &format!("{PURGE_ROUTE}{CACHED_ROUTE}"), all),
        ] {
            assert_eq!(purge_warnings(&kdl), Vec::<String>::new(), "{kdl}");
        }
    }

    /// The caching example has that layout, and says `purge-scope "all"`.
    #[test]
    fn the_purge_route_of_the_caching_example_covers_its_cached_routes() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../config/examples/http-caching.kdl"
        );
        let kdl = std::fs::read_to_string(path).expect("the example is readable");
        assert_eq!(purge_warnings(&kdl), Vec::<String>::new());

        let without = kdl.replace(r#"purge-scope "all""#, "");
        assert_ne!(without, kdl, "the example sets purge-scope");
        let warnings = purge_warnings(&without);
        assert_eq!(warnings.len(), 1, "{warnings:?}");
    }

    /// A service covers neither its namespace nor the top level.
    #[test]
    fn a_purge_route_in_a_service_without_a_cached_route_is_reported() {
        let all = r#"purge-scope "all""#;
        let kdl = purge_config(CACHED_ROUTE, CACHED_ROUTE, PURGE_ROUTE, all);
        let warnings = purge_warnings(&kdl);
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(
            warnings[0].starts_with("Route 'purge' in service 'shop:api'"),
            "{warnings:?}"
        );
    }

    /// `purge-scope "all"` would not help when nothing is cached, so the
    /// warning does not suggest it. A `cache` block that is not enabled, and
    /// one on a route the proxy answers itself, store nothing.
    #[test]
    fn a_purge_route_without_any_cached_route_is_reported_without_a_hint() {
        let disabled = CACHED_ROUTE.replace("#true", "#false");
        let builtin = CACHED_ROUTE.replace(r#"upstream "app""#, r#"builtin-handler "status""#);
        for top in ["", &disabled, &builtin] {
            for purge in ["", r#"purge-scope "all""#] {
                let warnings = purge_warnings(&purge_config(top, "", "", purge));
                assert_eq!(warnings.len(), 1, "{warnings:?}");
                assert!(
                    warnings[0].contains("no route has a cache")
                        && warnings[0].contains("Route 'cache-purge' in namespace 'admin'")
                        && !warnings[0].contains("Set purge-scope"),
                    "{warnings:?}"
                );
            }
        }
    }

    /// Also on a purge route whose handler is misspelled, which loads as a
    /// route without a handler.
    #[test]
    fn a_purge_scope_on_a_route_that_is_not_a_purge_route_is_refused() {
        let routes = [
            r#"upstream "app""#,
            r#"builtin-handler "cache-stats""#,
            r#"builtin-handler "cache-prge""#,
        ];
        for served in routes {
            for value in ["namespace", "all"] {
                let route = format!(
                    r#"route "r" {{ matches {{ path "/r" }}; {served}; purge-scope "{value}"; }}"#
                );
                for (kdl, place) in [
                    (purge_config(&route, "", "", ""), "Route 'r' has"),
                    (
                        purge_config("", &route, "", ""),
                        "Route 'r' in namespace 'shop' has",
                    ),
                    (
                        purge_config("", "", &route, ""),
                        "Route 'r' in service 'shop:api' has",
                    ),
                ] {
                    let error = refused(&kdl, "a purge-scope is on another route");
                    let expected = format!(
                        r#"{place} a purge-scope but is not served by builtin-handler "cache-purge""#
                    );
                    assert!(error.contains(&expected), "{served} {value}: {error}");
                }
            }
        }
    }

    /// A route with `static-files` serves those, whatever its handler.
    #[test]
    fn a_purge_scope_on_a_route_whose_handler_does_not_answer_is_refused() {
        let root = env!("CARGO_MANIFEST_DIR");
        let route = format!(
            r#"route "r" {{
                matches {{ path "/r" }}
                static-files {{ root "{root}"; }}
                builtin-handler "cache-purge"
                purge-scope "all"
            }}"#
        );
        let error = refused(
            &purge_config(&route, "", "", ""),
            "the route serves static files",
        );
        assert!(error.contains("Route 'r' has a purge-scope"), "{error}");
    }

    /// The value and the checks are the same for a TOML configuration, where
    /// a route also has to say that it is a `builtin` one.
    #[test]
    fn a_toml_config_gets_the_purge_scope_checks() {
        let kdl = purge_config(CACHED_ROUTE, "", "", r#"purge-scope "all""#);
        let toml = toml::to_string(&Config::from_kdl(&kdl).expect("parses")).expect("serializes");
        let load = |toml: &str| Config::from_toml(toml).expect("loads");
        let all = r#"purge-scope = "all""#;
        assert_eq!(toml.matches(all).count(), 1, "{toml}");

        load(&toml)
            .validate()
            .expect("the same config as TOML is valid");
        assert_eq!(cache_purge_warnings(&load(&toml)), Vec::<String>::new());
        let narrow = toml.replace(all, r#"purge-scope = "namespace""#);
        assert_eq!(cache_purge_warnings(&load(&narrow)).len(), 1);

        let web = toml.replace(r#"service_type = "builtin""#, r#"service_type = "web""#);
        assert_ne!(web, toml);
        let error = load(&web)
            .validate()
            .expect_err("a web route is not answered by its handler")
            .to_string();
        assert!(
            error.contains("Route 'cache-purge' in namespace 'admin' has a purge-scope"),
            "{error}"
        );
    }

    /// The value and the check are the same for a JSON configuration.
    #[test]
    fn a_json_config_gets_the_purge_scope_checks() {
        let kdl = purge_config(CACHED_ROUTE, "", "", r#"purge-scope "all""#);
        let value = serde_json::to_value(Config::from_kdl(&kdl).expect("parses")).unwrap();
        let purge_route = &value["namespaces"][1]["routes"][0];
        assert_eq!(purge_route["purge-scope"], "all", "{purge_route}");
        let config = Config::from_json(&value.to_string()).expect("loads");
        config.validate().expect("the same config as JSON is valid");
        assert_eq!(
            config.namespaces[1].routes[0].purge_scope,
            Some(PurgeScope::All)
        );

        let mut bad = value.clone();
        bad["namespaces"][1]["routes"][0]["purge-scope"] = "shop".into();
        Config::from_json(&bad.to_string()).expect_err("a namespace is not a purge scope");

        for name in ["purge-scope", "purge_scope"] {
            let mut bad = value.clone();
            let route = bad["routes"][0].as_object_mut().unwrap();
            route.remove("purge-scope");
            route.insert(name.to_string(), "all".into());
            let error = Config::from_json(&bad.to_string())
                .expect("loads")
                .validate()
                .expect_err("a plain route must not have a purge scope")
                .to_string();
            assert!(error.contains("Route 'home' has a purge-scope"), "{error}");
        }
    }

    /// One resource identifier names one route, compared canonically.
    #[test]
    fn two_routes_with_the_same_resource_are_refused() {
        let kdl = mcp_auth_config(&format!(
            "{}\n{}",
            mcp_auth_route("a", "/mcp", "https://gw.example.com/mcp"),
            mcp_auth_route("b", "/mcp2", "HTTPS://GW.example.com/mcp/"),
        ));
        let err = Config::from_kdl(&kdl)
            .expect("parses")
            .validate()
            .expect_err("should refuse")
            .to_string();
        assert!(err.contains("same resource"), "{err}");

        let kdl = mcp_auth_config(&format!(
            "{}\n{}",
            mcp_auth_route("a", "/mcp", "https://gw.example.com/mcp"),
            mcp_auth_route("b", "/mcp2", "https://gw.example.com/mcp2"),
        ));
        Config::from_kdl(&kdl)
            .expect("parses")
            .validate()
            .expect("different resources are fine");
    }

    /// An upstream is not orphaned because a route reaches it as its shadow,
    /// as a fallback upstream, or through model routing rather than as its
    /// `upstream`.
    #[test]
    fn upstreams_named_by_other_parts_of_a_route_are_not_orphaned() {
        let kdl = r#"
            system { worker-threads 1 }
            listeners { listener "l" { address "127.0.0.1:8080" } }
            upstreams {
                upstream "main" { target "127.0.0.1:9001" }
                upstream "mirror" { target "127.0.0.1:9002" }
                upstream "backup" { target "127.0.0.1:9003" }
                upstream "ruled" { target "127.0.0.1:9004" }
                upstream "catch-all" { target "127.0.0.1:9005" }
                upstream "scoped" { target "127.0.0.1:9006" }
                upstream "tools" { target "127.0.0.1:9009" }
                upstream "unused-b" { target "127.0.0.1:9007" }
                upstream "unused-a" { target "127.0.0.1:9008" }
            }
            routes {
                route "r" {
                    matches { path "/" }
                    upstream "main"
                    shadow { upstream "mirror" }
                    fallback { fallback-upstream "backup" }
                    inference {
                        model-routing {
                            model "m*" upstream="ruled"
                            default-upstream "catch-all"
                        }
                    }
                }
                route "m" {
                    matches { path "/mcp" }
                    mcp {
                        upstreams { upstream "tools" prefix="tools" }
                    }
                }
            }
            namespace "team" {
                routes {
                    route "s" {
                        matches { path "/s" }
                        upstream "scoped"
                    }
                }
            }
        "#;
        let config = Config::from_kdl(kdl).expect("the document should load");
        let ids: HashSet<&str> = config.upstreams.keys().map(String::as_str).collect();
        assert_eq!(orphaned_upstreams(&config, &ids), ["unused-a", "unused-b"]);
    }
    use crate::namespace::{ExportConfig, NamespaceConfig, ServiceConfig};
    use zentinel_common::types::TlsVersion;

    /// A `Config` read from JSON or TOML does not go through the KDL parser,
    /// so `validate()` is the only check its geo filters get (and the KDL
    /// parser's namespaced ones are checked while parsing).
    mod geo_filter_validation {
        use super::*;
        use crate::{FilterConfig, GeoFailureMode, GeoFilter, GeoFilterAction};

        fn config_with_geo(
            database_path: &str,
            action: GeoFilterAction,
            countries: &[&str],
        ) -> Config {
            let kdl = "system {\n  worker-threads 1\n}\n\
                 listeners {\n  listener \"http\" {\n    address \"127.0.0.1:8080\"\n\
                 \x20   protocol \"http\"\n  }\n}\n\
                 upstreams {\n  upstream \"b\" {\n    target \"127.0.0.1:9000\"\n  }\n}\n\
                 routes {\n  route \"r\" {\n    matches {\n      path-prefix \"/\"\n    }\n\
                 \x20   upstream \"b\"\n  }\n}\n";
            let mut config = Config::from_kdl(kdl).expect("should parse");
            config.filters.insert(
                "g".to_string(),
                FilterConfig::new(
                    "g",
                    Filter::Geo(GeoFilter {
                        database_path: database_path.to_string(),
                        database_type: None,
                        action,
                        countries: countries.iter().map(|c| c.to_string()).collect(),
                        on_failure: GeoFailureMode::Open,
                        status_code: 403,
                        block_message: None,
                        cache_ttl_secs: 3600,
                        add_country_header: true,
                    }),
                ),
            );
            config
        }

        fn refusal(config: &Config) -> String {
            config
                .validate()
                .expect_err("the geo filter must not validate")
                .to_string()
        }

        #[test]
        fn a_country_code_that_is_not_two_uppercase_letters_is_reported_once() {
            // Lower case is among them: JSON and TOML do not upper-case it.
            for code in ["RUS", "R1", "us", ""] {
                let config =
                    config_with_geo("/db/country.mmdb", GeoFilterAction::Block, &["CN", code]);
                let message = refusal(&config);
                assert_eq!(
                    message.matches("Filter 'g'").count(),
                    1,
                    "{code}: {message}"
                );
                assert!(
                    message.contains(&format!("invalid country code '{code}'")),
                    "{code}: {message}"
                );
            }
        }

        #[test]
        fn an_allowlist_without_countries_is_reported_once() {
            let config = config_with_geo("/db/country.mmdb", GeoFilterAction::Allow, &[]);
            let message = refusal(&config);
            assert_eq!(message.matches("Filter 'g'").count(), 1, "{message}");
            assert!(message.contains("'countries'"), "{message}");
        }

        #[test]
        fn a_database_whose_type_cannot_be_told_is_reported_once() {
            let config = config_with_geo("/db/country.dat", GeoFilterAction::Block, &["CN"]);
            let message = refusal(&config);
            assert_eq!(message.matches("Filter 'g'").count(), 1, "{message}");
            assert!(message.contains("'database-type'"), "{message}");
        }

        #[test]
        fn a_usable_geo_filter_validates() {
            for (path, action, countries) in [
                ("/db/country.mmdb", GeoFilterAction::Block, vec!["CN", "RU"]),
                ("/db/COUNTRY.BIN", GeoFilterAction::Allow, vec!["US"]),
                ("/db/country.mmdb", GeoFilterAction::LogOnly, vec![]),
            ] {
                config_with_geo(path, action, &countries)
                    .validate()
                    .unwrap_or_else(|e| panic!("{path}: {e}"));
            }
        }
    }

    /// A listener address that is not `IP:PORT` used to pass `validate()`
    /// (the field's `validate_socket_addr` attribute never ran, `listeners`
    /// not being nested) and then panic inside Pingora at bind time (#520).
    mod listener_address_validation {
        use super::*;

        fn config_with_address(address: &str) -> Config {
            let kdl = format!(
                "system {{\n  worker-threads 1\n}}\n\
                 listeners {{\n  listener \"http\" {{\n    address \"{address}\"\n\
                 \x20   protocol \"http\"\n  }}\n}}\n\
                 upstreams {{\n  upstream \"b\" {{\n    target \"127.0.0.1:9000\"\n  }}\n}}\n\
                 routes {{\n  route \"r\" {{\n    matches {{\n      path-prefix \"/\"\n    }}\n\
                 \x20   upstream \"b\"\n  }}\n}}\n"
            );
            Config::from_kdl(&kdl).expect("should parse")
        }

        #[test]
        fn an_env_var_placeholder_is_rejected_and_explained() {
            let message = config_with_address("${ZT_ADDR}")
                .validate()
                .expect_err("an unsubstituted placeholder is not an address")
                .to_string();
            assert!(message.contains("Listener 'http'"), "{message}");
            assert!(message.contains("'${ZT_ADDR}'"), "{message}");
            assert!(
                message.contains("environment variables are not substituted"),
                "{message}"
            );
        }

        #[test]
        fn a_hostname_or_missing_port_is_rejected() {
            for bad in ["localhost:8080", "127.0.0.1", "0.0.0.0:http", ""] {
                let message = config_with_address(bad)
                    .validate()
                    .expect_err(bad)
                    .to_string();
                assert!(message.contains("invalid socket address"), "{message}");
                assert!(
                    !message.contains("environment variables"),
                    "no env hint without ${{: {message}"
                );
            }
        }

        /// Neither of these panicked, but both passed `zentinel test` and then
        /// failed at runtime: DNS errors on every request, or a metrics server
        /// that logged one error and never started.
        #[test]
        fn placeholders_in_upstream_targets_and_metrics_address_are_rejected() {
            let mut config = config_with_address("127.0.0.1:8080");
            config.upstreams.get_mut("b").unwrap().targets[0].address = "${BACKEND}:80".to_string();
            let message = config
                .validate()
                .expect_err("placeholder target")
                .to_string();
            assert!(message.contains("Upstream 'b'"), "{message}");
            assert!(message.contains("not substituted"), "{message}");

            let mut config = config_with_address("127.0.0.1:8080");
            config.observability.metrics.enabled = true;
            config.observability.metrics.address = "${METRICS_ADDR}".to_string();
            let message = config
                .validate()
                .expect_err("placeholder metrics")
                .to_string();
            assert!(message.contains("observability.metrics"), "{message}");
            assert!(message.contains("not substituted"), "{message}");
        }

        #[test]
        fn literal_v4_and_v6_addresses_are_accepted() {
            for good in ["127.0.0.1:8080", "0.0.0.0:443", "[::1]:8080", "[::]:80"] {
                config_with_address(good)
                    .validate()
                    .unwrap_or_else(|e| panic!("{good}: {e}"));
            }
        }
    }

    /// `h2` and `h3` used to fall into a catch-all that logged a warning and
    /// bound no socket, while the documentation marked both supported. `h2` is
    /// now the same setup as `https` (which already negotiates h2 via ALPN);
    /// `h3` is rejected, because there is no QUIC in the runtime (#377).
    mod listener_protocol_support {
        use super::*;

        fn config_with_protocol(protocol: &str) -> String {
            format!(
                "system {{\n  workers 2\n}}\n\
                 listeners {{\n  listener \"edge\" {{\n    address \"127.0.0.1:8443\"\n\
                 \x20   protocol \"{protocol}\"\n    tls {{\n      cert-file \"/tmp/x.crt\"\n\
                 \x20     key-file \"/tmp/x.key\"\n    }}\n  }}\n}}\n\
                 upstreams {{\n  upstream \"b\" {{\n    target \"127.0.0.1:9000\"\n  }}\n}}\n\
                 routes {{\n  route \"r\" {{\n    matches {{\n      path-prefix \"/\"\n    }}\n\
                 \x20   upstream \"b\"\n  }}\n}}\n"
            )
        }

        #[test]
        fn h3_is_rejected_because_there_is_no_quic() {
            let config = Config::from_kdl(&config_with_protocol("h3")).expect("should parse");
            let err = config
                .validate()
                .expect_err("h3 must not validate while unimplemented");
            let message = err.to_string();
            assert!(
                message.contains("h3") && message.contains("not implemented"),
                "error should say h3 is unimplemented, got: {message}"
            );
        }

        /// The failure this replaces was silent, so the test asserts the
        /// operator is pointed somewhere that works.
        #[test]
        fn the_h3_rejection_suggests_https() {
            let config = Config::from_kdl(&config_with_protocol("h3")).expect("should parse");
            let message = config.validate().expect_err("rejected").to_string();
            assert!(
                message.contains("https"),
                "error should point at a working alternative, got: {message}"
            );
        }

        #[test]
        fn h2_is_accepted() {
            let config = Config::from_kdl(&config_with_protocol("h2")).expect("should parse");
            assert!(
                config.validate().is_ok(),
                "h2 should validate: {:?}",
                config.validate()
            );
        }

        #[test]
        fn https_is_unaffected() {
            let config = Config::from_kdl(&config_with_protocol("https")).expect("should parse");
            assert!(config.validate().is_ok());
        }

        /// #614: h2c is cleartext, so a `tls` block on it is an error rather
        /// than a block the listener never reads.
        #[test]
        fn h2c_with_a_tls_block_is_rejected() {
            let message = format!(
                "{:#}",
                Config::from_kdl(&config_with_protocol("h2c")).expect_err("rejected")
            );
            assert!(
                message.contains("cannot have a 'tls' block") && message.contains("https"),
                "{message}"
            );
        }

        /// These used to validate and then bind nothing at startup.
        #[test]
        fn https_and_h2_without_tls_are_rejected_with_a_pointer_to_h2c() {
            for protocol in ["https", "h2"] {
                let kdl = config_with_protocol(protocol);
                let start = kdl.find("    tls {").unwrap();
                let end = start + kdl[start..].find("    }\n").unwrap() + "    }\n".len();
                let kdl = format!("{}{}", &kdl[..start], &kdl[end..]);
                let message = format!("{:#}", Config::from_kdl(&kdl).expect_err(protocol));
                assert!(
                    message.contains("needs a 'tls' block") && message.contains("\"h2c\""),
                    "{protocol}: {message}"
                );
            }
        }

        #[test]
        fn h2c_without_tls_is_accepted() {
            let kdl = config_with_protocol("h2c");
            let start = kdl.find("    tls {").unwrap();
            let end = start + kdl[start..].find("    }\n").unwrap() + "    }\n".len();
            let kdl = format!("{}{}", &kdl[..start], &kdl[end..]);
            let config = Config::from_kdl(&kdl).expect("should parse");
            assert_eq!(config.listeners[0].protocol, crate::ListenerProtocol::H2c);
            assert!(config.validate().is_ok(), "{:?}", config.validate());
        }
    }
    use crate::{
        ConnectionPoolConfig, HttpVersionConfig, MatchCondition, RouteConfig, RoutePolicies,
        UpstreamConfig, UpstreamTarget, UpstreamTimeouts,
    };
    use zentinel_common::types::LoadBalancingAlgorithm;

    /// mTLS with no CA to verify against is not mTLS. The proxy used to warn
    /// and serve without client authentication, so a config requesting mutual
    /// TLS could pass validation, start, and accept unauthenticated clients.
    mod client_auth_requires_a_ca {
        use super::*;

        fn config_with_tls(tls_body: &str) -> String {
            format!(
                "system {{\n  workers 2\n}}\n\
                 listeners {{\n  listener \"https\" {{\n    address \"127.0.0.1:8443\"\n\
                 \x20   protocol \"https\"\n\
                 \x20   tls {{\n{tls_body}\n    }}\n  }}\n}}\n\
                 upstreams {{\n  upstream \"b\" {{\n    target \"127.0.0.1:9000\"\n  }}\n}}\n\
                 routes {{\n  route \"r\" {{\n    matches {{\n      path-prefix \"/\"\n    }}\n\
                 \x20   upstream \"b\"\n  }}\n}}\n"
            )
        }

        const CERTS: &str = "      cert-file \"/tmp/x.crt\"\n      key-file \"/tmp/x.key\"";

        #[test]
        fn client_auth_without_a_ca_file_is_rejected() {
            let kdl = config_with_tls(&format!("{CERTS}\n      client-auth #true"));
            let config = Config::from_kdl(&kdl).expect("should parse");
            let err = config
                .validate()
                .expect_err("mTLS without a CA must not validate");
            let message = err.to_string();
            assert!(
                message.contains("client-auth") && message.contains("ca-file"),
                "error should name both settings, got: {message}"
            );
        }

        #[test]
        fn client_auth_with_a_ca_file_is_accepted() {
            let kdl = config_with_tls(&format!(
                "{CERTS}\n      client-auth #true\n      ca-file \"/tmp/ca.crt\""
            ));
            let config = Config::from_kdl(&kdl).expect("should parse");
            assert!(
                config.validate().is_ok(),
                "mTLS with a CA should validate: {:?}",
                config.validate()
            );
        }

        /// Ordinary one-way TLS is untouched.
        #[test]
        fn tls_without_client_auth_is_accepted() {
            let kdl = config_with_tls(CERTS);
            let config = Config::from_kdl(&kdl).expect("should parse");
            assert!(config.validate().is_ok());
        }

        /// A CA with no client-auth is harmless — it just goes unused.
        #[test]
        fn a_ca_file_without_client_auth_is_accepted() {
            let kdl = config_with_tls(&format!("{CERTS}\n      ca-file \"/tmp/ca.crt\""));
            let config = Config::from_kdl(&kdl).expect("should parse");
            assert!(config.validate().is_ok());
        }
    }

    /// A `grpc` agent that subscribes to `websocket-frame` is sent no frames,
    /// which made every frame a failed call: the agent filter's `failure-mode
    /// "closed"` closed the connection at the first frame, `"open"` forwarded
    /// every frame without the agent seeing it, and nothing said so at load.
    mod websocket_frames_need_a_transport_that_carries_them {
        use super::*;

        fn config_with_agent(agent_body: &str) -> String {
            format!(
                "system {{\n  workers 2\n}}\n\
                 listeners {{\n  listener \"http\" {{\n    address \"127.0.0.1:8080\"\n  }}\n}}\n\
                 upstreams {{\n  upstream \"b\" {{\n    target \"127.0.0.1:9000\"\n  }}\n}}\n\
                 routes {{\n  route \"r\" {{\n    matches {{\n      path-prefix \"/\"\n    }}\n\
                 \x20   upstream \"b\"\n  }}\n}}\n\
                 agents {{\n  agent \"ws-filter\" {{\n    type \"custom\"\n{agent_body}\n  }}\n}}\n"
            )
        }

        const GRPC: &str = "    grpc address=\"http://127.0.0.1:50051\"";
        const UNIX: &str = "    unix-socket \"/tmp/ws-filter.sock\"";

        fn rejection(transport: &str, events: &str) -> String {
            let kdl = config_with_agent(&format!("{transport}\n    events {events}"));
            let config = Config::from_kdl(&kdl).expect("should parse");
            config
                .validate()
                .expect_err("an agent that cannot receive frames must not validate")
                .to_string()
        }

        fn accepted(transport: &str, events: &str) {
            let kdl = config_with_agent(&format!("{transport}\n    events {events}"));
            let config = Config::from_kdl(&kdl).expect("should parse");
            assert!(config.validate().is_ok(), "{:?}", config.validate());
        }

        #[test]
        fn a_grpc_agent_subscribed_to_websocket_frames_is_rejected() {
            let message = rejection(GRPC, "\"request-headers\" \"websocket-frame\"");
            for expected in [
                "Agent 'ws-filter'",
                "grpc",
                "does not send WebSocket frames over",
                "websocket-frame",
                "unix-socket",
            ] {
                assert!(
                    message.contains(expected),
                    "error should contain {expected:?}, got: {message}"
                );
            }
        }

        /// The event has four spellings; all of them are the same event.
        #[test]
        fn every_spelling_of_the_event_is_rejected() {
            for spelling in [
                "websocket-frame",
                "websocket_frame",
                "web-socket-frame",
                "web_socket_frame",
            ] {
                let message = rejection(GRPC, &format!("\"{spelling}\""));
                assert!(
                    message.contains("Agent 'ws-filter'"),
                    "{spelling}: {message}"
                );
            }
        }

        #[test]
        fn a_grpc_agent_without_the_event_is_accepted() {
            accepted(
                GRPC,
                "\"request-headers\" \"request-body\" \"response-headers\" \"log\"",
            );
        }

        /// The default events are `request-headers` only.
        #[test]
        fn a_grpc_agent_with_the_default_events_is_accepted() {
            let kdl = config_with_agent(GRPC);
            let config = Config::from_kdl(&kdl).expect("should parse");
            assert!(config.validate().is_ok(), "{:?}", config.validate());
        }

        #[test]
        fn a_unix_socket_agent_subscribed_to_websocket_frames_is_accepted() {
            accepted(UNIX, "\"request-headers\" \"websocket-frame\"");
        }

        /// An `http` agent is refused for its transport, whatever its events
        /// (`the_http_transport_is_refused`); this check adds nothing to it.
        #[test]
        fn an_http_agent_gets_the_transport_error_only() {
            let message = rejection(
                "    http url=\"http://127.0.0.1:8080\"",
                "\"request-headers\" \"websocket-frame\"",
            );
            assert!(message.contains("uses the http transport"), "{message}");
            assert!(
                !message.contains("subscribes to websocket-frame"),
                "{message}"
            );
        }

        /// The document of `config_with_agent(UNIX)` with the agent `agent` in a
        /// namespace `api` and in its service `users`.
        fn with_scoped_agent(agent: &str) -> String {
            format!(
                "{}namespace \"api\" {{\n  agents {{\n{agent}\n  }}\n  \
                 service \"users\" {{\n    agents {{\n{agent}\n    }}\n  }}\n}}\n",
                config_with_agent(UNIX)
            )
        }

        const SCOPED_GRPC_AGENT: &str = "agent \"scoped-ws\" {\n type \"custom\"\n \
             grpc address=\"http://127.0.0.1:50051\"\n events \"websocket-frame\"\n }";
        const SCOPED_UNIX_AGENT: &str = "agent \"scoped-ws\" {\n type \"custom\"\n \
             unix-socket \"/tmp/scoped-ws.sock\"\n events \"websocket-frame\"\n }";

        /// Namespace and service agents are agents too.
        #[test]
        fn namespace_and_service_agents_are_checked() {
            let config =
                Config::from_kdl(&with_scoped_agent(SCOPED_GRPC_AGENT)).expect("should parse");
            let message = config
                .validate()
                .expect_err("scoped agents are checked too")
                .to_string();
            assert!(
                message.contains("Agent 'scoped-ws' in namespace 'api'"),
                "{message}"
            );
            assert!(
                message.contains("Agent 'scoped-ws' in service 'api:users'"),
                "{message}"
            );

            let config =
                Config::from_kdl(&with_scoped_agent(SCOPED_UNIX_AGENT)).expect("should parse");
            assert!(config.validate().is_ok(), "{:?}", config.validate());
        }

        /// `ConfigManager` validates the lowered configuration, where the
        /// agents of namespaces and services are at the top level under their
        /// qualified ids and no longer in the namespaces. Each is reported
        /// once, by that id.
        #[test]
        fn a_lowered_configuration_reports_each_scoped_agent_once() {
            let lowered = Config::from_kdl(&with_scoped_agent(SCOPED_GRPC_AGENT))
                .expect("should parse")
                .lower_scopes();
            let message = lowered
                .validate()
                .expect_err("the lowered configuration is checked too")
                .to_string();
            assert_eq!(
                message.matches("subscribes to websocket-frame").count(),
                2,
                "one error for each of the two agents: {message}"
            );
            for id in ["Agent 'api:scoped-ws'", "Agent 'api:users:scoped-ws'"] {
                assert_eq!(message.matches(id).count(), 1, "{id}: {message}");
            }

            let lowered = Config::from_kdl(&with_scoped_agent(SCOPED_UNIX_AGENT))
                .expect("should parse")
                .lower_scopes();
            assert!(lowered.validate().is_ok(), "{:?}", lowered.validate());
        }

        /// The agent pool uses a `grpc` address as a Unix socket when it starts
        /// with `unix:` or `/`, or ends with `.sock`, and the agent is then
        /// sent frames. Each form alone is enough.
        #[test]
        fn a_grpc_agent_whose_address_is_used_as_a_unix_socket_is_accepted() {
            for address in [
                "unix:/run/ws-filter.sock",
                "unix:ws-filter",
                "/run/ws-filter",
                "ws-filter.sock",
            ] {
                accepted(
                    &format!("    grpc address=\"{address}\""),
                    "\"websocket-frame\"",
                );
            }
        }

        #[test]
        fn a_grpc_agent_with_a_network_address_is_rejected() {
            for address in [
                "http://127.0.0.1:50051",
                "https://agent.internal:50051",
                "127.0.0.1:50051",
                "localhost:50051",
                "unix",
                // `.sock` and `unix:` inside the address, not at its ends.
                "http://127.0.0.1:50051/x.sock/y",
                "http://127.0.0.1:50051/unix:x",
            ] {
                let message = rejection(
                    &format!("    grpc address=\"{address}\""),
                    "\"websocket-frame\"",
                );
                assert!(
                    message.contains("Agent 'ws-filter'"),
                    "{address}: {message}"
                );
            }
        }

        /// A configuration read from JSON gets the same check.
        #[test]
        fn a_json_config_gets_the_same_check() {
            let kdl = config_with_agent(&format!("{UNIX}\n    events \"websocket-frame\""));
            let mut value = serde_json::to_value(Config::from_kdl(&kdl).expect("parses")).unwrap();
            Config::from_json(&value.to_string())
                .expect("loads")
                .validate()
                .expect("a unix-socket agent may subscribe");

            value["agents"][0]["transport"] =
                serde_json::json!({ "grpc": { "address": "http://127.0.0.1:50051", "tls": null } });
            let error = Config::from_json(&value.to_string())
                .expect("loads")
                .validate()
                .expect_err("a gRPC agent may not")
                .to_string();
            assert!(
                error.contains("does not send WebSocket frames over"),
                "{error}"
            );
        }

        /// So does one read from TOML.
        #[test]
        fn a_toml_config_gets_the_same_check() {
            let load = |transport: &str| {
                let kdl =
                    config_with_agent(&format!("{transport}\n    events \"websocket-frame\""));
                let toml = toml::to_string(&Config::from_kdl(&kdl).expect("parses"))
                    .expect("serializes to toml");
                Config::from_toml(&toml).expect("toml loads")
            };
            load(UNIX)
                .validate()
                .expect("a unix-socket agent may subscribe");
            let error = load(GRPC)
                .validate()
                .expect_err("a gRPC agent may not")
                .to_string();
            assert!(
                error.contains("does not send WebSocket frames over"),
                "{error}"
            );
        }
    }

    /// The proxy never connects to an agent served over `http`: the agent
    /// protocol has no HTTP transport. The configuration loaded, startup
    /// logged `Failed to initialize agent`, and every call to the agent then
    /// failed and followed the agent filter's `failure-mode`.
    mod the_http_transport_is_refused {
        use super::*;

        /// A document with the agent `remote` written with `agent_body`, and,
        /// with `filter`, an agent filter on the route that uses it.
        fn config_with_agent(agent_body: &str, filter: bool) -> String {
            let (route_filter, filters) = if filter {
                (
                    "    filters \"remote-filter\"\n",
                    "filters {\n  filter \"remote-filter\" {\n    type \"agent\"\n\
                     \x20   agent \"remote\"\n    failure-mode \"closed\"\n  }\n}\n",
                )
            } else {
                ("", "")
            };
            format!(
                "system {{\n  workers 2\n}}\n\
                 listeners {{\n  listener \"http\" {{\n    address \"127.0.0.1:8080\"\n  }}\n}}\n\
                 upstreams {{\n  upstream \"b\" {{\n    target \"127.0.0.1:9000\"\n  }}\n}}\n\
                 routes {{\n  route \"r\" {{\n    matches {{\n      path-prefix \"/\"\n    }}\n\
                 \x20   upstream \"b\"\n{route_filter}  }}\n}}\n\
                 {filters}\
                 agents {{\n  agent \"remote\" {{\n    type \"custom\"\n{agent_body}\n  }}\n}}\n"
            )
        }

        const HTTP: &str = "    http url=\"http://127.0.0.1:8080/agent\"";

        fn rejection(kdl: &str) -> String {
            let config = Config::from_kdl(kdl).expect("should parse");
            config
                .validate()
                .expect_err("an http agent must not validate")
                .to_string()
        }

        #[test]
        fn an_http_agent_used_by_a_filter_is_rejected() {
            let message = rejection(&config_with_agent(HTTP, true));
            for expected in [
                "Agent 'remote'",
                "uses the http transport",
                "never connects",
                "failure-mode",
                "unix-socket or grpc",
            ] {
                assert!(
                    message.contains(expected),
                    "error should contain {expected:?}, got: {message}"
                );
            }
        }

        /// An agent no filter uses can never be used either.
        #[test]
        fn an_http_agent_no_filter_uses_is_rejected() {
            let message = rejection(&config_with_agent(HTTP, false));
            assert!(message.contains("Agent 'remote'"), "{message}");
            assert!(message.contains("uses the http transport"), "{message}");
        }

        /// The other ways of writing the transport are the same transport.
        #[test]
        fn every_form_of_the_http_transport_is_rejected() {
            for transport in [
                "    http \"http://127.0.0.1:8080/agent\"",
                "    http {\n      url \"http://127.0.0.1:8080/agent\"\n    }",
                "    http url=\"https://agent.internal:8443/agent\" {\n      tls {\n        \
                 ca-cert \"/tmp/agent-ca.crt\"\n      }\n    }",
            ] {
                let message = rejection(&config_with_agent(transport, true));
                assert!(
                    message.contains("uses the http transport"),
                    "{transport}: {message}"
                );
            }
        }

        #[test]
        fn unix_socket_and_grpc_agents_are_accepted() {
            for transport in [
                "    unix-socket \"/tmp/remote.sock\"",
                "    grpc address=\"http://127.0.0.1:50051\"",
            ] {
                let config =
                    Config::from_kdl(&config_with_agent(transport, true)).expect("should parse");
                assert!(
                    config.validate().is_ok(),
                    "{transport}: {:?}",
                    config.validate()
                );
            }
        }

        /// The document of `config_with_agent` with a unix-socket agent, and
        /// the agent `agent` in a namespace `api` and in its service `users`.
        fn with_scoped_agent(agent: &str) -> String {
            format!(
                "{}namespace \"api\" {{\n  agents {{\n{agent}\n  }}\n  \
                 service \"users\" {{\n    agents {{\n{agent}\n    }}\n  }}\n}}\n",
                config_with_agent("    unix-socket \"/tmp/remote.sock\"", false)
            )
        }

        const SCOPED_HTTP_AGENT: &str = "agent \"scoped\" {\n type \"custom\"\n \
             http url=\"http://127.0.0.1:8080/agent\"\n }";

        /// Namespace and service agents are agents too.
        #[test]
        fn namespace_and_service_agents_are_checked() {
            let message = rejection(&with_scoped_agent(SCOPED_HTTP_AGENT));
            for id in [
                "Agent 'scoped' in namespace 'api'",
                "Agent 'scoped' in service 'api:users'",
            ] {
                assert!(message.contains(id), "{id}: {message}");
            }
        }

        /// `ConfigManager` validates the lowered configuration, where the
        /// agents of namespaces and services are at the top level under their
        /// qualified ids. Each is reported once, by that id.
        #[test]
        fn a_lowered_configuration_reports_each_scoped_agent_once() {
            let lowered = Config::from_kdl(&with_scoped_agent(SCOPED_HTTP_AGENT))
                .expect("should parse")
                .lower_scopes();
            let message = lowered
                .validate()
                .expect_err("the lowered configuration is checked too")
                .to_string();
            assert_eq!(
                message.matches("uses the http transport").count(),
                2,
                "one error for each of the two agents: {message}"
            );
            for id in ["Agent 'api:scoped'", "Agent 'api:users:scoped'"] {
                assert_eq!(message.matches(id).count(), 1, "{id}: {message}");
            }
        }

        /// A configuration read from JSON gets the same check.
        #[test]
        fn a_json_config_gets_the_same_check() {
            let kdl = config_with_agent("    unix-socket \"/tmp/remote.sock\"", true);
            let mut value = serde_json::to_value(Config::from_kdl(&kdl).expect("parses")).unwrap();
            value["agents"][0]["transport"] = serde_json::json!({
                "http": { "url": "http://127.0.0.1:8080/agent", "tls": null }
            });
            let error = Config::from_json(&value.to_string())
                .expect("loads")
                .validate()
                .expect_err("an http agent may not load")
                .to_string();
            assert!(error.contains("uses the http transport"), "{error}");
        }
    }

    /// The proxy sends no guardrail inspection to a gRPC agent, so a guardrail
    /// that names one made every call a failed call: the guardrail's
    /// `failure-mode "closed"` refused every request with `503`, `"open"`
    /// forwarded every request unchecked, and nothing said so when the
    /// configuration loaded.
    mod a_guardrail_needs_an_agent_over_a_transport_that_carries_it {
        use super::*;

        const GRPC: &str = "grpc address=\"http://127.0.0.1:50051\"";
        const UNIX: &str = "unix-socket \"/tmp/guard.sock\"";

        /// An agent block.
        fn agent(id: &str, transport: &str) -> String {
            format!("    agent \"{id}\" {{\n      type \"guardrail\"\n      {transport}\n    }}\n")
        }

        /// An inference route whose `guardrails` block is `guardrails`.
        fn route(id: &str, guardrails: &str) -> String {
            format!(
                "    route \"{id}\" {{\n      matches {{ path-prefix \"/{id}\" }}\n      \
                 upstream \"b\"\n      service-type \"inference\"\n      inference {{\n        \
                 provider \"generic\"\n        guardrails {{\n          {guardrails}\n        \
                 }}\n      }}\n    }}\n"
            )
        }

        fn prompt(agent: &str) -> String {
            format!("prompt-injection {{ enabled #true; agent \"{agent}\" }}")
        }

        fn pii(agent: &str, action: &str) -> String {
            format!("pii-detection {{ enabled #true; agent \"{agent}\"; action \"{action}\" }}")
        }

        /// A document with the given top-level routes and agents, and `rest`
        /// after them: filters, namespaces.
        fn document(routes: &str, agents: &str, rest: &str) -> String {
            format!(
                "system {{\n  workers 2\n}}\n\
                 listeners {{\n  listener \"http\" {{\n    address \"127.0.0.1:8080\"\n  }}\n}}\n\
                 upstreams {{\n  upstream \"b\" {{\n    target \"127.0.0.1:9000\"\n  }}\n}}\n\
                 routes {{\n{routes}}}\nagents {{\n{agents}}}\n{rest}"
            )
        }

        /// The document with one route `chat` and one agent `guard`.
        fn simple(guardrails: &str, transport: &str) -> String {
            document(&route("chat", guardrails), &agent("guard", transport), "")
        }

        fn rejection(kdl: &str) -> String {
            Config::from_kdl(kdl)
                .expect("should parse")
                .validate()
                .expect_err("a guardrail whose agent cannot be sent inspections must not validate")
                .to_string()
        }

        /// The document validates as written and as lowered.
        fn accepted(kdl: &str) {
            let config = Config::from_kdl(kdl).expect("should parse");
            assert!(config.validate().is_ok(), "{:?}", config.validate());
            let lowered = config.lower_scopes();
            assert!(lowered.validate().is_ok(), "{:?}", lowered.validate());
        }

        fn reports(message: &str) -> usize {
            message.matches("guardrail with agent").count()
        }

        #[test]
        fn a_grpc_agent_of_the_prompt_guardrail_is_refused() {
            let message = rejection(&simple(&prompt("guard"), GRPC));
            for expected in [
                "Route 'chat'",
                "`prompt-injection` guardrail",
                "agent 'guard'",
                "grpc",
                "does not send guardrail inspections over grpc",
                "failure-mode",
                "503",
                "unchecked",
                "unix-socket",
            ] {
                assert!(
                    message.contains(expected),
                    "error should contain {expected:?}, got: {message}"
                );
            }
            assert_eq!(reports(&message), 1, "{message}");
        }

        #[test]
        fn a_grpc_agent_of_the_pii_guardrail_is_refused() {
            let message = rejection(&simple(&pii("guard", "block"), GRPC));
            for expected in [
                "Route 'chat'",
                "`pii-detection` guardrail",
                "agent 'guard'",
                "failure-mode",
                "503",
                "unix-socket",
            ] {
                assert!(
                    message.contains(expected),
                    "error should contain {expected:?}, got: {message}"
                );
            }
            assert_eq!(reports(&message), 1, "{message}");
        }

        /// A `pii-detection` that only logs checks streamed responses after
        /// they were sent; a failed check is logged, and `failure-mode` does
        /// not apply to it.
        #[test]
        fn a_pii_guardrail_that_only_logs_says_what_it_would_not_check() {
            let message = rejection(&simple(&pii("guard", "log"), GRPC));
            assert!(
                message.contains("no streamed response of the route would be checked"),
                "{message}"
            );
            assert!(message.contains("does not apply"), "{message}");
            assert!(!message.contains("503"), "{message}");
        }

        #[test]
        fn a_guardrail_that_is_not_enabled_is_accepted() {
            accepted(&simple(
                "prompt-injection { enabled #false; agent \"guard\" }\n          \
                 pii-detection { enabled #false; agent \"guard\"; action \"block\" }",
                GRPC,
            ));
        }

        /// Only an enabled guardrail is looked at: of two guardrails that name
        /// a gRPC agent, the one that is not enabled adds nothing.
        #[test]
        fn only_the_enabled_guardrail_is_reported() {
            let message = rejection(&simple(
                "prompt-injection { enabled #false; agent \"guard\" }\n          \
                 pii-detection { enabled #true; agent \"guard\"; action \"block\" }",
                GRPC,
            ));
            assert_eq!(reports(&message), 1, "{message}");
            assert!(message.contains("`pii-detection` guardrail"), "{message}");
        }

        /// An agent that only a filter uses may be served over gRPC, whatever
        /// other guardrails the route has.
        #[test]
        fn a_grpc_agent_that_only_a_filter_uses_is_accepted() {
            let route = "    route \"chat\" {\n      matches { path-prefix \"/\" }\n      \
                         upstream \"b\"\n      filters \"moderate\"\n      \
                         service-type \"inference\"\n      inference {\n        \
                         provider \"generic\"\n        guardrails {\n          \
                         prompt-injection { enabled #true; agent \"guard\" }\n        }\n      }\n    }\n";
            let kdl = document(
                route,
                &(agent("guard", UNIX) + &agent("moderator", GRPC)),
                "filters {\n  filter \"moderate\" {\n    type \"agent\"\n    \
                 agent \"moderator\"\n    failure-mode \"closed\"\n  }\n}\n",
            );
            accepted(&kdl);
        }

        #[test]
        fn a_unix_socket_agent_is_accepted() {
            accepted(&simple(
                &format!("{}\n          {}", prompt("guard"), pii("guard", "block")),
                UNIX,
            ));
        }

        /// The agent pool uses a `grpc` address as a Unix socket when it starts
        /// with `unix:` or `/`, or ends with `.sock`, and the agent is then sent
        /// guardrail inspections.
        #[test]
        fn a_grpc_agent_whose_address_is_used_as_a_unix_socket_is_accepted() {
            for address in [
                "unix:/run/guard.sock",
                "unix:guard",
                "/run/guard",
                "guard.sock",
            ] {
                accepted(&simple(
                    &format!("{}\n          {}", prompt("guard"), pii("guard", "block")),
                    &format!("grpc address=\"{address}\""),
                ));
            }
        }

        #[test]
        fn a_grpc_agent_with_a_network_address_is_refused() {
            for address in [
                "http://127.0.0.1:50051",
                "https://agent.internal:50051",
                "127.0.0.1:50051",
                "localhost:50051",
                // `.sock` and `unix:` inside the address, not at its ends.
                "http://127.0.0.1:50051/x.sock/y",
                "http://127.0.0.1:50051/unix:x",
            ] {
                let message = rejection(&simple(
                    &prompt("guard"),
                    &format!("grpc address=\"{address}\""),
                ));
                assert_eq!(reports(&message), 1, "{address}: {message}");
            }
        }

        /// An `http` agent is refused for its transport alone
        /// (`the_http_transport_is_refused`); this check adds nothing to it.
        #[test]
        fn an_http_agent_gets_the_transport_error_only() {
            let message = rejection(&simple(
                &prompt("guard"),
                "http url=\"http://127.0.0.1:8080/agent\"",
            ));
            assert!(message.contains("uses the http transport"), "{message}");
            assert_eq!(reports(&message), 0, "{message}");
        }

        /// A name that resolves to no agent is the reference error's to report.
        #[test]
        fn a_name_that_resolves_to_no_agent_gets_the_reference_error_only() {
            let message = rejection(&simple(&prompt("missing"), GRPC));
            assert!(message.contains("agent 'missing'"), "{message}");
            assert!(message.contains("doesn't exist"), "{message}");
            assert_eq!(reports(&message), 0, "{message}");
        }

        /// Each guardrail of each route that names the agent is reported, with
        /// its route: what happens to a request is that guardrail's setting,
        /// and the route is where the operator looks. Changing the agent's
        /// transport clears them all.
        #[test]
        fn each_enabled_guardrail_that_names_the_agent_is_reported_with_its_route() {
            let routes = route(
                "chat",
                &format!("{}\n          {}", prompt("guard"), pii("guard", "block")),
            ) + &route("embed", &prompt("guard"));
            let message = rejection(&document(&routes, &agent("guard", GRPC), ""));
            assert_eq!(reports(&message), 3, "{message}");
            assert_eq!(message.matches("Route 'chat'").count(), 2, "{message}");
            assert_eq!(message.matches("Route 'embed'").count(), 1, "{message}");
        }

        /// The document of `simple` with a namespace `api` and its service
        /// `users`, each with a route and an agent of its own.
        fn scoped(ns_transport: &str, svc_transport: &str) -> String {
            let namespaces = format!(
                "namespace \"api\" {{\n  agents {{\n{}  }}\n  routes {{\n{}  }}\n  \
                 service \"users\" {{\n    agents {{\n{}    }}\n    routes {{\n{}    }}\n  }}\n}}\n",
                agent("ns-guard", ns_transport),
                route("chat", &prompt("ns-guard")),
                agent("svc-guard", svc_transport),
                route("chat", &pii("svc-guard", "block")),
            );
            document(
                &route("chat", &prompt("guard")),
                &agent("guard", UNIX),
                &namespaces,
            )
        }

        /// Namespace and service routes are routes too.
        #[test]
        fn namespace_and_service_routes_are_checked() {
            let message = rejection(&scoped(GRPC, GRPC));
            assert_eq!(reports(&message), 2, "{message}");
            for place in [
                "Route 'chat' in namespace 'api' enables the `prompt-injection` guardrail \
                 with agent 'ns-guard'",
                "Route 'chat' in service 'api:users' enables the `pii-detection` guardrail \
                 with agent 'svc-guard'",
            ] {
                assert!(message.contains(place), "{place}: {message}");
            }

            accepted(&scoped(UNIX, UNIX));
            // Each one alone.
            assert_eq!(reports(&rejection(&scoped(GRPC, UNIX))), 1);
            assert_eq!(reports(&rejection(&scoped(UNIX, GRPC))), 1);
        }

        /// `ConfigManager` validates the lowered configuration, where the
        /// agents of namespaces and services are at the top level under their
        /// qualified ids, and the routes name them by those ids. Each
        /// reference is reported once, with the id it names.
        #[test]
        fn a_lowered_configuration_reports_each_reference_once() {
            let lowered = Config::from_kdl(&scoped(GRPC, GRPC))
                .expect("should parse")
                .lower_scopes();
            let message = lowered
                .validate()
                .expect_err("the lowered configuration is checked too")
                .to_string();
            assert_eq!(reports(&message), 2, "{message}");
            for id in ["agent 'api:ns-guard'", "agent 'api:users:svc-guard'"] {
                assert_eq!(message.matches(id).count(), 1, "{id}: {message}");
            }

            let lowered = Config::from_kdl(&scoped(UNIX, UNIX))
                .expect("should parse")
                .lower_scopes();
            assert!(lowered.validate().is_ok(), "{:?}", lowered.validate());
        }

        /// A document with a top-level route `top` that names `top_ref`, and a
        /// route `chat` in the namespace `api` that names `api_ref`. The agent
        /// `guard` is defined at the top level, in `api`, and in `shared`, a
        /// namespace that exports it, each with its transport; `None` leaves
        /// it out.
        fn resolution_document(
            (top_agent, api_agent, shared_agent): (Option<&str>, Option<&str>, Option<&str>),
            (top_ref, api_ref): (&str, &str),
        ) -> String {
            let agents = |transport: Option<&str>| {
                transport.map_or(String::new(), |t| {
                    format!("  agents {{\n{}  }}\n", agent("guard", t))
                })
            };
            let exports = shared_agent.map_or("", |_| "  exports {\n    agents \"guard\"\n  }\n");
            let rest = format!(
                "namespace \"api\" {{\n{}  routes {{\n{}  }}\n}}\n\
                 namespace \"shared\" {{\n{}{exports}}}\n",
                agents(api_agent),
                route("chat", &prompt(api_ref)),
                agents(shared_agent),
            );
            document(
                &route("top", &prompt(top_ref)),
                &top_agent.map_or(String::new(), |t| agent("guard", t)),
                &rest,
            )
        }

        /// A route finds its agent as lowering does: its own scope's first,
        /// then what namespaces export, then the top level's, and a qualified
        /// id names exactly one. The configuration is refused, or accepted, the
        /// same way after it is lowered.
        #[test]
        fn a_name_finds_the_agent_lowering_resolves_it_to() {
            // (top-level, `api` and `shared` agents), (the two routes' names),
            // how many of the two routes are refused, and why.
            let cases = [
                (
                    (Some(GRPC), Some(UNIX), None),
                    ("guard", "guard"),
                    1,
                    "a namespace route is given the namespace's agent, not the top level's",
                ),
                (
                    (Some(UNIX), Some(GRPC), None),
                    ("guard", "guard"),
                    1,
                    "a top-level route is not given the namespace's agent",
                ),
                (
                    (Some(GRPC), None, None),
                    ("guard", "guard"),
                    2,
                    "a namespace route is given the top level's agent when it has none",
                ),
                (
                    (None, None, Some(GRPC)),
                    ("shared:guard", "guard"),
                    2,
                    "an exported agent, by its qualified id and by its name",
                ),
                (
                    (Some(UNIX), None, Some(GRPC)),
                    ("guard", "guard"),
                    1,
                    "an exported agent comes before the top level's, in a namespace",
                ),
                (
                    (Some(GRPC), None, Some(UNIX)),
                    ("guard", "guard"),
                    1,
                    "the top level's agent is not the exported one, at the top level",
                ),
                (
                    (Some(UNIX), Some(GRPC), None),
                    ("api:guard", "guard"),
                    2,
                    "a qualified id names the namespace's agent",
                ),
                (
                    (Some(GRPC), Some(UNIX), None),
                    ("api:guard", "guard"),
                    0,
                    "a qualified id does not name the top level's agent",
                ),
            ];
            let reported = |config: &Config| {
                config
                    .validate()
                    .err()
                    .map_or(0, |error| reports(&error.to_string()))
            };
            for (agents, references, expected, what) in cases {
                let config = Config::from_kdl(&resolution_document(agents, references))
                    .expect("should parse");
                assert_eq!(reported(&config), expected, "as written: {what}");
                assert_eq!(
                    reported(&config.lower_scopes()),
                    expected,
                    "lowered: {what}"
                );
                if expected == 0 {
                    assert!(config.validate().is_ok(), "as written: {what}");
                    assert!(config.lower_scopes().validate().is_ok(), "lowered: {what}");
                }
            }
        }

        /// A configuration read from JSON gets the same check.
        #[test]
        fn a_json_config_gets_the_same_check() {
            let kdl = simple(&prompt("guard"), UNIX);
            let mut value = serde_json::to_value(Config::from_kdl(&kdl).expect("parses")).unwrap();
            Config::from_json(&value.to_string())
                .expect("loads")
                .validate()
                .expect("a unix-socket agent may serve a guardrail");

            value["agents"][0]["transport"] =
                serde_json::json!({ "grpc": { "address": "http://127.0.0.1:50051", "tls": null } });
            let error = Config::from_json(&value.to_string())
                .expect("loads")
                .validate()
                .expect_err("a gRPC agent may not")
                .to_string();
            assert!(
                error.contains("does not send guardrail inspections over grpc"),
                "{error}"
            );
        }
    }

    /// `min-version` above `max-version` leaves no protocol to serve. The
    /// proxy used to log a warning and enable both TLS 1.2 and 1.3.
    mod tls_version_range {
        use super::*;
        use zentinel_common::types::TlsVersion;

        fn tls_block(versions: &str) -> String {
            format!("tls {{\n cert-file \"/tmp/x.crt\"\n key-file \"/tmp/x.key\"\n {versions}\n }}")
        }

        /// A document with one `https` listener at the top level.
        fn kdl_with_versions(versions: &str) -> String {
            format!(
                "system {{\n  workers 2\n}}\n\
                 listeners {{\n  listener \"https\" {{\n    address \"127.0.0.1:8443\"\n\
                 \x20   protocol \"https\"\n    {}\n  }}\n}}\n\
                 upstreams {{\n  upstream \"b\" {{\n    target \"127.0.0.1:9000\"\n  }}\n}}\n\
                 routes {{\n  route \"r\" {{\n    matches {{\n      path-prefix \"/\"\n    }}\n\
                 \x20   upstream \"b\"\n  }}\n}}\n",
                tls_block(versions)
            )
        }

        /// A document whose `https` listener sits inside a namespace's
        /// `listeners` block.
        fn kdl_with_namespace_listener(versions: &str) -> String {
            format!(
                "schema-version \"1.0\"\nsystem {{ worker-threads 1 }}\n\
                 listeners {{ listener \"public\" {{ address \"127.0.0.1:19480\" }} }}\n\
                 namespace \"ns\" {{\n  listeners {{\n    listener \"ns-https\" {{\n\
                 \x20     address \"127.0.0.1:19481\"\n      protocol \"https\"\n      {}\n\
                 \x20   }}\n  }}\n}}\n",
                tls_block(versions)
            )
        }

        /// A document whose `https` listener is a service's `listener` block.
        fn kdl_with_service_listener(versions: &str) -> String {
            format!(
                "schema-version \"1.0\"\nsystem {{ worker-threads 1 }}\n\
                 listeners {{ listener \"public\" {{ address \"127.0.0.1:19480\" }} }}\n\
                 namespace \"ns\" {{\n  service \"svc\" {{\n    listener {{\n\
                 \x20     id \"svc-https\"\n      address \"127.0.0.1:19481\"\n\
                 \x20     protocol \"https\"\n      {}\n    }}\n  }}\n}}\n",
                tls_block(versions)
            )
        }

        fn config_with_versions(versions: &str) -> Config {
            Config::from_kdl(&kdl_with_versions(versions)).expect("should parse")
        }

        /// A config built from values instead of parsed from KDL, as JSON, TOML
        /// and code build one.
        fn config_with_range(min: TlsVersion, max: Option<TlsVersion>) -> Config {
            let mut config = config_with_versions("");
            let tls = config.listeners[0]
                .tls
                .as_mut()
                .expect("the listener has a tls block");
            tls.min_version = min;
            tls.max_version = max;
            config
        }

        const EMPTY_RANGE: &str = "min-version \"1.3\"\n max-version \"1.2\"";

        #[test]
        fn a_min_version_above_the_max_version_is_rejected_by_validate() {
            let config = config_with_range(TlsVersion::Tls13, Some(TlsVersion::Tls12));
            let message = config
                .validate()
                .expect_err("an empty version range must not validate")
                .to_string();
            assert!(
                message.contains("'https'")
                    && message.contains("min-version")
                    && message.contains("max-version")
                    && message.contains("TLS1.3")
                    && message.contains("TLS1.2"),
                "the error should name the listener, both settings and both versions, got: {message}"
            );
        }

        #[test]
        fn every_other_range_validates() {
            for min in [TlsVersion::Tls12, TlsVersion::Tls13] {
                for max in [None, Some(TlsVersion::Tls12), Some(TlsVersion::Tls13)] {
                    if min == TlsVersion::Tls13 && max == Some(TlsVersion::Tls12) {
                        continue;
                    }
                    let config = config_with_range(min, max);
                    assert!(
                        config.validate().is_ok(),
                        "{min:?}..{max:?} should validate: {:?}",
                        config.validate()
                    );
                }
            }
        }

        #[test]
        fn ranges_with_at_least_one_version_are_accepted_from_kdl() {
            for versions in [
                "",
                "min-version \"1.2\"",
                "min-version \"1.3\"",
                "max-version \"1.2\"",
                "max-version \"1.3\"",
                "min-version \"1.2\"\n max-version \"1.3\"",
                "min-version \"1.2\"\n max-version \"1.2\"",
                "min-version \"1.3\"\n max-version \"1.3\"",
            ] {
                let config = config_with_versions(versions);
                assert!(
                    config.validate().is_ok(),
                    "{versions:?} should validate: {:?}",
                    config.validate()
                );
            }
        }

        /// Whatever the spelling, KDL stops at load; this is what `zentinel test`
        /// and a reload run.
        #[test]
        fn a_min_version_above_the_max_version_does_not_load_from_kdl() {
            for versions in [
                EMPTY_RANGE,
                "min-version \"TLSv1.3\"\n max-version \"tls1.2\"",
            ] {
                let message = format!(
                    "{:#}",
                    Config::from_kdl(&kdl_with_versions(versions))
                        .expect_err(&format!("{versions:?} should not load"))
                );
                assert!(
                    message.contains("'https'") && message.contains("max-version"),
                    "the error should name the listener and the setting, got: {message}"
                );
            }
        }

        /// A namespace's or a service's listener is lowered after `validate`
        /// runs, so the check has to happen when it is parsed.
        #[test]
        fn a_namespace_listener_with_an_empty_range_does_not_load() {
            Config::from_kdl(&kdl_with_namespace_listener("min-version \"1.3\""))
                .expect("a valid range in a namespace listener loads");
            let message = format!(
                "{:#}",
                Config::from_kdl(&kdl_with_namespace_listener(EMPTY_RANGE))
                    .expect_err("an empty range in a namespace listener must not load")
            );
            assert!(message.contains("'ns-https'"), "{message}");
        }

        #[test]
        fn a_service_listener_with_an_empty_range_does_not_load() {
            Config::from_kdl(&kdl_with_service_listener("min-version \"1.3\""))
                .expect("a valid range in a service listener loads");
            let message = format!(
                "{:#}",
                Config::from_kdl(&kdl_with_service_listener(EMPTY_RANGE))
                    .expect_err("an empty range in a service listener must not load")
            );
            assert!(message.contains("'svc-https'"), "{message}");
        }
    }

    #[test]
    fn listener_referencing_unknown_namespace_fails_validation() {
        let kdl = r#"
            schema-version "1.0"
            system { worker-threads 0 }
            listeners {
                listener "admin" {
                    address "127.0.0.1:9000"
                    namespace "ghost"
                }
            }
            routes {
                route "api" {
                    matches { path-prefix "/" }
                    upstream "backend"
                }
            }
            upstreams {
                upstream "backend" {
                    target "127.0.0.1:3000"
                }
            }
        "#;
        let config = crate::Config::from_kdl(kdl).expect("config parses");
        assert!(
            config.validate().is_err(),
            "listener referencing an undefined namespace must fail validation"
        );
    }

    #[test]
    fn listener_with_defined_namespace_passes_validation() {
        let kdl = r#"
            schema-version "1.0"
            system { worker-threads 0 }
            listeners {
                listener "public" {
                    address "0.0.0.0:8080"
                }
                listener "admin" {
                    address "127.0.0.1:9000"
                    namespace "ops"
                }
            }
            routes {
                route "api" {
                    matches { path-prefix "/" }
                    upstream "backend"
                }
            }
            upstreams {
                upstream "backend" {
                    target "127.0.0.1:3000"
                }
            }
            namespace "ops" {
                routes {
                    route "metrics" {
                        matches { path "/metrics" }
                        service-type "builtin"
                        builtin-handler "metrics"
                    }
                }
            }
        "#;
        let config = crate::Config::from_kdl(kdl).expect("config parses");
        assert!(
            config.validate().is_ok(),
            "listener referencing a defined namespace must pass validation"
        );
    }

    fn test_upstream(id: &str) -> UpstreamConfig {
        UpstreamConfig {
            id: id.to_string(),
            targets: vec![UpstreamTarget {
                address: "127.0.0.1:8080".to_string(),
                weight: 1,
                max_requests: None,
                metadata: HashMap::new(),
            }],
            load_balancing: LoadBalancingAlgorithm::RoundRobin,
            sticky_session: None,
            health_check: None,
            circuit_breaker: None,
            connection_pool: ConnectionPoolConfig::default(),
            timeouts: UpstreamTimeouts::default(),
            tls: None,
            http_version: HttpVersionConfig::default(),
            discovery: None,
        }
    }

    fn test_route(id: &str, upstream: Option<&str>) -> RouteConfig {
        RouteConfig {
            id: id.to_string(),
            priority: Priority::NORMAL,
            matches: vec![MatchCondition::PathPrefix("/".to_string())],
            upstream: upstream.map(String::from),
            service_type: ServiceType::Web,
            policies: RoutePolicies::default(),
            filters: vec![],
            builtin_handler: None,
            purge_scope: None,
            waf_enabled: false,
            retry_policy: None,
            static_files: None,
            api_schema: None,
            error_pages: None,
            websocket: false,
            websocket_inspection: false,
            websocket_max_frame_size: crate::routes::DEFAULT_WEBSOCKET_MAX_FRAME_SIZE,
            inference: None,
            mcp: None,
            a2a: None,
            shadow: None,
            fallback: None,
        }
    }

    fn config_with_agent_block(agent_block: &str) -> crate::Config {
        let kdl = format!(
            r#"
            schema-version "1.0"
            system {{ worker-threads 0 }}
            listeners {{
                listener "public" {{
                    address "0.0.0.0:8080"
                }}
            }}
            routes {{
                route "api" {{
                    matches {{ path-prefix "/" }}
                    upstream "backend"
                }}
            }}
            upstreams {{
                upstream "backend" {{
                    target "127.0.0.1:3000"
                }}
            }}
            agents {{
                {agent_block}
            }}
        "#
        );
        crate::Config::from_kdl(&kdl).expect("config parses")
    }

    fn validation_errors(config: &crate::Config) -> String {
        match config.validate() {
            Ok(()) => String::new(),
            Err(e) => e.to_string(),
        }
    }

    #[test]
    fn duplicate_agent_ids_fail_validation() {
        let kdl = r#"
            schema-version "1.0"
            system { worker-threads 0 }
            listeners {
                listener "public" {
                    address "0.0.0.0:8080"
                }
            }
            routes {
                route "api" {
                    matches { path-prefix "/" }
                    upstream "backend"
                }
            }
            upstreams {
                upstream "backend" {
                    target "127.0.0.1:3000"
                }
            }
            agents {
                agent "waf" type="waf" {
                    unix-socket path="/tmp/waf-a.sock"
                }
                agent "waf" type="waf" {
                    unix-socket path="/tmp/waf-b.sock"
                }
            }
        "#;
        let err = crate::Config::from_kdl(kdl).unwrap_err();
        assert!(
            err.to_string().contains("Duplicate agent ID 'waf'"),
            "expected duplicate agent ID error, got: {err}"
        );
    }

    /// A namespace holding an agent `auth`, an upstream `backend` and a
    /// filter `check`, and a route in it listing `route_filter`.
    fn namespace_route_listing(route_filter: &str) -> String {
        format!(
            r#"
            schema-version "1.0"
            system {{ worker-threads 1 }}
            listeners {{
                listener "public" {{ address "127.0.0.1:19480"; }}
            }}
            namespace "api" {{
                upstreams {{
                    upstream "backend" {{ target "127.0.0.1:3001"; }}
                }}
                agents {{
                    agent "auth" {{
                        type "auth"
                        grpc address="http://127.0.0.1:50052"
                        events "request_headers"
                    }}
                }}
                filters {{
                    filter "check" {{ type "agent"; agent "auth"; }}
                }}
                routes {{
                    route "main" {{
                        matches {{ path-prefix "/api/"; }}
                        upstream "backend"
                        filters "{route_filter}"
                    }}
                }}
            }}
            "#
        )
    }

    /// As [`namespace_route_listing`], with the route in a service.
    fn service_route_listing(route_filter: &str) -> String {
        format!(
            r#"
            schema-version "1.0"
            system {{ worker-threads 1 }}
            listeners {{
                listener "public" {{ address "127.0.0.1:19480"; }}
            }}
            namespace "api" {{
                service "users" {{
                    upstreams {{
                        upstream "backend" {{ target "127.0.0.1:3001"; }}
                    }}
                    filters {{
                        filter "check" {{ type "rate-limit"; max-rps 5; }}
                    }}
                    routes {{
                        route "main" {{
                            matches {{ path-prefix "/users/"; }}
                            upstream "backend"
                            filters "{route_filter}"
                        }}
                    }}
                }}
            }}
            "#
        )
    }

    /// Parse and validate `kdl`, as loading a configuration file does.
    fn validated(kdl: &str) -> Result<(), String> {
        let config = crate::Config::from_kdl(kdl).expect("the configuration parses");
        config.validate().map_err(|e| e.to_string())
    }

    /// Parse `kdl`, lower its namespaces and services, and validate the
    /// result, as `ConfigManager` does with the configuration it applies, and
    /// with the previous one when it rolls back.
    fn validated_lowered(kdl: &str) -> Result<(), String> {
        let config = crate::Config::from_kdl(kdl)
            .expect("the configuration parses")
            .lower_scopes();
        config.validate().map_err(|e| e.to_string())
    }

    /// The error of validating the lowered form of `kdl`, which is expected to
    /// be refused because of `context`.
    fn lowered_refused(kdl: &str, context: &str) -> String {
        match validated_lowered(kdl) {
            Ok(()) => panic!("the lowered configuration is valid, but {context}"),
            Err(message) => message,
        }
    }

    /// The error of validating `kdl`, which is expected to be refused.
    fn validation_error(kdl: &str) -> String {
        refused(kdl, "a route names an undefined resource")
    }

    /// The error of validating `kdl`, which is expected to be refused because
    /// of `context`.
    fn refused(kdl: &str, context: &str) -> String {
        match validated(kdl) {
            Ok(()) => panic!("the configuration is valid, but {context}"),
            Err(message) => message,
        }
    }

    #[test]
    fn namespace_route_may_list_a_qualified_filter_that_is_defined() {
        assert_eq!(validated(&namespace_route_listing("api:check")), Ok(()));
    }

    #[test]
    fn namespace_route_listing_a_qualified_agent_as_a_filter_fails_validation() {
        // `api:auth` is an agent. It is a defined id, but not a filter, so
        // lowering leaves the route's reference unresolved.
        let message = validation_error(&namespace_route_listing("api:auth"));
        assert!(
            message.contains("filter 'api:auth' which cannot be resolved"),
            "got: {message}"
        );
    }

    #[test]
    fn namespace_route_listing_a_qualified_upstream_as_a_filter_fails_validation() {
        let message = validation_error(&namespace_route_listing("api:backend"));
        assert!(
            message.contains("filter 'api:backend' which cannot be resolved"),
            "got: {message}"
        );
    }

    #[test]
    fn service_route_may_list_a_qualified_filter_that_is_defined() {
        assert_eq!(validated(&service_route_listing("api:users:check")), Ok(()));
    }

    #[test]
    fn service_route_listing_a_qualified_upstream_as_a_filter_fails_validation() {
        let message = validation_error(&service_route_listing("api:users:backend"));
        assert!(
            message.contains("filter 'api:users:backend' which cannot be resolved"),
            "got: {message}"
        );
    }

    #[test]
    fn qualified_filter_reference_names_a_filter_not_any_id() {
        let mut config = Config::default_for_testing();
        let mut ns = NamespaceConfig::new("api");
        ns.upstreams
            .insert("backend".to_string(), test_upstream("backend"));
        ns.routes.push(test_route("main", Some("backend")));
        config.namespaces.push(ns);

        let ctx = ValidationContext::from_config(&config);

        // `api:backend` and `api:main` are defined ids, of an upstream and a
        // route.
        assert!(ctx.all_ids.contains("api:backend"));
        assert!(ctx.all_ids.contains("api:main"));
        assert!(!ctx.can_resolve_filter("api:backend", &Scope::Global));
        assert!(!ctx.can_resolve_filter("api:main", &Scope::Global));
    }

    /// What the routes and agent filters of `scoped_resources_with` name.
    struct ScopedRefs<'a> {
        /// The `upstream` of route `api:main`.
        ns_upstream: &'a str,
        /// The `upstream` of route `api:users:list`.
        svc_upstream: &'a str,
        /// The agent of filter `api:probe`.
        ns_probe_agent: &'a str,
        /// The agent of filter `api:users:probe`.
        svc_probe_agent: &'a str,
        /// Settings added to route `api:main`.
        ns_route_extra: &'a str,
        /// Settings added to route `api:users:list`.
        svc_route_extra: &'a str,
        /// Settings added to the top-level route `gate`.
        global_route_extra: &'a str,
    }

    /// Resources of every kind at every level:
    ///
    /// - top level: upstreams `edge` and `legacy:edge`, agents `guard` and
    ///   `legacy:guard`, route `gate`
    /// - namespace `shared`: upstream `pool`, agent `scanner`, both exported
    /// - namespace `api`: upstream `backend`, agent `auth`, filters `check`
    ///   and `probe`, route `main`
    /// - service `api:users`: upstream `local`, agent `scan`, filters `limit`
    ///   and `probe`, route `list`
    ///
    /// What the routes and the `probe` filters name is `refs`.
    fn scoped_resources_with(refs: &ScopedRefs) -> String {
        let ScopedRefs {
            ns_upstream,
            svc_upstream,
            ns_probe_agent,
            svc_probe_agent,
            ns_route_extra,
            svc_route_extra,
            global_route_extra,
        } = refs;
        format!(
            r#"
            schema-version "1.0"
            system {{ worker-threads 1 }}
            listeners {{
                listener "public" {{ address "127.0.0.1:19480"; }}
            }}
            upstreams {{
                upstream "edge" {{ target "127.0.0.1:3000"; }}
                upstream "legacy:edge" {{ target "127.0.0.1:3004"; }}
            }}
            routes {{
                route "gate" {{
                    matches {{ path-prefix "/gate/"; }}
                    upstream "edge"
                    {global_route_extra}
                }}
            }}
            agents {{
                agent "guard" {{
                    type "auth"
                    unix-socket path="/tmp/guard.sock"
                    events "request_headers"
                }}
                agent "legacy:guard" {{
                    type "auth"
                    unix-socket path="/tmp/legacy-guard.sock"
                    events "request_headers"
                }}
            }}
            namespace "shared" {{
                upstreams {{
                    upstream "pool" {{ target "127.0.0.1:3002"; }}
                }}
                agents {{
                    agent "scanner" {{
                        type "auth"
                        unix-socket path="/tmp/scanner.sock"
                        events "request_headers"
                    }}
                }}
                exports {{
                    upstreams "pool"
                    agents "scanner"
                }}
            }}
            namespace "api" {{
                upstreams {{
                    upstream "backend" {{ target "127.0.0.1:3001"; }}
                }}
                agents {{
                    agent "auth" {{
                        type "auth"
                        unix-socket path="/tmp/auth.sock"
                        events "request_headers"
                    }}
                }}
                filters {{
                    filter "check" {{ type "agent"; agent "auth"; }}
                    filter "probe" {{ type "agent"; agent "{ns_probe_agent}"; }}
                }}
                routes {{
                    route "main" {{
                        matches {{ path-prefix "/api/"; }}
                        upstream "{ns_upstream}"
                        {ns_route_extra}
                    }}
                }}
                service "users" {{
                    upstreams {{
                        upstream "local" {{ target "127.0.0.1:3003"; }}
                    }}
                    agents {{
                        agent "scan" {{
                            type "auth"
                            unix-socket path="/tmp/scan.sock"
                            events "request_headers"
                        }}
                    }}
                    filters {{
                        filter "limit" {{ type "rate-limit"; max-rps 5; }}
                        filter "probe" {{ type "agent"; agent "{svc_probe_agent}"; }}
                    }}
                    routes {{
                        route "list" {{
                            matches {{ path-prefix "/users/"; }}
                            upstream "{svc_upstream}"
                            {svc_route_extra}
                        }}
                    }}
                }}
            }}
            "#
        )
    }

    /// The references every test starts from, all defined.
    fn defined_refs<'a>() -> ScopedRefs<'a> {
        ScopedRefs {
            ns_upstream: "backend",
            svc_upstream: "local",
            ns_probe_agent: "auth",
            svc_probe_agent: "scan",
            ns_route_extra: "",
            svc_route_extra: "",
            global_route_extra: "",
        }
    }

    /// [`scoped_resources_with`], with the routes naming `ns_upstream` and
    /// `svc_upstream`, and the filter `api:probe` naming `probe_agent`.
    fn scoped_resources(ns_upstream: &str, svc_upstream: &str, probe_agent: &str) -> String {
        let mut refs = defined_refs();
        refs.ns_upstream = ns_upstream;
        refs.svc_upstream = svc_upstream;
        refs.ns_probe_agent = probe_agent;
        scoped_resources_with(&refs)
    }

    /// The upstream the route `route` of `kdl` names once its scopes are
    /// lowered, and whether the lowered configuration has an upstream under
    /// that id.
    fn lowered_upstream(kdl: &str, route: &str) -> (String, bool) {
        let lowered = crate::Config::from_kdl(kdl)
            .expect("the configuration parses")
            .lower_scopes();
        let upstream = lowered
            .routes
            .iter()
            .find(|r| r.id == route)
            .and_then(|r| r.upstream.clone())
            .expect("the route has an upstream");
        let defined = lowered.upstreams.contains_key(&upstream);
        (upstream, defined)
    }

    /// The scopes of `scoped_resources` that hold routes.
    fn route_scopes() -> [Scope; 3] {
        [
            Scope::Global,
            Scope::Namespace("api".to_string()),
            Scope::Service {
                namespace: "api".to_string(),
                service: "users".to_string(),
            },
        ]
    }

    #[test]
    fn namespace_route_may_name_a_qualified_upstream_that_is_defined() {
        // Each reference, and the id lowering resolves it to. `shared:pool`
        // is exported; a qualified reference names an upstream whether or not
        // it is.
        for (reference, resolved) in [
            ("api:backend", "api:backend"),
            ("shared:pool", "shared:pool"),
            ("api:users:local", "api:users:local"),
            ("edge", "edge"),
        ] {
            let kdl = scoped_resources(reference, "local", "auth");
            assert_eq!(validated(&kdl), Ok(()), "reference '{reference}'");
            assert_eq!(validated_lowered(&kdl), Ok(()), "lowered '{reference}'");
            assert_eq!(
                lowered_upstream(&kdl, "api:main"),
                (resolved.to_string(), true),
                "reference '{reference}'"
            );
        }
    }

    #[test]
    fn namespace_route_naming_a_qualified_id_of_another_kind_as_upstream_fails_validation() {
        // `api:check` is a filter, `api:auth` and `api:users:scan` are agents,
        // `api:main` and `api:users:list` are routes. Lowering resolves an
        // upstream reference against upstreams only, so the route's upstream
        // would stay unresolved.
        for reference in [
            "api:check",
            "api:auth",
            "api:main",
            "api:users:limit",
            "api:users:scan",
            "api:users:list",
            "shared:scanner",
        ] {
            let kdl = scoped_resources(reference, "local", "auth");
            lowered_refused(&kdl, &format!("namespace route, upstream '{reference}'"));
            let message = validation_error(&kdl);
            let expected = format!(
                "Route 'main' in namespace 'api' references upstream '{reference}' \
                 which cannot be resolved"
            );
            assert!(
                message.contains(&expected),
                "reference '{reference}', got: {message}"
            );
        }
    }

    #[test]
    fn service_route_may_name_a_qualified_upstream_that_is_defined() {
        for (reference, resolved) in [
            ("api:users:local", "api:users:local"),
            ("api:backend", "api:backend"),
            ("shared:pool", "shared:pool"),
            ("backend", "api:backend"),
            ("edge", "edge"),
        ] {
            let kdl = scoped_resources("backend", reference, "auth");
            assert_eq!(validated(&kdl), Ok(()), "reference '{reference}'");
            assert_eq!(validated_lowered(&kdl), Ok(()), "lowered '{reference}'");
            assert_eq!(
                lowered_upstream(&kdl, "api:users:list"),
                (resolved.to_string(), true),
                "reference '{reference}'"
            );
        }
    }

    #[test]
    fn service_route_naming_a_qualified_id_of_another_kind_as_upstream_fails_validation() {
        for reference in [
            "api:users:limit",
            "api:users:scan",
            "api:users:list",
            "api:check",
            "api:auth",
            "api:main",
            "shared:scanner",
        ] {
            let kdl = scoped_resources("backend", reference, "auth");
            lowered_refused(&kdl, &format!("service route, upstream '{reference}'"));
            let message = validation_error(&kdl);
            let expected = format!(
                "Route 'list' in service 'api:users' references upstream '{reference}' \
                 which cannot be resolved"
            );
            assert!(
                message.contains(&expected),
                "reference '{reference}', got: {message}"
            );
        }
    }

    #[test]
    fn a_qualified_upstream_reference_that_names_nothing_fails_validation() {
        for reference in [
            "api:missing",
            "missing:backend",
            "api:users:missing",
            "users:local",
            "api:users:local:extra",
        ] {
            let message = validation_error(&scoped_resources(reference, "local", "auth"));
            assert!(
                message.contains(&format!("upstream '{reference}' which cannot be resolved")),
                "reference '{reference}', got: {message}"
            );
        }
    }

    #[test]
    fn qualified_upstream_reference_names_an_upstream_not_any_id() {
        let config = crate::Config::from_kdl(&scoped_resources("backend", "local", "auth"))
            .expect("the configuration parses");
        let ctx = ValidationContext::from_config(&config);

        for scope in route_scopes() {
            for reference in ["api:backend", "api:users:local", "shared:pool"] {
                assert!(
                    ctx.can_resolve_upstream(reference, &scope),
                    "'{reference}' from {scope}"
                );
            }
            // Defined ids of an agent, a filter and a route.
            for reference in [
                "api:auth",
                "api:check",
                "api:main",
                "api:users:scan",
                "api:users:limit",
                "api:users:list",
                "shared:scanner",
            ] {
                assert!(ctx.all_ids.contains(reference), "'{reference}' is defined");
                assert!(
                    !ctx.can_resolve_upstream(reference, &scope),
                    "'{reference}' from {scope}"
                );
            }
            // `local` and `scan` belong to the service, not to the namespace.
            assert!(!ctx.can_resolve_upstream("api:local", &scope));
        }
    }

    #[test]
    fn qualified_agent_reference_names_an_agent_not_any_id() {
        let config = crate::Config::from_kdl(&scoped_resources("backend", "local", "auth"))
            .expect("the configuration parses");
        let ctx = ValidationContext::from_config(&config);

        for scope in route_scopes() {
            for reference in ["api:auth", "api:users:scan", "shared:scanner"] {
                assert!(
                    ctx.can_resolve_agent(reference, &scope),
                    "'{reference}' from {scope}"
                );
            }
            // Defined ids of an upstream, a filter and a route.
            for reference in [
                "api:backend",
                "api:check",
                "api:main",
                "api:users:local",
                "api:users:limit",
                "api:users:list",
                "shared:pool",
            ] {
                assert!(ctx.all_ids.contains(reference), "'{reference}' is defined");
                assert!(
                    !ctx.can_resolve_agent(reference, &scope),
                    "'{reference}' from {scope}"
                );
            }
            assert!(!ctx.can_resolve_agent("api:scan", &scope));
        }
    }

    /// For upstreams and agents, from each of the three scopes, validation
    /// accepts a reference exactly when lowering resolves it to a resource of
    /// that kind.
    fn assert_validation_follows_lowering(references: &[&str]) {
        let [global, namespace, service] = route_scopes();
        for reference in references {
            // Each kind of reference is placed where a route or filter of each
            // scope names it. The top-level route names both an upstream and
            // an agent.
            let top_level = format!(
                r#"shadow {{ upstream "{reference}"; }}
                service-type "inference"
                inference {{
                    provider "generic"
                    guardrails {{
                        prompt-injection {{ enabled #true; agent "{reference}"; }}
                    }}
                }}"#
            );
            let mut refs = defined_refs();
            refs.ns_upstream = reference;
            refs.svc_upstream = reference;
            refs.ns_probe_agent = reference;
            refs.svc_probe_agent = reference;
            refs.global_route_extra = &top_level;
            let config = crate::Config::from_kdl(&scoped_resources_with(&refs))
                .expect("the configuration parses");
            let ctx = ValidationContext::from_config(&config);
            let lowered = config.lower_scopes();

            let route = |id: &str| {
                lowered
                    .routes
                    .iter()
                    .find(|r| r.id == id)
                    .unwrap_or_else(|| panic!("route '{id}'"))
            };
            let has_upstream = |name: &str| lowered.upstreams.contains_key(name);
            let has_agent = |name: &str| lowered.agents.iter().any(|a| a.id == name);
            let filter_agent = |id: &str| match &lowered.filters[id].filter {
                Filter::Agent(agent_filter) => agent_filter.agent.clone(),
                other => panic!("expected an agent filter, got {other:?}"),
            };
            let guardrails_agent = match route("gate")
                .inference
                .as_ref()
                .and_then(|inference| inference.guardrails.as_ref())
                .and_then(|guardrails| guardrails.prompt_injection.as_ref())
            {
                Some(prompt_injection) => prompt_injection.agent.clone(),
                None => panic!("route 'gate' has a guardrails agent"),
            };

            let upstream_of_route = |id: &str| route(id).upstream.clone().expect("an upstream");
            let shadow_upstream = route("gate")
                .shadow
                .as_ref()
                .expect("a shadow")
                .upstream
                .clone();
            for (scope, lowered_to, what) in [
                (&global, shadow_upstream, "the top level"),
                (&namespace, upstream_of_route("api:main"), "a namespace"),
                (&service, upstream_of_route("api:users:list"), "a service"),
            ] {
                assert_eq!(
                    ctx.can_resolve_upstream(reference, scope),
                    has_upstream(&lowered_to),
                    "upstream '{reference}' from {what}"
                );
            }
            for (scope, lowered_to, what) in [
                (&global, guardrails_agent, "the top level"),
                (&namespace, filter_agent("api:probe"), "a namespace"),
                (&service, filter_agent("api:users:probe"), "a service"),
            ] {
                assert_eq!(
                    ctx.can_resolve_agent(reference, scope),
                    has_agent(&lowered_to),
                    "agent '{reference}' from {what}"
                );
            }
        }
    }

    #[test]
    fn qualified_references_are_accepted_when_lowering_resolves_them() {
        assert_validation_follows_lowering(&[
            "api:backend",
            "api:auth",
            "api:check",
            "api:main",
            "api:users:local",
            "api:users:scan",
            "api:users:limit",
            "api:users:list",
            "shared:pool",
            "shared:scanner",
            "api:scan",
            "api:local",
            "api:users:backend",
            "api:users:auth",
            "api:missing",
            "missing:backend",
            "users:local",
            "api:users:local:extra",
            "edge:edge",
            "api:edge",
            "api:guard",
            // Whole ids of top-level resources.
            "legacy:edge",
            "legacy:guard",
            "legacy:missing",
        ]);
    }

    #[test]
    fn unqualified_references_are_accepted_when_lowering_resolves_them() {
        assert_validation_follows_lowering(&[
            "edge", "guard", "backend", "local", "auth", "scan", "pool", "scanner", "check",
            "limit", "main", "gate", "missing",
        ]);
    }

    #[test]
    fn a_top_level_resource_may_have_a_colon_in_its_id() {
        // Only the ids of namespaces and services may not contain `:`.
        for place in PLACES {
            for (what, settings) in upstream_settings("legacy:edge")
                .into_iter()
                .chain(agent_settings("legacy:guard", true))
            {
                let kdl = place.route_with(&settings);
                assert_eq!(validated(&kdl), Ok(()), "{place:?}: {what}");
                assert_eq!(
                    validated_lowered(&kdl),
                    Ok(()),
                    "{place:?}, lowered: {what}"
                );
            }
        }
        let kdl = scoped_resources("legacy:edge", "legacy:edge", "legacy:guard");
        assert_eq!(validated(&kdl), Ok(()));
        assert_eq!(validated_lowered(&kdl), Ok(()));
        assert_eq!(
            lowered_upstream(&kdl, "api:main"),
            ("legacy:edge".to_string(), true)
        );
    }

    /// Where a route of `scoped_resources_with` is.
    #[derive(Clone, Copy, Debug)]
    enum Place {
        /// Route `gate` at the top level.
        Global,
        /// Route `main` of namespace `api`.
        Namespace,
        /// Route `list` of service `api:users`.
        Service,
    }

    const PLACES: [Place; 3] = [Place::Global, Place::Namespace, Place::Service];

    impl Place {
        /// The configuration, with `settings` added to the route.
        fn route_with(self, settings: &str) -> String {
            let mut refs = defined_refs();
            match self {
                Place::Global => refs.global_route_extra = settings,
                Place::Namespace => refs.ns_route_extra = settings,
                Place::Service => refs.svc_route_extra = settings,
            }
            scoped_resources_with(&refs)
        }

        /// How an error names the route.
        fn route_label(self) -> &'static str {
            match self {
                Place::Global => "Route 'gate'",
                Place::Namespace => "Route 'main' in namespace 'api'",
                Place::Service => "Route 'list' in service 'api:users'",
            }
        }

        /// What an error says about a reference that does not resolve.
        fn outcome(self) -> &'static str {
            match self {
                Place::Global => "doesn't exist",
                Place::Namespace | Place::Service => "cannot be resolved",
            }
        }
    }

    /// The settings of a route that name an upstream, naming `reference`, and
    /// what an error calls each.
    fn upstream_settings(reference: &str) -> Vec<(&'static str, String)> {
        vec![
            (
                "shadow upstream",
                format!(r#"shadow {{ upstream "{reference}"; }}"#),
            ),
            (
                "fallback upstream",
                format!(r#"fallback {{ fallback-upstream "{reference}"; }}"#),
            ),
            (
                "mcp upstream",
                format!(r#"mcp {{ upstreams {{ upstream "{reference}" prefix="p"; }} }}"#),
            ),
            (
                "model-routing upstream",
                format!(
                    r#"service-type "inference"
                    inference {{
                        provider "generic"
                        model-routing {{
                            model "m*" upstream="{reference}"
                        }}
                    }}"#
                ),
            ),
            (
                "model-routing default-upstream",
                format!(
                    r#"service-type "inference"
                    inference {{
                        provider "generic"
                        model-routing {{ default-upstream "{reference}"; }}
                    }}"#
                ),
            ),
        ]
    }

    /// The settings of a route that name an agent, naming `reference` and
    /// enabled or not, and what an error calls each.
    fn agent_settings(reference: &str, enabled: bool) -> Vec<(&'static str, String)> {
        let enabled = if enabled { "#true" } else { "#false" };
        vec![
            (
                "guardrails agent",
                format!(
                    r#"service-type "inference"
                    inference {{
                        provider "generic"
                        guardrails {{
                            prompt-injection {{ enabled {enabled}; agent "{reference}"; }}
                        }}
                    }}"#
                ),
            ),
            (
                "guardrails agent",
                format!(
                    r#"service-type "inference"
                    inference {{
                        provider "generic"
                        guardrails {{
                            pii-detection {{ enabled {enabled}; agent "{reference}"; }}
                        }}
                    }}"#
                ),
            ),
        ]
    }

    #[test]
    fn routes_may_name_defined_upstreams_in_every_upstream_field() {
        for place in PLACES {
            let own: &[&str] = match place {
                Place::Global => &[],
                Place::Namespace => &["backend"],
                Place::Service => &["backend", "local"],
            };
            // `pool` is exported, so it is also visible unqualified.
            let shared = [
                "edge",
                "pool",
                "shared:pool",
                "api:backend",
                "api:users:local",
            ];
            for reference in shared.iter().chain(own) {
                for (what, settings) in upstream_settings(reference) {
                    let kdl = place.route_with(&settings);
                    assert_eq!(validated(&kdl), Ok(()), "{place:?}: {what} '{reference}'");
                    assert_eq!(
                        validated_lowered(&kdl),
                        Ok(()),
                        "{place:?}, lowered: {what} '{reference}'"
                    );
                }
            }
        }
    }

    #[test]
    fn routes_naming_an_upstream_that_cannot_be_resolved_fail_validation() {
        for place in PLACES {
            // Ids of an agent, a filter and a route, ids that are not defined,
            // and upstreams of a scope the route is not in.
            let not_visible: &[&str] = match place {
                Place::Global => &["backend", "local"],
                Place::Namespace => &["local"],
                Place::Service => &[],
            };
            let never = [
                "api:check",
                "api:auth",
                "api:main",
                "api:users:scan",
                "api:users:list",
                "api:users:limit",
                "shared:scanner",
                "guard",
                "gate",
                "api:missing",
                "missing",
            ];
            for reference in never.iter().chain(not_visible) {
                for (what, settings) in upstream_settings(reference) {
                    let kdl = place.route_with(&settings);
                    lowered_refused(
                        &kdl,
                        &format!("{place:?}, lowered: {what} '{reference}' cannot be resolved"),
                    );
                    let message = refused(
                        &kdl,
                        &format!("{place:?}: {what} '{reference}' cannot be resolved"),
                    );
                    let expected = format!(
                        "{} references {what} '{reference}' which {}",
                        place.route_label(),
                        place.outcome()
                    );
                    assert!(
                        message.contains(&expected),
                        "{place:?}: {what} '{reference}', got: {message}"
                    );
                }
            }
        }
    }

    #[test]
    fn routes_may_name_defined_agents_in_the_guardrails() {
        for place in PLACES {
            let own: &[&str] = match place {
                Place::Global => &[],
                Place::Namespace => &["auth"],
                Place::Service => &["auth", "scan"],
            };
            // `scanner` is exported, so it is also visible unqualified.
            let shared = [
                "guard",
                "scanner",
                "shared:scanner",
                "api:auth",
                "api:users:scan",
            ];
            for reference in shared.iter().chain(own) {
                for (what, settings) in agent_settings(reference, true) {
                    let kdl = place.route_with(&settings);
                    assert_eq!(validated(&kdl), Ok(()), "{place:?}: {what} '{reference}'");
                    assert_eq!(
                        validated_lowered(&kdl),
                        Ok(()),
                        "{place:?}, lowered: {what} '{reference}'"
                    );
                }
            }
        }
    }

    #[test]
    fn routes_naming_a_guardrail_agent_that_cannot_be_resolved_fail_validation() {
        for place in PLACES {
            let not_visible: &[&str] = match place {
                Place::Global => &["auth", "scan"],
                Place::Namespace => &["scan"],
                Place::Service => &[],
            };
            // Ids of an upstream, a filter and a route, and ids that are not
            // defined.
            let never = [
                "api:backend",
                "api:check",
                "api:main",
                "api:users:local",
                "api:users:limit",
                "shared:pool",
                "edge",
                "gate",
                "api:missing",
                "missing",
            ];
            for reference in never.iter().chain(not_visible) {
                for (what, settings) in agent_settings(reference, true) {
                    let kdl = place.route_with(&settings);
                    lowered_refused(
                        &kdl,
                        &format!("{place:?}, lowered: {what} '{reference}' cannot be resolved"),
                    );
                    let message = refused(
                        &kdl,
                        &format!("{place:?}: {what} '{reference}' cannot be resolved"),
                    );
                    let expected = format!(
                        "{} references {what} '{reference}' which {}",
                        place.route_label(),
                        place.outcome()
                    );
                    assert!(
                        message.contains(&expected),
                        "{place:?}: {what} '{reference}', got: {message}"
                    );
                }
            }
        }
    }

    #[test]
    fn a_guardrail_that_is_not_enabled_may_name_an_agent_that_does_not_exist() {
        // It never calls its agent.
        for place in PLACES {
            for (what, settings) in agent_settings("missing", false) {
                let kdl = place.route_with(&settings);
                assert_eq!(validated(&kdl), Ok(()), "{place:?}: {what}");
                assert_eq!(
                    validated_lowered(&kdl),
                    Ok(()),
                    "{place:?}, lowered: {what}"
                );
            }
        }
    }

    #[test]
    fn agent_filters_of_namespaces_and_services_must_name_an_agent_that_resolves() {
        let ns_only: &[&str] = &["auth"];
        let svc_also: &[&str] = &["auth", "scan"];
        let shared = [
            "guard",
            "scanner",
            "shared:scanner",
            "api:auth",
            "api:users:scan",
        ];
        for reference in shared.iter().chain(svc_also) {
            let mut refs = defined_refs();
            refs.svc_probe_agent = reference;
            let kdl = scoped_resources_with(&refs);
            assert_eq!(validated(&kdl), Ok(()), "service filter, '{reference}'");
            assert_eq!(
                validated_lowered(&kdl),
                Ok(()),
                "service filter, lowered, '{reference}'"
            );
        }
        for reference in shared.iter().chain(ns_only) {
            let kdl = scoped_resources("backend", "local", reference);
            assert_eq!(validated(&kdl), Ok(()), "namespace filter, '{reference}'");
            assert_eq!(
                validated_lowered(&kdl),
                Ok(()),
                "namespace filter, lowered, '{reference}'"
            );
        }

        // Ids of an upstream, a filter and a route, ids that are not defined,
        // and an agent of the service from the namespace.
        let never = [
            "api:backend",
            "api:check",
            "api:main",
            "api:users:local",
            "api:users:limit",
            "shared:pool",
            "edge",
            "api:missing",
            "missing",
        ];
        for reference in never.iter().chain(&["scan"]) {
            let kdl = scoped_resources("backend", "local", reference);
            lowered_refused(&kdl, &format!("namespace filter, agent '{reference}'"));
            let message = validation_error(&kdl);
            let expected = format!(
                "Filter 'probe' in namespace 'api' references agent '{reference}' \
                 which cannot be resolved"
            );
            assert!(
                message.contains(&expected),
                "namespace filter, '{reference}', got: {message}"
            );
        }
        for reference in never.iter() {
            let mut refs = defined_refs();
            refs.svc_probe_agent = reference;
            let kdl = scoped_resources_with(&refs);
            lowered_refused(&kdl, &format!("service filter, agent '{reference}'"));
            let message = validation_error(&kdl);
            let expected = format!(
                "Filter 'probe' in service 'api:users' references agent '{reference}' \
                 which cannot be resolved"
            );
            assert!(
                message.contains(&expected),
                "service filter, '{reference}', got: {message}"
            );
        }
    }

    #[test]
    fn the_shipped_examples_pass_validation() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../config/examples");
        let mut examples: Vec<_> = std::fs::read_dir(&dir)
            .expect("the examples directory exists")
            .map(|entry| entry.expect("a directory entry").path())
            .filter(|path| path.extension().is_some_and(|ext| ext == "kdl"))
            .collect();
        examples.sort();
        assert!(!examples.is_empty());

        for path in examples {
            let config = crate::Config::from_file(&path)
                .unwrap_or_else(|e| panic!("{} does not load: {e}", path.display()));
            if let Err(e) = config.validate() {
                panic!("{} does not validate: {e}", path.display());
            }
        }
    }

    #[test]
    fn agent_zero_timeout_fails_validation() {
        let config = config_with_agent_block(
            r#"
            agent "waf" type="waf" {
                unix-socket path="/tmp/waf.sock"
                timeout-ms 0
            }
            "#,
        );
        let errors = validation_errors(&config);
        assert!(
            errors.contains("Agent 'waf' has timeout_ms 0"),
            "expected zero timeout error, got: {errors}"
        );
    }

    /// `connect-timeout-ms` is read into the agent (#599), and is unset
    /// when absent so the pool's default applies.
    #[test]
    fn agent_connect_timeout_is_read() {
        let config = config_with_agent_block(
            r#"
            agent "set" type="waf" {
                unix-socket path="/tmp/set.sock"
                connect-timeout-ms 750
            }
            agent "unset" type="waf" {
                unix-socket path="/tmp/unset.sock"
            }
            "#,
        );
        let by_id = |id: &str| config.agents.iter().find(|a| a.id == id).unwrap();
        assert_eq!(by_id("set").connect_timeout_ms, Some(750));
        assert_eq!(by_id("unset").connect_timeout_ms, None);
    }

    #[test]
    fn agent_zero_connect_timeout_fails_validation() {
        let config = config_with_agent_block(
            r#"
            agent "waf" type="waf" {
                unix-socket path="/tmp/waf.sock"
                connect-timeout-ms 0
            }
            "#,
        );
        let errors = validation_errors(&config);
        assert!(
            errors.contains("Agent 'waf' has connect-timeout-ms 0"),
            "expected zero connect timeout error, got: {errors}"
        );
    }

    #[test]
    fn agent_zero_chunk_timeout_fails_validation() {
        let config = config_with_agent_block(
            r#"
            agent "waf" type="waf" {
                unix-socket path="/tmp/waf.sock"
                chunk-timeout-ms 0
            }
            "#,
        );
        let errors = validation_errors(&config);
        assert!(
            errors.contains("Agent 'waf' has chunk_timeout_ms 0"),
            "expected zero chunk timeout error, got: {errors}"
        );
    }

    #[test]
    fn agent_zero_body_agent_time_fails_validation() {
        let config = config_with_agent_block(
            r#"
            agent "waf" type="waf" {
                unix-socket path="/tmp/waf.sock"
                body-agent-time-ms 0
            }
            "#,
        );
        let errors = validation_errors(&config);
        assert!(
            errors.contains("Agent 'waf' has body-agent-time-ms 0"),
            "expected zero body-agent-time-ms error, got: {errors}"
        );
    }

    #[test]
    fn agent_body_agent_time_is_read() {
        let config = config_with_agent_block(
            r#"
            agent "waf" type="waf" {
                unix-socket path="/tmp/waf.sock"
                body-agent-time-ms 30000
            }
            "#,
        );
        assert_eq!(config.agents[0].body_agent_time_ms, Some(30000));
        let unset = config_with_agent_block(
            r#"
            agent "waf" type="waf" {
                unix-socket path="/tmp/waf.sock"
            }
            "#,
        );
        assert_eq!(unset.agents[0].body_agent_time_ms, None);
    }

    #[test]
    fn agent_zero_body_limits_fail_validation() {
        let config = config_with_agent_block(
            r#"
            agent "waf" type="waf" {
                unix-socket path="/tmp/waf.sock"
                max-request-body-bytes 0
                max-response-body-bytes 0
            }
            "#,
        );
        let errors = validation_errors(&config);
        assert!(
            errors.contains("Agent 'waf' has max_request_body_bytes 0"),
            "expected zero request body limit error, got: {errors}"
        );
        assert!(
            errors.contains("Agent 'waf' has max_response_body_bytes 0"),
            "expected zero response body limit error, got: {errors}"
        );
    }

    #[test]
    fn valid_agent_passes_validation() {
        let config = config_with_agent_block(
            r#"
            agent "waf" type="waf" {
                unix-socket path="/tmp/waf.sock"
                timeout-ms 500
            }
            "#,
        );
        let errors = validation_errors(&config);
        assert!(
            errors.is_empty(),
            "valid agent config must pass validation, got: {errors}"
        );
    }

    #[test]
    fn test_validation_context_from_config() {
        let mut config = Config::default_for_testing();

        // Add a namespace with an upstream
        let mut ns = NamespaceConfig::new("api");
        ns.upstreams
            .insert("ns-backend".to_string(), test_upstream("ns-backend"));
        ns.routes.push(test_route("ns-route", Some("ns-backend")));
        config.namespaces.push(ns);

        let ctx = ValidationContext::from_config(&config);

        // Should have global upstream
        assert!(ctx.can_resolve_upstream("default", &Scope::Global));

        // Should have namespace upstream from namespace scope
        let ns_scope = Scope::Namespace("api".to_string());
        assert!(ctx.can_resolve_upstream("ns-backend", &ns_scope));

        // Should also see global from namespace scope
        assert!(ctx.can_resolve_upstream("default", &ns_scope));

        // Global scope should NOT see namespace-local upstream
        assert!(!ctx.can_resolve_upstream("ns-backend", &Scope::Global));
    }

    #[test]
    fn test_validation_context_exports() {
        let mut config = Config::default_for_testing();

        // Add a namespace with exported upstream
        let mut ns = NamespaceConfig::new("shared");
        ns.upstreams.insert(
            "shared-backend".to_string(),
            test_upstream("shared-backend"),
        );
        ns.exports = ExportConfig {
            upstreams: vec!["shared-backend".to_string()],
            agents: vec![],
            filters: vec![],
        };
        config.namespaces.push(ns);

        let ctx = ValidationContext::from_config(&config);

        // Exported upstream should be visible from global scope
        assert!(ctx.can_resolve_upstream("shared-backend", &Scope::Global));

        // And from other namespaces
        let other_ns = Scope::Namespace("other".to_string());
        assert!(ctx.can_resolve_upstream("shared-backend", &other_ns));
    }

    #[test]
    fn test_validation_context_service_scope() {
        let mut config = Config::default_for_testing();

        // Add a namespace with a service
        let mut ns = NamespaceConfig::new("api");
        ns.upstreams
            .insert("ns-backend".to_string(), test_upstream("ns-backend"));

        let mut svc = ServiceConfig::new("payments");
        svc.upstreams
            .insert("svc-backend".to_string(), test_upstream("svc-backend"));
        ns.services.push(svc);

        config.namespaces.push(ns);

        let ctx = ValidationContext::from_config(&config);

        let svc_scope = Scope::Service {
            namespace: "api".to_string(),
            service: "payments".to_string(),
        };

        // Service should see its own upstream
        assert!(ctx.can_resolve_upstream("svc-backend", &svc_scope));

        // Service should see namespace upstream
        assert!(ctx.can_resolve_upstream("ns-backend", &svc_scope));

        // Service should see global upstream
        assert!(ctx.can_resolve_upstream("default", &svc_scope));

        // Namespace scope should NOT see service-local upstream
        let ns_scope = Scope::Namespace("api".to_string());
        assert!(!ctx.can_resolve_upstream("svc-backend", &ns_scope));
    }

    #[test]
    fn test_validation_context_qualified_references() {
        let mut config = Config::default_for_testing();

        let mut ns = NamespaceConfig::new("api");
        ns.upstreams
            .insert("backend".to_string(), test_upstream("backend"));
        config.namespaces.push(ns);

        let ctx = ValidationContext::from_config(&config);

        // Qualified reference should work
        assert!(ctx.can_resolve_upstream("api:backend", &Scope::Global));

        // Wrong qualified reference should fail
        assert!(!ctx.can_resolve_upstream("other:backend", &Scope::Global));
    }

    #[test]
    fn test_available_upstreams() {
        let mut config = Config::default_for_testing();

        let mut ns = NamespaceConfig::new("api");
        ns.upstreams
            .insert("ns-backend".to_string(), test_upstream("ns-backend"));
        ns.exports = ExportConfig {
            upstreams: vec!["ns-backend".to_string()],
            agents: vec![],
            filters: vec![],
        };
        config.namespaces.push(ns);

        let ctx = ValidationContext::from_config(&config);

        // Global scope should see: default (global) + ns-backend (exported)
        let global_available = ctx.available_upstreams(&Scope::Global);
        assert!(global_available.contains("default"));
        assert!(global_available.contains("ns-backend"));

        // Namespace scope should see: default (global) + ns-backend (local) + exported
        let ns_scope = Scope::Namespace("api".to_string());
        let ns_available = ctx.available_upstreams(&ns_scope);
        assert!(ns_available.contains("default"));
        assert!(ns_available.contains("ns-backend"));
    }

    // ========================================================================
    // Implementation status validation tests
    // ========================================================================

    #[test]
    fn waf_prevention_mode_produces_hard_error() {
        let mut config = Config::default_for_testing();
        config.waf = Some(crate::WafConfig {
            engine: crate::WafEngine::Coraza,
            ruleset: crate::WafRuleset {
                crs_version: "4.0".to_string(),
                custom_rules_dir: None,
                paranoia_level: 1,
                anomaly_threshold: 5,
                exclusions: vec![],
            },
            mode: WafMode::Prevention,
            audit_log: true,
            body_inspection: crate::BodyInspectionPolicy::default(),
        });

        let mut errors = Vec::new();
        let mut warnings = Vec::new();
        validate_implementation_status(&config, &mut errors, &mut warnings);

        assert!(
            !errors.is_empty(),
            "WAF prevention mode should produce a hard error"
        );
        assert!(
            errors[0].contains("WAF mode is set to 'prevention'"),
            "Error should mention prevention mode, got: {}",
            errors[0]
        );
    }

    #[test]
    fn waf_detection_mode_produces_hard_error() {
        let mut config = Config::default_for_testing();
        config.waf = Some(crate::WafConfig {
            engine: crate::WafEngine::Coraza,
            ruleset: crate::WafRuleset {
                crs_version: "4.0".to_string(),
                custom_rules_dir: None,
                paranoia_level: 1,
                anomaly_threshold: 5,
                exclusions: vec![],
            },
            mode: WafMode::Detection,
            audit_log: true,
            body_inspection: crate::BodyInspectionPolicy::default(),
        });

        let mut errors = Vec::new();
        let mut warnings = Vec::new();
        validate_implementation_status(&config, &mut errors, &mut warnings);

        assert!(
            !errors.is_empty(),
            "WAF detection mode should produce a hard error"
        );
        assert!(errors[0].contains("detection"));
    }

    #[test]
    fn waf_off_mode_produces_no_error() {
        let mut config = Config::default_for_testing();
        config.waf = Some(crate::WafConfig {
            engine: crate::WafEngine::Coraza,
            ruleset: crate::WafRuleset {
                crs_version: "4.0".to_string(),
                custom_rules_dir: None,
                paranoia_level: 1,
                anomaly_threshold: 5,
                exclusions: vec![],
            },
            mode: WafMode::Off,
            audit_log: true,
            body_inspection: crate::BodyInspectionPolicy::default(),
        });

        let mut errors = Vec::new();
        let mut warnings = Vec::new();
        validate_implementation_status(&config, &mut errors, &mut warnings);

        assert!(errors.is_empty(), "WAF off mode should not produce errors");
    }

    /// Both were reported as unwired long after #303 wired them (#526).
    #[test]
    fn listener_tls_versions_and_ciphers_produce_no_warnings() {
        let mut config = Config::default_for_testing();
        config.listeners[0].tls = Some(crate::TlsConfig {
            cert_folders: Vec::new(),
            allow_sni_overlaps: false,
            cert_file: Some("/tmp/cert.pem".into()),
            key_file: Some("/tmp/key.pem".into()),
            additional_certs: vec![],
            ca_file: None,
            min_version: TlsVersion::Tls13,
            max_version: Some(TlsVersion::Tls13),
            cipher_suites: vec!["TLS_AES_256_GCM_SHA384".to_string()],
            client_auth: false,
            ocsp_stapling: true,
            session_resumption: true,
            acme: None,
        });

        let mut errors = Vec::new();
        let mut warnings = Vec::new();
        validate_implementation_status(&config, &mut errors, &mut warnings);

        assert!(errors.is_empty(), "{errors:?}");
        assert!(warnings.is_empty(), "{warnings:?}");
    }

    /// Each field that `validate_implementation_status` or `kdl::unapplied`
    /// calls unwired, searched for in the proxy's source. Finding one means
    /// the feature has been wired and its warning is now a false alarm:
    /// remove the warning, and the name from this list.
    ///
    /// Only names distinctive enough to search for are listed. `level`,
    /// `format` and `file` of the logging block, and settings such as
    /// `ca-cert` or `max-idle` whose names the proxy uses for other things,
    /// appear all over the proxy for unrelated reasons, so they are not.
    #[test]
    fn unwired_fields_are_not_read_by_the_proxy() {
        const UNWIRED: &[&str] = &[
            "max_concurrent_streams",
            "vary_headers",
            "ignore_query_params",
            "inspect_response_body",
        ];

        let proxy_src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../proxy/src");
        if !proxy_src.is_dir() {
            // Built outside the workspace, e.g. from a published crate.
            return;
        }

        let mut files = vec![proxy_src];
        let mut readers = Vec::new();
        while let Some(path) = files.pop() {
            if path.is_dir() {
                for entry in std::fs::read_dir(&path).unwrap() {
                    files.push(entry.unwrap().path());
                }
            } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
                let text = std::fs::read_to_string(&path).unwrap();
                for field in UNWIRED {
                    if text.contains(field) {
                        readers.push(format!("{field} in {}", path.display()));
                    }
                }
            }
        }

        assert!(
            readers.is_empty(),
            "a field reported as unwired is used by the proxy; if it is now wired, \
             drop its warning from validate_implementation_status:\n{}",
            readers.join("\n")
        );
    }

    #[test]
    fn compress_filter_produces_no_warnings() {
        use crate::filters::{CompressFilter, FilterConfig};

        let mut config = Config::default_for_testing();
        config.filters.insert(
            "gzip".to_string(),
            FilterConfig::new("gzip", Filter::Compress(CompressFilter::default())),
        );
        config.routes[0].filters.push("gzip".to_string());

        let mut errors = Vec::new();
        let mut warnings = Vec::new();
        validate_implementation_status(&config, &mut errors, &mut warnings);

        assert!(
            errors.is_empty(),
            "Compress filter should not produce errors"
        );
        assert!(
            !warnings.iter().any(|w| w.contains("compress")),
            "Compress filter is wired and should not produce warnings"
        );
    }

    #[test]
    fn compress_filter_listing_brotli_is_warned_about() {
        use crate::filters::{CompressFilter, CompressionAlgorithm, FilterConfig};

        let mut config = Config::default_for_testing();
        let compress = CompressFilter {
            algorithms: vec![CompressionAlgorithm::Brotli, CompressionAlgorithm::Gzip],
            min_size: 1024,
            content_types: vec!["text/html".to_string()],
            level: 6,
        };
        config.filters.insert(
            "squeeze".to_string(),
            FilterConfig::new("squeeze", Filter::Compress(compress)),
        );

        let mut errors = Vec::new();
        let mut warnings = Vec::new();
        validate_implementation_status(&config, &mut errors, &mut warnings);

        assert!(errors.is_empty(), "{errors:?}");
        assert!(
            warnings
                .iter()
                .any(|w| w.contains("'squeeze'") && w.contains("brotli")),
            "{warnings:?}"
        );
    }

    #[test]
    fn cors_filter_produces_no_warnings() {
        use crate::filters::{CorsFilter, FilterConfig};

        let mut config = Config::default_for_testing();
        config.filters.insert(
            "cors".to_string(),
            FilterConfig::new("cors", Filter::Cors(CorsFilter::default())),
        );
        config.routes[0].filters.push("cors".to_string());

        let mut errors = Vec::new();
        let mut warnings = Vec::new();
        validate_implementation_status(&config, &mut errors, &mut warnings);

        assert!(errors.is_empty(), "CORS filter should not produce errors");
        assert!(
            !warnings.iter().any(|w| w.contains("cors")),
            "CORS filter is wired and should not produce warnings"
        );
    }

    #[test]
    fn response_headers_policy_produces_no_warnings() {
        let mut config = Config::default_for_testing();
        config.routes[0]
            .policies
            .response_headers
            .set
            .insert("X-Custom".to_string(), "value".to_string());

        let mut errors = Vec::new();
        let mut warnings = Vec::new();
        validate_implementation_status(&config, &mut errors, &mut warnings);

        assert!(errors.is_empty());
        assert!(
            !warnings.iter().any(|w| w.contains("response_headers")),
            "response_headers is wired and should not produce warnings"
        );
    }

    #[test]
    fn route_cache_enabled_produces_no_warnings() {
        let mut config = Config::default_for_testing();
        config.routes[0].policies.cache = Some(crate::RouteCacheConfig {
            enabled: true,
            ..Default::default()
        });

        let mut errors = Vec::new();
        let mut warnings = Vec::new();
        validate_implementation_status(&config, &mut errors, &mut warnings);

        assert!(errors.is_empty());
        assert!(
            !warnings.iter().any(|w| w.contains("caching")),
            "Per-route cache is wired and should not produce warnings"
        );
    }

    #[test]
    fn websocket_max_frame_size_must_be_at_least_one_and_at_most_the_maximum() {
        use crate::routes::{DEFAULT_WEBSOCKET_MAX_FRAME_SIZE, MAX_WEBSOCKET_MAX_FRAME_SIZE};

        let cases = [
            (0, false),
            (1, true),
            (DEFAULT_WEBSOCKET_MAX_FRAME_SIZE, true),
            (MAX_WEBSOCKET_MAX_FRAME_SIZE, true),
            (MAX_WEBSOCKET_MAX_FRAME_SIZE + 1, false),
        ];
        for (size, valid) in cases {
            let mut config = Config::default_for_testing();
            config.routes[0].websocket_max_frame_size = size;
            let route_ids: HashSet<&str> = config.routes.iter().map(|r| r.id.as_str()).collect();
            let upstream_ids: HashSet<&str> = config.upstreams.keys().map(|s| s.as_str()).collect();
            let filter_ids: HashSet<&str> = config.filters.keys().map(|s| s.as_str()).collect();

            let mut errors = Vec::new();
            validate_routes(&config, &route_ids, &upstream_ids, &filter_ids, &mut errors);

            let rejected = errors
                .iter()
                .any(|e| e.contains("websocket-max-frame-size"));
            assert_eq!(
                rejected, !valid,
                "websocket-max-frame-size {size}: errors {errors:?}"
            );
        }
    }

    #[test]
    fn server_pid_file_produces_no_warnings() {
        let mut config = Config::default_for_testing();
        config.server.pid_file = Some("/run/zentinel.pid".into());

        let mut errors = Vec::new();
        let mut warnings = Vec::new();
        validate_implementation_status(&config, &mut errors, &mut warnings);

        assert!(errors.is_empty());
        assert!(
            !warnings.iter().any(|w| w.contains("pid_file")),
            "pid_file is now wired and should not produce warnings"
        );
    }

    #[test]
    fn default_config_produces_no_errors_or_warnings() {
        let config = Config::default_for_testing();

        let mut errors = Vec::new();
        let mut warnings = Vec::new();
        validate_implementation_status(&config, &mut errors, &mut warnings);

        assert!(
            errors.is_empty(),
            "Default config should produce no errors: {:?}",
            errors
        );
        assert!(
            warnings.is_empty(),
            "Default config should produce no warnings: {:?}",
            warnings
        );
    }

    #[test]
    fn logging_file_produces_warning() {
        let mut config = Config::default_for_testing();
        config.observability.logging.file = Some("/var/log/zentinel/app.log".into());

        let mut errors = Vec::new();
        let mut warnings = Vec::new();
        validate_implementation_status(&config, &mut errors, &mut warnings);

        assert!(errors.is_empty());
        assert!(warnings.iter().any(|w| w.contains("logging.file")));
    }

    #[test]
    fn non_default_listener_timeout_produces_no_warnings() {
        let mut config = Config::default_for_testing();
        config.listeners[0].request_timeout_secs = 30;

        let mut errors = Vec::new();
        let mut warnings = Vec::new();
        validate_implementation_status(&config, &mut errors, &mut warnings);

        assert!(errors.is_empty());
        assert!(
            !warnings.iter().any(|w| w.contains("request_timeout_secs")),
            "request_timeout_secs is now wired and should not produce warnings"
        );
    }

    // ========================================================================
    // Config field coverage tests
    // ========================================================================

    /// Exhaustive construction test for config structs.
    ///
    /// This test constructs every config struct with fully explicit field
    /// initialization (no `..Default::default()`). When a developer adds a
    /// new field to any config struct, **this test fails to compile** until
    /// they add the field — forcing them to consider wiring.
    ///
    /// If this fails to compile, you MUST either:
    ///   1. Wire the field to runtime behavior AND add a test, OR
    ///   2. Add a warning in `validate_implementation_status()`
    #[test]
    fn config_field_coverage_exhaustive_construction() {
        use crate::filters::{
            CompressFilter, CompressionAlgorithm, CorsFilter, FilterPhase, GlobalRateLimitConfig,
            HeadersFilter, LogFilter, RateLimitKey, TimeoutFilter,
        };
        use crate::observability::{LoggingConfig, MetricsConfig, ObservabilityConfig};
        use crate::routes::{
            CacheBackend, CacheStorageConfig, FailureMode, HeaderModifications, RouteCacheConfig,
        };
        use crate::server::{ListenerConfig, ListenerProtocol, ServerConfig, TlsConfig};
        use crate::waf::{BodyInspectionPolicy, WafConfig, WafEngine, WafRuleset};
        use zentinel_common::types::LoadBalancingAlgorithm;

        // --- ServerConfig ---
        let _server = ServerConfig {
            worker_threads: 4,
            max_connections: 1000,
            graceful_shutdown_timeout_secs: 30,
            daemon: false,
            pid_file: None,
            user: None,
            group: None,
            working_directory: None,
            trace_id_format: Default::default(),
            auto_reload: false,
            route_cache_size: 1000,
            client_ipv6_prefix_length: Default::default(),
            resolvers: Vec::new(),
        };

        // --- ListenerConfig ---
        let _listener = ListenerConfig {
            service: None,
            id: "http".to_string(),
            address: "0.0.0.0:8080".to_string(),
            protocol: ListenerProtocol::Http,
            tls: None,
            default_route: Some("default".to_string()),
            namespace: None,
            request_timeout_secs: 60,
            keepalive_timeout_secs: 75,
            max_concurrent_streams: 100,
            keepalive_max_requests: None,
            header_timeout_secs: 30,
            h2_idle_timeout_secs: 120,
            trusted_proxies: Vec::new(),
            proxy_protocol: Default::default(),
        };

        // --- TlsConfig ---
        let _tls = TlsConfig {
            cert_folders: Vec::new(),
            allow_sni_overlaps: false,
            cert_file: Some("/tmp/cert.pem".into()),
            key_file: Some("/tmp/key.pem".into()),
            additional_certs: vec![],
            ca_file: None,
            min_version: TlsVersion::Tls12,
            max_version: None,
            cipher_suites: vec![],
            client_auth: false,
            ocsp_stapling: true,
            session_resumption: true,
            acme: None,
        };

        // --- RouteConfig ---
        let _route = RouteConfig {
            id: "test".to_string(),
            priority: Priority::NORMAL,
            matches: vec![MatchCondition::PathPrefix("/".to_string())],
            upstream: Some("default".to_string()),
            service_type: ServiceType::Web,
            policies: RoutePolicies {
                request_headers: HeaderModifications {
                    rename: HashMap::new(),
                    set: HashMap::new(),
                    add: HashMap::new(),
                    remove: vec![],
                },
                response_headers: HeaderModifications {
                    rename: HashMap::new(),
                    set: HashMap::new(),
                    add: HashMap::new(),
                    remove: vec![],
                },
                timeout_secs: None,
                max_body_size: None,
                rate_limit: None,
                failure_mode: FailureMode::Closed,
                cache: None,
            },
            filters: vec![],
            builtin_handler: None,
            purge_scope: None,
            waf_enabled: false,
            retry_policy: None,
            static_files: None,
            api_schema: None,
            inference: None,
            mcp: None,
            a2a: None,
            error_pages: None,
            websocket: false,
            websocket_inspection: false,
            websocket_max_frame_size: crate::routes::DEFAULT_WEBSOCKET_MAX_FRAME_SIZE,
            shadow: None,
            fallback: None,
        };

        // --- UpstreamConfig ---
        let _upstream = UpstreamConfig {
            id: "default".to_string(),
            targets: vec![UpstreamTarget {
                address: "127.0.0.1:8081".to_string(),
                weight: 1,
                max_requests: None,
                metadata: HashMap::new(),
            }],
            load_balancing: LoadBalancingAlgorithm::RoundRobin,
            sticky_session: None,
            health_check: None,
            circuit_breaker: None,
            connection_pool: ConnectionPoolConfig::default(),
            timeouts: UpstreamTimeouts::default(),
            tls: None,
            http_version: HttpVersionConfig::default(),
            discovery: None,
        };

        // --- Filter types ---
        let _headers = HeadersFilter {
            phase: FilterPhase::Request,
            rename: HashMap::new(),
            set: HashMap::new(),
            add: HashMap::new(),
            remove: vec![],
        };

        let _compress = CompressFilter {
            algorithms: vec![CompressionAlgorithm::Gzip],
            min_size: 1024,
            content_types: vec!["text/html".to_string()],
            level: 6,
        };

        let _cors = CorsFilter {
            allowed_origins: vec!["*".to_string()],
            allowed_methods: vec!["GET".to_string()],
            allowed_headers: vec![],
            exposed_headers: vec![],
            allow_credentials: false,
            max_age_secs: 3600,
        };

        let _timeout = TimeoutFilter {
            request_timeout_secs: None,
            upstream_timeout_secs: None,
            connect_timeout_secs: None,
        };

        let _log = LogFilter {
            log_request: true,
            log_response: true,
            log_body: false,
            max_body_log_size: 1024,
            fields: vec![],
            level: "info".to_string(),
        };

        // --- WafConfig ---
        let _waf = WafConfig {
            engine: WafEngine::Coraza,
            ruleset: WafRuleset {
                crs_version: "4.0".to_string(),
                custom_rules_dir: None,
                paranoia_level: 1,
                anomaly_threshold: 5,
                exclusions: vec![],
            },
            mode: WafMode::Off,
            audit_log: true,
            body_inspection: BodyInspectionPolicy {
                inspect_request_body: true,
                inspect_response_body: false,
                max_inspection_bytes: 1024 * 1024,
                content_types: vec![],
                decompress: false,
                max_decompression_ratio: 100.0,
                inspect_untyped_bodies: true,
            },
        };

        // --- ObservabilityConfig ---
        let _obs = ObservabilityConfig {
            metrics: MetricsConfig {
                enabled: true,
                address: "0.0.0.0:9090".to_string(),
                path: "/metrics".to_string(),
                high_cardinality: false,
            },
            logging: LoggingConfig {
                level: "info".to_string(),
                format: "json".to_string(),
                timestamps: true,
                file: None,
                access_log: None,
                error_log: None,
                audit_log: None,
            },
            tracing: None,
        };

        // --- RouteCacheConfig ---
        let _cache = RouteCacheConfig {
            enabled: true,
            default_ttl_secs: 3600,
            max_size_bytes: 10 * 1024 * 1024,
            cache_private: false,
            stale_while_revalidate_secs: 60,
            stale_if_error_secs: 300,
            cacheable_methods: vec!["GET".to_string()],
            cacheable_status_codes: vec![200],
            vary_headers: vec![],
            ignore_query_params: vec![],
            exclude_extensions: vec![],
            exclude_paths: vec![],
        };

        // --- CacheStorageConfig ---
        let _cache_storage = CacheStorageConfig {
            enabled: true,
            backend: CacheBackend::Memory,
            max_size_bytes: 100 * 1024 * 1024,
            eviction_limit_bytes: None,
            lock_timeout_secs: 10,
            disk_path: None,
            disk_shards: 16,
            disk_max_size_bytes: None,
            status_header: false,
            status_header_name: "zentinel".to_string(),
        };

        // --- GlobalRateLimitConfig ---
        let _rl = GlobalRateLimitConfig {
            default_rps: None,
            default_burst: None,
            key: RateLimitKey::ClientIp,
            global: None,
        };

        // If this test compiles, all config struct fields are accounted for.
    }

    // ========================================================================
    // Validation warnings snapshot test
    // ========================================================================

    /// Snapshot test for validation warnings from `validate_implementation_status`.
    ///
    /// This test constructs a config with every partially-wired feature enabled
    /// and asserts the exact set of warnings. When someone wires a feature or
    /// adds a new warning, this test fails and they must update the expected list.
    #[test]
    fn validation_warnings_snapshot() {
        let mut config = Config::default_for_testing();

        // Enable all features that currently produce warnings:

        // Logging file (unwired — goes to stdout/stderr)
        config.observability.logging.file = Some("/var/log/zentinel/app.log".into());

        // A listener's max_concurrent_streams and the logging level/format are
        // unwired too, and reported from the source (`kdl::unapplied`), so a
        // `Config` that carries them produces no warning here.
        config.listeners[0].max_concurrent_streams = 200;
        config.observability.logging.level = "debug".to_string();
        config.observability.logging.format = "pretty".to_string();

        let mut errors = Vec::new();
        let mut warnings = Vec::new();
        validate_implementation_status(&config, &mut errors, &mut warnings);

        // No errors expected (WAF is not enabled)
        assert!(errors.is_empty(), "Expected no errors, got: {:?}", errors);

        // Exact expected warnings — update when features are wired or new warnings added.
        //
        // Each entry is a substring that must appear in exactly one warning.
        let expected_warning_fragments = vec!["logging.file"];

        assert_eq!(
            warnings.len(),
            expected_warning_fragments.len(),
            "Warning count changed!\n\
             Expected {} warnings but got {}.\n\
             If you wired a feature, remove its expected warning.\n\
             If you added a new unwired feature, add its warning here.\n\
             Actual warnings:\n{:#?}",
            expected_warning_fragments.len(),
            warnings.len(),
            warnings
        );

        for expected in &expected_warning_fragments {
            assert!(
                warnings.iter().any(|w| w.contains(expected)),
                "Expected warning containing '{}' not found.\nActual warnings:\n{:#?}",
                expected,
                warnings
            );
        }
    }
}

#[cfg(test)]
mod metrics_collision_tests {
    use super::addresses_collide;
    use crate::Config;

    fn config_with(metrics: &str, listener_addr: &str) -> anyhow::Result<Config> {
        let kdl = format!(
            r#"
schema-version "1.0"
system {{ worker-threads 1 }}
observability {{
    metrics {{
{metrics}
    }}
}}
listeners {{
    listener "admin" {{
        address "{listener_addr}"
    }}
}}
routes {{
    route "r" {{
        matches {{ path "/" }}
        service-type "builtin"
        builtin-handler "health"
    }}
}}
"#
        );
        Config::from_kdl(&kdl)
    }

    /// The regression: running with no configuration at all started the metrics
    /// server and a listener on the same port, and the listener retried forever.
    #[test]
    fn a_listener_on_the_metrics_port_is_rejected() {
        let config = config_with(
            "        enabled #true\n        address \"0.0.0.0:9090\"",
            "0.0.0.0:9090",
        )
        .expect("parses");
        let message = config
            .validate()
            .expect_err("a self-conflicting configuration must not validate")
            .to_string();
        assert!(
            message.contains("metrics server also binds"),
            "the error should explain the collision, got: {message}"
        );
    }

    /// A wildcard bind takes the port on every interface, so it collides with a
    /// specific address that a string comparison would call different.
    #[test]
    fn wildcard_and_specific_addresses_collide() {
        assert!(addresses_collide("0.0.0.0:9090", "127.0.0.1:9090"));
        assert!(addresses_collide("127.0.0.1:9090", "0.0.0.0:9090"));
        assert!(addresses_collide("0.0.0.0:9090", "0.0.0.0:9090"));
    }

    #[test]
    fn different_ports_do_not_collide() {
        assert!(!addresses_collide("0.0.0.0:9090", "0.0.0.0:9091"));
        assert!(!addresses_collide("127.0.0.1:9090", "127.0.0.2:9090"));
    }

    /// Disabling the metrics server frees the port, which is how the shipped
    /// default configuration resolves this.
    #[test]
    fn a_disabled_metrics_server_does_not_collide() {
        let config = config_with("        enabled #false", "0.0.0.0:9090").expect("parses");
        config
            .validate()
            .expect("a disabled metrics server leaves the port to the listener");
    }

    /// The embedded default is what `zentinel` with no arguments runs.
    #[test]
    fn the_embedded_default_configuration_has_no_collision() {
        let config = Config::default_embedded().expect("the shipped default must load");
        config
            .validate()
            .expect("the shipped default must also validate cleanly");
    }
}
