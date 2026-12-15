//! Zentinel Proxy Core Implementation
//!
//! This module contains the main ZentinelProxy struct and its implementation,
//! split across several submodules for maintainability:
//!
//! - `context`: Request context maintained throughout the request lifecycle
//! - `handlers`: Helper methods for handling different route types
//! - `http_trait`: ProxyHttp trait implementation for Pingora

mod context;
mod cookie_header;
mod fallback;
mod fallback_metrics;
pub(crate) mod filters;
mod forwarded;
mod handlers;
mod http_trait;
mod inference_cache;
pub(crate) mod listener_addr;
mod model_routing;
mod model_routing_metrics;
mod request_metrics;
mod sync_filter;

pub use context::{FallbackReason, RequestContext};
pub use fallback::{FallbackDecision, FallbackEvaluator};
pub use fallback_metrics::{get_fallback_metrics, init_fallback_metrics, FallbackMetrics};
pub use model_routing::{extract_model_from_headers, find_upstream_for_model, ModelRoutingResult};
pub use model_routing_metrics::{
    get_model_routing_metrics, init_model_routing_metrics, ModelRoutingMetrics,
};

use anyhow::{Context, Result};
use parking_lot::RwLock;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::broadcast;
use tracing::{debug, error, info, warn};
use uuid::Uuid;

use zentinel_common::ids::Scope;
use zentinel_common::{Registry, ScopedMetrics};

use crate::agents::AgentManager;
use crate::app::AppState;
use crate::builtin_handlers::BuiltinHandlerState;
use crate::cache::{CacheConfig, CacheManager};
use crate::errors::ErrorHandler;
use crate::geo_filter::{GeoDatabaseWatcher, GeoFilterManager};
use crate::health::PassiveHealthChecker;
use crate::http_helpers;
use crate::inference::{InferenceRateLimitManager, InferenceRoute};
use crate::logging::{LogManager, SharedLogManager};
use crate::rate_limit::{RateLimitConfig, RateLimitManager};
use crate::reload::{
    ApiSchemaValidator, ConfigManager, GeoDatabaseValidator, GracefulReloadCoordinator,
    McpCredentialsValidator, ReloadEvent, RouteMatcherValidator, RouteValidator, UpstreamValidator,
};
use crate::routing::RouteMatcher;

use crate::static_files::StaticFileServer;
use crate::upstream::{HealthCheckRunner, UpstreamPool};
use crate::validation::SchemaValidator;
use listener_addr::ListenerMatchers;

use zentinel_common::TraceIdFormat;
use zentinel_config::Config;

/// The most namespaces and services a log line names; the rest are counted.
const LOGGED_SCOPES: usize = 20;

/// Main proxy service implementing Pingora's ProxyHttp trait
///
/// Every field is a shared handle, so a clone serves from the same state:
/// `main` gives h2c listeners a Pingora service of their own around a clone.
#[derive(Clone)]
pub struct ZentinelProxy {
    /// Configuration manager with hot reload
    pub config_manager: Arc<ConfigManager>,
    /// Route matcher of the global (unbound) listeners: the global routes,
    /// and those of every namespace and service without a listener of its own
    /// (#548).
    pub(super) route_matcher: Arc<RwLock<RouteMatcher>>,
    /// Per-listener route matchers for listeners bound to a namespace or a
    /// service, resolved from the accepted connection's local address. A
    /// request arriving on one of these listeners is matched only against the
    /// routes that scope serves (isolated from the global set). Listeners
    /// absent from this map use [`Self::route_matcher`].
    pub(super) listener_matchers: Arc<RwLock<ListenerMatchers>>,
    /// Upstream pools, keyed by upstream id: a global upstream by its own id,
    /// a namespace's or service's by its qualified id (`ns:name`,
    /// `ns:svc:name`), which is what a lowered route names (#548).
    pub(super) upstream_pools: Registry<UpstreamPool>,
    /// Agent manager for external processing
    pub(super) agent_manager: Arc<AgentManager>,
    /// Passive health checker
    pub(super) passive_health: Arc<PassiveHealthChecker>,
    /// Metrics collector
    pub(super) metrics: Arc<zentinel_common::observability::RequestMetrics>,
    /// Scoped metrics collector (with namespace/service labels)
    pub(super) scoped_metrics: Arc<ScopedMetrics>,
    /// Application state
    pub(super) app_state: Arc<AppState>,
    /// Graceful reload coordinator
    pub(super) reload_coordinator: Arc<GracefulReloadCoordinator>,
    /// Error handlers per route (keyed by route ID)
    pub(super) error_handlers: Registry<ErrorHandler>,
    /// API schema validators per route (keyed by route ID)
    pub(super) validators: Registry<SchemaValidator>,
    /// Static file servers per route (keyed by route ID)
    pub(super) static_servers: Registry<StaticFileServer>,
    /// Builtin handler state
    pub(super) builtin_state: Arc<BuiltinHandlerState>,
    /// Log manager for file-based logging
    pub(super) log_manager: SharedLogManager,
    /// Trace ID format for request tracing
    pub(super) trace_id_format: TraceIdFormat,
    /// Active health check runner
    // The reload task holds its own handle; tests read this one.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) health_check_runner: Arc<HealthCheckRunner>,
    /// Requests in flight, proxy-wide and per namespace, for
    /// `limits { max-in-flight-requests }`. Lives as long as the proxy, not a
    /// config, so a reload keeps counting the requests already running.
    pub(super) in_flight: Arc<zentinel_common::limits::InFlightLimiter>,
    /// Rate limit manager
    pub(super) rate_limit_manager: Arc<RateLimitManager>,
    /// HTTP cache manager
    pub(super) cache_manager: Arc<CacheManager>,
    /// GeoIP filter manager
    pub(super) geo_filter_manager: Arc<GeoFilterManager>,
    /// Inference rate limit manager (token-based rate limiting for LLM/AI routes)
    pub(super) inference_rate_limit_manager: Arc<InferenceRateLimitManager>,
    /// Warmth tracker for cold model detection on inference routes
    pub(super) warmth_tracker: Arc<crate::health::WarmthTracker>,
    /// Guardrail processor for semantic inspection (prompt injection, PII detection)
    pub(super) guardrail_processor: Arc<crate::inference::GuardrailProcessor>,
    /// ACME challenge manager for HTTP-01 challenge handling
    /// Present only when ACME is configured for at least one listener
    pub acme_challenges: Option<Arc<crate::acme::ChallengeManager>>,
    /// ACME clients for certificate management
    /// Present only when ACME is configured
    pub acme_clients: Vec<Arc<crate::acme::AcmeClient>>,
    /// MCP routes that are OAuth protected resources: their metadata
    /// documents, token validation and signing key caches. Rebuilt by the
    /// reload handler; unchanged routes keep their keys.
    pub(super) mcp_auth: Arc<crate::agentic::oauth::McpAuth>,
    /// The static credentials MCP routes send their upstreams, read from
    /// the environment and files. Read again by every reload.
    pub(super) mcp_credentials: Arc<crate::agentic::credentials::UpstreamCredentials>,
    /// The store of the inference routes' `response-cache` (#941). Emptied
    /// by every reload.
    pub(super) inference_cache: Arc<crate::inference::InferenceResponseCache>,
}

impl ZentinelProxy {
    /// Create new proxy instance
    ///
    /// If config_path is None, uses the embedded default configuration.
    /// Note: Tracing must be initialized by the caller before calling this function.
    pub async fn new(config_path: Option<&str>) -> Result<Self> {
        info!("Starting Zentinel Proxy");

        // Load initial configuration
        let (config, effective_config_path) = match config_path {
            Some(path) => {
                let cfg = Config::from_file(path).context("Failed to load configuration file")?;
                (cfg, path.to_string())
            }
            None => {
                let cfg = Config::default_embedded()
                    .context("Failed to load embedded default configuration")?;
                // Use a zentinel path to indicate embedded config
                (cfg, "_embedded_".to_string())
            }
        };

        config
            .validate()
            .context("Initial configuration validation failed")?;

        // Everything below runs on the configuration with namespace and
        // service resources moved to the top level under their qualified ids,
        // so scoped routes, upstreams, filters and agents are built like
        // global ones (#548). The config manager keeps this lowered form, so
        // request-time lookups see the same ids.
        let (config, scope_problems) = config.lower_scopes_reporting();
        for problem in scope_problems
            .iter()
            .chain(&crate::routing::unservable_scoped_routes(&config))
        {
            warn!("{problem}");
        }

        // Configure global cache storage (must be done before cache is accessed)
        if let Some(ref cache_config) = config.cache {
            info!(
                max_size_mb = cache_config.max_size_bytes / 1024 / 1024,
                backend = ?cache_config.backend,
                "Configuring HTTP cache storage"
            );
            crate::cache::configure_cache(cache_config.clone());
            crate::cache::init_disk_cache_state().await;
        }

        // The nameservers of `system { resolvers }`, set before the pools
        // below are built: each pool takes the resolver when it is created.
        crate::upstream::resolve::use_nameservers(&config.server.resolvers)
            .context("Failed to set up the upstream resolvers")?;

        // Create configuration manager
        let config_manager =
            Arc::new(ConfigManager::new(&effective_config_path, config.clone()).await?);

        Self::add_reload_validators(&config_manager).await;

        // Route matcher of the global listeners
        let route_matcher = Arc::new(RwLock::new(crate::routing::compile_route_set(
            &config,
            &Scope::Global,
            crate::routing::routes_served_on(&config, &Scope::Global),
        )?));

        // Build per-listener route matchers for listeners bound to a namespace
        // or service (empty unless any listener is).
        let listener_matchers = Arc::new(RwLock::new(Self::build_listener_matchers(&config)?));

        // Active health checks are started further down, once. The runner
        // exists before the pools so each pool can attach to its upstream's
        // health results.
        let health_check_runner = Arc::new(HealthCheckRunner::new());

        // Create upstream pools: global ones and, lowered, scoped ones. Each
        // pool is built once; the separate registry of scoped pools that
        // used to be built from the flattened config held a second copy of
        // every pool (global ones included) that no request ever reached.
        let mut pools = HashMap::new();
        for (upstream_id, upstream_config) in &config.upstreams {
            let mut config_with_id = upstream_config.clone();
            config_with_id.id = upstream_id.clone();
            let pool = UpstreamPool::new(config_with_id)
                .await?
                .with_active_health(health_check_runner.view(upstream_id));
            pools.insert(upstream_id.clone(), Arc::new(pool));
        }
        let upstream_pools = Registry::from_map(pools);

        // Keep discovery-backed pools up to date. The supervisor reads the
        // registry on each tick, so it also covers pools installed by a later
        // config reload; it is a no-op when no upstream uses discovery.
        crate::upstream::discovery_refresh::spawn(upstream_pools.clone());

        // Create passive health checker
        let passive_health = Arc::new(PassiveHealthChecker::new(
            0.5,  // 50% failure rate threshold
            100,  // Window size
            None, // Will be linked to active health checkers
        ));

        // Create agent manager (per-agent queue isolation)
        let agent_manager = Arc::new(AgentManager::new(config.agents.clone()).await?);
        agent_manager.initialize().await?;

        // Create metrics collectors
        let metrics = Arc::new(zentinel_common::observability::RequestMetrics::new()?);
        agent_manager.set_request_metrics(Arc::clone(&metrics));
        let scoped_metrics =
            Arc::new(ScopedMetrics::new().context("Failed to create scoped metrics collector")?);

        // Create application state
        let app_state = Arc::new(AppState::new(Uuid::new_v4().to_string()));

        // Create reload coordinator
        let reload_coordinator = Arc::new(GracefulReloadCoordinator::new(
            Duration::from_secs(30), // Max drain time
        ));

        // Initialize rate limit manager. Built before the reload handler,
        // which rebuilds its limiters from every reloaded config.
        let rate_limit_manager = Arc::new(Self::initialize_rate_limiters(&config));

        // Initialize cache manager. Built before the reload handler, which
        // registers the cache settings of every reloaded config's routes.
        let cache_manager = Arc::new(Self::initialize_cache_manager(&config));

        // Initialize inference rate limit manager (for token-based LLM rate
        // limiting). Built before the reload handler, which registers the token
        // limits of every reloaded config's inference routes.
        let inference_rate_limit_manager =
            Arc::new(Self::initialize_inference_rate_limiters(&config));

        // Initialize service type components. Built before the reload
        // handler, which rebuilds them from every reloaded config (#572).
        // An API schema that cannot be read or compiled stops startup; its
        // route is not served without validation.
        let route_components = RouteComponents::from_config(&config)?;
        let error_handlers = route_components.error_handlers.clone();
        let validators = route_components.validators.clone();
        let static_servers = route_components.static_servers.clone();

        // Initialize geo filter manager. A geo filter whose database cannot be
        // opened stops startup; it is not left unregistered. Built before the
        // reload handler, which brings it up to date with every reloaded config.
        let geo_filter_manager = Arc::new(GeoFilterManager::from_config(&config)?);

        // Start geo database file watcher for hot reload
        let geo_database_watcher = Self::spawn_geo_database_watcher(geo_filter_manager.clone());

        // MCP routes with `authorization`. Their signing keys are fetched in
        // the background; nothing here waits for an authorization server.
        let mcp_auth = Arc::new(crate::agentic::oauth::McpAuth::new(Some(Arc::clone(
            &metrics,
        ))));
        mcp_auth.reconcile(&config);

        // The credentials of MCP upstreams and of the virtual keys of
        // inference routes. One that cannot be read stops startup, as a geo
        // database that does not open does. Tokens of `client-credentials`
        // grants are requested when first needed.
        let mcp_credentials = Arc::new(
            crate::agentic::credentials::UpstreamCredentials::from_config(
                &config,
                Some(Arc::clone(&metrics)),
            )
            .context("Upstream credentials (MCP upstreams, inference keys)")?,
        );

        // The store of the inference routes' `response-cache` (#941), one
        // for every route. Built before the reload handler, which empties it
        // on every reload.
        let inference_cache = Arc::new(crate::inference::InferenceResponseCache::new(
            Self::inference_cache_size(&config),
        ));

        // Setup configuration reload subscription
        Self::setup_reload_handler(
            config_manager.clone(),
            route_matcher.clone(),
            listener_matchers.clone(),
            upstream_pools.clone(),
            health_check_runner.clone(),
            rate_limit_manager.clone(),
            cache_manager.clone(),
            inference_rate_limit_manager.clone(),
            agent_manager.clone(),
            route_components,
            geo_filter_manager.clone(),
            geo_database_watcher,
            mcp_auth.clone(),
            mcp_credentials.clone(),
            inference_cache.clone(),
        )
        .await;

        // Create builtin handler state
        let builtin_state = Arc::new(BuiltinHandlerState::new(
            env!("CARGO_PKG_VERSION").to_string(),
            app_state.instance_id.clone(),
        ));

        // Create log manager for file-based logging. An access or error log
        // that cannot be opened is reported by `LogManager::new` and left off;
        // a configured audit log that cannot be opened stops startup.
        let log_manager = LogManager::new(&config.observability.logging)?;
        if log_manager.access_log_enabled() {
            info!("Access logging enabled");
        }
        if log_manager.error_log_enabled() {
            info!("Error logging enabled");
        }
        if log_manager.audit_log_enabled() {
            info!("Audit logging enabled");
        }
        let log_manager = Arc::new(log_manager);

        // Register audit reload hook to log configuration changes
        {
            use crate::reload::AuditReloadHook;
            let audit_hook = AuditReloadHook::new(log_manager.clone());
            config_manager.add_hook(Box::new(audit_hook)).await;
            debug!("Registered audit reload hook");
        }

        // Load added and changed agents before a new configuration becomes
        // current, so no filter in it names an agent that is not loaded.
        config_manager
            .add_hook(Box::new(crate::agents::AgentReloadHook::new(
                agent_manager.clone(),
            )))
            .await;

        // Start active health checking (one probe loop per upstream)
        health_check_runner.apply(Self::health_check_upstreams(&config));
        if health_check_runner.checker_count() > 0 {
            info!(
                upstreams = ?health_check_runner.upstream_ids(),
                "Started active health checking for {} upstreams",
                health_check_runner.checker_count()
            );
        }

        // Initialize warmth tracker for cold model detection
        let warmth_tracker = Arc::new(crate::health::WarmthTracker::with_defaults());

        // Initialize guardrail processor for semantic inspection
        let guardrail_processor = Arc::new(crate::inference::GuardrailProcessor::new(
            agent_manager.clone(),
        ));

        // Start periodic cleanup task for rate limiters and geo caches
        Self::spawn_cleanup_task(
            rate_limit_manager.clone(),
            geo_filter_manager.clone(),
            inference_rate_limit_manager.clone(),
        );

        // Mark as ready
        app_state.set_ready(true);

        // Get trace ID format from config
        let trace_id_format = config.server.trace_id_format;

        // Initialize fallback metrics (best-effort, log warning if fails)
        if let Err(e) = init_fallback_metrics() {
            warn!("Failed to initialize fallback metrics: {}", e);
        }

        // Initialize inference cost metrics (best-effort, log warning if fails)
        if let Err(e) = crate::inference::init_inference_metrics() {
            warn!("Failed to initialize inference metrics: {}", e);
        }

        // Initialize model routing metrics (best-effort, log warning if fails)
        if let Err(e) = init_model_routing_metrics() {
            warn!("Failed to initialize model routing metrics: {}", e);
        }

        // Initialize TLS metrics (best-effort, log warning if fails)
        if let Err(e) = crate::tls_metrics::init_tls_metrics() {
            warn!("Failed to initialize TLS metrics: {}", e);
        }

        Ok(Self {
            config_manager,
            route_matcher,
            listener_matchers,
            upstream_pools,
            agent_manager,
            passive_health,
            metrics,
            scoped_metrics,
            app_state,
            reload_coordinator,
            error_handlers,
            validators,
            static_servers,
            builtin_state,
            log_manager,
            trace_id_format,
            health_check_runner,
            rate_limit_manager,
            in_flight: Arc::new(zentinel_common::limits::InFlightLimiter::new()),
            cache_manager,
            geo_filter_manager,
            inference_rate_limit_manager,
            warmth_tracker,
            guardrail_processor,
            // ACME challenge manager - initialized later if ACME is configured
            acme_challenges: None,
            acme_clients: Vec::new(),
            mcp_auth,
            mcp_credentials,
            inference_cache,
        })
    }

    /// The `max-size-bytes` of the configuration's `inference-cache`, or its
    /// default.
    fn inference_cache_size(config: &Config) -> usize {
        config
            .inference_cache
            .clone()
            .unwrap_or_default()
            .max_size_bytes
    }

    /// The access, error and audit log writers, so SIGUSR1 can reopen them.
    pub fn log_manager(&self) -> SharedLogManager {
        Arc::clone(&self.log_manager)
    }

    /// Shared HTTP cache statistics.
    ///
    /// Exposed so the standalone metrics server can include cache counters in
    /// its Prometheus output, matching the builtin `/metrics` route handler.
    pub fn http_cache_stats(&self) -> Arc<crate::cache::HttpCacheStats> {
        self.cache_manager.stats()
    }

    /// The request metrics collector, for the metrics recorded outside the
    /// request path (open connections, TLS handshakes, process gauges).
    pub fn request_metrics(&self) -> Arc<zentinel_common::observability::RequestMetrics> {
        Arc::clone(&self.metrics)
    }

    /// The validators every reload must pass before its configuration is
    /// stored.
    async fn add_reload_validators(config_manager: &ConfigManager) {
        config_manager.add_validator(Box::new(RouteValidator)).await;
        // The route matchers the reload handler builds must compile, or the
        // reload would be stored and then only half applied (#577).
        config_manager
            .add_validator(Box::new(RouteMatcherValidator))
            .await;
        config_manager
            .add_validator(Box::new(UpstreamValidator))
            .await;
        // A geo filter whose database does not open cannot be registered, so
        // a configuration with one is rejected, not stored and half applied.
        config_manager
            .add_validator(Box::new(GeoDatabaseValidator))
            .await;
        // An MCP upstream credential that cannot be read could not be sent,
        // so a configuration with one is rejected and the current one kept.
        config_manager
            .add_validator(Box::new(McpCredentialsValidator))
            .await;
        // An API schema that cannot be read or compiled would leave its route
        // without validation, so a configuration with one is rejected and the
        // current one kept.
        config_manager
            .add_validator(Box::new(ApiSchemaValidator))
            .await;
    }

    /// Build per-listener route matchers for listeners bound to a namespace
    /// or a service.
    ///
    /// `config` is the lowered configuration (see
    /// [`Config::lower_scopes`]). A listener bound to a scope -- a top-level
    /// listener with `namespace`, or one declared in a namespace or service --
    /// serves the routes [`Config::routes_served_on`] gives for that scope, in
    /// isolation from the global ones. Global listeners are omitted: they use
    /// the global matcher. Listeners of one scope share one matcher.
    ///
    /// Fails if the route set of any scope does not compile. It used to log
    /// and leave that listener serving no routes at all.
    fn build_listener_matchers(
        config: &Config,
    ) -> std::result::Result<ListenerMatchers, crate::routing::RouteSetError> {
        let mut by_scope: HashMap<Scope, Arc<RouteMatcher>> = HashMap::new();
        for (scope, routes) in crate::routing::route_sets(config) {
            if scope.is_global() {
                continue;
            }
            let route_count = routes.len();
            let matcher = crate::routing::compile_route_set(config, &scope, routes)?;
            info!(
                scope = %scope,
                routes = route_count,
                "Compiled route set of a namespace or service listener"
            );
            by_scope.insert(scope, Arc::new(matcher));
        }

        let mut matchers = ListenerMatchers::default();
        for listener in &config.listeners {
            let scope = listener.scope();
            let Some(matcher) = by_scope.get(&scope) else {
                continue;
            };
            info!(
                listener_id = %listener.id,
                address = %listener.address,
                scope = %scope,
                "Listener bound to the route set of its scope"
            );
            if !matchers.insert(&listener.address, Arc::clone(matcher)) {
                error!(
                    listener_id = %listener.id,
                    address = %listener.address,
                    "Listener address is not a socket address; the routes of its scope \
                     will not be served on it"
                );
            }
        }
        Ok(matchers)
    }

    /// Setup the configuration reload handler
    async fn setup_reload_handler(
        config_manager: Arc<ConfigManager>,
        route_matcher: Arc<RwLock<RouteMatcher>>,
        listener_matchers: Arc<RwLock<ListenerMatchers>>,
        upstream_pools: Registry<UpstreamPool>,
        health_check_runner: Arc<HealthCheckRunner>,
        rate_limit_manager: Arc<RateLimitManager>,
        cache_manager: Arc<CacheManager>,
        inference_rate_limit_manager: Arc<InferenceRateLimitManager>,
        agent_manager: Arc<AgentManager>,
        route_components: RouteComponents,
        geo_filter_manager: Arc<GeoFilterManager>,
        geo_database_watcher: Arc<GeoDatabaseWatcher>,
        mcp_auth: Arc<crate::agentic::oauth::McpAuth>,
        mcp_credentials: Arc<crate::agentic::credentials::UpstreamCredentials>,
        inference_cache: Arc<crate::inference::InferenceResponseCache>,
    ) {
        let mut reload_rx = config_manager.subscribe();
        let config_manager_clone = config_manager.clone();

        tokio::spawn(async move {
            loop {
                // A rollback changes `current()` just as a reload does, so
                // everything below is re-synced to it as well (#577).
                let rolled_back = match reload_rx.recv().await {
                    Ok(ReloadEvent::Applied { .. }) => false,
                    Ok(ReloadEvent::RolledBack { reason, .. }) => {
                        info!(%reason, "Configuration rolled back, re-applying it");
                        true
                    }
                    Ok(_) => continue,
                    Err(broadcast::error::RecvError::Lagged(n)) => {
                        warn!("Reload handler lagged by {n} events, applying latest config");
                        // Fall through to reload with the latest config
                        false
                    }
                    Err(broadcast::error::RecvError::Closed) => break,
                };
                {
                    // Reload routes and upstreams. The config manager holds
                    // the lowered configuration, so namespace and service
                    // routes, upstreams and filters are rebuilt here too.
                    let new_config = config_manager_clone.current();

                    // Compile every route set FIRST (most critical for
                    // traffic), and change nothing unless all of them compile.
                    // `RouteMatcherValidator` rejects such a configuration
                    // before it is stored, so this is a backstop: hand
                    // `current()` back to the previous configuration, whose
                    // `RolledBack` event re-syncs everything to it.
                    let global_routes =
                        crate::routing::routes_served_on(&new_config, &Scope::Global);
                    let global_route_count = global_routes.len();
                    let compiled = crate::routing::compile_route_set(
                        &new_config,
                        &Scope::Global,
                        global_routes,
                    )
                    .and_then(|global| Ok((global, Self::build_listener_matchers(&new_config)?)));
                    let (new_matcher, new_listener_matchers) = match compiled {
                        Ok(compiled) => compiled,
                        // Already the previous configuration: rolling back
                        // again would loop.
                        Err(e) if rolled_back => {
                            error!(
                                error = %e,
                                "Rolled-back configuration does not compile; routes, rate \
                                 limiters, health checks and upstream pools left unchanged"
                            );
                            continue;
                        }
                        Err(e) => {
                            error!(
                                error = %e,
                                "Reloaded configuration does not compile; rolling back"
                            );
                            if let Err(e) = config_manager_clone
                                .rollback(format!("route matcher build failed: {e}"))
                                .await
                            {
                                error!(
                                    error = %e,
                                    "Rollback failed; routes, rate limiters, health checks \
                                     and upstream pools left unchanged"
                                );
                            }
                            continue;
                        }
                    };

                    // Open the database of every geo filter the new configuration
                    // adds or changes and build the new geo pools, and change nothing
                    // unless all of them open, as for the routes. A database that did
                    // not open when the configuration was validated is rejected
                    // there (`GeoDatabaseValidator`); this covers one that has
                    // gone since. The manager must hold every filter the new
                    // configuration names before the routes that name them go
                    // live.
                    let prepared = {
                        let manager = Arc::clone(&geo_filter_manager);
                        let config = Arc::clone(&new_config);
                        match tokio::task::spawn_blocking(move || manager.prepare(&config)).await {
                            Ok(prepared) => prepared,
                            Err(e) => {
                                Err(anyhow::anyhow!("the geo databases were not opened: {e}"))
                            }
                        }
                    };
                    let geo_plan = match prepared {
                        Ok(plan) => plan,
                        // Already the previous configuration: rolling back
                        // again would loop.
                        Err(e) if rolled_back => {
                            error!(
                                error = %e,
                                "Geo filters of the rolled-back configuration do not open; \
                                 geo filters, routes, rate limiters, health checks and upstream \
                                 pools left unchanged"
                            );
                            continue;
                        }
                        Err(e) => {
                            error!(
                                error = %e,
                                "Geo filters of the reloaded configuration do not open; \
                                 rolling back"
                            );
                            if let Err(e) = config_manager_clone
                                .rollback(format!("geo filter build failed: {e}"))
                                .await
                            {
                                error!(
                                    error = %e,
                                    "Rollback failed; geo filters, routes, rate limiters, \
                                     health checks and upstream pools left unchanged"
                                );
                            }
                            continue;
                        }
                    };

                    // Read the static credentials of the new configuration's MCP
                    // upstreams, and change nothing unless all of them can be
                    // read, as for the geo databases. One that could not be read
                    // when the configuration was validated is rejected there
                    // (`McpCredentialsValidator`); this covers one that has gone
                    // since.
                    let credentials_plan = {
                        let config = Arc::clone(&new_config);
                        match tokio::task::spawn_blocking(move || {
                            crate::agentic::credentials::UpstreamCredentials::prepare(&config)
                        })
                        .await
                        {
                            Ok(prepared) => prepared,
                            Err(e) => Err(anyhow::anyhow!(
                                "the MCP upstream credentials were not read: {e}"
                            )),
                        }
                    };
                    let credentials_plan = match credentials_plan {
                        Ok(plan) => plan,
                        // Already the previous configuration: rolling back
                        // again would loop.
                        Err(e) if rolled_back => {
                            error!(
                                error = %e,
                                "MCP upstream credentials of the rolled-back configuration \
                                 cannot be read; the ones in use, routes, rate limiters, health \
                                 checks and upstream pools left unchanged"
                            );
                            continue;
                        }
                        Err(e) => {
                            error!(
                                error = %e,
                                "MCP upstream credentials of the reloaded configuration cannot \
                                 be read; rolling back"
                            );
                            if let Err(e) = config_manager_clone
                                .rollback(format!("MCP upstream credentials: {e}"))
                                .await
                            {
                                error!(
                                    error = %e,
                                    "Rollback failed; routes, rate limiters, health checks \
                                     and upstream pools left unchanged"
                                );
                            }
                            continue;
                        }
                    };

                    // Build each route's error pages, API schema validator and
                    // static file server, and change nothing unless all of
                    // them build, as for the geo databases. A schema that
                    // could not be built when the configuration was validated
                    // is rejected there (`ApiSchemaValidator`); this covers one
                    // that has changed since.
                    let built_components = {
                        let config = Arc::clone(&new_config);
                        match tokio::task::spawn_blocking(move || RouteComponents::build(&config))
                            .await
                        {
                            Ok(built) => built,
                            Err(e) => {
                                Err(anyhow::anyhow!("the route components were not built: {e}"))
                            }
                        }
                    };
                    let built_components = match built_components {
                        Ok(built) => built,
                        // Already the previous configuration: rolling back
                        // again would loop.
                        Err(e) if rolled_back => {
                            error!(
                                error = %e,
                                "Route components of the rolled-back configuration cannot be \
                                 built; the ones in use, routes, rate limiters, health checks \
                                 and upstream pools left unchanged"
                            );
                            continue;
                        }
                        Err(e) => {
                            error!(
                                error = %format!("{e:#}"),
                                "Route components of the reloaded configuration cannot be \
                                 built; rolling back"
                            );
                            if let Err(e) = config_manager_clone
                                .rollback(format!("route components: {e:#}"))
                                .await
                            {
                                error!(
                                    error = %e,
                                    "Rollback failed; routes, rate limiters, health checks \
                                     and upstream pools left unchanged"
                                );
                            }
                            continue;
                        }
                    };

                    // Build the upstream pools the new routes will use. They go in
                    // before the routes do, and a service-discovery lookup can take
                    // a while, so this happens before the reload lock is taken.
                    let new_pools =
                        Self::build_upstream_pools(&new_config, &health_check_runner).await;

                    // From here the handler changes shared state, so it must not
                    // interleave with a newer reload: that reload's hook loads
                    // its agents and stores its configuration, and this event's
                    // (older) configuration would then remove an agent the
                    // newer one names, or replace its version of a changed one.
                    // Not taken before `recv()` or the compile above, and never
                    // while rolling back (`rollback` does not take the mutex,
                    // and the branches above `continue` before this point).
                    let reload_guard = config_manager_clone.lock_reloads().await;
                    if !Arc::ptr_eq(&config_manager_clone.current(), &new_config) {
                        debug!(
                            "Configuration changed while this event was handled; \
                             leaving it to the newer event"
                        );
                        continue;
                    }

                    // Every agent the new configuration names must be loaded
                    // before its routes go live. `AgentReloadHook` loaded them
                    // before the configuration became current; this covers what
                    // does not pass through a hook (a rollback re-activates the
                    // previous configuration, whose agents may have been removed
                    // since) and is a no-op otherwise.
                    let changes = agent_manager.reconcile(&new_config.agents).await;
                    if changes.added + changes.replaced > 0 {
                        info!(
                            added = changes.added,
                            replaced = changes.replaced,
                            unchanged = changes.unchanged,
                            "Agents reloaded"
                        );
                    }

                    // Everything the new routes refer to goes in before them, and
                    // what the new configuration no longer lists comes out after
                    // them: a route the reload added, or whose error pages,
                    // schema, static files, limit, cache settings, token limits,
                    // health check or upstream it changed, is never served without
                    // them, and a route of the previous configuration keeps what it
                    // uses until the swap. That holds for the route components, the
                    // rate limiters, the route cache settings, the namespaces and
                    // services of the cache purges, the inference token limits, the
                    // health checks, the upstream pools, the geo filters and the
                    // agents. The exceptions are routes the new
                    // configuration still lists that no longer have something of a
                    // kind: one whose `api-schema` was taken out, or that a handler
                    // now serves instead of static files, loses that component
                    // before the swap (`RouteComponents::reconcile`), and one with no
                    // `rate-limit`, `budget` or `cost-attribution` left in its
                    // `inference` block loses its token limits before the swap.
                    //
                    // Each route's error pages, API schema validator and
                    // static file server, rebuilt before its routes go live.
                    // They were built once at startup, so a route added by a
                    // reload had none and a changed one kept its old ones
                    // (#572). The ones of a route the new configuration drops
                    // stay until those routes are gone.
                    let mut component_changes = route_components
                        .reconcile_built(&new_config, built_components)
                        .await;

                    // Rate limiters were built once at startup, so a changed,
                    // added or removed limit (route filter or policy, `global`,
                    // `default-rps`) only took effect after a restart. Unchanged
                    // limiters keep their buckets.
                    let new_limiters = Self::initialize_rate_limiters(&new_config);
                    let mut limiter_changes = rate_limit_manager.add_listed(&new_limiters);

                    // Each route's cache settings (its `cache` block, or the
                    // defaults of its service type) were registered once at
                    // startup, so a change to them only took effect after a
                    // restart, and a route added by a reload was never cached.
                    // A route the new configuration still lists gets its new
                    // settings at once, whether its cache is now on or off. The
                    // ones of a route it drops stay until those routes are gone.
                    // Responses already in the cache stay as they are.
                    let new_cache_configs = Self::route_cache_configs(&new_config);
                    cache_manager.add_listed(&new_cache_configs);
                    // A namespace or service the reload adds starts with every
                    // response stored before now counting as purged: one stored
                    // when an earlier configuration had it is not served, since
                    // the purges made then were not kept.
                    let purge_scopes = Self::purge_scopes(&new_config);
                    let purge_scopes_added = cache_manager.add_listed_purge_scopes(&purge_scopes);
                    if !purge_scopes_added.is_empty() {
                        info!(
                            added = purge_scopes_added.len(),
                            scopes = %Self::scope_list(&purge_scopes_added),
                            "Namespaces and services added: the responses cached for their \
                             routes before this reload are fetched again"
                        );
                    }

                    // The `rate-limit`, `budget` and `cost-attribution` of each
                    // inference route were registered once at startup, so a change
                    // to them only took effect after a restart, and an inference
                    // route added by a reload was never limited. A route whose
                    // `rate-limit` or `budget` the new configuration leaves as it
                    // is keeps its buckets or the usage of its period; one it
                    // changes starts new, as it does after a restart. The ones of
                    // a route it drops stay until those routes are gone.
                    let new_inference_routes = Self::inference_routes(&new_config);
                    let mut inference_changes =
                        inference_rate_limit_manager.add_listed(&new_inference_routes);

                    // Start added health checks and restart changed ones. They
                    // run whether or not the pools below could be built, so a
                    // pool-build timeout cannot leave the old probes in place.
                    let health_upstreams: Vec<_> =
                        Self::health_check_upstreams(&new_config).collect();
                    let mut health_changes = health_check_runner.start_listed(&health_upstreams);

                    // Install the new pools. A pool replaces the one of the same
                    // id; the old one drains.
                    let mut drained = match &new_pools {
                        Some(new_pools) => {
                            upstream_pools
                                .with_write(|pools| {
                                    new_pools
                                        .iter()
                                        .filter_map(|(id, pool)| {
                                            pools
                                                .insert(id.clone(), Arc::clone(pool))
                                                .map(|old| (id.clone(), old))
                                        })
                                        .collect::<HashMap<_, _>>()
                                })
                                .await
                        }
                        None => HashMap::new(),
                    };
                    let pools_replaced = drained.len();

                    // Register the geo filters the new configuration adds and
                    // replace the ones it changes, before the routes that name
                    // them go live. They were registered once at startup, so a
                    // filter added by a reload was missing and a changed one kept
                    // its old settings. Unchanged ones keep their pool and cache.
                    // The ones it drops stay until those routes are gone.
                    let geo_changes = geo_filter_manager.apply(&geo_plan);

                    // The authorization of MCP routes, before the routes that
                    // use it go live. Starts fetching keys for new or changed
                    // routes; waits for none of them.
                    mcp_auth.reconcile(&new_config);

                    // The static credentials of MCP upstreams, read above, before
                    // the routes that send them go live.
                    mcp_credentials.apply(credentials_plan);

                    // The inference response cache is emptied on every
                    // reload, so a change to a guardrail, a key or a route
                    // never serves an answer stored under the old rules (#941).
                    // Emptied before the new routes go live, so nothing stored
                    // under the old ones is served on them, and again after,
                    // so a request matched to an old route just before the
                    // swap stores nothing. Each also retires the generation
                    // those requests hold.
                    let inference_cache_size = Self::inference_cache_size(&new_config);
                    inference_cache.reset(inference_cache_size);
                    *route_matcher.write() = new_matcher;
                    info!(
                        routes = global_route_count,
                        "Routes of the global listeners reloaded successfully"
                    );

                    // Swap in the per-listener (namespace- and service-bound)
                    // route matchers
                    *listener_matchers.write() = new_listener_matchers;
                    inference_cache.reset(inference_cache_size);

                    // Only now, with the routes that called them gone, take the
                    // agents the new configuration dropped out of service; calls
                    // in flight on them finish (`AgentManager::remove`).
                    let removed = agent_manager.remove_unlisted(&new_config.agents).await;
                    if removed > 0 {
                        info!(removed, "Agents removed");
                    }

                    // Only now, with the routes that used them gone, drop the
                    // error pages, API schema validators and static file
                    // servers of the routes the new configuration dropped.
                    component_changes.removed = route_components.remove_unlisted(&new_config).await;
                    info!(
                        added = component_changes.added,
                        replaced = component_changes.replaced,
                        removed = component_changes.removed,
                        unchanged = component_changes.unchanged,
                        "Route components reloaded"
                    );

                    // Only now, with the routes that used them gone, drop the cache
                    // settings of the routes the new configuration dropped.
                    let cache_removed = cache_manager.remove_unlisted(&new_cache_configs);
                    // And the purges made in the namespaces and services it
                    // dropped.
                    let purges_removed = cache_manager.remove_unlisted_purge_scopes(&purge_scopes);
                    info!(
                        registered = new_cache_configs.len(),
                        enabled = new_cache_configs.values().filter(|c| c.enabled).count(),
                        removed = cache_removed,
                        purge_scopes_added = purge_scopes_added.len(),
                        purges_removed = purges_removed,
                        "Route cache settings reloaded"
                    );

                    // Only now, with the routes that used them gone, drop the
                    // token limits of the inference routes the new configuration
                    // dropped.
                    inference_changes.removed +=
                        inference_rate_limit_manager.remove_unlisted(&new_inference_routes);
                    info!(
                        added = inference_changes.added,
                        replaced = inference_changes.replaced,
                        removed = inference_changes.removed,
                        unchanged = inference_changes.unchanged,
                        "Inference rate limiters reloaded"
                    );

                    // Only now, with the routes that named them gone, drop the geo
                    // filters the new configuration dropped.
                    let geo_removed = geo_filter_manager.remove_unlisted(&geo_plan);
                    info!(
                        added = geo_changes.added,
                        replaced = geo_changes.replaced,
                        removed = geo_removed,
                        unchanged = geo_changes.unchanged,
                        "Geo filters reloaded"
                    );
                    // Watch the databases of the filters as they are now.
                    if let Err(e) = geo_database_watcher.sync_watches() {
                        warn!(
                            error = %e,
                            "Failed to update the geo database file watches; a changed \
                             database file may not be re-read on its own"
                        );
                    }

                    limiter_changes.removed = rate_limit_manager.remove_unlisted(&new_limiters);
                    info!(
                        added = limiter_changes.added,
                        replaced = limiter_changes.replaced,
                        removed = limiter_changes.removed,
                        unchanged = limiter_changes.unchanged,
                        "Rate limiters reloaded"
                    );

                    health_changes.stopped += health_check_runner.stop_unlisted(&health_upstreams);
                    info!(
                        started = health_changes.started,
                        restarted = health_changes.restarted,
                        stopped = health_changes.stopped,
                        unchanged = health_changes.unchanged,
                        "Health checks reloaded"
                    );

                    if let Some(new_pools) = &new_pools {
                        let removed_pools = upstream_pools
                            .with_write(|pools| {
                                let (kept, removed): (HashMap<_, _>, HashMap<_, _>) =
                                    std::mem::take(pools)
                                        .into_iter()
                                        .partition(|(id, _)| new_pools.contains_key(id));
                                *pools = kept;
                                removed
                            })
                            .await;
                        info!(
                            added = new_pools.len() - pools_replaced,
                            replaced = pools_replaced,
                            removed = removed_pools.len(),
                            "Upstream pools reloaded"
                        );
                        drained.extend(removed_pools);
                    }
                    drop(reload_guard);

                    // Track drain lifecycle for the old pools
                    if !drained.is_empty() {
                        tokio::spawn(async move {
                            let tracker = crate::upstream::drain::DrainTracker::default();
                            tracker.track_pools(drained).await;
                        });
                    }
                }
            }
        });
    }

    /// Build a pool for every upstream of `config`, each attached to its
    /// upstream's health results. An upstream whose pool cannot be built is
    /// left out and logged.
    ///
    /// Building can wait on service discovery, so the whole step is
    /// bounded by 10 s. Returns `None` if that runs out, in which case the
    /// reload goes on with the pools it has.
    async fn build_upstream_pools(
        config: &Config,
        health_check_runner: &HealthCheckRunner,
    ) -> Option<HashMap<String, Arc<UpstreamPool>>> {
        let build = async {
            let mut pools = HashMap::new();
            for (upstream_id, upstream_config) in &config.upstreams {
                let mut config_with_id = upstream_config.clone();
                config_with_id.id = upstream_id.clone();
                match UpstreamPool::new(config_with_id).await {
                    Ok(pool) => {
                        let pool = pool.with_active_health(health_check_runner.view(upstream_id));
                        pools.insert(upstream_id.clone(), Arc::new(pool));
                    }
                    Err(e) => {
                        error!("Failed to create upstream pool {}: {}", upstream_id, e);
                    }
                }
            }
            pools
        };

        match tokio::time::timeout(Duration::from_secs(10), build).await {
            Ok(pools) => Some(pools),
            Err(_) => {
                warn!(
                    "Upstream pool update timed out after 10s; the new routes still go \
                     live and the previous pools stay"
                );
                None
            }
        }
    }

    /// Every upstream with its id set, which is what the health check
    /// runner keys its probe loops by. In the lowered configuration a
    /// namespace's or service's upstream is keyed by its qualified id
    /// (`ns:name`), which is also its pool's id.
    fn health_check_upstreams(
        config: &Config,
    ) -> impl Iterator<Item = zentinel_config::UpstreamConfig> + '_ {
        config.upstreams.iter().map(|(id, upstream)| {
            let mut upstream = upstream.clone();
            upstream.id = id.clone();
            upstream
        })
    }

    /// Get or generate trace ID from session
    pub(super) fn get_trace_id(&self, session: &pingora::proxy::Session) -> String {
        http_helpers::get_or_create_trace_id(session, self.trace_id_format)
    }

    /// Initialize rate limiters from configuration
    fn initialize_rate_limiters(config: &Config) -> RateLimitManager {
        use zentinel_config::RateLimitAction;

        // Create manager with global rate limit if configured
        let manager = if let Some(ref global) = config.rate_limits.global {
            info!(
                max_rps = global.max_rps,
                burst = global.burst,
                key = ?global.key,
                "Initializing global rate limiter"
            );
            // `key` was parsed and dropped: the global limit was always per
            // client IP whatever the config said.
            RateLimitManager::with_global_limit_keyed(
                global.max_rps,
                global.burst,
                global.key.clone(),
            )
        } else {
            RateLimitManager::new()
        };
        // A `system` setting: the manager built at startup keeps it, and
        // `add_listed` of a reload does not take it from the new manager.
        let manager = manager.with_client_ipv6_prefix(config.server.client_ipv6_prefix_length);

        let default_limit = Self::default_route_rate_limit(&config.rate_limits);
        if let Some(ref default) = default_limit {
            info!(
                max_rps = default.max_rps,
                burst = default.burst,
                key = ?default.key,
                "Default rate limit applies to routes without their own limit"
            );
        }
        let mut defaulted_routes = 0usize;

        for route in &config.routes {
            // Check for rate limit in route policies
            if let Some(ref rate_limit) = route.policies.rate_limit {
                let rl_config = RateLimitConfig {
                    max_rps: rate_limit.requests_per_second,
                    burst: rate_limit.burst,
                    key: rate_limit.key.clone(),
                    action: RateLimitAction::Reject,
                    status_code: 429,
                    message: None,
                    backend: zentinel_config::RateLimitBackend::Local,
                    max_delay_ms: 5000, // Default for policy-based rate limits
                    max_keys: crate::rate_limit::DEFAULT_MAX_RATE_LIMIT_KEYS,
                };
                manager.register_route(&route.id, rl_config);
                info!(
                    route_id = %route.id,
                    max_rps = rate_limit.requests_per_second,
                    burst = rate_limit.burst,
                    key = ?rate_limit.key,
                    "Registered rate limiter for route"
                );
            }

            // Also check for rate limit filters in the filter chain
            for filter_id in &route.filters {
                if let Some(filter_config) = config.filters.get(filter_id) {
                    if let zentinel_config::Filter::RateLimit(ref rl_filter) = filter_config.filter
                    {
                        let rl_config = RateLimitConfig {
                            max_rps: rl_filter.max_rps,
                            burst: rl_filter.burst,
                            key: rl_filter.key.clone(),
                            action: rl_filter.on_limit.clone(),
                            status_code: rl_filter.status_code,
                            message: rl_filter.limit_message.clone(),
                            backend: rl_filter.backend.clone(),
                            max_delay_ms: rl_filter.max_delay_ms,
                            max_keys: rl_filter.max_keys,
                        };
                        manager.register_route(&route.id, rl_config);
                        info!(
                            route_id = %route.id,
                            filter_id = %filter_id,
                            max_rps = rl_filter.max_rps,
                            backend = ?rl_filter.backend,
                            "Registered rate limiter from filter for route"
                        );
                    }
                }
            }

            // `rate-limits { default-rps }` covers every route that has no
            // limit of its own. A route's own limit (policy or filter) replaces
            // the default rather than stacking with it.
            if let Some(ref default) = default_limit {
                if !manager.has_route_specific_limiter(&route.id) {
                    manager.register_route(&route.id, default.clone());
                    defaulted_routes += 1;
                    debug!(route_id = %route.id, "Registered default rate limiter for route");
                }
            }
        }

        if manager.route_count() > 0 {
            info!(
                route_count = manager.route_count(),
                defaulted_routes, "Rate limiting initialized"
            );
        }

        manager
    }

    /// The limiter for routes without one of their own, from
    /// `rate-limits { default-rps N default-burst M key "..." }`.
    ///
    /// These keys were parsed and documented ("Default for routes without
    /// explicit limits") but nothing outside the config crate read them, so a
    /// configured default limited nothing. It uses the same limiter as a
    /// route's `rate-limit` filter: rejects with 429 and the usual
    /// `X-RateLimit-*` / `Retry-After` headers, keyed by `key` (client IP
    /// unless set). Each route gets its own bucket, as with a per-route filter.
    fn default_route_rate_limit(
        rate_limits: &zentinel_config::GlobalRateLimitConfig,
    ) -> Option<RateLimitConfig> {
        let max_rps = rate_limits.default_rps?;
        Some(RateLimitConfig {
            max_rps,
            burst: rate_limits.default_burst.unwrap_or(max_rps),
            key: rate_limits.key.clone(),
            action: zentinel_config::RateLimitAction::Reject,
            status_code: 429,
            message: None,
            backend: zentinel_config::RateLimitBackend::Local,
            max_delay_ms: 5000,
            max_keys: crate::rate_limit::DEFAULT_MAX_RATE_LIMIT_KEYS,
        })
    }

    /// Every route of `config`, with the `inference` block it gets token
    /// limits, a budget and cost attribution from: that of a route with
    /// `service-type "inference"` and an `inference` block, `None` for any other
    /// route.
    ///
    /// Startup and every reload choose the routes here.
    fn inference_routes(config: &Config) -> Vec<InferenceRoute<'_>> {
        config
            .routes
            .iter()
            .map(|route| {
                let inference = route
                    .inference
                    .as_ref()
                    .filter(|_| route.service_type == zentinel_config::ServiceType::Inference);
                (route.id.as_str(), inference)
            })
            .collect()
    }

    /// Initialize inference rate limiters from configuration
    ///
    /// This creates token-based rate limiters for routes with `service-type "inference"`
    /// and inference config blocks.
    fn initialize_inference_rate_limiters(config: &Config) -> InferenceRateLimitManager {
        let manager = InferenceRateLimitManager::new();

        for (route_id, inference_config) in Self::inference_routes(config) {
            if let Some(inference_config) = inference_config {
                manager.register_route(route_id, inference_config);
            }
        }

        if manager.route_count() > 0 {
            info!(
                route_count = manager.route_count(),
                "Inference rate limiting initialized"
            );
        }

        manager
    }

    /// The cache settings of one route: its own `cache` block if it has one,
    /// otherwise the defaults of its service type.
    ///
    /// Startup and every reload build them here, and so they warn alike: about
    /// an `exclude-paths` pattern that does not compile, which is left out, and
    /// about a `default-ttl-secs` longer than the cache applies.
    fn route_cache_config(route: &zentinel_config::RouteConfig) -> CacheConfig {
        // Use per-route cache config if present, otherwise fall back to service-type defaults
        let cache_config = if let Some(ref rc) = route.policies.cache {
            // Pre-compile exclude_paths glob patterns into regex at registration time
            let exclude_paths = rc
                .exclude_paths
                .iter()
                .filter_map(|pattern| {
                    let regex_str = crate::cache::compile_glob_to_regex(pattern);
                    match regex::Regex::new(&regex_str) {
                        Ok(re) => Some(re),
                        Err(e) => {
                            warn!(
                                route_id = %route.id,
                                pattern = %pattern,
                                error = %e,
                                "Failed to compile cache exclude-path pattern"
                            );
                            None
                        }
                    }
                })
                .collect();

            CacheConfig {
                enabled: rc.enabled,
                default_ttl_secs: rc.default_ttl_secs,
                max_size_bytes: rc.max_size_bytes,
                cache_private: rc.cache_private,
                stale_while_revalidate_secs: rc.stale_while_revalidate_secs,
                stale_if_error_secs: rc.stale_if_error_secs,
                cacheable_methods: rc.cacheable_methods.clone(),
                cacheable_status_codes: rc.cacheable_status_codes.clone(),
                exclude_extensions: rc.exclude_extensions.clone(),
                exclude_paths,
            }
        } else {
            match route.service_type {
                zentinel_config::ServiceType::Static => CacheConfig {
                    enabled: true,
                    default_ttl_secs: 3600,
                    stale_while_revalidate_secs: 60,
                    stale_if_error_secs: 300,
                    ..Default::default()
                },
                zentinel_config::ServiceType::Api => CacheConfig {
                    enabled: false,
                    default_ttl_secs: 60,
                    ..Default::default()
                },
                zentinel_config::ServiceType::Web => CacheConfig {
                    enabled: false,
                    default_ttl_secs: 300,
                    ..Default::default()
                },
                _ => CacheConfig::default(),
            }
        };

        if cache_config.enabled {
            // `CacheManager::calculate_ttl` applies at most this lifetime.
            let applied_ttl_secs = cache_config.applied_default_ttl_secs();
            if applied_ttl_secs != cache_config.default_ttl_secs {
                warn!(
                    route_id = %route.id,
                    configured_ttl_secs = cache_config.default_ttl_secs,
                    applied_ttl_secs = applied_ttl_secs,
                    "default-ttl-secs is longer than the cache applies; the longest lifetime is used"
                );
            }
        }
        cache_config
    }

    /// The cache settings of every route of `config`, by route id.
    fn route_cache_configs(config: &Config) -> HashMap<String, CacheConfig> {
        config
            .routes
            .iter()
            .map(|route| (route.id.clone(), Self::route_cache_config(route)))
            .collect()
    }

    /// `scopes` sorted and joined for a log line, at most [`LOGGED_SCOPES`]
    /// of them.
    fn scope_list(scopes: &[Scope]) -> String {
        let mut names: Vec<String> = scopes.iter().map(ToString::to_string).collect();
        names.sort();
        let more = names.len().saturating_sub(LOGGED_SCOPES);
        names.truncate(LOGGED_SCOPES);
        let mut list = names.join(", ");
        if more > 0 {
            list.push_str(&format!(" and {more} more"));
        }
        list
    }

    /// The namespaces and services of `config`: the scopes, next to the top
    /// level, a cache purge can be made in.
    fn purge_scopes(config: &Config) -> HashSet<Scope> {
        config
            .namespaces
            .iter()
            .flat_map(|ns| {
                let services = ns.services.iter().map(|service| Scope::Service {
                    namespace: ns.id.clone(),
                    service: service.id.clone(),
                });
                std::iter::once(Scope::Namespace(ns.id.clone())).chain(services)
            })
            .collect()
    }

    /// Initialize cache manager from configuration
    fn initialize_cache_manager(config: &Config) -> CacheManager {
        let manager = CacheManager::new();

        let mut enabled_count = 0;

        for route in &config.routes {
            let cache_config = Self::route_cache_config(route);
            if cache_config.enabled {
                enabled_count += 1;
                info!(
                    route_id = %route.id,
                    default_ttl_secs = cache_config.applied_default_ttl_secs(),
                    from_config = route.policies.cache.is_some(),
                    "HTTP caching enabled for route"
                );
            }
            manager.register_route(&route.id, cache_config);
        }
        // The first configuration given: it adds no scope, so the responses a
        // `disk` or `hybrid` cache kept over a restart are served as before.
        manager.add_listed_purge_scopes(&Self::purge_scopes(config));

        if enabled_count > 0 {
            info!(enabled_routes = enabled_count, "HTTP caching initialized");
        } else {
            debug!("HTTP cache manager initialized (no routes with caching enabled)");
        }

        manager
    }

    /// Spawn background task to periodically clean up idle rate limiters and expired geo caches
    fn spawn_cleanup_task(
        rate_limit_manager: Arc<RateLimitManager>,
        geo_filter_manager: Arc<GeoFilterManager>,
        inference_rate_limit_manager: Arc<InferenceRateLimitManager>,
    ) {
        // Cleanup interval: 5 minutes
        const CLEANUP_INTERVAL: Duration = Duration::from_secs(300);

        tokio::spawn(async move {
            let mut interval = tokio::time::interval(CLEANUP_INTERVAL);
            // First tick completes immediately; skip it
            interval.tick().await;

            loop {
                interval.tick().await;

                // Clean up rate limiters (removes entries when pool exceeds max size)
                rate_limit_manager.cleanup();

                // Clean up expired geo filter caches
                geo_filter_manager.clear_expired_caches();

                // Drop the inference rate limit buckets of idle clients
                inference_rate_limit_manager.cleanup();

                debug!("Periodic cleanup completed");
            }
        });

        info!(
            interval_secs = CLEANUP_INTERVAL.as_secs(),
            "Started periodic cleanup task"
        );
    }

    /// Spawn background task to watch geo database files for changes
    ///
    /// Returns the watcher, so the reload handler can point it at the
    /// databases of a reloaded configuration.
    fn spawn_geo_database_watcher(
        geo_filter_manager: Arc<GeoFilterManager>,
    ) -> Arc<GeoDatabaseWatcher> {
        // How long the watcher waits, after the last change it was told of,
        // before it reads the databases that changed. A tool that updates a
        // database writes a temporary file and renames it, or writes the file
        // in steps; the change is read once, when it is done.
        const SETTLE: Duration = Duration::from_millis(500);
        // How often the database files are looked at as well, in case a
        // change was not reported. Only the size, time and identity of each
        // file are read, and a change is read once it has stayed as it is for
        // one interval, so a change the watch misses is read within two
        // intervals. Databases change daily at most, so seconds are soon
        // enough.
        const POLL_INTERVAL: Duration = Duration::from_secs(5);

        Self::spawn_geo_database_watcher_with(geo_filter_manager, SETTLE, POLL_INTERVAL)
    }

    /// [`Self::spawn_geo_database_watcher`], with the time the changes are
    /// given to settle and the interval of the periodic check of the files.
    fn spawn_geo_database_watcher_with(
        geo_filter_manager: Arc<GeoFilterManager>,
        settle: Duration,
        poll_interval: Duration,
    ) -> Arc<GeoDatabaseWatcher> {
        let watcher = Arc::new(GeoDatabaseWatcher::new(geo_filter_manager));

        // Try to start watching
        let (events, keep_open) = match watcher.start_watching() {
            Ok(events) => {
                info!("Started geo database file watcher");
                (events, None)
            }
            Err(e) => {
                warn!(
                    error = %e,
                    poll_interval_secs = poll_interval.as_secs(),
                    "Failed to start geo database file watcher; the database files are only \
                     checked at the poll interval"
                );
                // No event will come, and the task below ends when its
                // events end: keep them open.
                let (sender, events) = tokio::sync::mpsc::channel(1);
                (events, Some(sender))
            }
        };

        let task = watcher.clone();
        tokio::spawn(async move {
            let _keep_open = keep_open;
            task.run(events, settle, poll_interval).await;
        });
        watcher
    }
}

/// Each route's error handler, API schema validator and static file server,
/// keyed by route id. Shared with the proxy, which looks them up per
/// request, and rebuilt by the reload handler (#572).
#[derive(Clone)]
pub(crate) struct RouteComponents {
    pub(crate) error_handlers: Registry<ErrorHandler>,
    pub(crate) validators: Registry<SchemaValidator>,
    pub(crate) static_servers: Registry<StaticFileServer>,
    /// Per route, the settings its components were built from.
    settings: Arc<std::sync::Mutex<HashMap<String, serde_json::Value>>>,
}

/// What [`RouteComponents::reconcile`] did, counted per route. `reconcile`
/// returns this with `removed` at zero; the reload handler fills in `removed`
/// from [`RouteComponents::remove_unlisted`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RouteComponentChanges {
    pub(crate) added: usize,
    pub(crate) replaced: usize,
    pub(crate) removed: usize,
    pub(crate) unchanged: usize,
}

type RouteComponentMaps = (
    HashMap<String, Arc<ErrorHandler>>,
    HashMap<String, Arc<SchemaValidator>>,
    HashMap<String, Arc<StaticFileServer>>,
);

impl RouteComponents {
    /// The components of every route in `config`.
    ///
    /// Fails when an API schema validator cannot be built.
    pub(crate) fn from_config(config: &Config) -> anyhow::Result<Self> {
        let (error_handlers, validators, static_servers) = Self::build(config)?;
        Ok(Self {
            error_handlers: Registry::from_map(error_handlers),
            validators: Registry::from_map(validators),
            static_servers: Registry::from_map(static_servers),
            settings: Arc::new(std::sync::Mutex::new(Self::settings(config))),
        })
    }

    /// [`Self::build`] then [`Self::reconcile_built`].
    #[cfg(test)]
    pub(crate) async fn reconcile(&self, config: &Config) -> RouteComponentChanges {
        let built = Self::build(config).expect("route components build");
        self.reconcile_built(config, built).await
    }

    /// Put the components built for `config` ([`Self::build`]) in place of
    /// those the routes had: a route whose new settings give it no component
    /// of a kind (an `api-schema` taken out, a static route now served by a
    /// handler) loses its old one. The components of routes `config` does not
    /// list stay, because the routes of the previous configuration may still
    /// be serving. Take them out with [`Self::remove_unlisted`] once the new
    /// routes are live.
    ///
    /// Run this before the new routes go live, so a route the reload added, or
    /// whose settings it changed, is never served without its new components.
    /// Counted by the settings that build them (`service-type`, `error-pages`,
    /// `api-schema`, `static-files`); components hold no state, so unchanged
    /// routes are rebuilt all the same. The returned counts have `removed` at
    /// zero.
    pub(crate) async fn reconcile_built(
        &self,
        config: &Config,
        built: RouteComponentMaps,
    ) -> RouteComponentChanges {
        let current = Self::settings(config);
        let mut changes = RouteComponentChanges::default();
        {
            let previous = self
                .settings
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for (id, settings) in &current {
                match previous.get(id) {
                    None => changes.added += 1,
                    Some(before) if before == settings => changes.unchanged += 1,
                    Some(_) => changes.replaced += 1,
                }
            }
        }

        let listed = Self::listed(config);
        let (error_handlers, validators, static_servers) = built;
        Self::install(&self.error_handlers, &listed, error_handlers).await;
        Self::install(&self.validators, &listed, validators).await;
        Self::install(&self.static_servers, &listed, static_servers).await;
        // Routes `config` does not list keep their record until
        // `remove_unlisted`, as they keep their components.
        self.settings
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .extend(current);
        changes
    }

    /// Remove the components of the routes `config` no longer lists. Returns
    /// how many routes that was.
    ///
    /// Run this once the new routes are live, with the routes that used the
    /// components gone.
    pub(crate) async fn remove_unlisted(&self, config: &Config) -> usize {
        let listed = Self::listed(config);
        Self::retain_listed(&self.error_handlers, &listed).await;
        Self::retain_listed(&self.validators, &listed).await;
        Self::retain_listed(&self.static_servers, &listed).await;
        let mut recorded = self
            .settings
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let before = recorded.len();
        recorded.retain(|id, _| listed.contains(id.as_str()));
        before - recorded.len()
    }

    /// The ids of the routes in `config`.
    fn listed(config: &Config) -> HashSet<&str> {
        config
            .routes
            .iter()
            .map(|route| route.id.as_str())
            .collect()
    }

    /// Give each listed route exactly the component built for it in `built`,
    /// in one step, so a request never finds a listed route's component
    /// missing while it is replaced. Components of routes that are not listed
    /// are left alone. The old components are dropped after the lock is
    /// released: a static file server can hold a large cache.
    async fn install<T>(
        registry: &Registry<T>,
        listed: &HashSet<&str>,
        built: HashMap<String, Arc<T>>,
    ) {
        let replaced: Vec<Arc<T>> = registry
            .with_write(|items| {
                let replaced = items
                    .extract_if(|id, _| listed.contains(id.as_str()))
                    .map(|(_, item)| item)
                    .collect();
                items.extend(built);
                replaced
            })
            .await;
        drop(replaced);
    }

    /// Drop the components of the routes that are not listed, after the lock
    /// is released.
    async fn retain_listed<T>(registry: &Registry<T>, listed: &HashSet<&str>) {
        let removed: Vec<Arc<T>> = registry
            .with_write(|items| {
                items
                    .extract_if(|id, _| !listed.contains(id.as_str()))
                    .map(|(_, item)| item)
                    .collect()
            })
            .await;
        drop(removed);
    }

    /// Per route, the settings its components are built from.
    fn settings(config: &Config) -> HashMap<String, serde_json::Value> {
        config
            .routes
            .iter()
            .map(|route| {
                let settings = serde_json::json!({
                    "service_type": serde_json::to_value(&route.service_type).ok(),
                    "error_pages": serde_json::to_value(&route.error_pages).ok(),
                    "api_schema": serde_json::to_value(&route.api_schema).ok(),
                    "static_files": serde_json::to_value(&route.static_files).ok(),
                });
                (route.id.clone(), settings)
            })
            .collect()
    }

    /// Build the components of every route in `config`. Fails when an API
    /// schema validator cannot be built: its route must not be served
    /// without one.
    pub(crate) fn build(config: &Config) -> anyhow::Result<RouteComponentMaps> {
        let mut error_handlers_map = HashMap::new();
        let validators_map = crate::validation::build_route_validators(config)?;
        let mut static_servers_map = HashMap::new();

        for route in &config.routes {
            debug!(
                "Initializing components for route: {} with service type: {:?}",
                route.id, route.service_type
            );

            // An error handler for each route: the route's error pages, or
            // the default for its service type.
            let handler = ErrorHandler::new(route.service_type.clone(), route.error_pages.clone());
            error_handlers_map.insert(route.id.clone(), Arc::new(handler));

            // Initialize static file server for static routes
            if route.service_type == zentinel_config::ServiceType::Static {
                if let Some(ref static_config) = route.static_files {
                    let server = StaticFileServer::new(static_config.clone());
                    static_servers_map.insert(route.id.clone(), Arc::new(server));
                    debug!("Initialized static file server for route: {}", route.id);
                } else {
                    warn!(
                        "Static route {} has no static_files configuration",
                        route.id
                    );
                }
            }
        }

        Ok((error_handlers_map, validators_map, static_servers_map))
    }
}

#[cfg(test)]
mod listener_matcher_tests {
    use super::*;
    use crate::routing::RequestInfo;
    use std::net::SocketAddr;

    fn local(s: &str) -> SocketAddr {
        s.parse().expect("test address parses")
    }

    const KDL: &str = r#"
        schema-version "1.0"
        system { worker-threads 0 }
        listeners {
            listener "public" { address "0.0.0.0:8080" }
            listener "admin" {
                address "127.0.0.1:9000"
                namespace "ops"
            }
        }
        routes {
            route "api" {
                matches { path-prefix "/api" }
                upstream "backend"
            }
        }
        upstreams {
            upstream "backend" { target "127.0.0.1:3000" }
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

    #[test]
    fn namespace_listener_matches_only_its_own_routes() {
        let config = zentinel_config::Config::from_kdl(KDL)
            .expect("config parses")
            .lower_scopes();
        let matchers = ZentinelProxy::build_listener_matchers(&config).unwrap();

        // Only the namespace-bound listener gets a dedicated matcher.
        assert_eq!(matchers.len(), 1);
        assert!(!matchers.contains_configured("0.0.0.0:8080"));
        let admin = matchers
            .get(local("127.0.0.1:9000"))
            .expect("admin listener bound to namespace");

        // Isolated: the admin listener serves the namespace route...
        assert!(admin
            .match_request(&RequestInfo::new("GET", "/metrics", "x"))
            .is_some());
        // ...but NOT the global route.
        assert!(admin
            .match_request(&RequestInfo::new("GET", "/api/users", "x"))
            .is_none());
    }

    #[test]
    fn no_namespace_listeners_yields_empty_map() {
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
                    matches { path-prefix "/api" }
                    upstream "backend"
                }
            }
            upstreams {
                upstream "backend" {
                    target "127.0.0.1:3000"
                }
            }
        "#;
        let config = zentinel_config::Config::from_kdl(kdl)
            .expect("config parses")
            .lower_scopes();
        let matchers = ZentinelProxy::build_listener_matchers(&config).unwrap();
        assert!(matchers.is_empty());
    }

    /// A namespaced listener bound to `0.0.0.0` used to be unreachable: the
    /// matcher was stored under the configured `0.0.0.0:8080`, but a connection
    /// accepted on that bind reports the concrete interface from
    /// `getsockname()`, so the lookup always missed and the request silently
    /// fell back to the *global* route set.
    const WILDCARD_KDL: &str = r#"
        schema-version "1.0"
        system { worker-threads 0 }
        listeners {
            listener "public" {
                address "0.0.0.0:8080"
                namespace "iso"
            }
        }
        routes {
            route "global-secret" {
                matches { path "/secret" }
                service-type "builtin"
                builtin-handler "config"
            }
        }
        namespace "iso" {
            routes {
                route "only" {
                    matches { path "/ok" }
                    service-type "builtin"
                    builtin-handler "health"
                }
            }
        }
    "#;

    #[test]
    fn wildcard_bound_namespace_listener_resolves_from_concrete_local_addr() {
        let config = zentinel_config::Config::from_kdl(WILDCARD_KDL)
            .expect("config parses")
            .lower_scopes();
        let matchers = ZentinelProxy::build_listener_matchers(&config).unwrap();

        // Every interface a `0.0.0.0` bind can accept on must resolve.
        for arrival in ["127.0.0.1:8080", "203.0.113.5:8080", "10.0.0.7:8080"] {
            let matcher = matchers
                .get(local(arrival))
                .unwrap_or_else(|| panic!("no matcher for connection arriving on {arrival}"));

            // The namespace route is live...
            assert!(
                matcher
                    .match_request(&RequestInfo::new("GET", "/ok", "x"))
                    .is_some(),
                "namespace route should match on {arrival}"
            );
            // ...and the global route stays out of reach, which is the
            // isolation guarantee `namespace` is documented to provide.
            assert!(
                matcher
                    .match_request(&RequestInfo::new("GET", "/secret", "x"))
                    .is_none(),
                "global route must not leak into namespace on {arrival}"
            );
        }
    }

    #[test]
    fn wildcard_listener_does_not_capture_other_ports() {
        let config = zentinel_config::Config::from_kdl(WILDCARD_KDL)
            .expect("config parses")
            .lower_scopes();
        let matchers = ZentinelProxy::build_listener_matchers(&config).unwrap();
        assert!(matchers.get(local("203.0.113.5:9090")).is_none());
    }

    /// #548: a namespace without a listener of its own is served on the
    /// global listeners, a service with one only there, and a listener
    /// declared inside a namespace serves that namespace.
    #[test]
    fn scoped_routes_are_matched_on_the_listeners_of_their_scope() {
        let kdl = r#"
            schema-version "1.0"
            system { worker-threads 0 }
            listeners {
                listener "public" { address "0.0.0.0:8080" }
            }
            routes {
                route "health" {
                    matches { path "/health" }
                    builtin-handler "health"
                }
            }
            namespace "api" {
                upstreams {
                    upstream "backend" { target "127.0.0.1:3000" }
                }
                routes {
                    route "main" {
                        matches { path-prefix "/api" }
                        upstream "backend"
                    }
                }
                service "pay" {
                    listener {
                        id "pay"
                        address "127.0.0.1:9100"
                    }
                    routes {
                        route "main" {
                            matches { path-prefix "/" }
                            upstream "backend"
                        }
                    }
                }
            }
            namespace "web" {
                listeners {
                    listener "web" { address "127.0.0.1:9200" }
                }
                routes {
                    route "main" {
                        matches { path-prefix "/" }
                        service-type "builtin"
                        builtin-handler "status"
                    }
                }
            }
        "#;
        let config = zentinel_config::Config::from_kdl(kdl)
            .expect("config parses")
            .lower_scopes();
        let req = |path| RequestInfo::new("GET", path, "x");

        let global = RouteMatcher::new(config.routes_served_on(&Scope::Global), None).unwrap();
        let matched = global.match_request(&req("/api/x")).expect("api:main");
        assert_eq!(matched.route_id.as_str(), "api:main");
        assert_eq!(matched.config.upstream.as_deref(), Some("api:backend"));
        assert!(global.match_request(&req("/other")).is_none());

        let matchers = ZentinelProxy::build_listener_matchers(&config).unwrap();
        assert_eq!(matchers.len(), 2);
        let pay = matchers.get(local("127.0.0.1:9100")).expect("pay listener");
        let matched = pay.match_request(&req("/api/x")).expect("pay route");
        assert_eq!(matched.route_id.as_str(), "api:pay:main");
        assert_eq!(matched.config.upstream.as_deref(), Some("api:backend"));
        assert!(pay
            .match_request(&req("/health"))
            .is_some_and(|m| m.route_id.as_str() == "api:pay:main"));
        let web = matchers.get(local("127.0.0.1:9200")).expect("web listener");
        assert_eq!(
            web.match_request(&req("/health"))
                .unwrap()
                .route_id
                .as_str(),
            "web:main"
        );
        assert!(matchers.get(local("127.0.0.1:8080")).is_none());
    }

    /// A namespace route that does not compile was never compiled before
    /// #548 and did not stop the proxy from starting; it is left out of the
    /// route set (and reported) rather than failing the whole set.
    #[test]
    fn a_scoped_route_that_does_not_compile_is_left_out() {
        let kdl = r#"
            schema-version "1.0"
            system { worker-threads 0 }
            listeners { listener "public" { address "0.0.0.0:8080" } }
            routes {
                route "health" {
                    matches { path "/health" }
                    builtin-handler "health"
                }
            }
            namespace "api" {
                routes {
                    route "broken" {
                        matches { path-regex "^/(unclosed" }
                        builtin-handler "status"
                    }
                    route "fine" {
                        matches { path "/fine" }
                        builtin-handler "status"
                    }
                }
            }
        "#;
        let config = zentinel_config::Config::from_kdl(kdl)
            .expect("config parses")
            .lower_scopes();
        let served: Vec<String> = crate::routing::routes_served_on(&config, &Scope::Global)
            .into_iter()
            .map(|r| r.id)
            .collect();
        assert_eq!(served, ["health", "api:fine"]);
        let problems = crate::routing::unservable_scoped_routes(&config);
        assert_eq!(problems.len(), 1, "{problems:?}");
        assert!(
            problems[0].contains("'api:broken' is being ignored"),
            "{problems:?}"
        );
    }

    /// Per-listener timeouts resolve through the same path, and used to be
    /// inert on wildcard binds for the same reason.
    #[test]
    fn per_listener_timeouts_resolve_on_wildcard_bind() {
        let kdl = r#"
            schema-version "1.0"
            system { worker-threads 0 }
            listeners {
                listener "public" {
                    address "0.0.0.0:8080"
                    request-timeout-secs 17
                    keepalive-timeout-secs 23
                }
            }
            routes {
                route "api" {
                    matches { path-prefix "/api" }
                    upstream "backend"
                }
            }
            upstreams {
                upstream "backend" { target "127.0.0.1:3000" }
            }
        "#;
        let config = zentinel_config::Config::from_kdl(kdl)
            .expect("config parses")
            .lower_scopes();
        let listener =
            super::listener_addr::listener_for_addr(&config.listeners, local("203.0.113.5:8080"))
                .expect("wildcard listener resolves from a concrete local address");

        assert_eq!(listener.id, "public");
        assert_eq!(listener.request_timeout_secs, 17);
        assert_eq!(listener.keepalive_timeout_secs, 23);
    }
}

#[cfg(test)]
mod health_check_wiring_tests {
    use super::*;
    use crate::reload::ReloadTrigger;
    use std::collections::BTreeSet;

    fn config_kdl(targets: &[String], health_check: &str) -> String {
        let targets: String = targets
            .iter()
            .map(|t| format!("target \"{t}\"\n"))
            .collect();
        format!(
            r#"
            schema-version "1.0"
            system {{ worker-threads 0 }}
            listeners {{
                listener "http" {{ address "127.0.0.1:19290" protocol "http" }}
            }}
            routes {{
                route "default" {{
                    matches {{ path-prefix "/" }}
                    upstream "backend"
                }}
            }}
            upstreams {{
                upstream "backend" {{
                    {targets}
                    {health_check}
                }}
            }}
            "#
        )
    }

    const CHECK: &str = r#"health-check {
        type "http" { path "/health" }
        interval-secs 1
        healthy-threshold 1
        unhealthy-threshold 1
    }"#;

    fn init_crypto_provider() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    }

    /// An HTTP server that answers every request with `status`.
    async fn backend(status: u16) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr").to_string();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let _ = sock.read(&mut buf).await;
                    let resp = format!(
                        "HTTP/1.1 {status} X\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });
        addr
    }

    /// Distinct targets chosen in `n` selections.
    async fn selected(proxy: &ZentinelProxy, n: usize) -> BTreeSet<String> {
        let pool = proxy
            .upstream_pools
            .get("backend")
            .await
            .expect("pool exists");
        let mut seen = BTreeSet::new();
        for _ in 0..n {
            let peer = pool.select_peer(None).await.expect("a target is selected");
            seen.insert(pingora_core::upstreams::peer::Peer::address(&peer).to_string());
        }
        seen
    }

    /// Poll `selected` until it returns `expected`, for up to 6 s.
    async fn routes_to(proxy: &ZentinelProxy, expected: &BTreeSet<String>) -> bool {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(6);
        while tokio::time::Instant::now() < deadline {
            if &selected(proxy, 20).await == expected {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        false
    }

    async fn reload_and_wait_for(proxy: &ZentinelProxy, expected: usize) -> usize {
        proxy
            .config_manager
            .reload(ReloadTrigger::Signal)
            .await
            .expect("reload succeeds");
        // The reload handler applies the new config on its own task.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while proxy.health_check_runner.checker_count() != expected
            && tokio::time::Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        proxy.health_check_runner.checker_count()
    }

    /// Three defects, one test: `ZentinelProxy::new` registers process-global
    /// metrics, so only one proxy can be built per test binary.
    ///
    /// 1. Startup registered each global upstream's health check twice: once
    ///    from `config.upstreams`, once from the flattened config, which lists
    ///    the global upstreams again. Every target was probed twice per
    ///    interval, and the log said "health checking for 2 upstreams" for one.
    /// 2. Probe results never reached target selection: a target failing its
    ///    health check stayed in rotation.
    /// 3. A SIGHUP reload rebuilt routes and pools but never touched the
    ///    health check runner, so a check added by a reload never probed and
    ///    one removed by a reload kept probing.
    #[tokio::test]
    async fn health_checks_route_around_failures_and_follow_reloads() {
        init_crypto_provider();
        let good = backend(200).await;
        let bad = backend(500).await;
        let targets = [good.clone(), bad.clone()];
        let only_good: BTreeSet<String> = [good.clone()].into();
        let both: BTreeSet<String> = targets.iter().cloned().collect();

        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("zentinel.kdl");
        std::fs::write(&path, config_kdl(&targets, CHECK)).expect("write config");

        let proxy = ZentinelProxy::new(Some(path.to_str().unwrap()))
            .await
            .expect("proxy builds");
        assert_eq!(
            proxy.health_check_runner.checker_count(),
            1,
            "one upstream with a health check must get exactly one checker"
        );

        // The failing target leaves rotation once probed...
        assert!(
            routes_to(&proxy, &only_good).await,
            "a target failing its health check stayed in rotation"
        );

        // ...comes back when the check is removed, in the reloaded pools...
        std::fs::write(&path, config_kdl(&targets, "")).expect("write config");
        assert_eq!(
            reload_and_wait_for(&proxy, 0).await,
            0,
            "a health check removed by reload was not stopped"
        );
        assert!(
            routes_to(&proxy, &both).await,
            "removing the health check did not readmit the target"
        );

        // ...and a check added by reload takes it out again.
        std::fs::write(&path, config_kdl(&targets, CHECK)).expect("write config");
        assert_eq!(
            reload_and_wait_for(&proxy, 1).await,
            1,
            "a health check added by reload was not started"
        );
        assert!(
            routes_to(&proxy, &only_good).await,
            "a health check added by reload did not take the failing target out"
        );
    }
}

#[cfg(test)]
mod default_rate_limit_tests {
    use super::*;

    struct NoHeaders;
    impl crate::rate_limit::HeaderAccessor for NoHeaders {
        fn get_header(&self, _name: &str) -> Option<String> {
            None
        }
    }

    fn config(rate_limits: &str) -> Config {
        config_with_system("", rate_limits)
    }

    /// Like [`config`], with extra lines in the `system` block.
    fn config_with_system(system: &str, rate_limits: &str) -> Config {
        let kdl = format!(
            r#"
            schema-version "1.0"
            system {{ worker-threads 0; {system} }}
            listeners {{
                listener "http" {{ address "127.0.0.1:19290" protocol "http" }}
            }}
            {rate_limits}
            filters {{
                filter "own-limit" {{
                    type "rate-limit"
                    max-rps 4
                    burst 4
                }}
            }}
            routes {{
                route "plain" {{
                    matches {{ path-prefix "/plain" }}
                    upstream "backend"
                }}
                route "own" {{
                    matches {{ path-prefix "/own" }}
                    upstream "backend"
                    filters "own-limit"
                }}
            }}
            upstreams {{
                upstream "backend" {{ target "127.0.0.1:19291" }}
            }}
            "#
        );
        Config::from_kdl(&kdl).expect("config parses")
    }

    /// Status of `n` back-to-back requests from one client to a route.
    async fn statuses(manager: &RateLimitManager, route: &str, n: usize) -> Vec<u16> {
        let mut statuses = Vec::with_capacity(n);
        for _ in 0..n {
            let r = manager
                .check(route, "203.0.113.7", "/", Option::<&NoHeaders>::None)
                .await;
            statuses.push(if r.allowed { 200 } else { r.status_code });
        }
        statuses
    }

    /// `rate-limits { default-rps }` was parsed and documented as the limit
    /// for routes without one of their own, and nothing read it: every
    /// request to such a route was allowed.
    #[tokio::test]
    async fn default_rps_limits_routes_without_their_own_limit() {
        let config = config("rate-limits { default-rps 2; default-burst 2 }");
        assert_eq!(config.rate_limits.default_rps, Some(2));
        let manager = ZentinelProxy::initialize_rate_limiters(&config);

        assert_eq!(
            statuses(&manager, "plain", 4).await,
            vec![200, 200, 429, 429]
        );

        // The headers come from the same result: limit and remaining.
        let limited = manager
            .check("plain", "203.0.113.7", "/", Option::<&NoHeaders>::None)
            .await;
        assert_eq!(limited.limit, 2);
        assert_eq!(limited.remaining, 0);

        // Another client has its own bucket.
        let other = manager
            .check("plain", "198.51.100.1", "/", Option::<&NoHeaders>::None)
            .await;
        assert!(other.allowed);
    }

    #[tokio::test]
    async fn a_route_with_its_own_limit_ignores_the_default() {
        let config = config("rate-limits { default-rps 2 }");
        let manager = ZentinelProxy::initialize_rate_limiters(&config);

        assert_eq!(
            statuses(&manager, "own", 6).await,
            vec![200, 200, 200, 200, 429, 429]
        );
    }

    /// `global { key }` was parsed and ignored: the global limiter was
    /// always keyed by client IP. Keyed by path, clients share one bucket
    /// per path.
    #[tokio::test]
    async fn the_global_limit_uses_its_configured_key() {
        let config = config("rate-limits { global { max-rps 2; burst 2; key \"path\" } }");
        let manager = ZentinelProxy::initialize_rate_limiters(&config);
        let check = |ip: &'static str, path: &'static str| {
            let manager = &manager;
            async move {
                manager
                    .check("plain", ip, path, Option::<&NoHeaders>::None)
                    .await
                    .allowed
            }
        };

        assert!(check("198.51.100.1", "/x").await);
        assert!(check("198.51.100.2", "/x").await);
        assert!(
            !check("198.51.100.3", "/x").await,
            "a path-keyed global limit was applied per client IP"
        );
        // Another path has its own bucket.
        assert!(check("198.51.100.1", "/y").await);
    }

    /// Whether a request from `ip` to `/` of the route `plain` is allowed.
    async fn allowed(manager: &RateLimitManager, ip: &str) -> bool {
        manager
            .check("plain", ip, "/", Option::<&NoHeaders>::None)
            .await
            .allowed
    }

    /// The addresses of one IPv6 `/64` draw on one `client-ip` bucket.
    #[tokio::test]
    async fn ipv6_clients_in_one_64_share_a_client_ip_bucket() {
        let manager = ZentinelProxy::initialize_rate_limiters(&config(
            "rate-limits { default-rps 2; default-burst 2 }",
        ));

        assert!(allowed(&manager, "2001:db8:0:1::1").await);
        assert!(allowed(&manager, "2001:db8:0:1::2").await);
        assert!(
            !allowed(&manager, "2001:db8:0:1:ffff:ffff:ffff:ffff").await,
            "a third address of the /64 had a bucket of its own"
        );
        // Another /64 has its own bucket.
        assert!(allowed(&manager, "2001:db8:0:2::1").await);
    }

    #[tokio::test]
    async fn ipv4_clients_keep_one_bucket_per_address() {
        let manager = ZentinelProxy::initialize_rate_limiters(&config(
            "rate-limits { default-rps 2; default-burst 2 }",
        ));

        assert!(allowed(&manager, "192.0.2.1").await);
        assert!(allowed(&manager, "192.0.2.1").await);
        assert!(!allowed(&manager, "192.0.2.1").await);
        assert!(
            allowed(&manager, "192.0.2.2").await,
            "a neighbouring IPv4 address shared the bucket"
        );
    }

    /// The global limit and the `client-ip-and-path` key group the client the
    /// same way.
    #[tokio::test]
    async fn the_global_and_path_keyed_limits_group_ipv6_clients_too() {
        let manager = ZentinelProxy::initialize_rate_limiters(&config(
            "rate-limits { global { max-rps 1; burst 1 } }",
        ));
        assert!(allowed(&manager, "2001:db8:0:1::1").await);
        assert!(!allowed(&manager, "2001:db8:0:1::2").await);
        assert!(allowed(&manager, "2001:db8:0:2::1").await);

        let manager = ZentinelProxy::initialize_rate_limiters(&config(
            "rate-limits { global { max-rps 1; burst 1; key \"client-ip-and-path\" } }",
        ));
        assert!(allowed(&manager, "2001:db8:0:1::1").await);
        assert!(!allowed(&manager, "2001:db8:0:1::2").await);
        // Same client, another path.
        let other_path = manager
            .check(
                "plain",
                "2001:db8:0:1::3",
                "/other",
                Option::<&NoHeaders>::None,
            )
            .await;
        assert!(other_path.allowed);
    }

    const TWO_PER_SECOND: &str = "rate-limits { default-rps 2; default-burst 2 }";

    /// `client-ipv6-prefix-length 128` counts each IPv6 address on its own,
    /// which is how every address was counted before the prefix existed.
    #[tokio::test]
    async fn a_prefix_length_of_128_gives_each_ipv6_address_its_own_bucket() {
        let manager = ZentinelProxy::initialize_rate_limiters(&config_with_system(
            "client-ipv6-prefix-length 128",
            TWO_PER_SECOND,
        ));

        assert!(allowed(&manager, "2001:db8:0:1::1").await);
        assert!(allowed(&manager, "2001:db8:0:1::1").await);
        assert!(!allowed(&manager, "2001:db8:0:1::1").await);
        assert!(
            allowed(&manager, "2001:db8:0:1::2").await,
            "a neighbouring address shared the bucket at /128"
        );
    }

    #[tokio::test]
    async fn a_shorter_prefix_shares_one_bucket_across_a_wider_network() {
        let manager = ZentinelProxy::initialize_rate_limiters(&config_with_system(
            "client-ipv6-prefix-length 48",
            TWO_PER_SECOND,
        ));

        assert!(allowed(&manager, "2001:db8:0:1::1").await);
        assert!(allowed(&manager, "2001:db8:0:2::1").await);
        assert!(!allowed(&manager, "2001:db8:0:3::1").await);
        // Another /48.
        assert!(allowed(&manager, "2001:db8:1:1::1").await);
    }

    /// Text that is not an IP address is keyed as it was, and an IPv4-mapped
    /// address is the IPv4 client it carries (the request context already
    /// holds the IPv4 form, so this is not a change for real requests).
    #[tokio::test]
    async fn non_ip_text_is_keyed_as_before_and_an_ipv4_mapped_address_is_the_ipv4_client() {
        let manager = ZentinelProxy::initialize_rate_limiters(&config(TWO_PER_SECOND));

        assert!(allowed(&manager, "unknown").await);
        assert!(allowed(&manager, "unknown").await);
        assert!(!allowed(&manager, "unknown").await);
        assert!(allowed(&manager, "[2001:db8::1]:443").await);

        assert!(allowed(&manager, "::ffff:192.0.2.1").await);
        assert!(allowed(&manager, "192.0.2.1").await);
        assert!(!allowed(&manager, "::ffff:192.0.2.1").await);
        assert!(allowed(&manager, "::ffff:192.0.2.2").await);
    }

    /// `client-ipv6-prefix-length` is a `system` setting, so a reload leaves
    /// the running manager's value alone: keys already counted under the old
    /// one stay valid, and the reload warns that a restart is needed.
    #[tokio::test]
    async fn a_reload_does_not_change_the_prefix_length() {
        let manager = ZentinelProxy::initialize_rate_limiters(&config_with_system(
            "client-ipv6-prefix-length 128",
            TWO_PER_SECOND,
        ));
        assert!(allowed(&manager, "2001:db8:0:1::1").await);
        assert!(allowed(&manager, "2001:db8:0:1::1").await);

        // The reloaded config says 64, and changes the limit so that the
        // limiter is replaced.
        let changes = manager.reconcile(ZentinelProxy::initialize_rate_limiters(
            &config_with_system(
                "client-ipv6-prefix-length 64",
                "rate-limits { default-rps 3; default-burst 3 }",
            ),
        ));
        assert_eq!(changes.replaced, 1, "{changes:?}");
        for _ in 0..3 {
            assert!(allowed(&manager, "2001:db8:0:1::1").await);
        }
        assert!(!allowed(&manager, "2001:db8:0:1::1").await);
        assert!(
            allowed(&manager, "2001:db8:0:1::2").await,
            "the reload changed how clients are keyed"
        );
    }

    #[tokio::test]
    async fn without_a_default_unlimited_routes_stay_unlimited() {
        let config = config("");
        let manager = ZentinelProxy::initialize_rate_limiters(&config);

        assert!(!manager.has_route_limiter("plain"));
        assert_eq!(statuses(&manager, "plain", 10).await, vec![200; 10]);
        assert_eq!(
            statuses(&manager, "own", 6).await,
            vec![200, 200, 200, 200, 429, 429]
        );
    }

    /// What a reload does: `reconcile` with limiters built from the new
    /// config. Limiters were built once at startup, so none of these
    /// changes took effect before a restart.
    #[tokio::test]
    async fn reload_applies_changed_added_and_removed_limits() {
        let manager =
            ZentinelProxy::initialize_rate_limiters(&config("rate-limits { default-rps 100 }"));
        assert_eq!(statuses(&manager, "plain", 8).await, vec![200; 8]);

        // Changed: the default drops to 1/s with a bucket of 1.
        let changes = manager.reconcile(ZentinelProxy::initialize_rate_limiters(&config(
            "rate-limits { default-rps 1; default-burst 1 }",
        )));
        assert_eq!(changes.replaced, 1, "{changes:?}");
        assert_eq!(
            statuses(&manager, "plain", 4).await,
            vec![200, 429, 429, 429]
        );

        // Removed: the route is unlimited again.
        let changes = manager.reconcile(ZentinelProxy::initialize_rate_limiters(&config("")));
        assert_eq!(changes.removed, 1, "{changes:?}");
        assert!(!manager.has_route_limiter("plain"));
        assert_eq!(statuses(&manager, "plain", 8).await, vec![200; 8]);

        // Added: a global limit appears.
        let changes = manager.reconcile(ZentinelProxy::initialize_rate_limiters(&config(
            "rate-limits { global { max-rps 1; burst 2 } }",
        )));
        assert_eq!(changes.added, 1, "{changes:?}");
        assert_eq!(statuses(&manager, "plain", 3).await, vec![200, 200, 429]);
    }

    /// A reload registers and changes limiters before its routes go live and
    /// removes them after: until `remove_unlisted`, the limiters the new
    /// config drops stay, since the previous routes still use them.
    #[tokio::test]
    async fn limiters_are_added_before_and_removed_after_the_routes_change() {
        // `plain` has the default limit, `own` its filter's.
        let manager =
            ZentinelProxy::initialize_rate_limiters(&config("rate-limits { default-rps 100 }"));
        let new = ZentinelProxy::initialize_rate_limiters(&config(
            "rate-limits { global { max-rps 1; burst 1 } }",
        ));

        // The new config adds a global limit and drops `plain`'s default.
        let changes = manager.add_listed(&new);
        assert_eq!(
            (
                changes.added,
                changes.replaced,
                changes.removed,
                changes.unchanged
            ),
            (1, 0, 0, 1)
        );
        assert!(manager.has_route_specific_limiter("plain"));
        assert_eq!(statuses(&manager, "own", 2).await, vec![200, 429]);

        assert_eq!(manager.remove_unlisted(&new), 1);
        assert!(!manager.has_route_specific_limiter("plain"));
        assert!(manager.has_route_specific_limiter("own"));
    }

    /// The same for the global limit: `add_listed` leaves one the new config
    /// drops, and replaces a changed route limit at once.
    #[tokio::test]
    async fn a_dropped_global_limit_stays_until_remove_unlisted() {
        let manager = ZentinelProxy::initialize_rate_limiters(&config(
            "rate-limits { default-rps 100; global { max-rps 1000; burst 1000 } }",
        ));
        let new = ZentinelProxy::initialize_rate_limiters(&config(
            "rate-limits { default-rps 1; default-burst 1 }",
        ));

        let changes = manager.add_listed(&new);
        assert_eq!(
            (changes.added, changes.replaced, changes.removed),
            (0, 1, 0),
            "{changes:?}"
        );
        // `plain` is limited by its new limit, and still by the global one.
        assert_eq!(statuses(&manager, "plain", 2).await, vec![200, 429]);
        assert!(manager.has_route_limiter("unlisted"));

        assert_eq!(manager.remove_unlisted(&new), 1);
        assert!(!manager.has_route_limiter("unlisted"));
        assert_eq!(manager.remove_unlisted(&new), 0);
    }

    /// Reloading an unrelated part of the config must not refill every
    /// bucket: a client at its limit stays there.
    #[tokio::test]
    async fn reload_keeps_buckets_of_unchanged_limits() {
        let kdl = "rate-limits { default-rps 1; default-burst 2 }";
        let manager = ZentinelProxy::initialize_rate_limiters(&config(kdl));
        // The "own" filter (4/4) is untouched by any of this.
        assert_eq!(statuses(&manager, "plain", 3).await, vec![200, 200, 429]);
        assert_eq!(
            statuses(&manager, "own", 5).await,
            vec![200, 200, 200, 200, 429]
        );

        let changes = manager.reconcile(ZentinelProxy::initialize_rate_limiters(&config(kdl)));
        assert_eq!(
            (
                changes.unchanged,
                changes.added,
                changes.replaced,
                changes.removed
            ),
            (2, 0, 0, 0)
        );
        assert_eq!(statuses(&manager, "plain", 1).await, vec![429]);
        assert_eq!(statuses(&manager, "own", 1).await, vec![429]);
    }
}

/// #577: a rollback must re-sync everything the reload handler maintains, and
/// a reload must be applied completely or not at all.
#[cfg(test)]
mod reload_rollback_tests {
    use super::*;
    use crate::reload::ReloadTrigger;
    use crate::routing::RequestInfo;

    /// One route `id` matching `regex`, plus `extra` top-level blocks.
    fn kdl(id: &str, regex: &str, extra: &str) -> String {
        format!(
            r#"
            schema-version "1.0"
            system {{ worker-threads 0 }}
            listeners {{
                listener "http" {{ address "127.0.0.1:19291" protocol "http" }}
            }}
            routes {{
                route "{id}" {{
                    matches {{ path-regex "{regex}" }}
                    builtin-handler "status"
                }}
            }}
            {extra}
            "#
        )
    }

    /// Config A: route `a` with a default rate limit, so it has a limiter.
    fn config_a() -> String {
        kdl("a", "^/a", "rate-limits { default-rps 100 }")
    }

    /// A route whose pattern is not a valid regex. `Config::validate` does
    /// not compile route patterns, so only the route matcher rejects it.
    fn uncompilable() -> String {
        kdl("broken", "^/(unclosed", "")
    }

    struct Harness {
        _dir: tempfile::TempDir,
        path: std::path::PathBuf,
        manager: Arc<ConfigManager>,
        routes: Arc<RwLock<RouteMatcher>>,
        limits: Arc<RateLimitManager>,
        cache: Arc<CacheManager>,
        inference: Arc<InferenceRateLimitManager>,
        agents: Arc<AgentManager>,
        components: RouteComponents,
        pools: Registry<UpstreamPool>,
        health: Arc<HealthCheckRunner>,
        geo: Arc<GeoFilterManager>,
        geo_watcher: Arc<GeoDatabaseWatcher>,
        /// Keeps the watcher's event channel open.
        _geo_events: tokio::sync::mpsc::Receiver<std::path::PathBuf>,
    }

    impl Harness {
        /// The reload handler as `ZentinelProxy::new` sets it up, on config
        /// A, with or without the reload validators.
        async fn start(validators: bool) -> Self {
            Self::start_with(validators, &config_a()).await
        }

        /// As [`Self::start`], on `initial_kdl`.
        async fn start_with(validators: bool, initial_kdl: &str) -> Self {
            let dir = tempfile::tempdir().expect("tempdir");
            let path = dir.path().join("zentinel.kdl");
            std::fs::write(&path, initial_kdl).expect("write config");
            let initial = Config::from_kdl(initial_kdl).expect("initial config parses");
            let agents = Arc::new(
                AgentManager::new(initial.agents.clone())
                    .await
                    .expect("agent manager"),
            );
            let manager = Arc::new(ConfigManager::new(&path, initial).await.expect("manager"));
            manager
                .add_hook(Box::new(crate::agents::AgentReloadHook::new(Arc::clone(
                    &agents,
                ))))
                .await;
            if validators {
                ZentinelProxy::add_reload_validators(&manager).await;
            }
            let config = manager.current();
            let routes = Arc::new(RwLock::new(
                crate::routing::compile_route_set(
                    &config,
                    &Scope::Global,
                    crate::routing::routes_served_on(&config, &Scope::Global),
                )
                .expect("config A compiles"),
            ));
            let listeners = Arc::new(RwLock::new(
                ZentinelProxy::build_listener_matchers(&config).expect("config A compiles"),
            ));
            let limits = Arc::new(ZentinelProxy::initialize_rate_limiters(&config));
            let cache = Arc::new(ZentinelProxy::initialize_cache_manager(&config));
            let inference = Arc::new(ZentinelProxy::initialize_inference_rate_limiters(&config));
            let components = RouteComponents::from_config(&config).expect("config A builds");
            let health = Arc::new(HealthCheckRunner::new());
            let mut initial_pools = HashMap::new();
            for (id, upstream) in &config.upstreams {
                let mut upstream = upstream.clone();
                upstream.id = id.clone();
                let pool = UpstreamPool::new(upstream)
                    .await
                    .expect("initial pool builds")
                    .with_active_health(health.view(id));
                initial_pools.insert(id.clone(), Arc::new(pool));
            }
            health.apply(ZentinelProxy::health_check_upstreams(&config));
            let pools = Registry::from_map(initial_pools);
            let geo = Arc::new(GeoFilterManager::from_config(&config).expect("config A opens"));
            let geo_watcher = Arc::new(GeoDatabaseWatcher::new(Arc::clone(&geo)));
            let geo_events = geo_watcher.start_watching().expect("start watching");
            ZentinelProxy::setup_reload_handler(
                Arc::clone(&manager),
                Arc::clone(&routes),
                listeners,
                pools.clone(),
                Arc::clone(&health),
                Arc::clone(&limits),
                Arc::clone(&cache),
                Arc::clone(&inference),
                Arc::clone(&agents),
                components.clone(),
                Arc::clone(&geo),
                Arc::clone(&geo_watcher),
                Arc::new(crate::agentic::oauth::McpAuth::new(None)),
                Arc::new(
                    crate::agentic::credentials::UpstreamCredentials::from_config(&config, None)
                        .expect("config A has readable credentials"),
                ),
                Arc::new(crate::inference::InferenceResponseCache::new(1024)),
            )
            .await;
            Self {
                _dir: dir,
                path,
                manager,
                routes,
                limits,
                cache,
                inference,
                agents,
                components,
                pools,
                health,
                geo,
                geo_watcher,
                _geo_events: geo_events,
            }
        }

        fn write(&self, kdl: &str) {
            std::fs::write(&self.path, kdl).expect("write config");
        }

        /// Read-lock the route matcher. The reload handler takes the write
        /// lock only to swap the routes, so it parks there until the guard is
        /// dropped.
        fn hold_the_swap(&self) -> parking_lot::RwLockReadGuard<'_, RouteMatcher> {
            let guard = self.routes.read();
            // `parked_at_the_swap` relies on this: a second reader is let in
            // unless a writer is waiting.
            assert!(
                self.routes.try_read().is_some(),
                "a reader was refused with no writer waiting"
            );
            guard
        }

        /// Wait until the reload handler is blocked on the write lock of the
        /// route matcher, which the caller holds through `hold_the_swap`. That
        /// lock is taken only to swap the routes, so everything the handler
        /// does before the swap is done by then. A reader that comes while a
        /// writer waits is refused, which is how this tells.
        async fn parked_at_the_swap(&self) -> bool {
            within_5s(async || self.routes.try_read().is_none()).await
        }

        /// The route the global matcher picks for `path`.
        fn routed(&self, path: &str) -> Option<String> {
            self.routes
                .read()
                .match_request(&RequestInfo::new("GET", path, "x"))
                .map(|m| m.route_id.as_str().to_string())
        }

        fn current_routes(&self) -> Vec<String> {
            self.manager
                .current()
                .routes
                .iter()
                .map(|r| r.id.clone())
                .collect()
        }

        /// Whether the proxy is on config A in every way checked here.
        fn on_config_a(&self) -> bool {
            self.current_routes() == ["a"]
                && self.routed("/a").as_deref() == Some("a")
                && self.limits.has_route_specific_limiter("a")
        }
    }

    /// The reload handler applies events on its own task.
    async fn eventually(check: impl Fn() -> bool) -> bool {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while tokio::time::Instant::now() < deadline {
            if check() {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        check()
    }

    /// #572: each route's error handler, schema validator and static file
    /// server were built once at startup. A route added by a reload had
    /// none -- a static route answered without its files -- and a removed
    /// one kept its. They are now rebuilt with the routes.
    #[tokio::test]
    async fn a_reload_rebuilds_route_components() {
        let h = Harness::start(true).await;
        assert!(h.components.error_handlers.contains("a").await);
        assert!(h.components.static_servers.get("s").await.is_none());

        let root = h._dir.path().display().to_string();
        h.write(&format!(
            r#"
            schema-version "1.0"
            system {{ worker-threads 0 }}
            listeners {{
                listener "http" {{ address "127.0.0.1:19291" protocol "http" }}
            }}
            routes {{
                route "s" {{
                    matches {{ path-prefix "/s" }}
                    static-files {{ root "{root}" }}
                }}
            }}
            "#
        ));
        h.manager
            .reload(ReloadTrigger::Manual)
            .await
            .expect("the static route reloads");
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while h.components.static_servers.get("s").await.is_none() {
            assert!(
                tokio::time::Instant::now() < deadline,
                "the reloaded static route has no static file server"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(h.components.error_handlers.contains("s").await);
        // The removed route's components go once the routes are swapped.
        assert!(
            within_5s(async || !h.components.error_handlers.contains("a").await).await,
            "the removed route kept its error handler"
        );
    }

    /// The handler ignored `RolledBack`: after a rollback `current()` was
    /// config A again while routes and rate limiters stayed on config B.
    #[tokio::test]
    async fn a_rollback_re_applies_the_previous_config() {
        let h = Harness::start(true).await;
        assert!(h.on_config_a());

        h.write(&kdl("b", "^/b", ""));
        h.manager
            .reload(ReloadTrigger::Manual)
            .await
            .expect("config B reloads");
        assert!(
            eventually(|| h.routed("/b").as_deref() == Some("b")).await,
            "config B was not applied"
        );
        assert!(!h.limits.has_route_specific_limiter("a"));

        h.manager
            .rollback("test".to_string())
            .await
            .expect("rollback");
        assert!(
            eventually(|| h.on_config_a() && h.routed("/b").is_none()).await,
            "after the rollback current() is {:?} but /a routes to {:?}, /b to {:?}, \
             and route a has a limiter: {}",
            h.current_routes(),
            h.routed("/a"),
            h.routed("/b"),
            h.limits.has_route_specific_limiter("a")
        );
    }

    /// A reload whose routes cannot compile used to be stored as `current()`
    /// and then only half applied. It is now rejected before it is stored.
    #[tokio::test]
    async fn a_reload_whose_routes_do_not_compile_is_rejected() {
        let h = Harness::start(true).await;
        h.write(&uncompilable());
        let err = h
            .manager
            .reload(ReloadTrigger::Manual)
            .await
            .expect_err("routes that do not compile must be rejected");
        assert!(err.to_string().contains("global"), "{err}");
        assert!(err.to_string().contains("unclosed"), "{err}");
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(h.on_config_a());
    }

    /// The backstop, should a configuration whose routes cannot compile get
    /// past validation: the handler rebuilt rate limiters, health checks and
    /// pools from it while keeping the old routes, and left it as
    /// `current()`. It now changes nothing and rolls back.
    #[tokio::test]
    async fn routes_that_fail_in_the_handler_roll_the_reload_back() {
        let h = Harness::start(false).await;
        h.write(&uncompilable());
        h.manager
            .reload(ReloadTrigger::Manual)
            .await
            .expect("without the validators the reload is stored");
        assert!(
            eventually(|| h.on_config_a()).await,
            "after a failed route build current() is {:?}, /a routes to {:?}, \
             and route a has a limiter: {}",
            h.current_routes(),
            h.routed("/a"),
            h.limits.has_route_specific_limiter("a")
        );
        assert_eq!(
            h.manager
                .stats()
                .rollbacks
                .load(std::sync::atomic::Ordering::Relaxed),
            1,
            "exactly one rollback"
        );
    }

    /// The backstop for a geo database that opened when the configuration was
    /// validated and does not any more, or that the validators never saw: the
    /// handler used to leave the filter unregistered while the new routes went
    /// live. It now changes nothing and rolls back.
    #[tokio::test]
    async fn geo_filters_that_fail_in_the_handler_roll_the_reload_back() {
        let h = Harness::start(false).await;
        h.write(&kdl(
            "b",
            "^/b",
            r#"filters {
                filter "region" {
                    type "geo"
                    database-path "/nonexistent/geo/country.mmdb"
                    countries "RU"
                }
            }"#,
        ));
        h.manager
            .reload(ReloadTrigger::Manual)
            .await
            .expect("without the validators the reload is stored");
        assert!(
            eventually(|| h.on_config_a()).await,
            "after a failed geo filter build current() is {:?} and /a routes to {:?}",
            h.current_routes(),
            h.routed("/a"),
        );
        assert_eq!(
            h.manager
                .stats()
                .rollbacks
                .load(std::sync::atomic::Ordering::Relaxed),
            1,
            "exactly one rollback"
        );
        assert!(h.geo.filter_ids().is_empty());
    }

    /// A top-level `filters` block with one geo filter, `region`, that blocks
    /// `countries` on the database at `database`.
    fn geo_filter(database: &std::path::Path, countries: &str) -> String {
        format!(
            r#"filters {{
                filter "region" {{
                    type "geo"
                    database-path "{}"
                    countries {countries}
                }}
            }}"#,
            database.display()
        )
    }

    /// A reload registers the geo filter it adds, replaces one whose settings
    /// change and removes one that is gone, and points the database file
    /// watcher at the databases of the configuration. The filters were
    /// registered once, at startup, so none of this happened.
    #[tokio::test]
    async fn a_reload_adds_changes_and_removes_geo_filters() {
        let h = Harness::start(true).await;
        assert!(h.geo.filter_ids().is_empty());
        assert!(h.geo_watcher.watched_paths().is_empty());

        let database = h._dir.path().join("country.mmdb");
        crate::geo_filter::test_database::write_country_database(&database, "US");
        let blocked = |h: &Harness| h.geo.check("region", "127.0.0.1").map(|r| !r.allowed);

        // Added: the database says the client is in the US, which it blocks.
        h.write(&kdl("a", "^/a", &geo_filter(&database, r#""US""#)));
        h.manager
            .reload(ReloadTrigger::Manual)
            .await
            .expect("the geo filter is added");
        assert!(
            eventually(|| blocked(&h) == Some(true)).await,
            "the geo filter added by the reload is not registered: {:?}",
            h.geo.filter_ids()
        );
        assert!(
            eventually(|| h.geo_watcher.watched_paths().contains(&database)).await,
            "the database of the added filter is not watched"
        );

        // Changed: the same database, another country.
        h.write(&kdl("a", "^/a", &geo_filter(&database, r#""DE""#)));
        h.manager
            .reload(ReloadTrigger::Manual)
            .await
            .expect("the geo filter is changed");
        assert!(
            eventually(|| blocked(&h) == Some(false)).await,
            "the geo filter keeps the settings it was registered with"
        );

        // Removed: the filter is gone, and so is the watch on its database.
        h.write(&kdl("a", "^/a", ""));
        h.manager
            .reload(ReloadTrigger::Manual)
            .await
            .expect("the geo filter is removed");
        assert!(
            eventually(|| h.geo.filter_ids().is_empty()).await,
            "the removed geo filter is still registered: {:?}",
            h.geo.filter_ids()
        );
        assert!(
            eventually(|| h.geo_watcher.watched_paths().is_empty()).await,
            "the database of the removed filter is still watched"
        );
    }

    /// A top-level `filters` block with one geo filter for each of
    /// `databases`, named by the id it comes with, that blocks `XX`.
    fn geo_filters(databases: &[(&str, &std::path::Path)]) -> String {
        let filters: Vec<String> = databases
            .iter()
            .map(|(id, database)| {
                format!(
                    r#"filter "{id}" {{
                        type "geo"
                        database-path "{}"
                        countries "XX"
                    }}"#,
                    database.display()
                )
            })
            .collect();
        format!("filters {{\n{}\n}}", filters.join("\n"))
    }

    /// The geo filters of `databases`, registered, and the file watcher as
    /// `ZentinelProxy::new` starts it, except that the periodic check of the
    /// files comes an hour from now: a change is read only if the watch
    /// reports it.
    fn watched_geo_filters(
        databases: &[(&str, &std::path::Path)],
    ) -> (Arc<GeoFilterManager>, Arc<GeoDatabaseWatcher>) {
        let config = Config::from_kdl(&kdl("a", "^/a", &geo_filters(databases)))
            .expect("the configuration parses");
        let geo = Arc::new(GeoFilterManager::from_config(&config).expect("the databases open"));
        let watcher = ZentinelProxy::spawn_geo_database_watcher_with(
            Arc::clone(&geo),
            Duration::from_millis(500),
            Duration::from_secs(3600),
        );
        (geo, watcher)
    }

    /// The country filter `id` finds for an address.
    fn country_of(geo: &GeoFilterManager, id: &str) -> Option<String> {
        geo.check(id, "192.0.2.1")
            .expect("the filter is registered")
            .country_code
    }

    /// Replace `database` as an update tool does: write the new file next to
    /// it, then rename it over the old one.
    fn replace_database(database: &std::path::Path, country: &str) {
        let next = database.with_file_name(format!(
            "{}.next",
            database.file_name().unwrap().to_string_lossy()
        ));
        crate::geo_filter::test_database::write_country_database(&next, country);
        std::fs::rename(&next, database).expect("rename over the old database");
    }

    /// A database replaced by a rename is read again, and so is the next one:
    /// the watch does not end with the file it was set on.
    #[tokio::test]
    async fn a_database_replaced_by_a_rename_is_read_again_each_time() {
        let dir = tempfile::tempdir().expect("tempdir");
        // The real path, which is what the system reports events under on
        // every platform: this test is about the rename, not about the name.
        let root = std::fs::canonicalize(dir.path()).expect("canonicalize");
        let database = root.join("country.mmdb");
        crate::geo_filter::test_database::write_country_database(&database, "US");
        let (geo, _watcher) = watched_geo_filters(&[("region", &database)]);
        assert_eq!(country_of(&geo, "region").as_deref(), Some("US"));

        for country in ["DE", "FR", "JP"] {
            replace_database(&database, country);
            assert!(
                eventually(|| country_of(&geo, "region").as_deref() == Some(country)).await,
                "the database replaced by a rename (now {country}) was not read again"
            );
        }
    }

    /// Two databases that change within the time the watcher waits for
    /// changes to settle are both read again.
    #[tokio::test]
    async fn two_databases_that_change_close_together_are_both_read_again() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = std::fs::canonicalize(dir.path()).expect("canonicalize");
        let (first, second) = (root.join("first.mmdb"), root.join("second.mmdb"));
        crate::geo_filter::test_database::write_country_database(&first, "US");
        crate::geo_filter::test_database::write_country_database(&second, "US");
        let (geo, _watcher) = watched_geo_filters(&[("first", &first), ("second", &second)]);

        replace_database(&first, "DE");
        replace_database(&second, "FR");
        assert!(
            eventually(|| country_of(&geo, "first").as_deref() == Some("DE")).await,
            "the first database was not read again"
        );
        assert!(
            eventually(|| country_of(&geo, "second").as_deref() == Some("FR")).await,
            "the second database was not read again"
        );
    }

    /// The name of a database can go through a symbolic link to its
    /// directory; the files are then reported under the directory's own name.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_database_named_through_a_symlinked_directory_is_read_again() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (real, link) = (dir.path().join("real"), dir.path().join("link"));
        std::fs::create_dir(&real).expect("create the directory");
        std::os::unix::fs::symlink(&real, &link).expect("create the link");
        crate::geo_filter::test_database::write_country_database(&real.join("country.mmdb"), "US");
        let database = link.join("country.mmdb");
        let (geo, watcher) = watched_geo_filters(&[("region", &database)]);
        assert_eq!(country_of(&geo, "region").as_deref(), Some("US"));
        assert_eq!(
            watcher.watched_paths(),
            std::collections::HashSet::from([database])
        );

        replace_database(&real.join("country.mmdb"), "DE");
        assert!(
            eventually(|| country_of(&geo, "region").as_deref() == Some("DE")).await,
            "the database in a symlinked directory was not read again"
        );
    }

    /// A top-level `agents` block with one agent, `id`, whose socket, under
    /// `dir`, is absent.
    fn agent(dir: &std::path::Path, id: &str) -> String {
        let socket = dir.join(format!("{id}.sock"));
        format!(
            r#"agents {{
                agent "{id}" {{
                    type "custom"
                    unix-socket path="{socket}"
                    events "request_headers"
                    timeout-ms 1000
                    failure-mode "closed"
                }}
            }}"#,
            socket = socket.display()
        )
    }

    /// Wait for `cond`, which the reload handler makes true shortly after the
    /// reload returns.
    async fn wait_until(what: &str, mut cond: impl AsyncFnMut() -> bool) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while tokio::time::Instant::now() < deadline {
            if cond().await {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("timed out waiting for {what}");
    }

    /// A reload drops agent `one` for `two`; a rollback to the config that
    /// names `one` must find it loaded again, or its filters would run
    /// nothing.
    #[tokio::test]
    async fn a_rollback_loads_the_agents_of_the_previous_config() {
        let sockets = tempfile::tempdir().expect("tempdir");
        let dir = sockets.path();
        let h = Harness::start_with(true, &kdl("a", "^/a", &agent(dir, "one"))).await;
        assert!(h.agents.is_loaded("one").await);

        h.write(&kdl("a", "^/a", &agent(dir, "two")));
        h.manager
            .reload(ReloadTrigger::Manual)
            .await
            .expect("the reload applies");
        wait_until("`two` loaded and `one` removed", async || {
            h.agents.is_loaded("two").await && !h.agents.is_loaded("one").await
        })
        .await;

        h.manager
            .rollback("test".to_string())
            .await
            .expect("rollback");
        wait_until("`one` loaded again", async || {
            h.agents.is_loaded("one").await
        })
        .await;
    }

    struct NoHeaders;
    impl crate::rate_limit::HeaderAccessor for NoHeaders {
        fn get_header(&self, _name: &str) -> Option<String> {
            None
        }
    }

    /// Routes `(id, upstream)` on the path prefix `/<id>`, followed by the
    /// given `rate-limits` and `upstreams` blocks. A route with an empty
    /// upstream is served by the built-in status handler.
    fn kdl_routes(routes: &[(&str, &str)], rate_limits: &str, upstreams: &str) -> String {
        let routes: String = routes
            .iter()
            .map(|(id, upstream)| {
                let target = if upstream.is_empty() {
                    r#"builtin-handler "status""#.to_string()
                } else {
                    format!(r#"upstream "{upstream}""#)
                };
                format!(
                    r#"route "{id}" {{
                        matches {{ path-prefix "/{id}" }}
                        {target}
                    }}
                    "#
                )
            })
            .collect();
        format!(
            r#"
            schema-version "1.0"
            system {{ worker-threads 0 }}
            listeners {{
                listener "http" {{ address "127.0.0.1:19291" protocol "http" }}
            }}
            {rate_limits}
            routes {{ {routes} }}
            {upstreams}
            "#
        )
    }

    /// An `upstreams` block with one upstream, `id`, that has a health check.
    fn upstream_with_check(id: &str) -> String {
        format!(
            r#"upstreams {{
                upstream "{id}" {{
                    target "127.0.0.1:9"
                    health-check {{
                        type "http" {{ path "/health" }}
                        interval-secs 1
                        healthy-threshold 1
                        unhealthy-threshold 1
                    }}
                }}
            }}"#
        )
    }

    /// Poll `cond` for up to 5 s.
    async fn within_5s(mut cond: impl AsyncFnMut() -> bool) -> bool {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while tokio::time::Instant::now() < deadline {
            if cond().await {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        cond().await
    }

    /// The reload handler registered rate limiters only after it had swapped
    /// in the new route matcher. From the swap until the limiters followed, a
    /// route the reload added had no limit, and a route whose limit the
    /// reload changed kept its old one.
    ///
    /// The handler cannot swap while this test holds a read lock on the
    /// route matcher, so whatever the test sees under that lock was done
    /// before the swap. A limiter the new configuration drops is still
    /// needed by the previous routes, which serve until the swap, so it must
    /// still be there.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    // `multi_thread`: the parked handler blocks its worker thread in
    // `RwLock::write`, and the test needs another one to go on.
    // The lock is held across awaits on purpose: it is what parks the
    // handler at the swap. Nothing else locks the matcher meanwhile.
    #[allow(clippy::await_holding_lock)]
    async fn rate_limiters_are_in_place_before_the_routes_swap() {
        let h = Harness::start_with(
            true,
            &kdl_routes(
                &[("a", ""), ("c", "")],
                "rate-limits { default-rps 100 }",
                "",
            ),
        )
        .await;
        assert!(h.limits.has_route_specific_limiter("a"));
        assert!(h.limits.has_route_specific_limiter("c"));

        let at_the_swap = h.hold_the_swap();
        h.write(&kdl_routes(
            &[("a", ""), ("b", "")],
            "rate-limits { default-rps 1; default-burst 1 }",
            "",
        ));
        h.manager
            .reload(ReloadTrigger::Manual)
            .await
            .expect("the reload applies");

        assert!(
            h.parked_at_the_swap().await,
            "the reload handler never reached the route swap"
        );
        assert!(
            h.limits.has_route_specific_limiter("b"),
            "route b, added by the reload, had no rate limiter when the route \
             matcher was swapped"
        );
        let first = h
            .limits
            .check("a", "203.0.113.7", "/a", Option::<&NoHeaders>::None)
            .await;
        let second = h
            .limits
            .check("a", "203.0.113.7", "/a", Option::<&NoHeaders>::None)
            .await;
        assert!(
            first.allowed && !second.allowed,
            "route a kept its old limit when the route matcher was swapped"
        );
        assert!(
            h.limits.has_route_specific_limiter("c"),
            "the limiter of route c was removed before the route matcher was \
             swapped, while the previous routes still serve"
        );

        drop(at_the_swap);
        assert!(
            within_5s(async || !h.limits.has_route_specific_limiter("c")).await,
            "the limiter of the removed route c was not removed after the swap"
        );
        assert_eq!(h.routed("/b").as_deref(), Some("b"));
    }

    /// The reload handler built the upstream pools and started the health
    /// checks only after it had swapped in the new route matcher, so a route
    /// the reload added to a new upstream failed with "Upstream pool not
    /// found" until they followed. The previous upstream stays until the
    /// swap, as the previous routes still use it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    // As above: the read lock holds the handler at the swap, and the parked
    // handler blocks a worker thread.
    #[allow(clippy::await_holding_lock)]
    async fn upstream_pools_and_health_checks_are_in_place_before_the_routes_swap() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let h = Harness::start_with(
            true,
            &kdl_routes(&[("a", "up-a")], "", &upstream_with_check("up-a")),
        )
        .await;
        assert!(h.pools.contains("up-a").await);
        assert_eq!(h.health.upstream_ids(), ["up-a"]);

        let at_the_swap = h.hold_the_swap();
        h.write(&kdl_routes(
            &[("b", "up-b")],
            "",
            &upstream_with_check("up-b"),
        ));
        h.manager
            .reload(ReloadTrigger::Manual)
            .await
            .expect("the reload applies");

        assert!(
            h.parked_at_the_swap().await,
            "the reload handler never reached the route swap"
        );
        assert!(
            h.pools.contains("up-b").await && h.health.upstream_ids().contains(&"up-b".into()),
            "upstream up-b, added by the reload, had no pool or no health check \
             when the route matcher was swapped"
        );
        assert!(
            h.pools.contains("up-a").await && h.health.upstream_ids().contains(&"up-a".into()),
            "upstream up-a was removed before the route matcher was swapped, \
             while the previous routes still use it"
        );

        drop(at_the_swap);
        assert!(
            within_5s(async || {
                !h.pools.contains("up-a").await && h.health.upstream_ids() == ["up-b"]
            })
            .await,
            "the removed upstream up-a kept its pool or health check after the swap"
        );
        assert_eq!(h.routed("/b").as_deref(), Some("b"));
    }

    /// How a route is served in [`kdl_components`].
    enum Served<'a> {
        /// The built-in status handler: an error handler, nothing else.
        Status,
        /// Static files from this directory.
        Static(&'a std::path::Path),
        /// An upstream, with a request schema to check requests against.
        Api,
    }

    /// Routes `(id, how served)` on the path prefix `/<id>`, and the
    /// upstream the API routes use.
    fn kdl_components(routes: &[(&str, Served)]) -> String {
        let routes: String = routes
            .iter()
            .map(|(id, served)| {
                let target = match served {
                    Served::Status => r#"builtin-handler "status""#.to_string(),
                    Served::Static(root) => {
                        format!(r#"static-files {{ root "{}" }}"#, root.display())
                    }
                    Served::Api => r#"upstream "backend"
                        api-schema {
                            validate-requests #true
                            request-schema {
                                type "object"
                                required "name"
                            }
                        }"#
                    .to_string(),
                };
                format!(
                    r#"route "{id}" {{
                        matches {{ path-prefix "/{id}" }}
                        {target}
                    }}
                    "#
                )
            })
            .collect();
        format!(
            r#"
            schema-version "1.0"
            system {{ worker-threads 0 }}
            listeners {{
                listener "http" {{ address "127.0.0.1:19291" protocol "http" }}
            }}
            routes {{ {routes} }}
            upstreams {{
                upstream "backend" {{ target "127.0.0.1:9" }}
            }}
            "#
        )
    }

    /// The reload handler rebuilt each route's error handler, schema
    /// validator and static file server before the swap, and dropped those of
    /// the routes the new configuration no longer lists with them. From then
    /// until the swap, a request the previous matcher sent to such a route
    /// found none of its components: no error pages, no schema validator, no
    /// static file server. The previous routes keep theirs until the swap, as
    /// they keep their limiters and pools.
    ///
    /// A route the new configuration still lists, but without a component it
    /// had (a static route that is now served by a handler), loses that
    /// component before the swap, as it always did: its new settings apply
    /// from the moment they are ready.
    ///
    /// The handler cannot swap while this test holds a read lock on the
    /// route matcher, so whatever the test sees under that lock was done
    /// before the swap.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    // `multi_thread`: the parked handler blocks its worker thread in
    // `RwLock::write`, and the test needs another one to go on.
    // The lock is held across awaits on purpose: it is what parks the
    // handler at the swap. Nothing else locks the matcher meanwhile.
    #[allow(clippy::await_holding_lock)]
    async fn route_components_of_a_removed_route_stay_until_the_routes_swap() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let files = tempfile::tempdir().expect("tempdir");
        let other_files = tempfile::tempdir().expect("tempdir");
        let h = Harness::start_with(
            true,
            &kdl_components(&[
                ("kept", Served::Status),
                ("removed-static", Served::Static(files.path())),
                ("removed-api", Served::Api),
                ("now-a-handler", Served::Static(files.path())),
                ("moved", Served::Static(files.path())),
            ]),
        )
        .await;
        let components = &h.components;
        assert!(components.static_servers.contains("removed-static").await);
        assert!(components.validators.contains("removed-api").await);
        assert!(components.static_servers.contains("now-a-handler").await);
        let moved_before = components
            .static_servers
            .get("moved")
            .await
            .expect("the route has a static file server");

        let at_the_swap = h.hold_the_swap();
        h.write(&kdl_components(&[
            ("kept", Served::Status),
            ("now-a-handler", Served::Status),
            ("moved", Served::Static(other_files.path())),
            ("added", Served::Static(files.path())),
        ]));
        h.manager
            .reload(ReloadTrigger::Manual)
            .await
            .expect("the reload applies");
        assert!(
            h.parked_at_the_swap().await,
            "the reload handler never reached the route swap"
        );

        // What the new routes use is in place.
        assert!(
            components.static_servers.contains("added").await
                && components.error_handlers.contains("added").await,
            "route `added` had no components when the route matcher was swapped"
        );
        let moved_now = components
            .static_servers
            .get("moved")
            .await
            .expect("the route has a static file server");
        assert!(
            !Arc::ptr_eq(&moved_before, &moved_now),
            "route `moved` kept its old static file server when the route matcher \
             was swapped"
        );
        assert!(
            !components.static_servers.contains("now-a-handler").await
                && components.error_handlers.contains("now-a-handler").await,
            "the static file server of route `now-a-handler`, which the new \
             configuration serves by a handler, was still in place"
        );

        // What only the previous routes use is not removed yet.
        assert!(
            components.static_servers.contains("removed-static").await
                && components.error_handlers.contains("removed-static").await,
            "the components of route `removed-static` were removed before the route \
             matcher was swapped, while the previous routes still serve it"
        );
        assert!(
            components.validators.contains("removed-api").await
                && components.error_handlers.contains("removed-api").await,
            "the components of route `removed-api` were removed before the route \
             matcher was swapped, while the previous routes still serve it"
        );

        drop(at_the_swap);
        assert!(
            within_5s(async || {
                for id in ["removed-static", "removed-api"] {
                    if components.error_handlers.contains(id).await
                        || components.static_servers.contains(id).await
                        || components.validators.contains(id).await
                    {
                        return false;
                    }
                }
                true
            })
            .await,
            "the components of the removed routes were not removed after the swap"
        );
        assert_eq!(h.routed("/added").as_deref(), Some("added"));
        assert!(components.error_handlers.contains("kept").await);
        assert!(components.static_servers.contains("added").await);
    }

    /// Routes `(id, cache block)` on the path prefix `/<id>`, served by the
    /// built-in status handler.
    fn kdl_cached(routes: &[(&str, &str)]) -> String {
        let routes: String = routes
            .iter()
            .map(|(id, cache)| {
                format!(
                    r#"route "{id}" {{
                        matches {{ path-prefix "/{id}" }}
                        builtin-handler "status"
                        {cache}
                    }}
                    "#
                )
            })
            .collect();
        format!(
            r#"
            schema-version "1.0"
            system {{ worker-threads 0 }}
            listeners {{
                listener "http" {{ address "127.0.0.1:19291" protocol "http" }}
            }}
            routes {{ {routes} }}
            "#
        )
    }

    /// The reload handler registered each route's cache settings only at
    /// startup, so a route a reload added was never cached and one whose
    /// `cache` block it changed kept its old settings. They are now in place
    /// before the routes swap, and the settings of a route the new
    /// configuration drops stay until the swap, as the previous routes still
    /// use them.
    ///
    /// The handler cannot swap while this test holds a read lock on the
    /// route matcher, so whatever the test sees under that lock was done
    /// before the swap.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    // As above: the read lock holds the handler at the swap, and the parked
    // handler blocks a worker thread.
    #[allow(clippy::await_holding_lock)]
    async fn route_cache_settings_are_in_place_before_the_routes_swap() {
        let on = "cache { enabled #true; default-ttl-secs 60 }";
        let h = Harness::start_with(
            true,
            &kdl_cached(&[("kept", on), ("changed", on), ("removed", on)]),
        )
        .await;
        assert!(["kept", "changed", "removed"]
            .iter()
            .all(|id| h.cache.is_enabled(id)));

        let at_the_swap = h.hold_the_swap();
        h.write(&kdl_cached(&[
            ("kept", on),
            ("changed", "cache { enabled #false }"),
            ("added", "cache { enabled #true; default-ttl-secs 5 }"),
        ]));
        h.manager
            .reload(ReloadTrigger::Manual)
            .await
            .expect("the reload applies");
        assert!(
            h.parked_at_the_swap().await,
            "the reload handler never reached the route swap"
        );

        assert_eq!(
            h.cache
                .get_route_config("added")
                .map(|config| (config.enabled, config.default_ttl_secs)),
            Some((true, 5)),
            "route `added` had no cache settings when the route matcher was swapped"
        );
        assert!(
            !h.cache.is_enabled("changed"),
            "route `changed` kept its old cache settings when the route matcher was swapped"
        );
        assert!(
            h.cache.is_enabled("removed"),
            "the cache settings of route `removed` were dropped before the route matcher \
             was swapped, while the previous routes still serve it"
        );

        drop(at_the_swap);
        assert!(
            within_5s(async || h.cache.get_route_config("removed").is_none()).await,
            "the cache settings of the removed route were not dropped after the swap"
        );
        assert_eq!(h.routed("/added").as_deref(), Some("added"));
        assert!(h.cache.is_enabled("kept") && h.cache.is_enabled("added"));
        assert!(!h.cache.is_enabled("changed"));
        assert_eq!(h.cache.route_count(), 3);

        // A rollback brings back the previous configuration's settings.
        h.manager
            .rollback("test".to_string())
            .await
            .expect("rollback");
        assert!(
            within_5s(async || {
                h.cache.is_enabled("changed")
                    && h.cache.is_enabled("removed")
                    && h.cache.get_route_config("added").is_none()
            })
            .await,
            "after the rollback the cache settings are not the previous configuration's"
        );
    }

    /// A configuration with one route and the namespaces `namespaces`,
    /// without routes of their own.
    fn kdl_namespaces(namespaces: &[&str]) -> String {
        let namespaces: String = namespaces
            .iter()
            .map(|id| format!("namespace \"{id}\" {{}}\n"))
            .collect();
        format!(
            r#"
            schema-version "1.0"
            system {{ worker-threads 0 }}
            listeners {{
                listener "http" {{ address "127.0.0.1:19291" protocol "http" }}
            }}
            routes {{
                route "a" {{
                    matches {{ path-prefix "/a" }}
                    builtin-handler "status"
                }}
            }}
            {namespaces}
            "#
        )
    }

    /// The namespaces a reload adds start anew before the routes swap, so no
    /// new route serves a response stored when an earlier configuration had
    /// them. The ones it takes out keep their purges until the swap, as the
    /// previous routes still serve them, and are dropped after it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    // As above: the read lock holds the handler at the swap, and the parked
    // handler blocks a worker thread.
    #[allow(clippy::await_holding_lock)]
    async fn purge_scopes_are_added_before_the_routes_swap_and_removed_after() {
        use crate::cache::{InvalidationReason, PurgeCoverage, StoredResponse};
        let h = Harness::start_with(true, &kdl_namespaces(&["kept", "gone"])).await;
        let namespace = |id: &str| Scope::Namespace(id.to_string());
        // Stored long ago for a route of the namespace `id`.
        let reason = |id: &str| {
            h.cache.invalidation_reason(&StoredResponse {
                namespace: Some(id),
                service: None,
                host: "example.com",
                url: "/p",
                created_at: std::time::SystemTime::UNIX_EPOCH + Duration::from_secs(1),
            })
        };
        assert_eq!(
            h.cache
                .purge(&PurgeCoverage::all_hosts(namespace("gone")), "/p"),
            1
        );
        assert_eq!(reason("gone"), Some(InvalidationReason::Exact));
        assert_eq!(reason("kept"), None);

        let at_the_swap = h.hold_the_swap();
        h.write(&kdl_namespaces(&["kept", "added"]));
        h.manager
            .reload(ReloadTrigger::Manual)
            .await
            .expect("the reload applies");
        assert!(
            h.parked_at_the_swap().await,
            "the reload handler never reached the route swap"
        );
        assert_eq!(
            reason("added"),
            Some(InvalidationReason::ScopeAdded),
            "namespace `added` did not start anew before the route matcher was swapped"
        );
        assert_eq!(
            reason("gone"),
            Some(InvalidationReason::Exact),
            "the purges of namespace `gone` were dropped before the route matcher was \
             swapped, while the previous routes still serve it"
        );
        assert_eq!(reason("kept"), None);

        drop(at_the_swap);
        assert!(
            within_5s(async || reason("gone") == Some(InvalidationReason::ScopeRemoved)).await,
            "namespace `gone` was not taken out after the swap"
        );
        assert_eq!(h.cache.active_purge_count(&namespace("gone")), 0);
        assert_eq!(reason("kept"), None);

        // A rollback puts back the previous configuration: `gone` starts anew,
        // and `added` is taken out.
        h.manager
            .rollback("test".to_string())
            .await
            .expect("rollback");
        assert!(
            within_5s(async || {
                reason("gone") == Some(InvalidationReason::ScopeAdded)
                    && reason("added") == Some(InvalidationReason::ScopeRemoved)
            })
            .await,
            "after the rollback the namespaces are not the previous configuration's"
        );
        assert_eq!(reason("kept"), None);
    }

    /// Routes `(id, settings)` on the path prefix `/<id>`, each with an
    /// `inference` block that holds `settings` (`rate-limit`, `budget`,
    /// `cost-attribution`), sent to an upstream.
    fn kdl_inference(routes: &[(&str, &str)]) -> String {
        kdl_inference_and(routes, "")
    }

    /// As [`kdl_inference`], with the route nodes `others` beside them.
    fn kdl_inference_and(routes: &[(&str, &str)], others: &str) -> String {
        let routes: String = routes
            .iter()
            .map(|(id, settings)| {
                format!(
                    r#"route "{id}" {{
                        matches {{ path-prefix "/{id}" }}
                        upstream "backend"
                        inference {{
                            provider "openai"
                            {settings}
                        }}
                    }}
                    "#
                )
            })
            .collect();
        format!(
            r#"
            schema-version "1.0"
            system {{ worker-threads 0 }}
            listeners {{
                listener "http" {{ address "127.0.0.1:19291" protocol "http" }}
            }}
            upstreams {{
                upstream "backend" {{ target "127.0.0.1:9" }}
            }}
            routes {{ {routes} {others} }}
            "#
        )
    }

    /// A `rate-limit` block of `tokens_per_minute`.
    fn token_rate_limit(tokens_per_minute: u64) -> String {
        format!("rate-limit {{ tokens-per-minute {tokens_per_minute}; burst-tokens 1000; }}")
    }

    /// Count one request of client `10.0.0.1` against `route_id`'s token rate
    /// limit.
    fn count_a_request(h: &Harness, route_id: &str) {
        let body = br#"{"messages":[{"content":"hello"}]}"#;
        let checked = h
            .inference
            .check(route_id, "10.0.0.1", &http::HeaderMap::new(), body);
        assert!(checked.is_some_and(|checked| checked.is_allowed()));
    }

    /// The buckets of `route_id`'s token rate limit, `None` if it has none.
    fn buckets(h: &Harness, route_id: &str) -> Option<usize> {
        h.inference
            .route_stats(route_id)
            .map(|stats| stats.active_keys)
    }

    /// The reload handler registered each inference route's token limits only
    /// at startup, so a route a reload added was never limited and one whose
    /// limits it changed kept its old ones. They are now in place before the
    /// routes swap, and the registration of a route the new configuration
    /// drops stays until the swap, as the previous routes still use it. A
    /// route that stays but has no limit any more loses its registration at
    /// once, and one whose `rate-limit` is the same keeps its buckets.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    // As above: the read lock holds the handler at the swap, and the parked
    // handler blocks a worker thread.
    #[allow(clippy::await_holding_lock)]
    async fn inference_limits_are_in_place_before_the_routes_swap() {
        let limited = token_rate_limit(600);
        let h = Harness::start_with(
            true,
            &kdl_inference(&[
                ("kept", &limited),
                ("changed", &limited),
                ("unlimited", &limited),
                ("removed", &limited),
            ]),
        )
        .await;
        assert_eq!(h.inference.route_count(), 4);
        count_a_request(&h, "kept");
        count_a_request(&h, "changed");

        let at_the_swap = h.hold_the_swap();
        h.write(&kdl_inference(&[
            ("kept", &limited),
            ("changed", &token_rate_limit(60)),
            ("unlimited", ""),
            ("added", "budget { period \"daily\"; limit 500; }"),
        ]));
        h.manager
            .reload(ReloadTrigger::Manual)
            .await
            .expect("the reload applies");
        assert!(
            h.parked_at_the_swap().await,
            "the reload handler never reached the route swap"
        );

        assert!(
            h.inference.has_budget("added"),
            "route `added` had no token limits when the route matcher was swapped"
        );
        assert_eq!(
            h.inference
                .route_stats("changed")
                .map(|stats| stats.tokens_per_minute),
            Some(60),
            "route `changed` kept its old token limit when the route matcher was swapped"
        );
        assert_eq!(buckets(&h, "changed"), Some(0), "its limiter is a new one");
        assert_eq!(
            buckets(&h, "kept"),
            Some(1),
            "route `kept` lost its buckets, though its rate limit did not change"
        );
        assert!(
            !h.inference.has_route("unlimited"),
            "route `unlimited` was still registered when the route matcher was swapped"
        );
        assert!(
            h.inference.has_route("removed"),
            "the token limits of route `removed` were dropped before the route matcher \
             was swapped, while the previous routes still serve it"
        );

        drop(at_the_swap);
        assert!(
            within_5s(async || !h.inference.has_route("removed")).await,
            "the token limits of the removed route were not dropped after the swap"
        );
        assert_eq!(h.routed("/added").as_deref(), Some("added"));
        assert_eq!(h.inference.route_count(), 3);
        assert_eq!(buckets(&h, "kept"), Some(1));

        // A rollback brings back the previous configuration's registrations.
        h.manager
            .rollback("test".to_string())
            .await
            .expect("rollback");
        assert!(
            within_5s(async || {
                h.inference.has_route("removed")
                    && h.inference.has_route("unlimited")
                    && !h.inference.has_route("added")
                    && h.inference
                        .route_stats("changed")
                        .is_some_and(|stats| stats.tokens_per_minute == 600)
            })
            .await,
            "after the rollback the token limits are not the previous configuration's"
        );
        assert_eq!(buckets(&h, "kept"), Some(1));
    }

    /// A reload that does not get as far as the swap changes no registration:
    /// a route the failed configuration lists with another `rate-limit` keeps
    /// its limiter, and so its buckets, through the rollback.
    #[tokio::test]
    async fn a_reload_that_fails_before_the_swap_leaves_the_inference_limits_as_they_are() {
        let h =
            Harness::start_with(false, &kdl_inference(&[("chat", &token_rate_limit(600))])).await;
        count_a_request(&h, "chat");

        // `chat` is listed with another limit, beside a route that does not
        // compile.
        h.write(&kdl_inference_and(
            &[("chat", &token_rate_limit(60))],
            r#"route "broken" {
                matches { path-regex "^/(unclosed" }
                builtin-handler "status"
            }"#,
        ));
        h.manager
            .reload(ReloadTrigger::Manual)
            .await
            .expect("without the validators the reload is stored");
        assert!(
            eventually(|| {
                h.manager
                    .stats()
                    .rollbacks
                    .load(std::sync::atomic::Ordering::Relaxed)
                    == 1
            })
            .await,
            "the reload of routes that do not compile was not rolled back"
        );
        assert_eq!(
            buckets(&h, "chat"),
            Some(1),
            "the registration of route `chat` was changed by a reload that never swapped"
        );
        assert_eq!(
            h.inference
                .route_stats("chat")
                .map(|stats| stats.tokens_per_minute),
            Some(600)
        );
    }

    /// The counts of a reload of route components are the same as when it was
    /// one step: what the new configuration adds, replaces and leaves as it
    /// is comes from `reconcile`, what it drops from `remove_unlisted`, and
    /// the record of each route's settings follows both. A route dropped and
    /// listed again later is added again.
    #[tokio::test]
    async fn route_component_counts_follow_a_reload_made_in_two_steps() {
        let files = tempfile::tempdir().expect("tempdir");
        let other_files = tempfile::tempdir().expect("tempdir");
        let before = Config::from_kdl(&kdl_components(&[
            ("kept", Served::Status),
            ("same", Served::Static(files.path())),
            ("changed", Served::Static(files.path())),
            ("dropped", Served::Api),
        ]))
        .expect("the first config parses");
        let after = Config::from_kdl(&kdl_components(&[
            ("kept", Served::Status),
            ("same", Served::Static(files.path())),
            ("changed", Served::Static(other_files.path())),
            ("new", Served::Api),
        ]))
        .expect("the second config parses");
        let components = RouteComponents::from_config(&before).expect("components build");

        let changes = components.reconcile(&after).await;
        assert_eq!(
            changes,
            RouteComponentChanges {
                added: 1,
                replaced: 1,
                removed: 0,
                unchanged: 2,
            }
        );
        assert!(
            components.validators.contains("dropped").await
                && components.error_handlers.contains("dropped").await,
            "`reconcile` removed the components of a route the new configuration drops"
        );
        assert!(components.validators.contains("new").await);

        assert_eq!(components.remove_unlisted(&after).await, 1);
        assert!(!components.validators.contains("dropped").await);
        assert!(!components.error_handlers.contains("dropped").await);
        let mut routes = components.error_handlers.keys().await;
        routes.sort();
        assert_eq!(routes, ["changed", "kept", "new", "same"]);
        assert_eq!(components.static_servers.len().await, 2);
        assert_eq!(components.validators.len().await, 1);

        // Nothing is left of the record of the dropped route, and nothing is
        // counted twice.
        assert_eq!(
            components.reconcile(&after).await,
            RouteComponentChanges {
                added: 0,
                replaced: 0,
                removed: 0,
                unchanged: 4,
            }
        );
        assert_eq!(components.remove_unlisted(&after).await, 0);

        // Back to the first configuration: `dropped` is added again, and `new`
        // is dropped.
        assert_eq!(
            components.reconcile(&before).await,
            RouteComponentChanges {
                added: 1,
                replaced: 1,
                removed: 0,
                unchanged: 2,
            }
        );
        assert_eq!(components.remove_unlisted(&before).await, 1);
        assert!(components.validators.contains("dropped").await);
        assert!(!components.validators.contains("new").await);
    }

    /// A rollback puts the previous configuration's upstream pool and health
    /// check back and takes the ones of the rolled-back configuration out.
    #[tokio::test]
    async fn a_rollback_restores_the_pools_and_health_checks_of_the_previous_config() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let h = Harness::start_with(
            true,
            &kdl_routes(&[("a", "up-a")], "", &upstream_with_check("up-a")),
        )
        .await;

        h.write(&kdl_routes(
            &[("b", "up-b")],
            "",
            &upstream_with_check("up-b"),
        ));
        h.manager
            .reload(ReloadTrigger::Manual)
            .await
            .expect("the reload applies");
        assert!(
            within_5s(async || {
                !h.pools.contains("up-a").await
                    && h.pools.contains("up-b").await
                    && h.health.upstream_ids() == ["up-b"]
            })
            .await,
            "the reload did not replace up-a with up-b"
        );

        h.manager
            .rollback("test".to_string())
            .await
            .expect("rollback");
        assert!(
            within_5s(async || {
                h.pools.contains("up-a").await
                    && !h.pools.contains("up-b").await
                    && h.health.upstream_ids() == ["up-a"]
            })
            .await,
            "after the rollback the pools are {:?} and the health checks {:?}",
            h.pools.keys().await,
            h.health.upstream_ids()
        );
    }
}

/// What the startup log says about a route's `default-ttl-secs`.
#[cfg(test)]
mod cache_default_ttl_log_tests {
    use super::*;

    /// What `tracing` writes while a test runs.
    #[derive(Clone, Default)]
    struct LogBuffer(Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for LogBuffer {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogBuffer {
        type Writer = LogBuffer;

        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    /// A dispatcher that does nothing and is never dropped. While only one
    /// dispatcher exists, `tracing` decides whether a call site is wanted by
    /// asking the default subscriber of the thread that reaches it first, so a
    /// test on another thread can mark a line as never wanted and the buffer
    /// of [`log_of`] misses it. With this one, `tracing` asks every
    /// dispatcher.
    static SECOND_DISPATCHER: std::sync::LazyLock<tracing::Dispatch> =
        std::sync::LazyLock::new(|| {
            tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default())
        });

    /// The log lines written while the cache manager is initialized for a
    /// route with caching on and the given `default-ttl-secs`.
    fn startup_log(default_ttl_secs: &str) -> String {
        log_of(default_ttl_secs, |config| {
            ZentinelProxy::initialize_cache_manager(config);
        })
    }

    /// The log lines written by `build` for a route with caching on and the
    /// given `default-ttl-secs`.
    fn log_of(default_ttl_secs: &str, build: impl FnOnce(&Config)) -> String {
        let kdl = format!(
            r#"
            schema-version "1.0"
            system {{ worker-threads 0 }}
            listeners {{
                listener "http" {{ address "127.0.0.1:19292" protocol "http" }}
            }}
            routes {{
                route "cached" {{
                    matches {{ path-prefix "/" }}
                    upstream "backend"
                    cache {{
                        enabled #true
                        default-ttl-secs {default_ttl_secs}
                    }}
                }}
            }}
            upstreams {{
                upstream "backend" {{ target "127.0.0.1:19293" }}
            }}
            "#
        );
        let config = Config::from_kdl(&kdl).expect("config parses");
        std::sync::LazyLock::force(&SECOND_DISPATCHER);
        let buffer = LogBuffer::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(buffer.clone())
            .with_ansi(false)
            .finish();
        tracing::subscriber::with_default(subscriber, || build(&config));
        let logged = buffer.0.lock().unwrap().clone();
        String::from_utf8(logged).expect("the log is UTF-8")
    }

    #[test]
    fn a_default_ttl_above_the_longest_lifetime_is_logged_with_the_value_applied() {
        // The largest value the setting holds, and the first one above the limit.
        for configured in ["18446744073709551615", "2147483649"] {
            let log = startup_log(configured);
            let warning = log
                .lines()
                .find(|line| line.contains("WARN") && line.contains("default-ttl-secs"))
                .unwrap_or_else(|| panic!("no warning for {configured}: {log}"));
            assert!(
                warning.contains("route_id=cached")
                    && warning.contains("applied_ttl_secs=2147483648"),
                "{warning}"
            );
            // The line that reports caching as on shows the value applied.
            assert!(
                log.lines().any(|line| line.contains("HTTP caching enabled")
                    && line.contains("default_ttl_secs=2147483648")),
                "{log}"
            );
        }
    }

    /// A reload builds each route's cache settings as startup does, so it
    /// warns alike.
    #[test]
    fn a_reload_warns_about_a_default_ttl_above_the_longest_lifetime() {
        let log = log_of("18446744073709551615", |config| {
            ZentinelProxy::route_cache_configs(config);
        });
        assert!(
            log.lines().any(|line| line.contains("WARN")
                && line.contains("default-ttl-secs")
                && line.contains("route_id=cached")
                && line.contains("applied_ttl_secs=2147483648")),
            "{log}"
        );
    }

    #[test]
    fn a_default_ttl_up_to_the_longest_lifetime_is_not_warned_about() {
        for configured in ["3600", "2147483647", "2147483648"] {
            let log = startup_log(configured);
            assert!(!log.contains("WARN"), "{configured}: {log}");
            assert!(
                log.lines().any(|line| line.contains("HTTP caching enabled")
                    && line.contains(&format!("default_ttl_secs={configured}"))),
                "{log}"
            );
        }
    }
}

#[cfg(test)]
mod purge_scope_tests {
    use super::ZentinelProxy;
    use crate::cache::StoredResponse;
    use std::collections::HashSet;
    use std::time::{Duration, SystemTime};
    use zentinel_common::ids::Scope;

    /// The warning about a purge route that covers nothing goes by
    /// `RouteConfig::stores_responses`, and the proxy by the cache settings it
    /// registers. They may differ only for the routes it answers itself, which
    /// never reach the cache.
    #[test]
    fn the_routes_that_store_responses_are_those_registered_with_a_cache() {
        use zentinel_config::ServiceType;
        let root = tempfile::tempdir().expect("a directory to serve");
        let root = root.path().display();
        for (served, service_type) in [
            (r#"upstream "app""#.to_string(), ServiceType::Web),
            (
                r#"upstream "app"; service-type "api""#.to_string(),
                ServiceType::Api,
            ),
            (
                r#"upstream "app"; inference { provider "openai"; }"#.to_string(),
                ServiceType::Inference,
            ),
            (
                r#"builtin-handler "status""#.to_string(),
                ServiceType::Builtin,
            ),
            (
                format!(r#"static-files {{ root "{root}"; }}"#),
                ServiceType::Static,
            ),
        ] {
            for cache in [
                "",
                "cache { enabled #false; }",
                "cache { enabled #true; }",
                "cache { default-ttl-secs 60; }",
            ] {
                let config = zentinel_config::Config::from_kdl(&format!(
                    r#"
                    system {{ worker-threads 1 }}
                    listeners {{ listener "http" {{ address "127.0.0.1:8080" }} }}
                    upstreams {{ upstream "app" {{ target "127.0.0.1:9001" }} }}
                    routes {{ route "r" {{ matches {{ path "/" }}; {served}; {cache} }} }}
                    "#
                ))
                .expect("the configuration is valid");
                let route = &config.routes[0];
                assert_eq!(route.service_type, service_type);
                let answered_here =
                    matches!(service_type, ServiceType::Static | ServiceType::Builtin);
                assert_eq!(
                    route.stores_responses(),
                    ZentinelProxy::route_cache_config(route).enabled && !answered_here,
                    "{served} {cache}"
                );
            }
        }
    }

    /// A reload takes out the purges of the scopes this does not list and
    /// starts the ones it adds anew, so it has to list every namespace and
    /// service of the configuration as it is after lowering, with or without
    /// routes.
    #[test]
    fn the_purge_scopes_of_a_lowered_configuration_are_its_namespaces_and_services() {
        let config = zentinel_config::Config::from_kdl(
            r#"
            system { worker-threads 1 }
            listeners { listener "http" { address "127.0.0.1:8080"; protocol "http"; } }
            routes {
                route "health" {
                    matches { path "/health" }
                    builtin-handler "health"
                }
            }
            namespace "shop" {
                routes {
                    route "purge" {
                        matches { method "PURGE" }
                        builtin-handler "cache-purge"
                    }
                }
                service "api" {
                    routes {
                        route "purge" {
                            matches { path-prefix "/api"; method "PURGE" }
                            builtin-handler "cache-purge"
                        }
                    }
                }
            }
            namespace "empty" {}
            "#,
        )
        .expect("the configuration is valid")
        .lower_scopes();

        let scopes = ZentinelProxy::purge_scopes(&config);
        assert_eq!(
            scopes,
            HashSet::from([
                Scope::Namespace("shop".to_string()),
                Scope::Service {
                    namespace: "shop".to_string(),
                    service: "api".to_string(),
                },
                Scope::Namespace("empty".to_string()),
            ])
        );
        // A route whose scope were missing would have its responses taken for
        // those of a namespace or service that a reload took out.
        for route in &config.routes {
            let scope = config.route_scope(&route.id);
            assert!(
                scope.is_global() || scopes.contains(&scope),
                "route {} in {scope}",
                route.id
            );
        }
        assert!(config
            .routes
            .iter()
            .any(|route| !config.route_scope(&route.id).is_global()));
    }

    /// At most [`LOGGED_SCOPES`] scopes are named in a log line.
    #[test]
    fn a_long_list_of_scopes_is_cut_in_the_log() {
        let scopes: Vec<Scope> = (0..25)
            .map(|i| Scope::Namespace(format!("ns{i:02}")))
            .collect();
        let list = ZentinelProxy::scope_list(&scopes);
        assert!(
            list.starts_with("namespace:ns00, namespace:ns01, "),
            "{list}"
        );
        assert!(list.ends_with("namespace:ns19 and 5 more"), "{list}");
        assert_eq!(
            ZentinelProxy::scope_list(&scopes[..2]),
            "namespace:ns00, namespace:ns01"
        );
    }

    /// The configuration a proxy starts with adds no namespace or service: a
    /// `disk` or `hybrid` cache keeps its responses over a restart, and they
    /// are served as before. A reload adds the ones the configuration before
    /// it did not have.
    #[test]
    fn the_configuration_a_proxy_starts_with_adds_no_purge_scope() {
        let config = |namespaces: &str| {
            zentinel_config::Config::from_kdl(&format!(
                r#"
                system {{ worker-threads 1 }}
                listeners {{ listener "http" {{ address "127.0.0.1:8080"; protocol "http"; }} }}
                {namespaces}
                "#
            ))
            .expect("the configuration is valid")
            .lower_scopes()
        };
        let with_shop = config(r#"namespace "shop" { service "api" {} }"#);
        let without_shop = config("");
        // Stored by an earlier process, long before this one started.
        let stored = |service: Option<&'static str>| StoredResponse {
            namespace: Some("shop"),
            service,
            host: "example.com",
            url: "/p",
            created_at: SystemTime::UNIX_EPOCH + Duration::from_secs(1),
        };

        let scopes = ZentinelProxy::purge_scopes;

        let manager = ZentinelProxy::initialize_cache_manager(&with_shop);
        for service in [None, Some("api")] {
            assert_eq!(manager.invalidation_reason(&stored(service)), None);
        }
        assert!(manager
            .add_listed_purge_scopes(&scopes(&with_shop))
            .is_empty());

        // Started without the namespace, the first reload that has it adds it.
        let manager = ZentinelProxy::initialize_cache_manager(&without_shop);
        assert_eq!(
            manager.add_listed_purge_scopes(&scopes(&with_shop)).len(),
            2
        );
        for service in [None, Some("api")] {
            assert_eq!(
                manager.invalidation_reason(&stored(service)),
                Some(crate::cache::InvalidationReason::ScopeAdded)
            );
        }
    }
}
