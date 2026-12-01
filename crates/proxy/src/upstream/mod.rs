//! Upstream pool management module for Zentinel proxy
//!
//! This module handles upstream server pools, load balancing, health checking,
//! connection pooling, and retry logic with circuit breakers.

use async_trait::async_trait;
use pingora::upstreams::peer::HttpPeer;
use rand::seq::IndexedRandom;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::RwLock;
use tracing::{debug, error, info, trace, warn};

use zentinel_common::{
    errors::{ZentinelError, ZentinelResult},
    types::LoadBalancingAlgorithm,
    Admission, CircuitBreaker, TrialSlot, UpstreamId,
};
use zentinel_config::{UpstreamConfig, UpstreamDiscovery};

use pingora_core::protocols::l4::socket::SocketAddr as PingoraSocketAddr;
use pingora_load_balancing::discovery::ServiceDiscovery;
use pingora_load_balancing::Backend;
use std::collections::BTreeSet;

use crate::discovery::DiscoveryConfig;

// ============================================================================
// Internal Upstream Target Type
// ============================================================================

/// Internal upstream target representation for load balancers
///
/// This is a simplified representation used internally by load balancers,
/// separate from the user-facing config UpstreamTarget.
#[derive(Debug, Clone)]
pub struct UpstreamTarget {
    /// Target IP address or hostname
    pub address: String,
    /// Target port
    pub port: u16,
    /// Weight for weighted load balancing
    pub weight: u32,
}

impl UpstreamTarget {
    /// Create a new upstream target
    pub fn new(address: impl Into<String>, port: u16, weight: u32) -> Self {
        Self {
            address: address.into(),
            port,
            weight,
        }
    }

    /// Create from a "host:port" string with default weight
    pub fn from_address(addr: &str) -> Option<Self> {
        let parts: Vec<&str> = addr.rsplitn(2, ':').collect();
        if parts.len() == 2 {
            let port = parts[0].parse().ok()?;
            let address = parts[1].to_string();
            Some(Self {
                address,
                port,
                weight: 100,
            })
        } else {
            None
        }
    }

    /// Convert from config UpstreamTarget
    pub fn from_config(config: &zentinel_config::UpstreamTarget) -> Option<Self> {
        Self::from_address(&config.address).map(|mut t| {
            t.weight = config.weight;
            t
        })
    }

    /// Get the full address string
    pub fn full_address(&self) -> String {
        format!("{}:{}", self.address, self.port)
    }
}

// ============================================================================
// Load Balancing
// ============================================================================

// Load balancing algorithm implementations
pub mod a2a_health;
pub mod active_health;
pub mod adaptive;
pub mod consistent_hash;
pub mod discovery_refresh;
pub mod drain;
pub mod health;
pub mod inference_health;
pub mod least_tokens;
pub mod locality;
pub mod maglev;
pub mod mcp_health;
pub mod p2c;
pub mod peak_ewma;
pub mod resolve;
pub mod sticky_session;
pub mod subset;
pub mod weighted_least_conn;

// Re-export commonly used types from sub-modules
pub use adaptive::{AdaptiveBalancer, AdaptiveConfig};
pub use consistent_hash::{ConsistentHashBalancer, ConsistentHashConfig};
pub use health::{ActiveHealthChecker, HealthCheckRunner};
pub use inference_health::InferenceHealthCheck;
pub use least_tokens::{
    LeastTokensQueuedBalancer, LeastTokensQueuedConfig, LeastTokensQueuedTargetStats,
};
pub use locality::{LocalityAwareBalancer, LocalityAwareConfig};
pub use maglev::{MaglevBalancer, MaglevConfig};
pub use p2c::{P2cBalancer, P2cConfig};
pub use peak_ewma::{PeakEwmaBalancer, PeakEwmaConfig};
pub use sticky_session::{StickySessionBalancer, StickySessionRuntimeConfig};
pub use subset::{SubsetBalancer, SubsetConfig};
pub use weighted_least_conn::{WeightedLeastConnBalancer, WeightedLeastConnConfig};

/// Request context for load balancer decisions
#[derive(Debug, Clone)]
pub struct RequestContext {
    pub client_ip: Option<std::net::SocketAddr>,
    pub headers: HashMap<String, String>,
    pub path: String,
    pub method: String,
}

/// Load balancer trait for different algorithms
#[async_trait]
pub trait LoadBalancer: Send + Sync {
    /// Select next upstream target
    async fn select(&self, context: Option<&RequestContext>) -> ZentinelResult<TargetSelection>;

    /// The key this balancer signs session-affinity cookies with, if it signs
    /// any.
    ///
    /// Used to assert that rebuilding a pool — which service discovery does
    /// whenever the target set changes — does not rotate the key and invalidate
    /// every cookie already issued.
    fn session_signing_key(&self) -> Option<[u8; 32]> {
        None
    }

    /// Whether this balancer keeps a queue of the tokens each target is
    /// working on (`least_tokens_queued`). Only then does
    /// [`UpstreamPool::select_peer_queuing_tokens`] queue a request's tokens.
    fn queues_tokens(&self) -> bool {
        false
    }

    /// Add a request's estimated tokens to the queue of the target it was
    /// sent to.
    fn enqueue_request_tokens(&self, _address: &str, _tokens: u64) {}

    /// Take a request's tokens off its target's queue again. `served_in` is
    /// how long the target took when it answered the request (which feeds the
    /// throughput estimate); `None` when it did not.
    fn dequeue_request_tokens(&self, _address: &str, _tokens: u64, _served_in: Option<Duration>) {}

    /// The tokens queued on a target, for a balancer that queues them.
    fn queued_tokens(&self, _address: &str) -> Option<u64> {
        None
    }

    /// Report target health status
    async fn report_health(&self, address: &str, healthy: bool);

    /// Get all healthy targets
    async fn healthy_targets(&self) -> Vec<String>;

    /// Release connection (for connection tracking)
    async fn release(&self, _selection: &TargetSelection) {
        // Default implementation - no-op
    }

    /// Report request result (for adaptive algorithms)
    async fn report_result(
        &self,
        _selection: &TargetSelection,
        _success: bool,
        _latency: Option<Duration>,
    ) {
        // Default implementation - no-op
    }

    /// Report request result by address with latency (for adaptive algorithms)
    ///
    /// This method allows reporting results without needing the full TargetSelection,
    /// which is useful when the selection is not available (e.g., in logging callback).
    /// The default implementation just calls report_health; adaptive balancers override
    /// this to update their metrics.
    async fn report_result_with_latency(
        &self,
        address: &str,
        success: bool,
        _latency: Option<Duration>,
    ) {
        // Default implementation - just report health
        self.report_health(address, success).await;
    }
}

/// The half-open trial slot of one target of a pool, held by the request that
/// was let through as a trial. See [`UpstreamPool::release_half_open_slot`].
#[derive(Debug)]
pub struct TrialTicket {
    target: String,
    slot: TrialSlot,
}

/// A request's estimated tokens in the queue of the target a
/// `least_tokens_queued` balancer chose for it.
///
/// Dropping it takes the tokens off that queue again, so the queue cannot
/// leak whichever way the request ends (answered, failed, retried on another
/// target, abandoned by the client). [`finish`](Self::finish) with `answered`
/// also feeds the time the target took into its throughput estimate.
///
/// The target is the configured one the balancer selected
/// ([`TargetSelection::address`], e.g. `localhost:8080`), which the
/// balancer's queues are keyed by, not the address it resolved to.
pub struct TokenQueueGuard {
    balancer: Arc<dyn LoadBalancer>,
    target: String,
    tokens: u64,
    started: Instant,
    answered: bool,
}

impl TokenQueueGuard {
    fn new(balancer: Arc<dyn LoadBalancer>, target: String, tokens: u64) -> Self {
        balancer.enqueue_request_tokens(&target, tokens);
        Self {
            balancer,
            target,
            tokens,
            started: Instant::now(),
            answered: false,
        }
    }

    /// The configured target the tokens are queued on.
    pub fn target(&self) -> &str {
        &self.target
    }

    /// The tokens queued.
    pub fn tokens(&self) -> u64 {
        self.tokens
    }

    /// Take the tokens off the queue; `answered` when the target answered.
    pub fn finish(mut self, answered: bool) {
        self.answered = answered;
    }
}

impl Drop for TokenQueueGuard {
    fn drop(&mut self) {
        let served_in = self.answered.then(|| self.started.elapsed());
        self.balancer
            .dequeue_request_tokens(&self.target, self.tokens, served_in);
    }
}

impl std::fmt::Debug for TokenQueueGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokenQueueGuard")
            .field("target", &self.target)
            .field("tokens", &self.tokens)
            .finish_non_exhaustive()
    }
}

/// Selected upstream target
#[derive(Debug, Clone)]
pub struct TargetSelection {
    /// Target address
    pub address: String,
    /// Target weight
    pub weight: u32,
    /// Target metadata
    pub metadata: HashMap<String, String>,
}

/// Upstream pool managing multiple backend servers
pub struct UpstreamPool {
    /// Pool identifier
    id: UpstreamId,
    /// Configured targets
    targets: Vec<UpstreamTarget>,
    /// Load balancer implementation
    load_balancer: Arc<dyn LoadBalancer>,
    /// Connection pool configuration (Pingora handles actual pooling)
    pool_config: ConnectionPoolConfig,
    /// HTTP version configuration
    http_version: HttpVersionOptions,
    /// Whether TLS is enabled for this upstream
    tls_enabled: bool,
    /// SNI for TLS connections
    tls_sni: Option<String>,
    /// TLS configuration for upstream mTLS (client certificates)
    tls_config: Option<zentinel_config::UpstreamTlsConfig>,
    /// Circuit breakers per target
    circuit_breakers: Arc<RwLock<HashMap<String, CircuitBreaker>>>,
    /// Pool statistics
    stats: Arc<PoolStats>,
    /// Resolved discovery source, kept so a refresh can re-resolve without
    /// rebuilding the client (which for Consul and Kubernetes means not
    /// re-establishing a connection every interval).
    discovery: Option<Arc<dyn ServiceDiscovery + Send + Sync>>,
    /// How often `discovery` is re-resolved. `None` when there is no discovery
    /// source, or when it is one that cannot change (`static`).
    discovery_interval: Option<Duration>,
    /// Targets that came from the configuration rather than from discovery.
    ///
    /// Kept separately because a refresh replaces the discovered targets and
    /// must not drop the configured ones alongside them.
    static_targets: Vec<UpstreamTarget>,
    /// The configuration this pool was built from, needed to rebuild the load
    /// balancer when discovery changes the target set.
    config: UpstreamConfig,
    /// Sticky-session runtime config, carrying the HMAC key that signs affinity
    /// cookies.
    ///
    /// Held on the pool rather than derived per balancer because the key is
    /// generated randomly: rebuilding it on a discovery refresh would invalidate
    /// every outstanding affinity cookie, resetting all sessions each time a
    /// backend appeared or disappeared.
    sticky_runtime: Option<StickySessionRuntimeConfig>,
    /// Active health check results for this upstream, shared with the checker
    /// and with every other pool for the same upstream.
    active_health: Option<Arc<active_health::ActiveHealthView>>,
    /// The view generation last applied to `load_balancer`.
    active_health_applied: AtomicU64,
    /// Resolutions of hostname targets and addresses that recently failed to
    /// connect. Shared with the pools a discovery refresh replaces this with.
    resolver: Arc<resolve::TargetResolver>,
}

/// Connection pool configuration for Pingora's built-in pooling
///
/// Note: Actual connection pooling is handled by Pingora internally.
/// This struct holds configuration that is applied to peer options.
#[derive(Clone)]
pub struct ConnectionPoolConfig {
    /// Maximum connections per target (informational - Pingora manages actual pooling)
    pub max_connections: usize,
    /// Maximum idle connections (informational - Pingora manages actual pooling)
    pub max_idle: usize,
    /// Maximum idle timeout for pooled connections
    pub idle_timeout: Duration,
    /// Maximum connection lifetime (None = unlimited)
    pub max_lifetime: Option<Duration>,
    /// Connection timeout
    pub connection_timeout: Duration,
    /// Read timeout
    pub read_timeout: Duration,
    /// Write timeout
    pub write_timeout: Duration,
}

/// HTTP version configuration for upstream connections
#[derive(Clone)]
pub struct HttpVersionOptions {
    /// Minimum HTTP version (1 or 2)
    pub min_version: u8,
    /// Maximum HTTP version (1 or 2)
    pub max_version: u8,
    /// H2 ping interval (0 to disable)
    pub h2_ping_interval: Duration,
    /// Maximum concurrent H2 streams per connection
    pub max_h2_streams: usize,
    /// HTTP/2 over cleartext with prior knowledge (no TLS, no fallback)
    pub h2c: bool,
}

impl ConnectionPoolConfig {
    /// Create from upstream config
    pub fn from_config(
        pool_config: &zentinel_config::ConnectionPoolConfig,
        timeouts: &zentinel_config::UpstreamTimeouts,
    ) -> Self {
        Self {
            max_connections: pool_config.max_connections,
            max_idle: pool_config.max_idle,
            idle_timeout: Duration::from_secs(pool_config.idle_timeout_secs),
            max_lifetime: pool_config.max_lifetime_secs.map(Duration::from_secs),
            connection_timeout: Duration::from_secs(timeouts.connect_secs),
            read_timeout: Duration::from_secs(timeouts.read_secs),
            write_timeout: Duration::from_secs(timeouts.write_secs),
        }
    }
}

// CircuitBreaker is imported from zentinel_common

/// Pool statistics
#[derive(Default)]
pub struct PoolStats {
    /// Total requests
    pub requests: AtomicU64,
    /// Successful requests
    pub successes: AtomicU64,
    /// Failed requests
    pub failures: AtomicU64,
    /// Retried requests
    pub retries: AtomicU64,
    /// Circuit breaker trips
    pub circuit_breaker_trips: AtomicU64,
    /// Currently active requests (in-flight)
    pub active_requests: AtomicU64,
}

/// Target information for shadow traffic
#[derive(Debug, Clone)]
pub struct ShadowTarget {
    /// URL scheme (http or https)
    pub scheme: String,
    /// Target host
    pub host: String,
    /// Target port
    pub port: u16,
    /// SNI for TLS connections
    pub sni: Option<String>,
}

impl ShadowTarget {
    /// Build URL from target info and path
    pub fn build_url(&self, path: &str) -> String {
        let port_suffix = match (self.scheme.as_str(), self.port) {
            ("http", 80) | ("https", 443) => String::new(),
            _ => format!(":{}", self.port),
        };
        format!("{}://{}{}{}", self.scheme, self.host, port_suffix, path)
    }
}

/// Snapshot of pool configuration for metrics/debugging
#[derive(Debug, Clone)]
pub struct PoolConfigSnapshot {
    /// Maximum connections per target
    pub max_connections: usize,
    /// Maximum idle connections
    pub max_idle: usize,
    /// Idle timeout in seconds
    pub idle_timeout_secs: u64,
    /// Maximum connection lifetime in seconds (None = unlimited)
    pub max_lifetime_secs: Option<u64>,
    /// Connection timeout in seconds
    pub connection_timeout_secs: u64,
    /// Read timeout in seconds
    pub read_timeout_secs: u64,
    /// Write timeout in seconds
    pub write_timeout_secs: u64,
}

/// Round-robin load balancer
struct RoundRobinBalancer {
    targets: Vec<UpstreamTarget>,
    current: AtomicUsize,
    health_status: Arc<RwLock<HashMap<String, bool>>>,
}

impl RoundRobinBalancer {
    fn new(targets: Vec<UpstreamTarget>) -> Self {
        let mut health_status = HashMap::new();
        for target in &targets {
            health_status.insert(target.full_address(), true);
        }

        Self {
            targets,
            current: AtomicUsize::new(0),
            health_status: Arc::new(RwLock::new(health_status)),
        }
    }
}

#[async_trait]
impl LoadBalancer for RoundRobinBalancer {
    async fn select(&self, _context: Option<&RequestContext>) -> ZentinelResult<TargetSelection> {
        trace!(
            total_targets = self.targets.len(),
            algorithm = "round_robin",
            "Selecting upstream target"
        );

        let health = self.health_status.read().await;
        let healthy_targets: Vec<_> = self
            .targets
            .iter()
            .filter(|t| *health.get(&t.full_address()).unwrap_or(&true))
            .collect();

        if healthy_targets.is_empty() {
            warn!(
                total_targets = self.targets.len(),
                algorithm = "round_robin",
                "No healthy upstream targets available"
            );
            return Err(ZentinelError::NoHealthyUpstream);
        }

        let index = self.current.fetch_add(1, Ordering::Relaxed) % healthy_targets.len();
        let target = healthy_targets[index];

        trace!(
            selected_target = %target.full_address(),
            healthy_count = healthy_targets.len(),
            index = index,
            algorithm = "round_robin",
            "Selected target via round robin"
        );

        Ok(TargetSelection {
            address: target.full_address(),
            weight: target.weight,
            metadata: HashMap::new(),
        })
    }

    async fn report_health(&self, address: &str, healthy: bool) {
        trace!(
            target = %address,
            healthy = healthy,
            algorithm = "round_robin",
            "Updating target health status"
        );
        self.health_status
            .write()
            .await
            .insert(address.to_string(), healthy);
    }

    async fn healthy_targets(&self) -> Vec<String> {
        self.health_status
            .read()
            .await
            .iter()
            .filter_map(|(addr, &healthy)| if healthy { Some(addr.clone()) } else { None })
            .collect()
    }
}

/// Random load balancer - true random selection among healthy targets
struct RandomBalancer {
    targets: Vec<UpstreamTarget>,
    health_status: Arc<RwLock<HashMap<String, bool>>>,
}

impl RandomBalancer {
    fn new(targets: Vec<UpstreamTarget>) -> Self {
        let mut health_status = HashMap::new();
        for target in &targets {
            health_status.insert(target.full_address(), true);
        }

        Self {
            targets,
            health_status: Arc::new(RwLock::new(health_status)),
        }
    }
}

#[async_trait]
impl LoadBalancer for RandomBalancer {
    async fn select(&self, _context: Option<&RequestContext>) -> ZentinelResult<TargetSelection> {
        trace!(
            total_targets = self.targets.len(),
            algorithm = "random",
            "Selecting upstream target"
        );

        let health = self.health_status.read().await;
        let healthy_targets: Vec<_> = self
            .targets
            .iter()
            .filter(|t| *health.get(&t.full_address()).unwrap_or(&true))
            .collect();

        if healthy_targets.is_empty() {
            warn!(
                total_targets = self.targets.len(),
                algorithm = "random",
                "No healthy upstream targets available"
            );
            return Err(ZentinelError::NoHealthyUpstream);
        }

        let mut rng = rand::rng();
        let target = healthy_targets
            .choose(&mut rng)
            .ok_or(ZentinelError::NoHealthyUpstream)?;

        trace!(
            selected_target = %target.full_address(),
            healthy_count = healthy_targets.len(),
            algorithm = "random",
            "Selected target via random selection"
        );

        Ok(TargetSelection {
            address: target.full_address(),
            weight: target.weight,
            metadata: HashMap::new(),
        })
    }

    async fn report_health(&self, address: &str, healthy: bool) {
        trace!(
            target = %address,
            healthy = healthy,
            algorithm = "random",
            "Updating target health status"
        );
        self.health_status
            .write()
            .await
            .insert(address.to_string(), healthy);
    }

    async fn healthy_targets(&self) -> Vec<String> {
        self.health_status
            .read()
            .await
            .iter()
            .filter_map(|(addr, &healthy)| if healthy { Some(addr.clone()) } else { None })
            .collect()
    }
}

/// Least connections load balancer
struct LeastConnectionsBalancer {
    targets: Vec<UpstreamTarget>,
    connections: Arc<RwLock<HashMap<String, usize>>>,
    health_status: Arc<RwLock<HashMap<String, bool>>>,
}

impl LeastConnectionsBalancer {
    fn new(targets: Vec<UpstreamTarget>) -> Self {
        let mut health_status = HashMap::new();
        let mut connections = HashMap::new();

        for target in &targets {
            let addr = target.full_address();
            health_status.insert(addr.clone(), true);
            connections.insert(addr, 0);
        }

        Self {
            targets,
            connections: Arc::new(RwLock::new(connections)),
            health_status: Arc::new(RwLock::new(health_status)),
        }
    }
}

#[async_trait]
impl LoadBalancer for LeastConnectionsBalancer {
    async fn select(&self, _context: Option<&RequestContext>) -> ZentinelResult<TargetSelection> {
        trace!(
            total_targets = self.targets.len(),
            algorithm = "least_connections",
            "Selecting upstream target"
        );

        let health = self.health_status.read().await;
        let conns = self.connections.read().await;

        let mut best_target = None;
        let mut min_connections = usize::MAX;

        for target in &self.targets {
            let addr = target.full_address();
            if !*health.get(&addr).unwrap_or(&true) {
                trace!(
                    target = %addr,
                    algorithm = "least_connections",
                    "Skipping unhealthy target"
                );
                continue;
            }

            let conn_count = *conns.get(&addr).unwrap_or(&0);
            trace!(
                target = %addr,
                connections = conn_count,
                "Evaluating target connection count"
            );
            if conn_count < min_connections {
                min_connections = conn_count;
                best_target = Some(target);
            }
        }

        match best_target {
            Some(target) => {
                trace!(
                    selected_target = %target.full_address(),
                    connections = min_connections,
                    algorithm = "least_connections",
                    "Selected target with fewest connections"
                );
                Ok(TargetSelection {
                    address: target.full_address(),
                    weight: target.weight,
                    metadata: HashMap::new(),
                })
            }
            None => {
                warn!(
                    total_targets = self.targets.len(),
                    algorithm = "least_connections",
                    "No healthy upstream targets available"
                );
                Err(ZentinelError::NoHealthyUpstream)
            }
        }
    }

    async fn report_health(&self, address: &str, healthy: bool) {
        trace!(
            target = %address,
            healthy = healthy,
            algorithm = "least_connections",
            "Updating target health status"
        );
        self.health_status
            .write()
            .await
            .insert(address.to_string(), healthy);
    }

    async fn healthy_targets(&self) -> Vec<String> {
        self.health_status
            .read()
            .await
            .iter()
            .filter_map(|(addr, &healthy)| if healthy { Some(addr.clone()) } else { None })
            .collect()
    }
}

/// Weighted load balancer
struct WeightedBalancer {
    targets: Vec<UpstreamTarget>,
    weights: Vec<u32>,
    current_index: AtomicUsize,
    health_status: Arc<RwLock<HashMap<String, bool>>>,
}

#[async_trait]
impl LoadBalancer for WeightedBalancer {
    async fn select(&self, _context: Option<&RequestContext>) -> ZentinelResult<TargetSelection> {
        trace!(
            total_targets = self.targets.len(),
            algorithm = "weighted",
            "Selecting upstream target"
        );

        let health = self.health_status.read().await;
        let healthy: Vec<_> = self
            .targets
            .iter()
            .enumerate()
            .filter(|(_, t)| *health.get(&t.full_address()).unwrap_or(&true))
            .map(|(i, _)| i)
            .collect();

        if healthy.is_empty() {
            warn!(
                total_targets = self.targets.len(),
                algorithm = "weighted",
                "No healthy upstream targets available"
            );
            return Err(ZentinelError::NoHealthyUpstream);
        }

        // Weighted round-robin: map request counter to a weighted slot.
        // E.g. weights [70, 30] → total 100 → slots [0..70) → target 0, [70..100) → target 1
        let total_weight: u32 = healthy
            .iter()
            .map(|&i| self.weights.get(i).copied().unwrap_or(1))
            .sum();

        if total_weight == 0 {
            return Err(ZentinelError::NoHealthyUpstream);
        }

        let slot = (self.current_index.fetch_add(1, Ordering::Relaxed) as u32) % total_weight;
        let mut cumulative = 0u32;
        let mut target_idx = healthy[0];
        for &i in &healthy {
            let w = self.weights.get(i).copied().unwrap_or(1);
            cumulative += w;
            if slot < cumulative {
                target_idx = i;
                break;
            }
        }

        let target = &self.targets[target_idx];
        let weight = self.weights.get(target_idx).copied().unwrap_or(1);

        trace!(
            selected_target = %target.full_address(),
            weight = weight,
            healthy_count = healthy.len(),
            algorithm = "weighted",
            "Selected target via weighted round robin"
        );

        Ok(TargetSelection {
            address: target.full_address(),
            weight,
            metadata: HashMap::new(),
        })
    }

    async fn report_health(&self, address: &str, healthy: bool) {
        trace!(
            target = %address,
            healthy = healthy,
            algorithm = "weighted",
            "Updating target health status"
        );
        self.health_status
            .write()
            .await
            .insert(address.to_string(), healthy);
    }

    async fn healthy_targets(&self) -> Vec<String> {
        self.health_status
            .read()
            .await
            .iter()
            .filter_map(|(addr, &healthy)| if healthy { Some(addr.clone()) } else { None })
            .collect()
    }
}

/// IP hash load balancer
struct IpHashBalancer {
    targets: Vec<UpstreamTarget>,
    health_status: Arc<RwLock<HashMap<String, bool>>>,
}

#[async_trait]
impl LoadBalancer for IpHashBalancer {
    async fn select(&self, context: Option<&RequestContext>) -> ZentinelResult<TargetSelection> {
        trace!(
            total_targets = self.targets.len(),
            algorithm = "ip_hash",
            "Selecting upstream target"
        );

        let health = self.health_status.read().await;
        let healthy_targets: Vec<_> = self
            .targets
            .iter()
            .filter(|t| *health.get(&t.full_address()).unwrap_or(&true))
            .collect();

        if healthy_targets.is_empty() {
            warn!(
                total_targets = self.targets.len(),
                algorithm = "ip_hash",
                "No healthy upstream targets available"
            );
            return Err(ZentinelError::NoHealthyUpstream);
        }

        // Hash the client IP to select a target
        let (hash, client_ip_str) = if let Some(ctx) = context {
            if let Some(ip) = &ctx.client_ip {
                use std::hash::{Hash, Hasher};
                let mut hasher = std::collections::hash_map::DefaultHasher::new();
                ip.hash(&mut hasher);
                (hasher.finish(), Some(ip.to_string()))
            } else {
                (0, None)
            }
        } else {
            (0, None)
        };

        let idx = (hash as usize) % healthy_targets.len();
        let target = healthy_targets[idx];

        trace!(
            selected_target = %target.full_address(),
            client_ip = client_ip_str.as_deref().unwrap_or("unknown"),
            hash = hash,
            index = idx,
            healthy_count = healthy_targets.len(),
            algorithm = "ip_hash",
            "Selected target via IP hash"
        );

        Ok(TargetSelection {
            address: target.full_address(),
            weight: target.weight,
            metadata: HashMap::new(),
        })
    }

    async fn report_health(&self, address: &str, healthy: bool) {
        trace!(
            target = %address,
            healthy = healthy,
            algorithm = "ip_hash",
            "Updating target health status"
        );
        self.health_status
            .write()
            .await
            .insert(address.to_string(), healthy);
    }

    async fn healthy_targets(&self) -> Vec<String> {
        self.health_status
            .read()
            .await
            .iter()
            .filter_map(|(addr, &healthy)| if healthy { Some(addr.clone()) } else { None })
            .collect()
    }
}

impl UpstreamPool {
    /// Create new upstream pool from configuration
    pub async fn new(config: UpstreamConfig) -> ZentinelResult<Self> {
        let id = UpstreamId::new(&config.id);

        info!(
            upstream_id = %config.id,
            target_count = config.targets.len(),
            algorithm = ?config.load_balancing,
            "Creating upstream pool"
        );

        // Convert config targets to internal targets
        let static_targets: Vec<UpstreamTarget> = config
            .targets
            .iter()
            .filter_map(UpstreamTarget::from_config)
            .collect();

        // Resolve the discovery source, if one is configured, before the pool
        // starts serving traffic. Discovered targets are added to the
        // configured ones rather than replacing them, so a fixed backend can be
        // pinned alongside a discovered set.
        let (discovery, discovery_interval, discovered) =
            Self::resolve_discovery(&config, &id).await;

        let targets = Self::merge_targets(&static_targets, discovered);

        if targets.is_empty() {
            if discovery.is_some() {
                // The source answered, and answered with nothing. That is a
                // live condition (a scaled-to-zero deployment, a service with
                // no passing instances) rather than a broken configuration, so
                // the pool starts empty and recovers on the next refresh.
                // Requests to it fail with "no healthy targets" until then.
                warn!(
                    upstream_id = %config.id,
                    discovery = config.discovery.as_ref().map(|d| d.kind()).unwrap_or("none"),
                    "Service discovery returned no backends; upstream starts with no targets \
                     and will recover on the next refresh"
                );
            } else {
                error!(
                    upstream_id = %config.id,
                    "No valid upstream targets configured"
                );
                return Err(ZentinelError::Config {
                    message: "No valid upstream targets".to_string(),
                    source: None,
                });
            }
        }

        for target in &targets {
            debug!(
                upstream_id = %config.id,
                target = %target.full_address(),
                weight = target.weight,
                "Registered upstream target"
            );
        }

        // Create load balancer
        debug!(
            upstream_id = %config.id,
            algorithm = ?config.load_balancing,
            "Creating load balancer"
        );
        // Built once and kept, so a discovery refresh can rebuild the balancer
        // without rotating the key that signs affinity cookies.
        let sticky_runtime = config
            .sticky_session
            .as_ref()
            .map(StickySessionRuntimeConfig::from_config);

        let load_balancer = Self::create_load_balancer(
            &config.load_balancing,
            &targets,
            &config,
            sticky_runtime.as_ref(),
        )?;

        // Create connection pool configuration (Pingora handles actual pooling)
        debug!(
            upstream_id = %config.id,
            max_connections = config.connection_pool.max_connections,
            max_idle = config.connection_pool.max_idle,
            idle_timeout_secs = config.connection_pool.idle_timeout_secs,
            connect_timeout_secs = config.timeouts.connect_secs,
            read_timeout_secs = config.timeouts.read_secs,
            write_timeout_secs = config.timeouts.write_secs,
            "Creating connection pool configuration"
        );
        let pool_config =
            ConnectionPoolConfig::from_config(&config.connection_pool, &config.timeouts);

        // Create HTTP version configuration
        let http_version = HttpVersionOptions {
            min_version: config.http_version.min_version,
            max_version: config.http_version.max_version,
            h2_ping_interval: if config.http_version.h2_ping_interval_secs > 0 {
                Duration::from_secs(config.http_version.h2_ping_interval_secs)
            } else {
                Duration::ZERO
            },
            max_h2_streams: config.http_version.max_h2_streams,
            h2c: config.http_version.h2c,
        };

        // TLS configuration
        let tls_enabled = config.tls.is_some();
        let tls_sni = config.tls.as_ref().and_then(|t| t.sni.clone());
        let tls_config = config.tls.clone();

        // Log mTLS configuration if present
        if let Some(ref tls) = tls_config {
            if tls.client_cert.is_some() {
                info!(
                    upstream_id = %config.id,
                    "mTLS enabled for upstream (client certificate configured)"
                );
            }
        }

        if http_version.max_version >= 2 && tls_enabled {
            info!(
                upstream_id = %config.id,
                "HTTP/2 enabled for upstream (via ALPN)"
            );
        }
        if http_version.h2c {
            info!(
                upstream_id = %config.id,
                "HTTP/2 over cleartext (h2c, prior knowledge) for upstream"
            );
        }

        // Initialize circuit breakers for each target

        // Assigns default CB config if not configured, such as when the stanza is missing
        // (and None is set for CircuitBreakerConfig)
        let cb_config = config.circuit_breaker.unwrap_or_default();

        let mut circuit_breakers = HashMap::new();
        for target in &targets {
            trace!(
                upstream_id = %config.id,
                target = %target.full_address(),
                "Initializing circuit breaker for target, configuration {:?}",
                cb_config
            );

            let address = target.full_address();
            let name = format!("{}/{}", config.id, address);
            circuit_breakers.insert(address, CircuitBreaker::with_name(cb_config, name));
        }

        let pool = Self {
            id: id.clone(),
            targets,
            load_balancer,
            pool_config,
            http_version,
            tls_enabled,
            tls_sni,
            tls_config,
            circuit_breakers: Arc::new(RwLock::new(circuit_breakers)),
            stats: Arc::new(PoolStats::default()),
            discovery,
            discovery_interval,
            static_targets,
            config,
            sticky_runtime,
            active_health: None,
            active_health_applied: AtomicU64::new(0),
            resolver: Arc::new(resolve::TargetResolver::default()),
        };

        info!(
            upstream_id = %id,
            target_count = pool.targets.len(),
            "Upstream pool created successfully"
        );

        Ok(pool)
    }

    /// Combine configured targets with discovered ones.
    ///
    /// A configured target that the discovery source also returns appears once,
    /// keeping the configured entry: an operator who pinned a backend and gave
    /// it a weight should not have that weight doubled just because the source
    /// happens to list it too.
    fn merge_targets(
        static_targets: &[UpstreamTarget],
        discovered: Vec<UpstreamTarget>,
    ) -> Vec<UpstreamTarget> {
        let mut targets = static_targets.to_vec();
        let pinned: std::collections::HashSet<String> =
            targets.iter().map(|t| t.full_address()).collect();
        targets.extend(
            discovered
                .into_iter()
                .filter(|t| !pinned.contains(&t.full_address())),
        );
        targets
    }

    /// Translate the configuration's discovery block into the runtime one.
    fn discovery_config(discovery: &UpstreamDiscovery) -> DiscoveryConfig {
        match discovery {
            UpstreamDiscovery::Static { backends } => DiscoveryConfig::Static {
                backends: backends.clone(),
            },
            UpstreamDiscovery::Dns {
                hostname,
                port,
                refresh_interval_secs,
            } => DiscoveryConfig::Dns {
                hostname: hostname.clone(),
                port: *port,
                refresh_interval: Duration::from_secs(*refresh_interval_secs),
            },
            UpstreamDiscovery::DnsSrv {
                service,
                refresh_interval_secs,
            } => DiscoveryConfig::DnsSrv {
                service: service.clone(),
                refresh_interval: Duration::from_secs(*refresh_interval_secs),
            },
            UpstreamDiscovery::Consul {
                address,
                service,
                datacenter,
                only_passing,
                refresh_interval_secs,
                tag,
            } => DiscoveryConfig::Consul {
                address: address.clone(),
                service: service.clone(),
                datacenter: datacenter.clone(),
                only_passing: *only_passing,
                refresh_interval: Duration::from_secs(*refresh_interval_secs),
                tag: tag.clone(),
            },
            UpstreamDiscovery::Kubernetes {
                namespace,
                service,
                port_name,
                refresh_interval_secs,
                kubeconfig,
            } => DiscoveryConfig::Kubernetes {
                namespace: namespace.clone(),
                service: service.clone(),
                port_name: port_name.clone(),
                refresh_interval: Duration::from_secs(*refresh_interval_secs),
                kubeconfig: kubeconfig.clone(),
            },
            UpstreamDiscovery::File {
                path,
                watch_interval_secs,
            } => DiscoveryConfig::File {
                path: path.clone(),
                watch_interval: Duration::from_secs(*watch_interval_secs),
            },
        }
    }

    /// Convert the backends a discovery source returned into pool targets.
    ///
    /// Unix-socket backends are skipped: discovery describes networked service
    /// registries, and a pool target is an address/port pair.
    fn targets_from_backends(backends: &BTreeSet<Backend>) -> Vec<UpstreamTarget> {
        backends
            .iter()
            .filter_map(|backend| match &backend.addr {
                PingoraSocketAddr::Inet(addr) => Some(UpstreamTarget {
                    address: addr.ip().to_string(),
                    port: addr.port(),
                    weight: u32::try_from(backend.weight).unwrap_or(1).max(1),
                }),
                PingoraSocketAddr::Unix(_) => None,
            })
            .collect()
    }

    /// Build the configured discovery source and resolve it once.
    ///
    /// A source that fails to answer is logged and treated as returning
    /// nothing: the pool falls back to whatever targets the configuration
    /// lists, and the refresh task retries on the next interval. Failing the
    /// whole pool here would mean one unreachable registry could stop the proxy
    /// from starting at all, taking every other upstream down with it.
    async fn resolve_discovery(
        config: &UpstreamConfig,
        id: &UpstreamId,
    ) -> (
        Option<Arc<dyn ServiceDiscovery + Send + Sync>>,
        Option<Duration>,
        Vec<UpstreamTarget>,
    ) {
        let Some(spec) = config.discovery.as_ref() else {
            return (None, None, Vec::new());
        };

        let source = crate::discovery::build_discovery(id.as_str(), Self::discovery_config(spec));

        // `static` never changes, so it is resolved once and never scheduled.
        let interval = match spec.refresh_interval_secs() {
            0 => None,
            secs => Some(Duration::from_secs(secs)),
        };

        let targets = match source.discover().await {
            Ok((backends, _healthy)) => {
                let targets = Self::targets_from_backends(&backends);
                info!(
                    upstream_id = %config.id,
                    discovery = spec.kind(),
                    discovered = targets.len(),
                    refresh_interval_secs = interval.map(|i| i.as_secs()).unwrap_or(0),
                    "Resolved service discovery"
                );
                targets
            }
            Err(e) => {
                error!(
                    upstream_id = %config.id,
                    discovery = spec.kind(),
                    error = %e,
                    "Service discovery failed; using configured targets only"
                );
                Vec::new()
            }
        };

        (Some(source), interval, targets)
    }

    /// How often this pool's discovery source should be re-resolved, if at all.
    pub fn discovery_refresh_interval(&self) -> Option<Duration> {
        self.discovery_interval
    }

    /// Re-resolve discovery and, when the target set has changed, build the
    /// pool that should replace this one.
    ///
    /// Returns `None` when there is nothing to do — no discovery source, the
    /// source failed, or it resolved to the same targets the pool already has.
    /// Callers install the returned pool in place of this one; the two share
    /// their circuit breakers and statistics, so a backend that was failing
    /// before the refresh is still failing after it.
    ///
    /// # Errors
    ///
    /// Never fails: a discovery source that cannot be reached leaves the pool
    /// serving its current targets rather than emptying it.
    pub async fn refreshed(&self) -> Option<UpstreamPool> {
        let source = self.discovery.as_ref()?;

        let (backends, _healthy) = match source.discover().await {
            Ok(result) => result,
            Err(e) => {
                warn!(
                    upstream_id = %self.id,
                    error = %e,
                    "Service discovery refresh failed; keeping current targets"
                );
                return None;
            }
        };

        let targets =
            Self::merge_targets(&self.static_targets, Self::targets_from_backends(&backends));

        if Self::same_targets(&self.targets, &targets) {
            return None;
        }

        let previous: Vec<String> = self.targets.iter().map(|t| t.full_address()).collect();
        let current: Vec<String> = targets.iter().map(|t| t.full_address()).collect();
        let added: Vec<&String> = current.iter().filter(|a| !previous.contains(a)).collect();
        let removed: Vec<&String> = previous.iter().filter(|a| !current.contains(a)).collect();

        info!(
            upstream_id = %self.id,
            added = ?added,
            removed = ?removed,
            target_count = targets.len(),
            "Service discovery changed upstream targets"
        );

        // Reconcile circuit breakers in place: surviving targets keep the
        // breaker they already had (and therefore their open/closed state),
        // targets that went away lose theirs so the map cannot grow without
        // bound as backends churn, and new targets start closed.
        let cb_config = self.config.circuit_breaker.unwrap_or_default();
        {
            let mut breakers = self.circuit_breakers.write().await;
            breakers.retain(|address, _| current.iter().any(|a| a == address));
            for address in &current {
                breakers.entry(address.clone()).or_insert_with(|| {
                    CircuitBreaker::with_name(cb_config, format!("{}/{}", self.id, address))
                });
            }
        }

        let load_balancer = match Self::create_load_balancer(
            &self.config.load_balancing,
            &targets,
            &self.config,
            self.sticky_runtime.as_ref(),
        ) {
            Ok(balancer) => balancer,
            Err(e) => {
                error!(
                    upstream_id = %self.id,
                    error = %e,
                    "Failed to rebuild load balancer after discovery refresh; \
                     keeping current targets"
                );
                return None;
            }
        };

        Some(
            UpstreamPool {
                id: self.id.clone(),
                targets,
                load_balancer,
                pool_config: self.pool_config.clone(),
                http_version: self.http_version.clone(),
                tls_enabled: self.tls_enabled,
                tls_sni: self.tls_sni.clone(),
                tls_config: self.tls_config.clone(),
                // Shared, not copied: breaker state and counters must survive the
                // swap or a flapping backend would look healthy on every refresh.
                circuit_breakers: Arc::clone(&self.circuit_breakers),
                stats: Arc::clone(&self.stats),
                discovery: self.discovery.clone(),
                discovery_interval: self.discovery_interval,
                static_targets: self.static_targets.clone(),
                config: self.config.clone(),
                sticky_runtime: self.sticky_runtime.clone(),
                active_health: None,
                active_health_applied: AtomicU64::new(0),
                resolver: Arc::clone(&self.resolver),
            }
            .with_optional_active_health(self.active_health.clone()),
        )
    }

    /// Attach the upstream's active health results.
    ///
    /// Probe results are applied to this pool's load balancer before each
    /// selection, so a target the checker marks unhealthy is excluded by
    /// every algorithm, and re-admitted once it recovers. The pool's targets
    /// are published to the view so the checker probes what is actually
    /// routed to, discovered targets included.
    pub fn with_active_health(mut self, view: Arc<active_health::ActiveHealthView>) -> Self {
        view.publish_targets(self.targets.iter().map(|t| t.full_address()).collect());
        self.active_health = Some(view);
        self
    }

    fn with_optional_active_health(
        self,
        view: Option<Arc<active_health::ActiveHealthView>>,
    ) -> Self {
        match view {
            Some(view) => self.with_active_health(view),
            None => self,
        }
    }

    /// Push active health results the load balancer has not seen yet.
    ///
    /// One atomic load per request when nothing changed. A pool built after
    /// the results were recorded (reload, discovery refresh) starts at
    /// generation 0 and so applies them on its first selection, rather than
    /// treating every target as healthy until the next probe.
    async fn apply_active_health(&self) {
        let Some(view) = self.active_health.as_ref() else {
            return;
        };
        let generation = view.generation();
        if self.active_health_applied.load(Ordering::Acquire) == generation {
            return;
        }
        for (address, healthy) in view.snapshot() {
            if self.targets.iter().any(|t| t.full_address() == address) {
                self.load_balancer.report_health(&address, healthy).await;
            }
        }
        // Read before the snapshot: if it moved meanwhile, the next request
        // applies again.
        self.active_health_applied
            .store(generation, Ordering::Release);
    }

    /// A successful request restores a target in the load balancer. That must
    /// not override an active check that holds the target out of rotation.
    async fn reassert_active_health(&self, target: &str) {
        if let Some(view) = self.active_health.as_ref() {
            if view.is_unhealthy(target) {
                self.load_balancer.report_health(target, false).await;
            }
        }
    }

    /// Whether two target sets are the same, ignoring order.
    fn same_targets(a: &[UpstreamTarget], b: &[UpstreamTarget]) -> bool {
        if a.len() != b.len() {
            return false;
        }
        let mut a: Vec<(String, u32)> = a.iter().map(|t| (t.full_address(), t.weight)).collect();
        let mut b: Vec<(String, u32)> = b.iter().map(|t| (t.full_address(), t.weight)).collect();
        a.sort();
        b.sort();
        a == b
    }

    /// Create load balancer based on algorithm
    fn create_load_balancer(
        algorithm: &LoadBalancingAlgorithm,
        targets: &[UpstreamTarget],
        config: &UpstreamConfig,
        sticky_runtime: Option<&StickySessionRuntimeConfig>,
    ) -> ZentinelResult<Arc<dyn LoadBalancer>> {
        let balancer: Arc<dyn LoadBalancer> = match algorithm {
            LoadBalancingAlgorithm::RoundRobin => {
                Arc::new(RoundRobinBalancer::new(targets.to_vec()))
            }
            LoadBalancingAlgorithm::LeastConnections => {
                Arc::new(LeastConnectionsBalancer::new(targets.to_vec()))
            }
            LoadBalancingAlgorithm::Weighted => {
                let weights: Vec<u32> = targets.iter().map(|t| t.weight).collect();
                Arc::new(WeightedBalancer {
                    targets: targets.to_vec(),
                    weights,
                    current_index: AtomicUsize::new(0),
                    health_status: Arc::new(RwLock::new(HashMap::new())),
                })
            }
            LoadBalancingAlgorithm::IpHash => Arc::new(IpHashBalancer {
                targets: targets.to_vec(),
                health_status: Arc::new(RwLock::new(HashMap::new())),
            }),
            LoadBalancingAlgorithm::Random => Arc::new(RandomBalancer::new(targets.to_vec())),
            LoadBalancingAlgorithm::ConsistentHash => Arc::new(ConsistentHashBalancer::new(
                targets.to_vec(),
                ConsistentHashConfig::default(),
            )),
            LoadBalancingAlgorithm::PowerOfTwoChoices => {
                Arc::new(P2cBalancer::new(targets.to_vec(), P2cConfig::default()))
            }
            LoadBalancingAlgorithm::Adaptive => Arc::new(AdaptiveBalancer::new(
                targets.to_vec(),
                AdaptiveConfig::default(),
            )),
            LoadBalancingAlgorithm::LeastTokensQueued => Arc::new(LeastTokensQueuedBalancer::new(
                targets.to_vec(),
                LeastTokensQueuedConfig::default(),
            )),
            LoadBalancingAlgorithm::Maglev => Arc::new(MaglevBalancer::new(
                targets.to_vec(),
                MaglevConfig::default(),
            )),
            LoadBalancingAlgorithm::LocalityAware => Arc::new(LocalityAwareBalancer::new(
                targets.to_vec(),
                LocalityAwareConfig::default(),
            )),
            LoadBalancingAlgorithm::PeakEwma => Arc::new(PeakEwmaBalancer::new(
                targets.to_vec(),
                PeakEwmaConfig::default(),
            )),
            LoadBalancingAlgorithm::DeterministicSubset => Arc::new(SubsetBalancer::new(
                targets.to_vec(),
                SubsetConfig::default(),
            )),
            LoadBalancingAlgorithm::WeightedLeastConnections => {
                Arc::new(WeightedLeastConnBalancer::new(
                    targets.to_vec(),
                    WeightedLeastConnConfig::default(),
                ))
            }
            LoadBalancingAlgorithm::Sticky => {
                // Get sticky session config (required for Sticky algorithm)
                let sticky_config = config.sticky_session.as_ref().ok_or_else(|| {
                    ZentinelError::Config {
                        message: format!(
                            "Upstream '{}' uses Sticky algorithm but no sticky_session config provided",
                            config.id
                        ),
                        source: None,
                    }
                })?;

                // Reuse the pool's existing key when rebuilding, so affinity
                // cookies issued before the rebuild still verify.
                let runtime_config = sticky_runtime
                    .cloned()
                    .unwrap_or_else(|| StickySessionRuntimeConfig::from_config(sticky_config));

                // Create fallback load balancer
                let fallback = Self::create_load_balancer_inner(&sticky_config.fallback, targets)?;

                info!(
                    upstream_id = %config.id,
                    cookie_name = %runtime_config.cookie_name,
                    cookie_ttl_secs = runtime_config.cookie_ttl_secs,
                    fallback_algorithm = ?sticky_config.fallback,
                    "Creating sticky session balancer"
                );

                Arc::new(StickySessionBalancer::new(
                    targets.to_vec(),
                    runtime_config,
                    fallback,
                ))
            }
        };
        Ok(balancer)
    }

    /// Create load balancer without sticky session support (for fallback balancers)
    fn create_load_balancer_inner(
        algorithm: &LoadBalancingAlgorithm,
        targets: &[UpstreamTarget],
    ) -> ZentinelResult<Arc<dyn LoadBalancer>> {
        let balancer: Arc<dyn LoadBalancer> = match algorithm {
            LoadBalancingAlgorithm::RoundRobin => {
                Arc::new(RoundRobinBalancer::new(targets.to_vec()))
            }
            LoadBalancingAlgorithm::LeastConnections => {
                Arc::new(LeastConnectionsBalancer::new(targets.to_vec()))
            }
            LoadBalancingAlgorithm::Weighted => {
                let weights: Vec<u32> = targets.iter().map(|t| t.weight).collect();
                Arc::new(WeightedBalancer {
                    targets: targets.to_vec(),
                    weights,
                    current_index: AtomicUsize::new(0),
                    health_status: Arc::new(RwLock::new(HashMap::new())),
                })
            }
            LoadBalancingAlgorithm::IpHash => Arc::new(IpHashBalancer {
                targets: targets.to_vec(),
                health_status: Arc::new(RwLock::new(HashMap::new())),
            }),
            LoadBalancingAlgorithm::Random => Arc::new(RandomBalancer::new(targets.to_vec())),
            LoadBalancingAlgorithm::ConsistentHash => Arc::new(ConsistentHashBalancer::new(
                targets.to_vec(),
                ConsistentHashConfig::default(),
            )),
            LoadBalancingAlgorithm::PowerOfTwoChoices => {
                Arc::new(P2cBalancer::new(targets.to_vec(), P2cConfig::default()))
            }
            LoadBalancingAlgorithm::Adaptive => Arc::new(AdaptiveBalancer::new(
                targets.to_vec(),
                AdaptiveConfig::default(),
            )),
            LoadBalancingAlgorithm::LeastTokensQueued => Arc::new(LeastTokensQueuedBalancer::new(
                targets.to_vec(),
                LeastTokensQueuedConfig::default(),
            )),
            LoadBalancingAlgorithm::Maglev => Arc::new(MaglevBalancer::new(
                targets.to_vec(),
                MaglevConfig::default(),
            )),
            LoadBalancingAlgorithm::LocalityAware => Arc::new(LocalityAwareBalancer::new(
                targets.to_vec(),
                LocalityAwareConfig::default(),
            )),
            LoadBalancingAlgorithm::PeakEwma => Arc::new(PeakEwmaBalancer::new(
                targets.to_vec(),
                PeakEwmaConfig::default(),
            )),
            LoadBalancingAlgorithm::DeterministicSubset => Arc::new(SubsetBalancer::new(
                targets.to_vec(),
                SubsetConfig::default(),
            )),
            LoadBalancingAlgorithm::WeightedLeastConnections => {
                Arc::new(WeightedLeastConnBalancer::new(
                    targets.to_vec(),
                    WeightedLeastConnConfig::default(),
                ))
            }
            LoadBalancingAlgorithm::Sticky => {
                // Sticky cannot be used as fallback (would cause infinite recursion)
                return Err(ZentinelError::Config {
                    message: "Sticky algorithm cannot be used as fallback for sticky sessions"
                        .to_string(),
                    source: None,
                });
            }
        };
        Ok(balancer)
    }

    /// Select next upstream peer with selection metadata
    ///
    /// Returns the selected peer along with optional metadata from the load balancer.
    /// The metadata can contain sticky session information that should be passed to
    /// the response filter.
    ///
    /// When the target's circuit breaker let the request through as a half-open
    /// trial, the third element is the slot it holds. Report the request's result,
    /// or, if it ends without one, give the slot back with
    /// [`release_half_open_slot`](Self::release_half_open_slot).
    ///
    /// The fourth element is the configured target the peer was selected for,
    /// as written in the upstream (`host:port` for a hostname, not the address
    /// it resolved to). Report the request's result under it:
    /// [`report_result`](Self::report_result) and
    /// [`report_result_with_latency`](Self::report_result_with_latency) find
    /// the target's circuit breaker and load balancer entry by this string.
    pub async fn select_peer_with_metadata(
        &self,
        context: Option<&RequestContext>,
    ) -> ZentinelResult<(
        HttpPeer,
        HashMap<String, String>,
        Option<TrialTicket>,
        String,
    )> {
        let (peer, metadata, ticket, target, _queued) =
            self.select_peer_queuing_tokens(context, 0).await?;
        Ok((peer, metadata, ticket, target))
    }

    /// [`select_peer_with_metadata`](Self::select_peer_with_metadata), which
    /// also queues the request's `estimated_tokens` on the selected target
    /// when the pool balances by queued tokens (`least_tokens_queued`), so
    /// that the next selection sees them.
    ///
    /// The tokens stay queued while the returned guard lives: keep it for as
    /// long as the request is with the target.
    pub async fn select_peer_queuing_tokens(
        &self,
        context: Option<&RequestContext>,
        estimated_tokens: u64,
    ) -> ZentinelResult<(
        HttpPeer,
        HashMap<String, String>,
        Option<TrialTicket>,
        String,
        Option<TokenQueueGuard>,
    )> {
        let request_num = self.stats.requests.fetch_add(1, Ordering::Relaxed) + 1;

        trace!(
            upstream_id = %self.id,
            request_num = request_num,
            target_count = self.targets.len(),
            "Starting peer selection with metadata"
        );

        self.apply_active_health().await;

        let mut attempts = 0;
        let max_attempts = self.targets.len() * 2;
        // Whether the last attempt found no target it could send the request
        // to: none in rotation, or the one selected held open by its circuit
        // breaker. Any other failure stays a generic upstream error.
        let mut no_selectable_target = false;

        while attempts < max_attempts {
            attempts += 1;

            trace!(
                upstream_id = %self.id,
                attempt = attempts,
                max_attempts = max_attempts,
                "Attempting to select peer"
            );

            let selection = match self.load_balancer.select(context).await {
                Ok(s) => s,
                Err(e) => {
                    no_selectable_target = matches!(e, ZentinelError::NoHealthyUpstream);
                    warn!(
                        upstream_id = %self.id,
                        attempt = attempts,
                        error = %e,
                        "Load balancer selection failed"
                    );
                    continue;
                }
            };
            trace!(
                upstream_id = %self.id,
                target = %selection.address,
                attempt = attempts,
                "Load balancer selected target"
            );

            // Queued at once, so a selection running alongside this one sees
            // the tokens. Dropped (and so taken off again) if the target is
            // not used after all.
            let queued = (estimated_tokens > 0 && self.load_balancer.queues_tokens()).then(|| {
                TokenQueueGuard::new(
                    self.load_balancer.clone(),
                    selection.address.clone(),
                    estimated_tokens,
                )
            });

            // Check circuit breaker. A request let through as a half-open
            // trial holds a slot, which its ticket gives back.
            let ticket = {
                let breakers = self.circuit_breakers.read().await;
                match breakers.get(&selection.address).map(|b| b.admit()) {
                    Some(Admission::Refused) => {
                        debug!(
                            upstream_id = %self.id,
                            target = %selection.address,
                            attempt = attempts,
                            "Circuit breaker is open, skipping target"
                        );
                        self.stats
                            .circuit_breaker_trips
                            .fetch_add(1, Ordering::Relaxed);
                        no_selectable_target = true;
                        continue;
                    }
                    Some(Admission::Trial(slot)) => Some(TrialTicket {
                        target: selection.address.clone(),
                        slot,
                    }),
                    Some(Admission::Allowed) | None => None,
                }
            };

            // Create peer with pooling options
            trace!(
                upstream_id = %self.id,
                target = %selection.address,
                "Creating peer for upstream (Pingora handles connection reuse)"
            );
            let peer = match self.create_peer(&selection).await {
                Ok(peer) => peer,
                Err(e) => {
                    // No request goes out, so nothing would give the slot back.
                    if let Some(ticket) = ticket {
                        self.release_half_open_slot(ticket).await;
                    }
                    return Err(e);
                }
            };

            debug!(
                upstream_id = %self.id,
                target = %selection.address,
                attempt = attempts,
                metadata_keys = ?selection.metadata.keys().collect::<Vec<_>>(),
                "Selected upstream peer with metadata"
            );

            self.stats.successes.fetch_add(1, Ordering::Relaxed);
            return Ok((peer, selection.metadata, ticket, selection.address, queued));
        }

        self.stats.failures.fetch_add(1, Ordering::Relaxed);
        error!(
            upstream_id = %self.id,
            attempts = attempts,
            max_attempts = max_attempts,
            "Failed to select upstream after max attempts"
        );
        if no_selectable_target {
            // Every target is out of rotation (e.g. all failing their health
            // check) or held open by its circuit breaker: 503, as documented,
            // rather than a generic upstream error (a 500).
            return Err(ZentinelError::NoHealthyUpstream);
        }
        Err(ZentinelError::upstream(
            self.id.to_string(),
            "Failed to select upstream after max attempts",
        ))
    }

    /// The tokens queued on a configured target (e.g. `localhost:8080`) of a
    /// pool that balances by queued tokens; `None` for any other pool.
    pub fn queued_tokens(&self, target: &str) -> Option<u64> {
        self.load_balancer.queued_tokens(target)
    }

    /// Select next upstream peer
    ///
    /// For callers that report no result for the request. A half-open trial
    /// slot taken for it is given back at once, as nothing else would.
    pub async fn select_peer(&self, context: Option<&RequestContext>) -> ZentinelResult<HttpPeer> {
        let (peer, _metadata, ticket, _target) = self.select_peer_with_metadata(context).await?;
        if let Some(ticket) = ticket {
            self.release_half_open_slot(ticket).await;
        }
        Ok(peer)
    }

    /// The socket address to connect to for `address`.
    ///
    /// A socket address is used as it is, with no lookup and no locking. A
    /// `host:port` target is resolved through the pool's [`resolve::TargetResolver`]
    /// -- asynchronously and cached, never a blocking lookup on the request
    /// path -- and of the addresses it resolves to, the first that the active
    /// health check does not hold unhealthy and that has not recently failed
    /// to connect is used. A name can resolve to several addresses, and only
    /// the first used to be dialled: `localhost` (`::1` first) then failed
    /// every request to a backend that only listens on IPv4.
    async fn resolve_target(&self, address: &str) -> ZentinelResult<std::net::SocketAddr> {
        if let Ok(addr) = address.parse::<std::net::SocketAddr>() {
            return Ok(addr);
        }

        let addrs = self.resolver.resolve(address).await.map_err(|e| {
            error!(
                upstream = %self.id,
                address = %address,
                error = %e,
                "Failed to resolve upstream address"
            );
            ZentinelError::Upstream {
                upstream: self.id.to_string(),
                message: format!("DNS resolution failed for {}: {}", address, e),
                retryable: true,
                source: None,
            }
        })?;

        let unhealthy = |addr: &std::net::SocketAddr| {
            self.active_health
                .as_ref()
                .is_some_and(|view| view.is_unhealthy(&addr.to_string()))
        };
        self.resolver.choose(&addrs, unhealthy).ok_or_else(|| {
            error!(
                upstream = %self.id,
                address = %address,
                "No addresses returned from DNS resolution"
            );
            ZentinelError::Upstream {
                upstream: self.id.to_string(),
                message: format!("No addresses for {}", address),
                retryable: true,
                source: None,
            }
        })
    }

    /// Record that connecting to `addr` failed. Returns whether the request
    /// can be retried on another address of the same hostname target, which
    /// the next selection will then use (see [`resolve::TargetResolver`]).
    /// Always `false` for targets configured as socket addresses.
    pub fn connect_failed(&self, addr: std::net::SocketAddr) -> bool {
        self.resolver.connect_failed(addr)
    }

    /// Create new peer connection with connection pooling options
    ///
    /// Pingora handles actual connection pooling internally. When idle_timeout
    /// is set on the peer options, Pingora will keep the connection alive and
    /// reuse it for subsequent requests to the same upstream.
    async fn create_peer(&self, selection: &TargetSelection) -> ZentinelResult<HttpPeer> {
        // Determine SNI hostname for TLS connections
        let sni_hostname = self.tls_sni.clone().unwrap_or_else(|| {
            // Extract hostname from address (strip port)
            selection
                .address
                .split(':')
                .next()
                .unwrap_or(&selection.address)
                .to_string()
        });

        let resolved_address = self.resolve_target(&selection.address).await?;

        // Use the resolved IP address to create the peer
        let mut peer = HttpPeer::new(resolved_address, self.tls_enabled, sni_hostname.clone());

        // Configure connection pooling options for better performance
        // idle_timeout enables Pingora's connection pooling - connections are
        // kept alive and reused for this duration
        peer.options.idle_timeout = Some(self.pool_config.idle_timeout);

        // Connection timeouts
        peer.options.connection_timeout = Some(self.pool_config.connection_timeout);
        peer.options.total_connection_timeout = Some(Duration::from_secs(10));

        // Read/write timeouts
        peer.options.read_timeout = Some(self.pool_config.read_timeout);
        peer.options.write_timeout = Some(self.pool_config.write_timeout);

        // Enable TCP keepalive for long-lived connections
        peer.options.tcp_keepalive = Some(pingora::protocols::TcpKeepalive {
            idle: Duration::from_secs(60),
            interval: Duration::from_secs(10),
            count: 3,
            // user_timeout is Linux-only
            #[cfg(target_os = "linux")]
            user_timeout: Duration::from_secs(60),
        });

        // Configure HTTP version and ALPN for TLS connections
        if self.tls_enabled {
            // Set ALPN protocols based on configured HTTP version range
            let alpn = match (self.http_version.min_version, self.http_version.max_version) {
                (2, _) => {
                    // HTTP/2 only - use h2 ALPN
                    pingora::upstreams::peer::ALPN::H2
                }
                (1, 2) | (_, 2) => {
                    // Prefer HTTP/2 but fall back to HTTP/1.1
                    pingora::upstreams::peer::ALPN::H2H1
                }
                _ => {
                    // HTTP/1.1 only
                    pingora::upstreams::peer::ALPN::H1
                }
            };
            peer.options.alpn = alpn;

            // Configure TLS verification options based on upstream config
            if let Some(ref tls_config) = self.tls_config {
                // Skip certificate verification if configured (DANGEROUS - testing only)
                if tls_config.insecure_skip_verify {
                    peer.options.verify_cert = false;
                    peer.options.verify_hostname = false;
                    warn!(
                        upstream_id = %self.id,
                        target = %selection.address,
                        "TLS certificate verification DISABLED (insecure_skip_verify=true)"
                    );
                }

                // Set alternative CN for verification if SNI differs from actual hostname
                if let Some(ref sni) = tls_config.sni {
                    peer.options.alternative_cn = Some(sni.clone());
                    trace!(
                        upstream_id = %self.id,
                        target = %selection.address,
                        alternative_cn = %sni,
                        "Set alternative CN for TLS verification"
                    );
                }

                // Configure mTLS client certificate if provided
                if let (Some(cert_path), Some(key_path)) =
                    (&tls_config.client_cert, &tls_config.client_key)
                {
                    match crate::tls::load_client_cert_key(cert_path, key_path) {
                        Ok(cert_key) => {
                            peer.client_cert_key = Some(cert_key);
                            info!(
                                upstream_id = %self.id,
                                target = %selection.address,
                                cert_path = ?cert_path,
                                "mTLS client certificate configured"
                            );
                        }
                        Err(e) => {
                            error!(
                                upstream_id = %self.id,
                                target = %selection.address,
                                error = %e,
                                "Failed to load mTLS client certificate"
                            );
                            return Err(ZentinelError::Tls {
                                message: format!("Failed to load client certificate: {}", e),
                                source: None,
                            });
                        }
                    }
                }
            }

            trace!(
                upstream_id = %self.id,
                target = %selection.address,
                alpn = ?peer.options.alpn,
                min_version = self.http_version.min_version,
                max_version = self.http_version.max_version,
                verify_cert = peer.options.verify_cert,
                verify_hostname = peer.options.verify_hostname,
                "Configured ALPN and TLS options for HTTP version negotiation"
            );
        }

        // Cleartext HTTP/2 with prior knowledge: with H2 as the minimum and no
        // TLS, Pingora's connector opens HTTP/2 straight away and never falls
        // back to HTTP/1.1 (config parsing rejects h2c together with TLS).
        if self.http_version.h2c && !self.tls_enabled {
            peer.options.alpn = pingora::upstreams::peer::ALPN::H2;
        }

        // Configure H2-specific settings when HTTP/2 is enabled
        if self.http_version.max_version >= 2 {
            // Pingora's default is one stream per HTTP/2 connection.
            peer.options.max_h2_streams = self.http_version.max_h2_streams.max(1);
            // H2 ping interval for connection health monitoring
            if !self.http_version.h2_ping_interval.is_zero() {
                peer.options.h2_ping_interval = Some(self.http_version.h2_ping_interval);
                trace!(
                    upstream_id = %self.id,
                    target = %selection.address,
                    h2_ping_interval_secs = self.http_version.h2_ping_interval.as_secs(),
                    "Configured H2 ping interval"
                );
            }
        }

        trace!(
            upstream_id = %self.id,
            target = %selection.address,
            tls = self.tls_enabled,
            sni = %sni_hostname,
            idle_timeout_secs = self.pool_config.idle_timeout.as_secs(),
            http_max_version = self.http_version.max_version,
            "Created peer with Pingora connection pooling enabled"
        );

        Ok(peer)
    }

    /// Report connection result for a target
    ///
    /// `target` is the configured target, as
    /// [`select_peer_with_metadata`](Self::select_peer_with_metadata) returns
    /// it, not the address it resolved to. A hostname that resolves to several
    /// addresses is still one target, with one circuit breaker: the failures of
    /// all its addresses count together.
    ///
    /// On failure, the circuit breaker records the failure but the load balancer
    /// health status is only updated when the circuit breaker transitions to Open.
    /// This prevents a single connection error (e.g., a stale pooled connection
    /// reset) from permanently removing a target from the healthy pool.
    pub async fn report_result(&self, target: &str, success: bool) {
        trace!(
            upstream_id = %self.id,
            target = %target,
            success = success,
            "Reporting connection result"
        );

        if success {
            if let Some(breaker) = self.circuit_breakers.read().await.get(target) {
                breaker.record_success();
                trace!(
                    upstream_id = %self.id,
                    target = %target,
                    "Recorded success in circuit breaker"
                );
            }
            self.load_balancer.report_health(target, true).await;
            self.reassert_active_health(target).await;
        } else {
            let breaker_opened =
                if let Some(breaker) = self.circuit_breakers.read().await.get(target) {
                    let opened = breaker.record_failure();
                    debug!(
                        upstream_id = %self.id,
                        target = %target,
                        circuit_breaker_opened = opened,
                        "Recorded failure in circuit breaker"
                    );
                    opened
                } else {
                    false
                };

            // Do NOT mark the target down in the load balancer when the breaker
            // opens. The circuit breaker is the single availability gate — the
            // upstream_peer selection loop checks `is_closed()`, which also runs
            // the timed Open->HalfOpen transition and lets a probe through after
            // `timeout_seconds`. Removing the target from the load balancer here
            // would prevent it from ever being selected again, so that probe
            // would never run and the target could not recover (#261).

            self.stats.failures.fetch_add(1, Ordering::Relaxed);
            warn!(
                upstream_id = %self.id,
                target = %target,
                circuit_breaker_opened = breaker_opened,
                "Connection failure reported for target"
            );
        }
    }

    /// Report request result with latency for adaptive load balancing
    ///
    /// This method passes latency information to the load balancer for
    /// adaptive weight adjustment. It updates circuit breakers and health
    /// status. On failure, health is only marked down when the circuit
    /// breaker transitions to Open, preventing stale connection resets
    /// from permanently removing targets.
    pub async fn report_result_with_latency(
        &self,
        target: &str,
        success: bool,
        latency: Option<Duration>,
    ) {
        trace!(
            upstream_id = %self.id,
            target = %target,
            success = success,
            latency_ms = latency.map(|l| l.as_millis() as u64),
            "Reporting result with latency for adaptive LB"
        );

        // Update circuit breaker
        if success {
            if let Some(breaker) = self.circuit_breakers.read().await.get(target) {
                breaker.record_success();
            }
            // Always report success to the load balancer (restores health + records latency)
            self.load_balancer
                .report_result_with_latency(target, true, latency)
                .await;
            self.reassert_active_health(target).await;
        } else {
            // Record the failure in the circuit breaker (this may open it). We
            // do NOT propagate a health-down to the load balancer on open: the
            // selection loop's `is_closed()` check is the sole availability gate
            // and runs the timed half-open recovery probe. Marking the target
            // down here would remove it from selection and block recovery (#261).
            if let Some(breaker) = self.circuit_breakers.read().await.get(target) {
                breaker.record_failure();
            }
            self.stats.failures.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Give back the half-open trial slot of a request that ended without a
    /// result
    ///
    /// For a request that was sent to the target but says nothing about it:
    /// the client went away, or a filter or agent refused the request. It is
    /// neither a success nor a failure, so nothing is counted; without this
    /// the breaker would wait for a result that never comes. Does nothing
    /// unless the target's breaker is still in the half-open period the slot
    /// was taken in.
    pub async fn release_half_open_slot(&self, ticket: TrialTicket) {
        if let Some(breaker) = self.circuit_breakers.read().await.get(&ticket.target) {
            breaker.release_half_open_slot(ticket.slot);
        }
    }

    /// Get pool statistics
    pub fn stats(&self) -> &PoolStats {
        &self.stats
    }

    /// Get pool ID
    pub fn id(&self) -> &UpstreamId {
        &self.id
    }

    /// Get target count
    /// Circuit-breaker state for a target, or `None` when the pool has no
    /// breaker for that address — which for a discovery-backed pool means the
    /// target is not currently in the resolved set.
    pub async fn circuit_breaker_state(
        &self,
        target: &str,
    ) -> Option<zentinel_common::types::CircuitBreakerState> {
        self.circuit_breakers
            .read()
            .await
            .get(target)
            .map(|breaker| breaker.state())
    }

    /// The key used to sign sticky-session affinity cookies, when this upstream
    /// uses sticky load balancing.
    ///
    /// Exposed so tests can assert it survives a pool rebuild; rotating it would
    /// invalidate every cookie already issued.
    pub fn sticky_signing_key(&self) -> Option<[u8; 32]> {
        self.load_balancer.session_signing_key()
    }

    /// Addresses of the pool's current targets, in selection order.
    pub fn target_addresses(&self) -> Vec<String> {
        self.targets.iter().map(|t| t.full_address()).collect()
    }

    pub fn target_count(&self) -> usize {
        self.targets.len()
    }

    /// Get pool configuration (for metrics/debugging)
    pub fn pool_config(&self) -> PoolConfigSnapshot {
        PoolConfigSnapshot {
            max_connections: self.pool_config.max_connections,
            max_idle: self.pool_config.max_idle,
            idle_timeout_secs: self.pool_config.idle_timeout.as_secs(),
            max_lifetime_secs: self.pool_config.max_lifetime.map(|d| d.as_secs()),
            connection_timeout_secs: self.pool_config.connection_timeout.as_secs(),
            read_timeout_secs: self.pool_config.read_timeout.as_secs(),
            write_timeout_secs: self.pool_config.write_timeout.as_secs(),
        }
    }

    /// Check if the pool has any healthy targets.
    ///
    /// Returns true if at least one target is healthy, false if all targets are unhealthy.
    pub async fn has_healthy_targets(&self) -> bool {
        self.apply_active_health().await;
        let healthy = self.load_balancer.healthy_targets().await;
        !healthy.is_empty()
    }

    /// Select a target for shadow traffic (returns URL components)
    ///
    /// This is a simplified selection method for shadow requests that don't need
    /// full HttpPeer setup. Returns the target URL scheme, address, and port.
    pub async fn select_shadow_target(
        &self,
        context: Option<&RequestContext>,
    ) -> ZentinelResult<ShadowTarget> {
        self.apply_active_health().await;
        // Use load balancer to select target
        let selection = self.load_balancer.select(context).await?;

        // Check circuit breaker. A shadow request reports no result, so it
        // must not be a half-open trial: asking `is_closed()` would take a
        // trial slot that nothing gives back, and would end the open period
        // for a request nobody waits on.
        let breakers = self.circuit_breakers.read().await;
        if let Some(breaker) = breakers.get(&selection.address) {
            if breaker.state() != zentinel_common::types::CircuitBreakerState::Closed {
                return Err(ZentinelError::upstream(
                    self.id.to_string(),
                    "Circuit breaker is not closed for shadow target",
                ));
            }
        }

        // Parse address to get host and port
        let (host, port) = if selection.address.contains(':') {
            let parts: Vec<&str> = selection.address.rsplitn(2, ':').collect();
            if parts.len() == 2 {
                (
                    parts[1].to_string(),
                    parts[0]
                        .parse::<u16>()
                        .unwrap_or(if self.tls_enabled { 443 } else { 80 }),
                )
            } else {
                (
                    selection.address.clone(),
                    if self.tls_enabled { 443 } else { 80 },
                )
            }
        } else {
            (
                selection.address.clone(),
                if self.tls_enabled { 443 } else { 80 },
            )
        };

        Ok(ShadowTarget {
            scheme: if self.tls_enabled { "https" } else { "http" }.to_string(),
            host,
            port,
            sni: self.tls_sni.clone(),
        })
    }

    /// Check if TLS is enabled for this upstream
    pub fn is_tls_enabled(&self) -> bool {
        self.tls_enabled
    }

    /// Get the number of currently active (in-flight) requests for this pool.
    ///
    /// Used by the drain tracker to determine when a pool has been fully
    /// drained after removal from config.
    pub fn active_request_count(&self) -> u64 {
        self.stats.active_requests.load(Ordering::Relaxed)
    }

    /// Increment the active request counter. Called when a request is assigned
    /// to this pool.
    pub fn increment_active(&self) {
        self.stats.active_requests.fetch_add(1, Ordering::Relaxed);
    }

    /// Decrement the active request counter. Called when a request completes
    /// (success or failure).
    pub fn decrement_active(&self) {
        let prev = self.stats.active_requests.fetch_sub(1, Ordering::Relaxed);
        if prev == 0 {
            self.stats.active_requests.fetch_add(1, Ordering::Relaxed);
            warn!("Attempted to decrement active request count below zero");
        }
    }

    /// Shutdown the pool
    ///
    /// Note: Pingora manages connection pooling internally, so we just log stats.
    pub async fn shutdown(&self) {
        info!(
            upstream_id = %self.id,
            target_count = self.targets.len(),
            total_requests = self.stats.requests.load(Ordering::Relaxed),
            total_successes = self.stats.successes.load(Ordering::Relaxed),
            total_failures = self.stats.failures.load(Ordering::Relaxed),
            "Shutting down upstream pool"
        );
        // Pingora handles connection cleanup internally
        debug!(upstream_id = %self.id, "Upstream pool shutdown complete");
    }
}

#[cfg(test)]
mod target_resolution_tests {
    use super::*;
    use pingora_core::upstreams::peer::Peer;
    use std::net::SocketAddr;
    use zentinel_common::types::LoadBalancingAlgorithm;
    use zentinel_config::{ConnectionPoolConfig, HttpVersionConfig, UpstreamTimeouts};

    fn config(target: &str) -> UpstreamConfig {
        UpstreamConfig {
            id: "resolution-test".to_string(),
            targets: vec![zentinel_config::UpstreamTarget {
                address: target.to_string(),
                weight: 1,
                max_requests: None,
                metadata: HashMap::new(),
            }],
            load_balancing: LoadBalancingAlgorithm::RoundRobin,
            sticky_session: None,
            health_check: None,
            connection_pool: ConnectionPoolConfig::default(),
            circuit_breaker: None,
            timeouts: UpstreamTimeouts::default(),
            tls: None,
            http_version: HttpVersionConfig::default(),
            discovery: None,
        }
    }

    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    async fn selected(pool: &UpstreamPool) -> String {
        pool.select_peer(None)
            .await
            .expect("a peer")
            .address()
            .to_string()
    }

    /// Without a health check, a hostname target dialled the first address it
    /// resolved to on every request, so `localhost` (`::1` first) failed every
    /// request to a backend listening on IPv4 only. An address that fails to
    /// connect is now passed over, and `connect_failed` tells the proxy that
    /// a retry would reach another address.
    #[tokio::test]
    async fn a_dead_first_address_is_passed_over_without_a_health_check() {
        // `.invalid` never resolves, so the answer below is the only one.
        let target = "zentinel-test.invalid:19536";
        let pool = UpstreamPool::new(config(target)).await.expect("pool");
        let dead = addr("[::1]:19536");
        let live = addr("127.0.0.1:19536");
        pool.resolver.store(target, vec![dead, live].into());

        assert_eq!(selected(&pool).await, dead.to_string());
        assert!(pool.connect_failed(dead), "the name has another address");
        for _ in 0..3 {
            assert_eq!(selected(&pool).await, live.to_string());
        }
        assert!(
            !pool.connect_failed(live),
            "no address left that has not failed: nothing to retry on"
        );
    }

    /// Socket-address targets take no part: never looked up, never held back,
    /// never retried on another address.
    #[tokio::test]
    async fn ip_literal_targets_are_unchanged() {
        let pool = UpstreamPool::new(config("127.0.0.1:19537"))
            .await
            .expect("pool");
        assert_eq!(selected(&pool).await, "127.0.0.1:19537");
        assert!(!pool.connect_failed(addr("127.0.0.1:19537")));
        assert_eq!(selected(&pool).await, "127.0.0.1:19537");
    }

    /// The lookup no longer blocks the calling thread, so selection works on
    /// a current-thread runtime, the one where a blocked worker stalls every
    /// other request.
    #[tokio::test(flavor = "current_thread")]
    async fn a_hostname_target_resolves_on_a_current_thread_runtime() {
        let pool = UpstreamPool::new(config("localhost:19538"))
            .await
            .expect("pool");
        let peer: SocketAddr = selected(&pool).await.parse().expect("socket address");
        assert!(peer.ip().is_loopback() && peer.port() == 19538);
    }

    /// `least_tokens_queued` queues a request's tokens on the configured
    /// target the balancer chose (a hostname here, not the address it
    /// resolved to), so the next request goes to the other target, and the
    /// queue is empty again once the requests are over, answered or not.
    #[tokio::test]
    async fn least_tokens_queues_on_the_configured_target_until_the_request_ends() {
        let mut config = config("localhost:19541");
        config.targets.push(zentinel_config::UpstreamTarget {
            address: "localhost:19542".to_string(),
            weight: 1,
            max_requests: None,
            metadata: HashMap::new(),
        });
        config.load_balancing = LoadBalancingAlgorithm::LeastTokensQueued;
        let pool = UpstreamPool::new(config).await.expect("pool");

        let (_, _, _, _, large) = pool
            .select_peer_queuing_tokens(None, 10_000)
            .await
            .expect("a peer");
        let large = large.expect("tokens queued");
        assert_eq!(large.target(), "localhost:19541");
        assert_eq!(pool.queued_tokens("localhost:19541"), Some(10_000));

        let (_, _, _, _, small) = pool
            .select_peer_queuing_tokens(None, 10)
            .await
            .expect("a peer");
        let small = small.expect("tokens queued");
        assert_eq!(
            small.target(),
            "localhost:19542",
            "queued behind the large one"
        );

        large.finish(true);
        drop(small); // e.g. failed, or abandoned by the client
        assert_eq!(pool.queued_tokens("localhost:19541"), Some(0));
        assert_eq!(pool.queued_tokens("localhost:19542"), Some(0));

        // No estimate, nothing queued.
        let (_, _, _, _, none) = pool
            .select_peer_queuing_tokens(None, 0)
            .await
            .expect("a peer");
        assert!(none.is_none());
    }

    /// An unresolvable name is an upstream error, as before.
    #[tokio::test]
    async fn an_unresolvable_target_is_an_error() {
        let pool = UpstreamPool::new(config("zentinel-test.invalid:19539"))
            .await
            .expect("pool");
        assert!(pool.select_peer(None).await.is_err());
    }
}

#[cfg(test)]
mod breaker_trial_tests {
    use super::*;
    use zentinel_common::types::{
        CircuitBreakerConfig, CircuitBreakerState, LoadBalancingAlgorithm,
    };
    use zentinel_config::{ConnectionPoolConfig, HttpVersionConfig, UpstreamTimeouts};

    const TARGET: &str = "127.0.0.1:19540";

    /// One target whose breaker opens on a single failure and is half-open
    /// the moment it is asked again.
    async fn pool() -> UpstreamPool {
        let config = UpstreamConfig {
            id: "breaker-test".to_string(),
            targets: vec![zentinel_config::UpstreamTarget {
                address: TARGET.to_string(),
                weight: 1,
                max_requests: None,
                metadata: HashMap::new(),
            }],
            load_balancing: LoadBalancingAlgorithm::RoundRobin,
            sticky_session: None,
            health_check: None,
            connection_pool: ConnectionPoolConfig::default(),
            circuit_breaker: Some(CircuitBreakerConfig {
                failure_threshold: 1,
                success_threshold: 1,
                timeout_seconds: 0,
                half_open_max_requests: 1,
            }),
            timeouts: UpstreamTimeouts::default(),
            tls: None,
            http_version: HttpVersionConfig::default(),
            discovery: None,
        };
        UpstreamPool::new(config).await.expect("pool")
    }

    #[tokio::test]
    async fn a_shadow_target_is_selected_while_the_breaker_is_closed() {
        let pool = pool().await;
        assert!(pool.select_shadow_target(None).await.is_ok());
        assert_eq!(
            pool.circuit_breaker_state(TARGET).await,
            Some(CircuitBreakerState::Closed)
        );
    }

    /// A shadow request reports no result. Asking the breaker on its behalf
    /// would end the open period, and in half-open state take a trial slot
    /// nothing gives back.
    #[tokio::test]
    async fn a_shadow_selection_does_not_end_the_open_period() {
        let pool = pool().await;
        pool.report_result(TARGET, false).await;
        assert_eq!(
            pool.circuit_breaker_state(TARGET).await,
            Some(CircuitBreakerState::Open)
        );

        assert!(pool.select_shadow_target(None).await.is_err());
        assert_eq!(
            pool.circuit_breaker_state(TARGET).await,
            Some(CircuitBreakerState::Open),
            "the shadow request ended the open period"
        );
    }

    /// The request that ends the open period holds no slot; the next one is a
    /// trial and does.
    #[tokio::test]
    async fn only_a_trial_request_is_given_a_ticket() {
        let pool = pool().await;
        let (_, _, closed, _) = pool.select_peer_with_metadata(None).await.expect("a peer");
        assert!(closed.is_none(), "a closed breaker has no slots");

        pool.report_result(TARGET, false).await;
        let (_, _, first, _) = pool.select_peer_with_metadata(None).await.expect("a peer");
        assert!(first.is_none(), "it ended the open period");
        let (_, _, trial, _) = pool.select_peer_with_metadata(None).await.expect("a peer");
        let trial = trial.expect("a trial holds a slot");
        pool.release_half_open_slot(trial).await;
    }

    #[tokio::test]
    async fn no_shadow_target_is_selected_while_the_breaker_is_half_open() {
        let pool = pool().await;
        pool.report_result(TARGET, false).await;
        // The first real request after the open period is the trial.
        assert!(pool.select_peer(None).await.is_ok());
        assert_eq!(
            pool.circuit_breaker_state(TARGET).await,
            Some(CircuitBreakerState::HalfOpen)
        );

        assert!(pool.select_shadow_target(None).await.is_err());
    }
}

#[cfg(test)]
mod reported_target_tests {
    use super::*;
    use pingora_core::upstreams::peer::Peer;
    use std::net::SocketAddr;
    use zentinel_common::types::{
        CircuitBreakerConfig, CircuitBreakerState, LoadBalancingAlgorithm,
    };
    use zentinel_config::{ConnectionPoolConfig, HttpVersionConfig, UpstreamTimeouts};

    /// Hostname targets whose breakers open on `failure_threshold` failures
    /// and stay open.
    async fn pool(targets: &[&str], failure_threshold: u32) -> UpstreamPool {
        let config = UpstreamConfig {
            id: "reported-target-test".to_string(),
            targets: targets
                .iter()
                .map(|address| zentinel_config::UpstreamTarget {
                    address: (*address).to_string(),
                    weight: 1,
                    max_requests: None,
                    metadata: HashMap::new(),
                })
                .collect(),
            load_balancing: LoadBalancingAlgorithm::RoundRobin,
            sticky_session: None,
            health_check: None,
            connection_pool: ConnectionPoolConfig::default(),
            circuit_breaker: Some(CircuitBreakerConfig {
                failure_threshold,
                success_threshold: 1,
                timeout_seconds: 300,
                half_open_max_requests: 1,
            }),
            timeouts: UpstreamTimeouts::default(),
            tls: None,
            http_version: HttpVersionConfig::default(),
            discovery: None,
        };
        UpstreamPool::new(config).await.expect("pool")
    }

    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    /// The target a selection returns is the configured one, not the address
    /// the peer connects to, and each selection returns its own: a retry that
    /// selects another target reports under that one.
    #[tokio::test]
    async fn a_selection_returns_the_configured_target_it_was_made_for() {
        let (first, second) = ("a.example:19541", "b.example:19542");
        let pool = pool(&[first, second], 1).await;
        pool.resolver
            .store(first, vec![addr("192.0.2.1:19541")].into());
        pool.resolver
            .store(second, vec![addr("192.0.2.2:19542")].into());

        let (peer, _, _, target) = pool.select_peer_with_metadata(None).await.expect("a peer");
        assert_eq!(target, first);
        assert_eq!(peer.address().to_string(), "192.0.2.1:19541");

        let (peer, _, _, target) = pool.select_peer_with_metadata(None).await.expect("a peer");
        assert_eq!(target, second);
        assert_eq!(peer.address().to_string(), "192.0.2.2:19542");

        pool.report_result(&target, false).await;
        assert_eq!(
            pool.circuit_breaker_state(second).await,
            Some(CircuitBreakerState::Open)
        );
        assert_eq!(
            pool.circuit_breaker_state(first).await,
            Some(CircuitBreakerState::Closed)
        );
    }

    /// A success reported under the returned target leaves the balancer's
    /// health table with the configured target only. Reported under the
    /// address it resolved to, it added a row of its own, which counted as a
    /// healthy target of the upstream whatever the configured one's state.
    #[tokio::test]
    async fn a_success_leaves_only_configured_targets_in_the_balancer() {
        let name = "a.example:19544";
        let pool = pool(&[name], 5).await;
        pool.resolver
            .store(name, vec![addr("192.0.2.1:19544")].into());

        let (_, _, _, target) = pool.select_peer_with_metadata(None).await.expect("a peer");
        pool.report_result_with_latency(&target, true, Some(Duration::from_millis(5)))
            .await;

        assert_eq!(pool.load_balancer.healthy_targets().await, vec![name]);
        assert!(pool.has_healthy_targets().await);
    }

    /// Every target held open by its circuit breaker leaves nothing to select:
    /// that is "no healthy upstream" (answered 503), not a generic upstream
    /// error (answered 500).
    #[tokio::test]
    async fn every_breaker_open_is_no_healthy_upstream() {
        let targets = ["127.0.0.1:19545", "127.0.0.1:19546"];
        let pool = pool(&targets, 1).await;
        for target in targets {
            pool.report_result(target, false).await;
            assert_eq!(
                pool.circuit_breaker_state(target).await,
                Some(CircuitBreakerState::Open)
            );
        }

        match pool.select_peer_with_metadata(None).await {
            Err(ZentinelError::NoHealthyUpstream) => {}
            Err(other) => panic!("expected NoHealthyUpstream, got {other:?}"),
            Ok((peer, ..)) => panic!("selected {} past an open breaker", peer.address()),
        }
    }

    /// One name, several addresses, one breaker: the failures of the name's
    /// addresses count together against the configured target.
    #[tokio::test]
    async fn the_addresses_of_one_name_share_the_breaker_of_its_target() {
        let name = "multi.example:19543";
        let (one, two) = (addr("192.0.2.1:19543"), addr("192.0.2.2:19543"));
        let pool = pool(&[name], 2).await;
        pool.resolver.store(name, vec![one, two].into());

        let (peer, _, _, target) = pool.select_peer_with_metadata(None).await.expect("a peer");
        assert_eq!(peer.address().to_string(), one.to_string());
        pool.report_result(&target, false).await;
        assert!(pool.connect_failed(one), "the name has another address");
        assert_eq!(
            pool.circuit_breaker_state(name).await,
            Some(CircuitBreakerState::Closed)
        );

        let (peer, _, _, target) = pool.select_peer_with_metadata(None).await.expect("a peer");
        assert_eq!(peer.address().to_string(), two.to_string());
        pool.report_result_with_latency(&target, false, None).await;
        assert_eq!(
            pool.circuit_breaker_state(name).await,
            Some(CircuitBreakerState::Open),
            "a failure at each address of the name is two failures of the target"
        );
    }
}
