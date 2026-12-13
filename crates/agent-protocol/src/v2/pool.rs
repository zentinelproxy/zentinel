//! Agent connection pool for Protocol v2.
//!
//! This module provides a production-ready connection pool for managing
//! multiple connections to agents with:
//!
//! - **Connection pooling**: Maintain multiple connections per agent
//! - **Load balancing**: Round-robin, least-connections, or health-based routing
//! - **Health tracking**: Route requests based on agent health
//! - **Automatic reconnection**: Reconnect failed connections
//! - **Graceful shutdown**: Drain connections before closing

use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use dashmap::DashMap;
use tokio::sync::{RwLock, Semaphore};
use tracing::{debug, info, trace, warn};

use crate::v2::client::{
    AgentClientV2, AgentTlsOptions, CancelReason, ConfigUpdateCallback, MetricsCallback,
};
use crate::v2::control::ConfigUpdateType;
use crate::v2::observability::{ConfigPusher, ConfigUpdateHandler, MetricsCollector};
use crate::v2::pending::InFlight;
use crate::v2::protocol_metrics::ProtocolMetrics;
use crate::v2::reverse::ReverseConnectionClient;
use crate::v2::uds::{AgentClientV2Uds, DEFAULT_CONNECT_TIMEOUT};
use crate::v2::AgentCapabilities;
use crate::{
    AgentProtocolError, AgentResponse, GuardrailInspectEvent, RequestBodyChunkEvent,
    RequestCompleteEvent, RequestHeadersEvent, ResponseBodyChunkEvent, ResponseHeadersEvent,
    WebSocketFrameEvent,
};

/// Channel buffer size for all transports.
///
/// This is aligned across UDS, gRPC, and reverse connections to ensure
/// consistent backpressure behavior. A smaller buffer (64 vs 1024) means
/// backpressure kicks in earlier, preventing memory buildup under load.
///
/// The value 64 balances:
/// - Small enough to apply backpressure before memory issues
/// - Large enough to handle burst traffic without blocking
pub const CHANNEL_BUFFER_SIZE: usize = 64;

/// Load balancing strategy for the connection pool.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LoadBalanceStrategy {
    /// Round-robin across all healthy connections
    #[default]
    RoundRobin,
    /// Route to connection with fewest in-flight requests
    LeastConnections,
    /// Route based on health score (prefer healthier agents)
    HealthBased,
    /// Random selection
    Random,
}

/// Flow control behavior when an agent signals it cannot accept requests.
///
/// When an agent sends a flow control "pause" signal, this determines
/// whether requests should fail immediately or be allowed through.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FlowControlMode {
    /// Fail requests when agent is paused (default, safer).
    ///
    /// Returns `AgentProtocolError::FlowControlPaused` immediately.
    /// Use this when you want strict backpressure and can handle
    /// the error at the caller (e.g., return 503 to client).
    #[default]
    FailClosed,

    /// Allow requests through even when agent is paused.
    ///
    /// Requests proceed without agent processing. Use this when
    /// agent processing is optional (e.g., logging, analytics)
    /// and you prefer availability over consistency.
    FailOpen,

    /// Queue requests briefly, then fail if still paused.
    ///
    /// Waits up to `flow_control_wait_timeout` for the agent to
    /// resume before failing. Useful for transient pauses.
    WaitAndRetry,
}

/// A sticky session entry tracking connection affinity for long-lived streams.
///
/// Used for WebSocket connections, Server-Sent Events, long-polling, and other
/// streaming scenarios where the same agent connection should be used for the
/// entire stream lifetime.
struct StickySession {
    /// The connection to use for this session
    connection: Arc<PooledConnection>,
    /// Agent ID for this session
    agent_id: String,
    /// When the session was created
    created_at: Instant,
    /// When the session was last accessed
    last_accessed: AtomicU64,
}

impl std::fmt::Debug for StickySession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StickySession")
            .field("agent_id", &self.agent_id)
            .field("created_at", &self.created_at)
            .finish_non_exhaustive()
    }
}

/// Configuration for the agent connection pool.
#[derive(Debug, Clone)]
pub struct AgentPoolConfig {
    /// Number of connections to maintain per agent
    pub connections_per_agent: usize,
    /// Load balancing strategy
    pub load_balance_strategy: LoadBalanceStrategy,
    /// Longest a new connection waits for the agent to accept it and answer
    /// the handshake (#599). The configuration delivered after the
    /// handshake has its own wait, the longer of `request_timeout` and five
    /// seconds.
    pub connect_timeout: Duration,
    /// Request timeout
    pub request_timeout: Duration,
    /// Time between reconnection attempts
    pub reconnect_interval: Duration,
    /// Maximum reconnection attempts before marking agent unhealthy
    pub max_reconnect_attempts: usize,
    /// Time to wait for in-flight requests during shutdown
    pub drain_timeout: Duration,
    /// Maximum concurrent requests per connection
    pub max_concurrent_per_connection: usize,
    /// Health check interval
    pub health_check_interval: Duration,
    /// Channel buffer size for all transports.
    ///
    /// Controls backpressure behavior. Smaller values (16-64) apply
    /// backpressure earlier, preventing memory buildup. Larger values
    /// (128-256) handle burst traffic better but use more memory.
    ///
    /// Default: 64
    pub channel_buffer_size: usize,
    /// Flow control behavior when an agent signals it cannot accept requests.
    ///
    /// Default: `FlowControlMode::FailClosed`
    pub flow_control_mode: FlowControlMode,
    /// Timeout for `FlowControlMode::WaitAndRetry` before failing.
    ///
    /// Only used when `flow_control_mode` is `WaitAndRetry`.
    /// Default: 100ms
    pub flow_control_wait_timeout: Duration,
    /// Timeout for sticky sessions before they expire.
    ///
    /// Sticky sessions are used for long-lived streaming connections
    /// (WebSocket, SSE, long-polling) to ensure the same agent connection
    /// is used for the entire stream lifetime.
    ///
    /// Set to None to disable automatic expiry (sessions only cleared explicitly).
    ///
    /// Default: 5 minutes
    pub sticky_session_timeout: Option<Duration>,
    /// Idle TTL for correlation affinity entries (headers → body chunk routing).
    ///
    /// Affinities are cleared explicitly when a request completes; this TTL is
    /// the backstop that reclaims entries for requests that never complete
    /// (client disconnects, cancellations, proxy-side errors).
    ///
    /// Default: 5 minutes
    pub correlation_affinity_ttl: Duration,
    /// Maximum number of correlation affinity entries.
    ///
    /// When the map is full, new affinities are dropped (counted in
    /// `affinity_rejections_total`); body chunks for those requests fall back
    /// to normal connection selection instead of pinned routing.
    ///
    /// Default: 100_000
    pub max_correlation_affinities: usize,
    /// How long a connection may go unused before maintenance closes it.
    ///
    /// Only connections beyond `min_connections_per_agent` are closed, and
    /// only when nothing holds them (no request in flight, no sticky session
    /// or correlation affinity pinned to them). With idle cleanup on, the
    /// pool grows back towards `connections_per_agent` when every remaining
    /// connection has a request in flight.
    ///
    /// `None` keeps every connection open: the pool holds
    /// `connections_per_agent` connections per agent at all times.
    ///
    /// Default: `None`
    pub idle_timeout: Option<Duration>,
    /// Connections per agent that idle cleanup never goes below.
    ///
    /// Only used when `idle_timeout` is set. Capped at
    /// `connections_per_agent`; at least one connection is always kept.
    ///
    /// Default: 1
    pub min_connections_per_agent: usize,
}

impl Default for AgentPoolConfig {
    fn default() -> Self {
        Self {
            connections_per_agent: 4,
            load_balance_strategy: LoadBalanceStrategy::RoundRobin,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            request_timeout: Duration::from_secs(30),
            reconnect_interval: Duration::from_secs(5),
            max_reconnect_attempts: 3,
            drain_timeout: Duration::from_secs(30),
            max_concurrent_per_connection: 100,
            health_check_interval: Duration::from_secs(10),
            channel_buffer_size: CHANNEL_BUFFER_SIZE,
            flow_control_mode: FlowControlMode::FailClosed,
            flow_control_wait_timeout: Duration::from_millis(100),
            sticky_session_timeout: Some(Duration::from_secs(5 * 60)), // 5 minutes
            correlation_affinity_ttl: Duration::from_secs(5 * 60),
            max_correlation_affinities: 100_000,
            idle_timeout: None,
            min_connections_per_agent: 1,
        }
    }
}

/// Connection affinity entry: pins body chunks of a request to the same
/// connection that received its headers.
struct AffinityEntry {
    connection: Arc<PooledConnection>,
    created_at: Instant,
    /// Milliseconds since `created_at` of the last access.
    last_accessed: AtomicU64,
}

impl AffinityEntry {
    fn new(connection: Arc<PooledConnection>) -> Self {
        Self {
            connection,
            created_at: Instant::now(),
            last_accessed: AtomicU64::new(0),
        }
    }

    fn touch(&self) {
        let offset = self.created_at.elapsed().as_millis() as u64;
        self.last_accessed.store(offset, Ordering::Relaxed);
    }

    fn is_expired(&self, ttl: Duration) -> bool {
        let last =
            self.created_at + Duration::from_millis(self.last_accessed.load(Ordering::Relaxed));
        last.elapsed() > ttl
    }
}

impl StickySession {
    fn new(agent_id: String, connection: Arc<PooledConnection>) -> Self {
        Self {
            connection,
            agent_id,
            created_at: Instant::now(),
            last_accessed: AtomicU64::new(0),
        }
    }

    fn touch(&self) {
        let offset = self.created_at.elapsed().as_millis() as u64;
        self.last_accessed.store(offset, Ordering::Relaxed);
    }

    fn last_accessed(&self) -> Instant {
        let offset_ms = self.last_accessed.load(Ordering::Relaxed);
        self.created_at + Duration::from_millis(offset_ms)
    }

    fn is_expired(&self, timeout: Duration) -> bool {
        self.last_accessed().elapsed() > timeout
    }
}

/// Transport layer for v2 agent connections.
///
/// Supports gRPC, Unix Domain Socket, and reverse connections.
///
/// # Cancel Safety
///
/// Every `send_*` method is cancel safe, as it is on the client each variant
/// wraps.
pub enum V2Transport {
    /// gRPC over HTTP/2
    Grpc(AgentClientV2),
    /// Binary protocol over Unix Domain Socket
    Uds(AgentClientV2Uds),
    /// Reverse connection (agent connected to proxy)
    Reverse(ReverseConnectionClient),
}

impl V2Transport {
    /// Check if the transport is connected.
    pub async fn is_connected(&self) -> bool {
        match self {
            V2Transport::Grpc(client) => client.is_connected().await,
            V2Transport::Uds(client) => client.is_connected().await,
            V2Transport::Reverse(client) => client.is_connected().await,
        }
    }

    /// Check if the transport can accept new requests.
    ///
    /// Returns false if the agent has sent a flow control pause signal.
    pub async fn can_accept_requests(&self) -> bool {
        match self {
            V2Transport::Grpc(client) => client.can_accept_requests().await,
            V2Transport::Uds(client) => client.can_accept_requests().await,
            V2Transport::Reverse(client) => client.can_accept_requests().await,
        }
    }

    /// Get negotiated capabilities.
    pub async fn capabilities(&self) -> Option<AgentCapabilities> {
        match self {
            V2Transport::Grpc(client) => client.capabilities().await,
            V2Transport::Uds(client) => client.capabilities().await,
            V2Transport::Reverse(client) => client.capabilities().await,
        }
    }

    /// Send a request headers event.
    pub async fn send_request_headers(
        &self,
        correlation_id: &str,
        event: &RequestHeadersEvent,
    ) -> Result<AgentResponse, AgentProtocolError> {
        match self {
            V2Transport::Grpc(client) => client.send_request_headers(correlation_id, event).await,
            V2Transport::Uds(client) => client.send_request_headers(correlation_id, event).await,
            V2Transport::Reverse(client) => {
                client.send_request_headers(correlation_id, event).await
            }
        }
    }

    /// Send a request body chunk event.
    pub async fn send_request_body_chunk(
        &self,
        correlation_id: &str,
        event: &RequestBodyChunkEvent,
    ) -> Result<AgentResponse, AgentProtocolError> {
        match self {
            V2Transport::Grpc(client) => {
                client.send_request_body_chunk(correlation_id, event).await
            }
            V2Transport::Uds(client) => client.send_request_body_chunk(correlation_id, event).await,
            V2Transport::Reverse(client) => {
                client.send_request_body_chunk(correlation_id, event).await
            }
        }
    }

    /// Send a response headers event.
    pub async fn send_response_headers(
        &self,
        correlation_id: &str,
        event: &ResponseHeadersEvent,
    ) -> Result<AgentResponse, AgentProtocolError> {
        match self {
            V2Transport::Grpc(client) => client.send_response_headers(correlation_id, event).await,
            V2Transport::Uds(client) => client.send_response_headers(correlation_id, event).await,
            V2Transport::Reverse(client) => {
                client.send_response_headers(correlation_id, event).await
            }
        }
    }

    /// Send a response body chunk event.
    pub async fn send_response_body_chunk(
        &self,
        correlation_id: &str,
        event: &ResponseBodyChunkEvent,
    ) -> Result<AgentResponse, AgentProtocolError> {
        match self {
            V2Transport::Grpc(client) => {
                client.send_response_body_chunk(correlation_id, event).await
            }
            V2Transport::Uds(client) => {
                client.send_response_body_chunk(correlation_id, event).await
            }
            V2Transport::Reverse(client) => {
                client.send_response_body_chunk(correlation_id, event).await
            }
        }
    }

    /// Send a request-complete event (terminates per-request agent state).
    pub async fn send_request_complete(
        &self,
        correlation_id: &str,
        event: &RequestCompleteEvent,
    ) -> Result<(), AgentProtocolError> {
        match self {
            V2Transport::Grpc(client) => client.send_request_complete(correlation_id, event).await,
            V2Transport::Uds(client) => client
                .send_request_complete(correlation_id, event)
                .await
                .map(|_| ()),
            V2Transport::Reverse(client) => {
                client.send_request_complete(correlation_id, event).await
            }
        }
    }

    /// Send a WebSocket frame event.
    ///
    /// Not over gRPC: the gRPC `AgentResponse` message has no WebSocket
    /// decision, so an agent's answer to a frame could not be carried back.
    /// The zentinel-config crate refuses a configuration in which such an
    /// agent subscribes to frames (`validate_websocket_frame_transports` in
    /// `crates/config/src/validation.rs`); relax both together.
    pub async fn send_websocket_frame(
        &self,
        correlation_id: &str,
        event: &WebSocketFrameEvent,
    ) -> Result<AgentResponse, AgentProtocolError> {
        match self {
            V2Transport::Grpc(_client) => Err(AgentProtocolError::InvalidMessage(
                "WebSocketFrame events are not yet supported via gRPC".to_string(),
            )),
            V2Transport::Uds(client) => client.send_websocket_frame(correlation_id, event).await,
            V2Transport::Reverse(client) => {
                client.send_websocket_frame(correlation_id, event).await
            }
        }
    }

    /// Send a guardrail inspect event.
    ///
    /// Not over gRPC: the gRPC `AgentResponse` message has no field for the
    /// guardrail's answer (`routing_metadata["guardrail_response"]` on the
    /// Unix socket), so an agent's answer could not be carried back, and the
    /// gRPC client has no call for the event. Nor over a reverse connection,
    /// which no configuration uses for a guardrail. The zentinel-config crate
    /// refuses a configuration in which an enabled guardrail names a gRPC
    /// agent (`validate_guardrail_agent_transports` in
    /// `crates/config/src/validation.rs`); relax both together.
    pub async fn send_guardrail_inspect(
        &self,
        correlation_id: &str,
        event: &GuardrailInspectEvent,
    ) -> Result<AgentResponse, AgentProtocolError> {
        match self {
            V2Transport::Grpc(_client) => Err(AgentProtocolError::InvalidMessage(
                "GuardrailInspect events are not yet supported via gRPC".to_string(),
            )),
            V2Transport::Uds(client) => client.send_guardrail_inspect(correlation_id, event).await,
            V2Transport::Reverse(_client) => Err(AgentProtocolError::InvalidMessage(
                "GuardrailInspect events are not yet supported via reverse connections".to_string(),
            )),
        }
    }

    /// Cancel a specific request.
    pub async fn cancel_request(
        &self,
        correlation_id: &str,
        reason: CancelReason,
    ) -> Result<(), AgentProtocolError> {
        match self {
            V2Transport::Grpc(client) => client.cancel_request(correlation_id, reason).await,
            V2Transport::Uds(client) => client.cancel_request(correlation_id, reason).await,
            V2Transport::Reverse(client) => client.cancel_request(correlation_id, reason).await,
        }
    }

    /// Cancel all in-flight requests.
    pub async fn cancel_all(&self, reason: CancelReason) -> Result<usize, AgentProtocolError> {
        match self {
            V2Transport::Grpc(client) => client.cancel_all(reason).await,
            V2Transport::Uds(client) => client.cancel_all(reason).await,
            V2Transport::Reverse(client) => client.cancel_all(reason).await,
        }
    }

    /// Close the transport.
    pub async fn close(&self) -> Result<(), AgentProtocolError> {
        match self {
            V2Transport::Grpc(client) => client.close().await,
            V2Transport::Uds(client) => client.close().await,
            V2Transport::Reverse(client) => client.close().await,
        }
    }

    /// Get agent ID.
    pub fn agent_id(&self) -> &str {
        match self {
            V2Transport::Grpc(client) => client.agent_id(),
            V2Transport::Uds(client) => client.agent_id(),
            V2Transport::Reverse(client) => client.agent_id(),
        }
    }
}

/// A pooled connection to an agent.
struct PooledConnection {
    client: V2Transport,
    created_at: Instant,
    /// Milliseconds since created_at when last used (avoids RwLock in hot path)
    last_used_offset_ms: AtomicU64,
    in_flight: AtomicU64,
    request_count: AtomicU64,
    error_count: AtomicU64,
    consecutive_errors: AtomicU64,
    concurrency_limiter: Semaphore,
    /// Cached health state - updated by background maintenance, read in hot path
    healthy_cached: AtomicBool,
    /// Whether the connection itself still works: it is connected and has
    /// not failed repeatedly. Updated by maintenance with `healthy_cached`.
    ///
    /// A connection can work and still not be selected, because its agent
    /// asked for a pause or reported itself unhealthy. Such a connection is
    /// kept, not replaced, so that the agent's resume or recovery on it
    /// brings it back (#904).
    live_cached: AtomicBool,
}

impl PooledConnection {
    fn new(client: V2Transport, max_concurrent: usize) -> Self {
        Self {
            client,
            created_at: Instant::now(),
            last_used_offset_ms: AtomicU64::new(0),
            in_flight: AtomicU64::new(0),
            request_count: AtomicU64::new(0),
            error_count: AtomicU64::new(0),
            consecutive_errors: AtomicU64::new(0),
            concurrency_limiter: Semaphore::new(max_concurrent),
            healthy_cached: AtomicBool::new(true), // Assume healthy until proven otherwise
            live_cached: AtomicBool::new(true),
        }
    }

    fn in_flight(&self) -> u64 {
        self.in_flight.load(Ordering::Relaxed)
    }

    /// Count a failed call against this connection. Returns the number of
    /// calls that have failed in a row on it, this one included, or 0 if this
    /// call did not extend the run.
    ///
    /// A call refused for the size of its message (`MessageTooLarge`) is not
    /// a failure of the connection: the message never reached the agent, and
    /// the connection is as good as it was. It is not counted in `error_count`,
    /// the numerator of `error_rate` (the key health-based selection sorts on),
    /// neither adds to the run of failures nor ends it, and returns 0, so the
    /// caller does not act on a run it did not extend. It still counts as a
    /// request in `request_count`, so it does not raise the error rate. The
    /// pool's `total_errors`, which only reports, counts it.
    fn record_error(&self, error: &AgentProtocolError) -> u64 {
        if matches!(error, AgentProtocolError::MessageTooLarge { .. }) {
            return 0;
        }
        self.error_count.fetch_add(1, Ordering::Relaxed);
        self.consecutive_errors.fetch_add(1, Ordering::Relaxed) + 1
    }

    fn error_rate(&self) -> f64 {
        let requests = self.request_count.load(Ordering::Relaxed);
        let errors = self.error_count.load(Ordering::Relaxed);
        if requests == 0 {
            0.0
        } else {
            errors as f64 / requests as f64
        }
    }

    /// Fast health check using cached state (no async, no I/O).
    /// Updated by background maintenance task.
    #[inline]
    fn is_healthy_cached(&self) -> bool {
        self.healthy_cached.load(Ordering::Acquire)
    }

    /// Whether the connection itself still works, as maintenance last found.
    #[inline]
    fn is_live_cached(&self) -> bool {
        self.live_cached.load(Ordering::Acquire)
    }

    /// Full health check with I/O - only called by maintenance task.
    ///
    /// Updates both cached states: `live` (the connection works) and
    /// `healthy` (it works and the agent takes requests on it). Returns the
    /// latter.
    async fn check_and_update_health(&self) -> bool {
        let connected = self.client.is_connected().await;
        let low_errors = self.consecutive_errors.load(Ordering::Relaxed) < 3;
        let can_accept = self.client.can_accept_requests().await;

        let live = connected && low_errors;
        let healthy = live && can_accept;
        self.live_cached.store(live, Ordering::Release);
        self.healthy_cached.store(healthy, Ordering::Release);
        healthy
    }

    /// Record that this connection was just used.
    #[inline]
    fn touch(&self) {
        let offset = self.created_at.elapsed().as_millis() as u64;
        self.last_used_offset_ms.store(offset, Ordering::Relaxed);
    }

    /// Get the last used time.
    fn last_used(&self) -> Instant {
        let offset_ms = self.last_used_offset_ms.load(Ordering::Relaxed);
        self.created_at + Duration::from_millis(offset_ms)
    }
}

/// Statistics for a single agent in the pool.
#[derive(Debug, Clone)]
pub struct AgentPoolStats {
    /// Agent identifier
    pub agent_id: String,
    /// Number of active connections
    pub active_connections: usize,
    /// Number of healthy connections
    pub healthy_connections: usize,
    /// Total in-flight requests across all connections
    pub total_in_flight: u64,
    /// Total requests processed
    pub total_requests: u64,
    /// Total errors
    pub total_errors: u64,
    /// Average error rate
    pub error_rate: f64,
    /// Whether the agent is considered healthy
    pub is_healthy: bool,
}

/// An agent entry in the pool.
struct AgentEntry {
    endpoint: String,
    /// TLS settings applied to every (re)connection of this agent.
    tls: Option<AgentTlsOptions>,
    /// Connections are rarely modified (only on reconnect), so RwLock is acceptable here.
    /// The hot-path reads use try_read() to avoid blocking.
    connections: RwLock<Vec<Arc<PooledConnection>>>,
    capabilities: RwLock<Option<AgentCapabilities>>,
    round_robin_index: AtomicUsize,
    reconnect_attempts: AtomicUsize,
    /// Stored as millis since UNIX_EPOCH to avoid RwLock
    last_reconnect_attempt_ms: AtomicU64,
    /// Cached aggregate health - true if any connection is healthy
    healthy: AtomicBool,
    /// Configuration delivered on every connection to this agent (#593).
    config: Option<serde_json::Value>,
}

/// Largest interval between reconnection attempts.
///
/// Reached after five consecutive failures at the default five-second
/// interval. An agent that has been down for a day is still retried every two
/// minutes rather than abandoned.
const MAX_RECONNECT_BACKOFF: Duration = Duration::from_secs(120);

impl AgentEntry {
    fn new(
        endpoint: String,
        config: Option<serde_json::Value>,
        tls: Option<AgentTlsOptions>,
    ) -> Self {
        Self {
            endpoint,
            config,
            tls,
            connections: RwLock::new(Vec::new()),
            capabilities: RwLock::new(None),
            round_robin_index: AtomicUsize::new(0),
            reconnect_attempts: AtomicUsize::new(0),
            last_reconnect_attempt_ms: AtomicU64::new(0),
            healthy: AtomicBool::new(true),
        }
    }

    /// Check if enough time has passed since last reconnect attempt.
    /// Whether enough time has passed to try connecting again.
    ///
    /// The interval grows with consecutive failures and is capped, so an agent
    /// that has been unreachable for hours is still retried -- just not every
    /// few seconds. Without the cap this would drift into never; without the
    /// backoff, a permanently misconfigured endpoint would be dialled forever
    /// at full rate.
    fn should_reconnect(&self, interval: Duration) -> bool {
        let last_ms = self.last_reconnect_attempt_ms.load(Ordering::Relaxed);
        if last_ms == 0 {
            return true;
        }
        let failures = self.reconnect_attempts.load(Ordering::Relaxed) as u32;
        let interval = interval.saturating_mul(2u32.saturating_pow(failures.min(5)));
        let interval = interval.min(MAX_RECONNECT_BACKOFF);
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        now_ms.saturating_sub(last_ms) > interval.as_millis() as u64
    }

    /// Record that a reconnect attempt was made.
    fn mark_reconnect_attempt(&self) {
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        self.last_reconnect_attempt_ms
            .store(now_ms, Ordering::Relaxed);
    }
}

/// Agent connection pool for managing multiple connections to external processing agents.
///
/// `AgentPool` provides production-ready connection pooling, load balancing, health tracking,
/// automatic reconnection, and metrics collection for robust agent communication.
///
/// # Features
///
/// - **Connection pooling**: Maintains multiple connections per agent for better throughput
/// - **Load balancing**: Routes requests using round-robin, least-connections, or health-based strategies
/// - **Health monitoring**: Tracks agent health and routes requests to healthy connections
/// - **Automatic reconnection**: Reconnects failed connections transparently
/// - **Flow control**: Manages backpressure and request queuing
/// - **Metrics**: Collects detailed metrics on performance and health
/// - **Configuration management**: Distributes config updates to agents
///
/// # Performance
///
/// Uses `DashMap` for lock-free reads in the hot path. Agent lookup is O(1)
/// without contention. Connection selection uses cached health state to avoid
/// async I/O per request.
///
/// # Cancel Safety
///
/// Every `send_*` method is cancel safe. A call that is dropped before the
/// agent has answered, for example by an outer timeout, gives back its
/// concurrency permit, its connection's in-flight count and its share of the
/// `in_flight_requests` gauge, and its transport removes its entry from the
/// calls waiting for a response. A response that arrives afterwards is
/// discarded. The outcome of a dropped call is not recorded in the connection's
/// request and error counts.
///
/// # Example
///
/// ```rust,ignore
/// use std::time::Duration;
/// use zentinel_agent_protocol::v2::{AgentPool, AgentPoolConfig, LoadBalanceStrategy};
/// use zentinel_agent_protocol::RequestHeadersEvent;
///
/// // Create pool with custom config
/// let config = AgentPoolConfig {
///     connections_per_agent: 4,
///     load_balance_strategy: LoadBalanceStrategy::LeastConnections,
///     health_check_interval: Duration::from_secs(30),
///     ..Default::default()
/// };
/// let pool = AgentPool::with_config(config);
///
/// // Add agent with Unix domain socket endpoint
/// pool.add_agent("waf", "unix:/tmp/waf.sock").await?;
///
/// // Send request headers to an agent
/// let response = pool.send_request_headers("waf", "correlation-123", &headers).await?;
/// ```
pub struct AgentPool {
    config: AgentPoolConfig,
    /// Lock-free concurrent map for agent lookup.
    /// Reads (select_connection) are lock-free. Writes (add/remove agent) shard-lock.
    agents: DashMap<String, Arc<AgentEntry>>,
    total_requests: AtomicU64,
    total_errors: AtomicU64,
    /// Shared metrics collector for all agents
    metrics_collector: Arc<MetricsCollector>,
    /// Callback used to record metrics from clients
    metrics_callback: MetricsCallback,
    /// Config pusher for distributing config updates to agents
    config_pusher: Arc<ConfigPusher>,
    /// Handler for config update requests from agents
    config_update_handler: Arc<ConfigUpdateHandler>,
    /// Callback used to handle config updates from clients
    config_update_callback: ConfigUpdateCallback,
    /// Protocol-level metrics (proxy-side instrumentation)
    protocol_metrics: Arc<ProtocolMetrics>,
    /// Connection affinity: correlation_id → connection used for headers.
    /// Ensures body chunks go to the same connection as headers for streaming.
    /// Bounded by `max_correlation_affinities`; idle entries reclaimed by the
    /// maintenance task after `correlation_affinity_ttl`.
    correlation_affinity: DashMap<String, AffinityEntry>,
    /// Whether the affinity map is currently at capacity (for one-shot warn).
    affinity_at_capacity: AtomicBool,
    /// Sticky sessions: session_id → session info for long-lived streams.
    /// Used for WebSocket, SSE, and long-polling connections.
    sticky_sessions: DashMap<String, StickySession>,
}

impl AgentPool {
    /// Create a new agent pool with default configuration.
    pub fn new() -> Self {
        Self::with_config(AgentPoolConfig::default())
    }

    /// Create a new agent pool with custom configuration.
    pub fn with_config(config: AgentPoolConfig) -> Self {
        let metrics_collector = Arc::new(MetricsCollector::new());
        let collector_clone = Arc::clone(&metrics_collector);

        // Create a callback that records metrics to the collector
        let metrics_callback: MetricsCallback = Arc::new(move |report| {
            collector_clone.record(&report);
        });

        // Create config pusher and handler
        let config_pusher = Arc::new(ConfigPusher::new());
        let config_update_handler = Arc::new(ConfigUpdateHandler::new());
        let handler_clone = Arc::clone(&config_update_handler);

        // Create a callback that handles config update requests from agents
        let config_update_callback: ConfigUpdateCallback = Arc::new(move |agent_id, request| {
            debug!(
                agent_id = %agent_id,
                request_id = %request.request_id,
                "Processing config update request from agent"
            );
            handler_clone.handle(request)
        });

        Self {
            config,
            agents: DashMap::new(),
            total_requests: AtomicU64::new(0),
            total_errors: AtomicU64::new(0),
            metrics_collector,
            metrics_callback,
            config_pusher,
            config_update_handler,
            config_update_callback,
            protocol_metrics: Arc::new(ProtocolMetrics::new()),
            correlation_affinity: DashMap::new(),
            affinity_at_capacity: AtomicBool::new(false),
            sticky_sessions: DashMap::new(),
        }
    }

    /// Get the protocol metrics for accessing proxy-side instrumentation.
    pub fn protocol_metrics(&self) -> &ProtocolMetrics {
        &self.protocol_metrics
    }

    /// Get an Arc to the protocol metrics.
    pub fn protocol_metrics_arc(&self) -> Arc<ProtocolMetrics> {
        Arc::clone(&self.protocol_metrics)
    }

    /// Get the metrics collector for accessing aggregated agent metrics.
    pub fn metrics_collector(&self) -> &MetricsCollector {
        &self.metrics_collector
    }

    /// Get an Arc to the metrics collector.
    ///
    /// This is useful for registering the collector with a MetricsManager.
    pub fn metrics_collector_arc(&self) -> Arc<MetricsCollector> {
        Arc::clone(&self.metrics_collector)
    }

    /// Export all agent metrics in Prometheus format.
    pub fn export_prometheus(&self) -> String {
        self.metrics_collector.export_prometheus()
    }

    /// Clear connection affinity for a correlation ID.
    ///
    /// Call this when a request is complete (after receiving final response)
    /// to free the affinity mapping. Entries that are never cleared are
    /// reclaimed by the maintenance task after `correlation_affinity_ttl`.
    pub fn clear_correlation_affinity(&self, correlation_id: &str) {
        if self.correlation_affinity.remove(correlation_id).is_some() {
            self.protocol_metrics
                .set_correlation_affinities(self.correlation_affinity.len() as u64);
        }
    }

    /// Store connection affinity for a correlation ID, enforcing the
    /// `max_correlation_affinities` bound.
    ///
    /// When the map is at capacity the affinity is dropped (body chunks fall
    /// back to normal connection selection) and the rejection is counted.
    fn store_correlation_affinity(&self, correlation_id: &str, conn: &Arc<PooledConnection>) {
        let at_capacity = self.correlation_affinity.len() >= self.config.max_correlation_affinities
            && !self.correlation_affinity.contains_key(correlation_id);

        if at_capacity {
            self.protocol_metrics.inc_affinity_rejections();
            if !self.affinity_at_capacity.swap(true, Ordering::Relaxed) {
                warn!(
                    max = self.config.max_correlation_affinities,
                    "Correlation affinity map at capacity; new requests fall back to \
                     normal connection selection for body chunks (counted in \
                     zentinel_agent_affinity_rejections_total)"
                );
            }
            return;
        }
        self.affinity_at_capacity.store(false, Ordering::Relaxed);

        self.correlation_affinity.insert(
            correlation_id.to_string(),
            AffinityEntry::new(Arc::clone(conn)),
        );
        self.protocol_metrics
            .set_correlation_affinities(self.correlation_affinity.len() as u64);
    }

    /// Remove correlation affinities idle longer than `correlation_affinity_ttl`.
    ///
    /// Returns the number of entries removed. Called by the maintenance task;
    /// removals indicate requests that ended without explicit cleanup.
    pub fn cleanup_expired_affinities(&self) -> usize {
        let ttl = self.config.correlation_affinity_ttl;
        // Count removals as they happen. Comparing lengths before and after
        // raced with requests adding affinities in between: the map could grow
        // during the sweep, the subtraction underflowed, and in a debug build
        // the panic took down the maintenance task and with it all agent
        // reconnection (release builds wrapped, reporting ~2^64 evictions).
        let mut removed = 0usize;
        self.correlation_affinity.retain(|_, entry| {
            let keep = !entry.is_expired(ttl);
            if !keep {
                removed += 1;
            }
            keep
        });

        if removed > 0 {
            debug!(
                removed = removed,
                remaining = self.correlation_affinity.len(),
                ttl_secs = ttl.as_secs(),
                "Reclaimed expired correlation affinities"
            );
            self.protocol_metrics.inc_affinity_evictions(removed as u64);
            self.protocol_metrics
                .set_correlation_affinities(self.correlation_affinity.len() as u64);
        }

        removed
    }

    /// Get the number of active correlation affinities.
    ///
    /// This is useful for monitoring and debugging.
    pub fn correlation_affinity_count(&self) -> usize {
        self.correlation_affinity.len()
    }

    // =========================================================================
    // Sticky Sessions
    // =========================================================================

    /// Create a sticky session for a long-lived streaming connection.
    ///
    /// Sticky sessions ensure that all requests for a given session use the
    /// same agent connection. This is essential for:
    /// - WebSocket connections
    /// - Server-Sent Events (SSE)
    /// - Long-polling
    /// - Any streaming scenario requiring connection affinity
    ///
    /// # Arguments
    ///
    /// * `session_id` - A unique identifier for this session (e.g., WebSocket connection ID)
    /// * `agent_id` - The agent to bind this session to
    ///
    /// # Returns
    ///
    /// Returns `Ok(())` if the session was created, or an error if the agent
    /// is not found or has no healthy connections.
    ///
    /// # Example
    ///
    /// ```ignore
    /// // When a WebSocket is established
    /// pool.create_sticky_session("ws-12345", "waf-agent").await?;
    ///
    /// // All subsequent messages use the same connection
    /// pool.send_request_with_sticky_session("ws-12345", &event).await?;
    ///
    /// // When the WebSocket closes
    /// pool.clear_sticky_session("ws-12345");
    /// ```
    pub fn create_sticky_session(
        &self,
        session_id: impl Into<String>,
        agent_id: &str,
    ) -> Result<(), AgentProtocolError> {
        let session_id = session_id.into();
        let conn = self.select_connection(agent_id)?;

        let session = StickySession::new(agent_id.to_string(), conn);
        session.touch();

        self.sticky_sessions.insert(session_id.clone(), session);

        debug!(
            session_id = %session_id,
            agent_id = %agent_id,
            "Created sticky session"
        );

        Ok(())
    }

    /// Get the connection for a sticky session (internal use).
    ///
    /// Returns the connection bound to this session, or None if the session
    /// doesn't exist or has expired.
    fn get_sticky_session_conn(&self, session_id: &str) -> Option<Arc<PooledConnection>> {
        let entry = self.sticky_sessions.get(session_id)?;

        // Check expiration if configured
        if let Some(timeout) = self.config.sticky_session_timeout {
            if entry.is_expired(timeout) {
                drop(entry); // Release the reference before removing
                self.sticky_sessions.remove(session_id);
                debug!(session_id = %session_id, "Sticky session expired");
                return None;
            }
        }

        entry.touch();
        Some(Arc::clone(&entry.connection))
    }

    /// Refresh a sticky session, updating its last-accessed time.
    ///
    /// Returns true if the session exists and was refreshed, false otherwise.
    pub fn refresh_sticky_session(&self, session_id: &str) -> bool {
        self.get_sticky_session_conn(session_id).is_some()
    }

    /// Check if a sticky session exists and is valid.
    pub fn has_sticky_session(&self, session_id: &str) -> bool {
        self.get_sticky_session_conn(session_id).is_some()
    }

    /// Clear a sticky session.
    ///
    /// Call this when a long-lived stream ends (WebSocket closed, SSE ended, etc.)
    pub fn clear_sticky_session(&self, session_id: &str) {
        if self.sticky_sessions.remove(session_id).is_some() {
            debug!(session_id = %session_id, "Cleared sticky session");
        }
    }

    /// Get the number of active sticky sessions.
    ///
    /// Useful for monitoring and debugging.
    pub fn sticky_session_count(&self) -> usize {
        self.sticky_sessions.len()
    }

    /// Get the agent ID bound to a sticky session.
    pub fn sticky_session_agent(&self, session_id: &str) -> Option<String> {
        self.sticky_sessions
            .get(session_id)
            .map(|s| s.agent_id.clone())
    }

    /// Send a request using a sticky session.
    ///
    /// If the session exists and is valid, uses the bound connection.
    /// If the session doesn't exist or has expired, falls back to normal
    /// connection selection.
    ///
    /// # Returns
    ///
    /// A tuple of (response, used_sticky_session).
    ///
    /// # Cancel Safety
    ///
    /// Cancel safe: a call dropped before the agent has answered releases what it
    /// holds. See [`AgentPool`].
    pub async fn send_request_headers_with_sticky_session(
        &self,
        session_id: &str,
        agent_id: &str,
        correlation_id: &str,
        event: &RequestHeadersEvent,
    ) -> Result<(AgentResponse, bool), AgentProtocolError> {
        let start = Instant::now();
        self.total_requests.fetch_add(1, Ordering::Relaxed);
        self.protocol_metrics.inc_requests();
        let gauge = self.protocol_metrics.track_in_flight();

        // Try sticky session first
        let (conn, used_sticky) =
            if let Some(sticky_conn) = self.get_sticky_session_conn(session_id) {
                (sticky_conn, true)
            } else {
                (self.select_connection(agent_id)?, false)
            };

        // Check flow control
        match self.check_flow_control(&conn, agent_id).await {
            Ok(true) => {}
            Ok(false) => {
                return Ok((AgentResponse::default_allow(), used_sticky));
            }
            Err(e) => {
                return Err(e);
            }
        }

        // Acquire concurrency permit
        let _permit = conn.concurrency_limiter.acquire().await.map_err(|_| {
            self.protocol_metrics.inc_connection_errors();
            AgentProtocolError::ConnectionFailed("Concurrency limit reached".to_string())
        })?;

        let conn_in_flight = InFlight::enter(&conn.in_flight);
        conn.touch();

        // Store correlation affinity
        self.store_correlation_affinity(correlation_id, &conn);

        let result = conn
            .client
            .send_request_headers(correlation_id, event)
            .await;

        drop(conn_in_flight);
        conn.request_count.fetch_add(1, Ordering::Relaxed);
        drop(gauge);
        self.protocol_metrics
            .record_request_duration(start.elapsed());

        match &result {
            Ok(_) => {
                conn.consecutive_errors.store(0, Ordering::Relaxed);
                self.protocol_metrics.inc_responses();
            }
            Err(e) => {
                let consecutive = conn.record_error(e);
                self.total_errors.fetch_add(1, Ordering::Relaxed);

                match e {
                    AgentProtocolError::Timeout(_) => self.protocol_metrics.inc_timeouts(),
                    AgentProtocolError::ConnectionFailed(_)
                    | AgentProtocolError::ConnectionClosed => {
                        self.protocol_metrics.inc_connection_errors();
                    }
                    AgentProtocolError::Serialization(_) => {
                        self.protocol_metrics.inc_serialization_errors();
                    }
                    _ => {}
                }

                if consecutive >= 3 {
                    conn.healthy_cached.store(false, Ordering::Release);
                }
            }
        }

        result.map(|r| (r, used_sticky))
    }

    /// Clean up expired sticky sessions.
    ///
    /// Called automatically by the maintenance task, but can also be called
    /// manually to immediately reclaim resources.
    pub fn cleanup_expired_sessions(&self) -> usize {
        let Some(timeout) = self.config.sticky_session_timeout else {
            return 0;
        };

        let mut removed = 0;
        self.sticky_sessions.retain(|session_id, session| {
            if session.is_expired(timeout) {
                debug!(session_id = %session_id, "Removing expired sticky session");
                removed += 1;
                false
            } else {
                true
            }
        });

        if removed > 0 {
            trace!(removed = removed, "Cleaned up expired sticky sessions");
        }

        removed
    }

    /// Get the config pusher for pushing configuration updates to agents.
    pub fn config_pusher(&self) -> &ConfigPusher {
        &self.config_pusher
    }

    /// Get the config update handler for processing agent config requests.
    pub fn config_update_handler(&self) -> &ConfigUpdateHandler {
        &self.config_update_handler
    }

    /// Push a configuration update to a specific agent.
    ///
    /// Returns the push ID if the agent supports config push, None otherwise.
    pub fn push_config_to_agent(
        &self,
        agent_id: &str,
        update_type: ConfigUpdateType,
    ) -> Option<String> {
        self.config_pusher.push_to_agent(agent_id, update_type)
    }

    /// Push a configuration update to all agents that support config push.
    ///
    /// Returns the push IDs for each agent that received the update.
    pub fn push_config_to_all(&self, update_type: ConfigUpdateType) -> Vec<String> {
        self.config_pusher.push_to_all(update_type)
    }

    /// Acknowledge a config push by its push ID.
    pub fn acknowledge_config_push(&self, push_id: &str, accepted: bool, error: Option<String>) {
        self.config_pusher.acknowledge(push_id, accepted, error);
    }

    /// Add an agent to the pool.
    ///
    /// This creates the configured number of connections to the agent.
    pub async fn add_agent(
        &self,
        agent_id: impl Into<String>,
        endpoint: impl Into<String>,
    ) -> Result<(), AgentProtocolError> {
        self.add_agent_with_config(agent_id, endpoint, None, None)
            .await
    }

    /// Add an agent to the pool, with the configuration it is given.
    ///
    /// Like [`Self::add_agent`], and every connection to the agent -- each
    /// pooled connection, and every reconnect after the agent restarts --
    /// delivers `config` before it carries a request: in the handshake, and
    /// as a Configure message the agent must accept. A connection whose
    /// agent rejects the configuration is not used (#593).
    ///
    /// `tls` is applied to every connection and reconnect for gRPC transports.
    pub async fn add_agent_with_config(
        &self,
        agent_id: impl Into<String>,
        endpoint: impl Into<String>,
        config: Option<serde_json::Value>,
        tls: Option<AgentTlsOptions>,
    ) -> Result<(), AgentProtocolError> {
        let agent_id = agent_id.into();
        let endpoint = endpoint.into();

        if !is_uds_endpoint(&endpoint) {
            crate::v2::client::build_endpoint(
                &endpoint,
                tls.as_ref(),
                self.config.request_timeout,
            )?;
        } else if tls.is_some() {
            return Err(AgentProtocolError::ConnectionFailed(
                "TLS is not applicable to a Unix domain socket endpoint".to_string(),
            ));
        }

        info!(
            agent_id = %agent_id,
            endpoint = %endpoint,
            has_config = config.is_some(),
            "Adding agent to pool"
        );

        let entry = Arc::new(AgentEntry::new(endpoint.clone(), config, tls.clone()));

        // Create initial connections, all at once. One after another, an
        // agent that does not answer cost every connection its full connect
        // timeout in turn before the agent was registered (#599).
        let attempts =
            futures::future::join_all((0..self.config.connections_per_agent).map(|_| {
                self.create_connection(
                    &agent_id,
                    &endpoint,
                    entry.config.as_ref(),
                    entry.tls.as_ref(),
                )
            }))
            .await;
        let mut connections = Vec::with_capacity(self.config.connections_per_agent);
        for (i, attempt) in attempts.into_iter().enumerate() {
            match attempt {
                Ok(conn) => {
                    connections.push(Arc::new(conn));
                    debug!(
                        agent_id = %agent_id,
                        connection = i,
                        "Created connection"
                    );
                }
                Err(e) => {
                    warn!(
                        agent_id = %agent_id,
                        connection = i,
                        error = %e,
                        "Failed to create connection"
                    );
                    // Continue - we'll try to reconnect later
                }
            }
        }

        // An agent that could not be reached is still registered, marked
        // unhealthy, rather than refused.
        //
        // Returning an error here left the agent absent from the pool for the
        // life of the process: `run_maintenance` reconnects the connections of
        // agents it *holds*, and there was nothing to hold. Every later call
        // answered "Agent <id> not found" while the agent sat there listening,
        // and with `failure-mode "open"` that is silent -- requests forwarded
        // unprocessed, agent healthy, nothing reported.
        //
        // Three ordinary situations produced it: an agent slower to start than
        // the proxy, an agent that restarts, and a socket on a volume that is
        // not ready yet. Registering unhealthy makes all three self-healing,
        // because maintenance now has an entry to work on.
        if connections.is_empty() {
            warn!(
                agent_id = %agent_id,
                endpoint = %endpoint,
                "No connection to agent yet; registering it unhealthy so \
                 maintenance can connect when it becomes reachable"
            );
        }
        entry
            .healthy
            .store(!connections.is_empty(), Ordering::Release);

        // Store capabilities from first successful connection and register with ConfigPusher
        if let Some(conn) = connections.first() {
            if let Some(caps) = conn.client.capabilities().await {
                // Register with ConfigPusher based on capabilities
                let supports_config_push = caps.features.config_push;
                let agent_name = caps.name.clone();
                self.config_pusher
                    .register_agent(&agent_id, &agent_name, supports_config_push);
                debug!(
                    agent_id = %agent_id,
                    supports_config_push = supports_config_push,
                    "Registered agent with ConfigPusher"
                );

                *entry.capabilities.write().await = Some(caps);
            }
        }

        *entry.connections.write().await = connections;
        self.agents.insert(agent_id.clone(), entry);

        info!(
            agent_id = %agent_id,
            connections = self.config.connections_per_agent,
            "Agent added to pool"
        );

        Ok(())
    }

    /// Add an agent to the pool, connecting with `tls`.
    ///
    /// The TLS settings are checked before anything is registered: unreadable
    /// files, or TLS settings on an endpoint that is not `https://`, fail here
    /// rather than leaving an unhealthy agent that is retried forever (and, with
    /// `failure-mode "open"`, silently bypassed).
    pub async fn add_agent_with_tls(
        &self,
        agent_id: impl Into<String>,
        endpoint: impl Into<String>,
        tls: Option<AgentTlsOptions>,
    ) -> Result<(), AgentProtocolError> {
        self.add_agent_with_config(agent_id, endpoint, None, tls)
            .await
    }

    /// Remove an agent from the pool.
    ///
    /// This gracefully closes all connections to the agent.
    pub async fn remove_agent(&self, agent_id: &str) -> Result<(), AgentProtocolError> {
        info!(agent_id = %agent_id, "Removing agent from pool");

        // Unregister from ConfigPusher
        self.config_pusher.unregister_agent(agent_id);

        let (_, entry) = self.agents.remove(agent_id).ok_or_else(|| {
            AgentProtocolError::InvalidMessage(format!("Agent {} not found", agent_id))
        })?;

        // Close all connections
        let connections = entry.connections.read().await;
        for conn in connections.iter() {
            let _ = conn.client.close().await;
        }

        info!(agent_id = %agent_id, "Agent removed from pool");
        Ok(())
    }

    /// Add a reverse connection to the pool.
    ///
    /// This is called by the ReverseConnectionListener when an agent connects.
    /// The connection is wrapped in a V2Transport and added to the agent's
    /// connection pool.
    pub async fn add_reverse_connection(
        &self,
        agent_id: &str,
        client: ReverseConnectionClient,
        capabilities: AgentCapabilities,
    ) -> Result<(), AgentProtocolError> {
        info!(
            agent_id = %agent_id,
            connection_id = %client.connection_id(),
            "Adding reverse connection to pool"
        );

        let transport = V2Transport::Reverse(client);
        let conn = Arc::new(PooledConnection::new(
            transport,
            self.config.max_concurrent_per_connection,
        ));

        // Check if agent already exists (use entry API for atomic check-and-insert)
        if let Some(entry) = self.agents.get(agent_id) {
            // Add to existing agent's connections
            let mut connections = entry.connections.write().await;

            // Check connection limit
            if connections.len() >= self.config.connections_per_agent {
                warn!(
                    agent_id = %agent_id,
                    current = connections.len(),
                    max = self.config.connections_per_agent,
                    "Reverse connection rejected: at connection limit"
                );
                return Err(AgentProtocolError::ConnectionFailed(format!(
                    "Agent {} already has maximum connections ({})",
                    agent_id, self.config.connections_per_agent
                )));
            }

            connections.push(conn);
            info!(
                agent_id = %agent_id,
                total_connections = connections.len(),
                "Added reverse connection to existing agent"
            );
        } else {
            // Create new agent entry
            // A reverse connection's agent registers itself, so there is no
            // configuration to deliver: the pool only holds one for agents
            // added with `add_agent_with_config`.
            let entry = Arc::new(AgentEntry::new(
                format!("reverse://{}", agent_id),
                None,
                None,
            ));

            // Register with ConfigPusher
            let supports_config_push = capabilities.features.config_push;
            let agent_name = capabilities.name.clone();
            self.config_pusher
                .register_agent(agent_id, &agent_name, supports_config_push);
            debug!(
                agent_id = %agent_id,
                supports_config_push = supports_config_push,
                "Registered reverse connection agent with ConfigPusher"
            );

            *entry.capabilities.write().await = Some(capabilities);
            *entry.connections.write().await = vec![conn];
            self.agents.insert(agent_id.to_string(), entry);

            info!(
                agent_id = %agent_id,
                "Created new agent entry for reverse connection"
            );
        }

        Ok(())
    }

    /// Check flow control and handle according to configured mode.
    ///
    /// Returns `Ok(true)` if request should proceed normally.
    /// Returns `Ok(false)` if request should skip agent (FailOpen mode).
    /// Returns `Err` if request should fail (FailClosed or WaitAndRetry timeout).
    async fn check_flow_control(
        &self,
        conn: &PooledConnection,
        agent_id: &str,
    ) -> Result<bool, AgentProtocolError> {
        if conn.client.can_accept_requests().await {
            return Ok(true);
        }

        match self.config.flow_control_mode {
            FlowControlMode::FailClosed => {
                self.protocol_metrics.record_flow_rejection();
                Err(AgentProtocolError::FlowControlPaused {
                    agent_id: agent_id.to_string(),
                })
            }
            FlowControlMode::FailOpen => {
                // Log but allow through
                debug!(agent_id = %agent_id, "Flow control: agent paused, allowing request (fail-open mode)");
                self.protocol_metrics.record_flow_rejection();
                Ok(false) // Signal to skip agent processing
            }
            FlowControlMode::WaitAndRetry => {
                // Wait briefly for agent to resume
                let deadline = Instant::now() + self.config.flow_control_wait_timeout;
                while Instant::now() < deadline {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    if conn.client.can_accept_requests().await {
                        trace!(agent_id = %agent_id, "Flow control: agent resumed after wait");
                        return Ok(true);
                    }
                }
                // Timeout - fail the request
                self.protocol_metrics.record_flow_rejection();
                Err(AgentProtocolError::FlowControlPaused {
                    agent_id: agent_id.to_string(),
                })
            }
        }
    }

    /// Send a request headers event to an agent.
    ///
    /// The pool selects the best connection based on the load balancing strategy.
    ///
    /// # Performance
    ///
    /// This is the hot path. Uses:
    /// - Lock-free agent lookup via `DashMap`
    /// - Cached health state (no async I/O for health check)
    /// - Atomic last_used tracking (no RwLock)
    ///
    /// # Cancel Safety
    ///
    /// Cancel safe: a call dropped before the agent has answered releases what it
    /// holds. See [`AgentPool`].
    pub async fn send_request_headers(
        &self,
        agent_id: &str,
        correlation_id: &str,
        event: &RequestHeadersEvent,
    ) -> Result<AgentResponse, AgentProtocolError> {
        let start = Instant::now();
        self.total_requests.fetch_add(1, Ordering::Relaxed);
        self.protocol_metrics.inc_requests();
        let gauge = self.protocol_metrics.track_in_flight();

        let conn = self.select_connection(agent_id)?;

        // Check flow control before sending (respects flow_control_mode config)
        match self.check_flow_control(&conn, agent_id).await {
            Ok(true) => {} // Proceed normally
            Ok(false) => {
                // FailOpen mode: skip agent, return allow response
                return Ok(AgentResponse::default_allow());
            }
            Err(e) => {
                return Err(e);
            }
        }

        // Acquire concurrency permit
        let _permit = conn.concurrency_limiter.acquire().await.map_err(|_| {
            self.protocol_metrics.inc_connection_errors();
            AgentProtocolError::ConnectionFailed("Concurrency limit reached".to_string())
        })?;

        let conn_in_flight = InFlight::enter(&conn.in_flight);
        conn.touch(); // Atomic, no lock

        // Store connection affinity for body chunk routing
        self.store_correlation_affinity(correlation_id, &conn);

        let result = conn
            .client
            .send_request_headers(correlation_id, event)
            .await;

        drop(conn_in_flight);
        conn.request_count.fetch_add(1, Ordering::Relaxed);
        drop(gauge);
        self.protocol_metrics
            .record_request_duration(start.elapsed());

        match &result {
            Ok(_) => {
                conn.consecutive_errors.store(0, Ordering::Relaxed);
                self.protocol_metrics.inc_responses();
            }
            Err(e) => {
                let consecutive = conn.record_error(e);
                self.total_errors.fetch_add(1, Ordering::Relaxed);

                // Record error type
                match e {
                    AgentProtocolError::Timeout(_) => self.protocol_metrics.inc_timeouts(),
                    AgentProtocolError::ConnectionFailed(_)
                    | AgentProtocolError::ConnectionClosed => {
                        self.protocol_metrics.inc_connection_errors();
                    }
                    AgentProtocolError::Serialization(_) => {
                        self.protocol_metrics.inc_serialization_errors();
                    }
                    _ => {}
                }

                // Mark unhealthy immediately on repeated failures (fast feedback)
                if consecutive >= 3 {
                    conn.healthy_cached.store(false, Ordering::Release);
                    trace!(agent_id = %agent_id, error = %e, "Connection marked unhealthy after consecutive errors");
                }
            }
        }

        result
    }

    /// Send a request body chunk to an agent.
    ///
    /// The pool uses correlation_id to route the chunk to the same connection
    /// that received the request headers (connection affinity).
    ///
    /// # Cancel Safety
    ///
    /// Cancel safe: a call dropped before the agent has answered releases what it
    /// holds. See [`AgentPool`].
    pub async fn send_request_body_chunk(
        &self,
        agent_id: &str,
        correlation_id: &str,
        event: &RequestBodyChunkEvent,
    ) -> Result<AgentResponse, AgentProtocolError> {
        self.total_requests.fetch_add(1, Ordering::Relaxed);

        // Try to use affinity (same connection as headers), fall back to selection
        let conn = if let Some(entry) = self.correlation_affinity.get(correlation_id) {
            entry.touch();
            Arc::clone(&entry.connection)
        } else {
            // No affinity found, use normal selection (shouldn't happen in normal flow)
            trace!(correlation_id = %correlation_id, "No affinity found for body chunk, using selection");
            self.select_connection(agent_id)?
        };

        // Check flow control before sending body chunks (critical for backpressure)
        match self.check_flow_control(&conn, agent_id).await {
            Ok(true) => {} // Proceed normally
            Ok(false) => {
                // FailOpen mode: skip agent, return allow response
                return Ok(AgentResponse::default_allow());
            }
            Err(e) => return Err(e),
        }

        let _permit = conn.concurrency_limiter.acquire().await.map_err(|_| {
            AgentProtocolError::ConnectionFailed("Concurrency limit reached".to_string())
        })?;

        let conn_in_flight = InFlight::enter(&conn.in_flight);
        conn.touch();

        let result = conn
            .client
            .send_request_body_chunk(correlation_id, event)
            .await;

        drop(conn_in_flight);
        conn.request_count.fetch_add(1, Ordering::Relaxed);

        match &result {
            Ok(_) => {
                conn.consecutive_errors.store(0, Ordering::Relaxed);
            }
            Err(e) => {
                let consecutive = conn.record_error(e);
                self.total_errors.fetch_add(1, Ordering::Relaxed);
                if consecutive >= 3 {
                    conn.healthy_cached.store(false, Ordering::Release);
                }
            }
        }

        result
    }

    /// Send response headers to an agent.
    ///
    /// Called when upstream response headers are received, allowing the agent
    /// to inspect/modify response headers before they're sent to the client.
    ///
    /// # Cancel Safety
    ///
    /// Cancel safe: a call dropped before the agent has answered releases what it
    /// holds. See [`AgentPool`].
    pub async fn send_response_headers(
        &self,
        agent_id: &str,
        correlation_id: &str,
        event: &ResponseHeadersEvent,
    ) -> Result<AgentResponse, AgentProtocolError> {
        self.total_requests.fetch_add(1, Ordering::Relaxed);

        let conn = self.select_connection(agent_id)?;

        let _permit = conn.concurrency_limiter.acquire().await.map_err(|_| {
            AgentProtocolError::ConnectionFailed("Concurrency limit reached".to_string())
        })?;

        let conn_in_flight = InFlight::enter(&conn.in_flight);
        conn.touch();

        let result = conn
            .client
            .send_response_headers(correlation_id, event)
            .await;

        drop(conn_in_flight);
        conn.request_count.fetch_add(1, Ordering::Relaxed);

        match &result {
            Ok(_) => {
                conn.consecutive_errors.store(0, Ordering::Relaxed);
            }
            Err(e) => {
                let consecutive = conn.record_error(e);
                self.total_errors.fetch_add(1, Ordering::Relaxed);
                if consecutive >= 3 {
                    conn.healthy_cached.store(false, Ordering::Release);
                }
            }
        }

        result
    }

    /// Send a response body chunk to an agent.
    ///
    /// For streaming response body inspection, chunks are sent sequentially.
    /// The agent can inspect and optionally modify response body data.
    ///
    /// # Cancel Safety
    ///
    /// Cancel safe: a call dropped before the agent has answered releases what it
    /// holds. See [`AgentPool`].
    pub async fn send_response_body_chunk(
        &self,
        agent_id: &str,
        correlation_id: &str,
        event: &ResponseBodyChunkEvent,
    ) -> Result<AgentResponse, AgentProtocolError> {
        self.total_requests.fetch_add(1, Ordering::Relaxed);

        let conn = self.select_connection(agent_id)?;

        // Check flow control before sending body chunks (critical for backpressure)
        match self.check_flow_control(&conn, agent_id).await {
            Ok(true) => {} // Proceed normally
            Ok(false) => {
                // FailOpen mode: skip agent, return allow response
                return Ok(AgentResponse::default_allow());
            }
            Err(e) => return Err(e),
        }

        let _permit = conn.concurrency_limiter.acquire().await.map_err(|_| {
            AgentProtocolError::ConnectionFailed("Concurrency limit reached".to_string())
        })?;

        let conn_in_flight = InFlight::enter(&conn.in_flight);
        conn.touch();

        let result = conn
            .client
            .send_response_body_chunk(correlation_id, event)
            .await;

        drop(conn_in_flight);
        conn.request_count.fetch_add(1, Ordering::Relaxed);

        match &result {
            Ok(_) => {
                conn.consecutive_errors.store(0, Ordering::Relaxed);
            }
            Err(e) => {
                let consecutive = conn.record_error(e);
                self.total_errors.fetch_add(1, Ordering::Relaxed);
                if consecutive >= 3 {
                    conn.healthy_cached.store(false, Ordering::Release);
                }
            }
        }

        result
    }

    /// Notify an agent that a request has completed (logging/audit terminator).
    ///
    /// # Cancel Safety
    ///
    /// Cancel safe: a call dropped before the agent has answered releases what it
    /// holds. See [`AgentPool`].
    pub async fn send_request_complete(
        &self,
        agent_id: &str,
        correlation_id: &str,
        event: &RequestCompleteEvent,
    ) -> Result<(), AgentProtocolError> {
        self.total_requests.fetch_add(1, Ordering::Relaxed);

        let conn = self.select_connection(agent_id)?;

        let _permit = conn.concurrency_limiter.acquire().await.map_err(|_| {
            AgentProtocolError::ConnectionFailed("Concurrency limit reached".to_string())
        })?;

        let conn_in_flight = InFlight::enter(&conn.in_flight);
        conn.touch();

        let result = conn
            .client
            .send_request_complete(correlation_id, event)
            .await;

        drop(conn_in_flight);
        conn.request_count.fetch_add(1, Ordering::Relaxed);

        match &result {
            Ok(_) => {
                conn.consecutive_errors.store(0, Ordering::Relaxed);
            }
            Err(e) => {
                let consecutive = conn.record_error(e);
                self.total_errors.fetch_add(1, Ordering::Relaxed);
                if consecutive >= 3 {
                    conn.healthy_cached.store(false, Ordering::Release);
                }
            }
        }

        result
    }

    /// Send a WebSocket frame to an agent.
    ///
    /// Frames of one connection are sent one at a time, in order; the agent
    /// answers each with a WebSocket decision.
    ///
    /// # Cancel Safety
    ///
    /// Cancel safe: a call dropped before the agent has answered releases what it
    /// holds. See [`AgentPool`].
    pub async fn send_websocket_frame(
        &self,
        agent_id: &str,
        correlation_id: &str,
        event: &WebSocketFrameEvent,
    ) -> Result<AgentResponse, AgentProtocolError> {
        self.total_requests.fetch_add(1, Ordering::Relaxed);

        let conn = self.select_connection(agent_id)?;

        match self.check_flow_control(&conn, agent_id).await {
            Ok(true) => {}
            Ok(false) => {
                // FailOpen mode: skip agent, allow the frame
                return Ok(AgentResponse::websocket_allow());
            }
            Err(e) => return Err(e),
        }

        let _permit = conn.concurrency_limiter.acquire().await.map_err(|_| {
            AgentProtocolError::ConnectionFailed("Concurrency limit reached".to_string())
        })?;

        let conn_in_flight = InFlight::enter(&conn.in_flight);
        conn.touch();

        let result = conn
            .client
            .send_websocket_frame(correlation_id, event)
            .await;

        drop(conn_in_flight);
        conn.request_count.fetch_add(1, Ordering::Relaxed);

        match &result {
            Ok(_) => {
                conn.consecutive_errors.store(0, Ordering::Relaxed);
            }
            Err(e) => {
                let consecutive = conn.record_error(e);
                self.total_errors.fetch_add(1, Ordering::Relaxed);
                if consecutive >= 3 {
                    conn.healthy_cached.store(false, Ordering::Release);
                }
            }
        }

        result
    }

    /// Send a guardrail inspect event to an agent.
    ///
    /// The pool selects the best connection based on the load balancing strategy.
    /// Guardrail events are one-shot (no body follow-up), so no correlation
    /// affinity is stored.
    ///
    /// # Cancel Safety
    ///
    /// Cancel safe: a call dropped before the agent has answered releases what it
    /// holds. See [`AgentPool`].
    pub async fn send_guardrail_inspect(
        &self,
        agent_id: &str,
        correlation_id: &str,
        event: &GuardrailInspectEvent,
    ) -> Result<AgentResponse, AgentProtocolError> {
        self.total_requests.fetch_add(1, Ordering::Relaxed);
        self.protocol_metrics.inc_requests();
        let gauge = self.protocol_metrics.track_in_flight();

        let conn = self.select_connection(agent_id)?;

        match self.check_flow_control(&conn, agent_id).await {
            Ok(true) => {}
            Ok(false) => {
                return Ok(AgentResponse::default_allow());
            }
            Err(e) => {
                return Err(e);
            }
        }

        let _permit = conn.concurrency_limiter.acquire().await.map_err(|_| {
            self.protocol_metrics.inc_connection_errors();
            AgentProtocolError::ConnectionFailed("Concurrency limit reached".to_string())
        })?;

        let conn_in_flight = InFlight::enter(&conn.in_flight);
        conn.touch();

        let result = conn
            .client
            .send_guardrail_inspect(correlation_id, event)
            .await;

        drop(conn_in_flight);
        conn.request_count.fetch_add(1, Ordering::Relaxed);
        drop(gauge);

        match &result {
            Ok(_) => {
                conn.consecutive_errors.store(0, Ordering::Relaxed);
                self.protocol_metrics.inc_responses();
            }
            Err(e) => {
                let consecutive = conn.record_error(e);
                self.total_errors.fetch_add(1, Ordering::Relaxed);

                match e {
                    AgentProtocolError::Timeout(_) => self.protocol_metrics.inc_timeouts(),
                    AgentProtocolError::ConnectionFailed(_)
                    | AgentProtocolError::ConnectionClosed => {
                        self.protocol_metrics.inc_connection_errors();
                    }
                    AgentProtocolError::Serialization(_) => {
                        self.protocol_metrics.inc_serialization_errors();
                    }
                    _ => {}
                }

                if consecutive >= 3 {
                    conn.healthy_cached.store(false, Ordering::Release);
                }
            }
        }

        result
    }

    /// Cancel a request on all connections for an agent.
    pub async fn cancel_request(
        &self,
        agent_id: &str,
        correlation_id: &str,
        reason: CancelReason,
    ) -> Result<(), AgentProtocolError> {
        let entry = self.agents.get(agent_id).ok_or_else(|| {
            AgentProtocolError::InvalidMessage(format!("Agent {} not found", agent_id))
        })?;

        let connections = entry.connections.read().await;
        for conn in connections.iter() {
            let _ = conn.client.cancel_request(correlation_id, reason).await;
        }

        Ok(())
    }

    /// Get statistics for all agents in the pool.
    pub async fn stats(&self) -> Vec<AgentPoolStats> {
        let mut stats = Vec::with_capacity(self.agents.len());

        for entry_ref in self.agents.iter() {
            let agent_id = entry_ref.key().clone();
            let entry = entry_ref.value();

            let connections = entry.connections.read().await;
            let mut healthy_count = 0;
            let mut total_in_flight = 0;
            let mut total_requests = 0;
            let mut total_errors = 0;

            for conn in connections.iter() {
                // Use cached health for stats (consistent with hot path)
                if conn.is_healthy_cached() {
                    healthy_count += 1;
                }
                total_in_flight += conn.in_flight();
                total_requests += conn.request_count.load(Ordering::Relaxed);
                total_errors += conn.error_count.load(Ordering::Relaxed);
            }

            let error_rate = if total_requests == 0 {
                0.0
            } else {
                total_errors as f64 / total_requests as f64
            };

            stats.push(AgentPoolStats {
                agent_id,
                active_connections: connections.len(),
                healthy_connections: healthy_count,
                total_in_flight,
                total_requests,
                total_errors,
                error_rate,
                is_healthy: entry.healthy.load(Ordering::Acquire),
            });
        }

        stats
    }

    /// Get statistics for a specific agent.
    pub async fn agent_stats(&self, agent_id: &str) -> Option<AgentPoolStats> {
        self.stats()
            .await
            .into_iter()
            .find(|s| s.agent_id == agent_id)
    }

    /// Get the capabilities of an agent.
    pub async fn agent_capabilities(&self, agent_id: &str) -> Option<AgentCapabilities> {
        // Clone the Arc out of the DashMap Ref to avoid lifetime issues
        let entry = match self.agents.get(agent_id) {
            Some(entry_ref) => Arc::clone(&*entry_ref),
            None => return None,
        };
        // Bind to temp to ensure guard drops before function returns
        let result = entry.capabilities.read().await.clone();
        result
    }

    /// Check if an agent is healthy.
    ///
    /// Uses cached health state for fast, lock-free access.
    pub fn is_agent_healthy(&self, agent_id: &str) -> bool {
        self.agents
            .get(agent_id)
            .map(|e| e.healthy.load(Ordering::Acquire))
            .unwrap_or(false)
    }

    /// Get all agent IDs in the pool.
    pub fn agent_ids(&self) -> Vec<String> {
        self.agents.iter().map(|e| e.key().clone()).collect()
    }

    /// Gracefully shut down the pool.
    ///
    /// This drains all connections and waits for in-flight requests to complete.
    pub async fn shutdown(&self) -> Result<(), AgentProtocolError> {
        info!("Shutting down agent pool");

        // Collect all agents (DashMap doesn't have drain, so we remove one by one)
        let agent_ids: Vec<String> = self.agents.iter().map(|e| e.key().clone()).collect();

        for agent_id in agent_ids {
            if let Some((_, entry)) = self.agents.remove(&agent_id) {
                debug!(agent_id = %agent_id, "Draining agent connections");

                let connections = entry.connections.read().await;
                for conn in connections.iter() {
                    // Cancel all pending requests
                    let _ = conn.client.cancel_all(CancelReason::ProxyShutdown).await;
                }

                // Wait for in-flight requests to complete
                let drain_deadline = Instant::now() + self.config.drain_timeout;
                loop {
                    let total_in_flight: u64 = connections.iter().map(|c| c.in_flight()).sum();
                    if total_in_flight == 0 {
                        break;
                    }
                    if Instant::now() > drain_deadline {
                        warn!(
                            agent_id = %agent_id,
                            in_flight = total_in_flight,
                            "Drain timeout, forcing close"
                        );
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }

                // Close all connections
                for conn in connections.iter() {
                    let _ = conn.client.close().await;
                }
            }
        }

        info!("Agent pool shutdown complete");
        Ok(())
    }

    /// Run background maintenance tasks.
    ///
    /// This should be spawned as a background task. It handles:
    /// - Health checking (updates cached health state)
    /// - Reconnection of failed connections
    /// - Cleanup of idle connections, when `idle_timeout` is set: connections
    ///   unused for that long are closed down to `min_connections_per_agent`
    ///
    /// # Health Check Strategy
    ///
    /// Health is checked here (with I/O) and cached in `PooledConnection::healthy_cached`.
    /// The hot path (`select_connection`) reads the cached value without I/O.
    pub async fn run_maintenance(&self) {
        let mut interval = tokio::time::interval(self.config.health_check_interval);

        loop {
            interval.tick().await;

            // Clean up expired sticky sessions, correlation affinities, and
            // stale agent-reported metric series
            self.cleanup_expired_sessions();
            self.cleanup_expired_affinities();
            self.metrics_collector.expire_old_metrics();

            // Iterate without holding a long-lived lock
            let agent_ids: Vec<String> = self.agents.iter().map(|e| e.key().clone()).collect();

            for agent_id in agent_ids {
                let Some(entry_ref) = self.agents.get(&agent_id) else {
                    continue; // Agent was removed
                };
                let entry = entry_ref.value().clone();
                drop(entry_ref); // Release DashMap ref before async work

                // Check connection health (this does I/O)
                let connections = entry.connections.read().await;
                let mut healthy_count = 0;
                let mut live_count = 0;

                for conn in connections.iter() {
                    // Full health check with I/O, updates cached state
                    if conn.check_and_update_health().await {
                        healthy_count += 1;
                    }
                    if conn.is_live_cached() {
                        live_count += 1;
                    }
                }

                // Update aggregate agent health status
                let was_healthy = entry.healthy.load(Ordering::Acquire);
                let is_healthy = healthy_count > 0;
                entry.healthy.store(is_healthy, Ordering::Release);

                if was_healthy && !is_healthy {
                    warn!(agent_id = %agent_id, "Agent marked unhealthy");
                } else if !was_healthy && is_healthy {
                    info!(agent_id = %agent_id, "Agent recovered");
                }

                // Try to reconnect failed connections. A connection whose
                // agent paused it or reported itself unhealthy still works,
                // and is not failed: replacing it would open a fresh
                // connection the agent has said nothing about, and route
                // requests around the agent's own signal (#904).
                //
                // With idle cleanup on, the pool is only topped up to the
                // minimum, and beyond it while every live connection is busy:
                // otherwise a connection closed for idleness would be opened
                // again on the next round.
                let wants_connection = match self.config.idle_timeout {
                    None => live_count < self.config.connections_per_agent,
                    Some(_) => {
                        live_count < self.min_connections()
                            || (live_count < self.config.connections_per_agent
                                && connections
                                    .iter()
                                    .filter(|c| c.is_live_cached())
                                    .all(|c| c.in_flight() > 0))
                    }
                };
                drop(connections); // Release read lock before reconnect or cleanup

                if wants_connection && entry.should_reconnect(self.config.reconnect_interval) {
                    if let Err(e) = self.reconnect_agent(&agent_id, &entry).await {
                        trace!(agent_id = %agent_id, error = %e, "Reconnect failed");
                    }
                } else if let Some(idle_timeout) = self.config.idle_timeout {
                    self.close_idle_connections(&agent_id, &entry, idle_timeout, Instant::now())
                        .await;
                }
            }
        }
    }

    // =========================================================================
    // Internal Methods
    // =========================================================================

    /// The fewest connections per agent idle cleanup leaves open.
    fn min_connections(&self) -> usize {
        self.config
            .min_connections_per_agent
            .clamp(1, self.config.connections_per_agent.max(1))
    }

    /// Close the agent's connections that have not been used for
    /// `idle_timeout` as of `now`, keeping at least `min_connections()` live
    /// ones. The least recently used go first. A connection something still
    /// holds -- a request in flight, a sticky session, a correlation
    /// affinity -- is not idle, whatever its last use. Returns how many were
    /// closed.
    async fn close_idle_connections(
        &self,
        agent_id: &str,
        entry: &AgentEntry,
        idle_timeout: Duration,
        now: Instant,
    ) -> usize {
        let min = self.min_connections();
        // A count of one (the pool's own) means nothing else holds it.
        let is_idle = |c: &Arc<PooledConnection>| {
            c.is_live_cached()
                && c.in_flight() == 0
                && Arc::strong_count(c) == 1
                && now.saturating_duration_since(c.last_used()) >= idle_timeout
        };
        let has_surplus_idle = |connections: &[Arc<PooledConnection>]| {
            connections.iter().filter(|c| c.is_live_cached()).count() > min
                && connections.iter().any(is_idle)
        };

        // Look under the read lock first: the hot path waits for the write
        // lock, so it is only taken when there is something to close.
        if !has_surplus_idle(&entry.connections.read().await) {
            return 0;
        }

        let closed: Vec<Arc<PooledConnection>> = {
            let mut connections = entry.connections.write().await;
            if !has_surplus_idle(&connections) {
                return 0;
            }
            let live = connections.iter().filter(|c| c.is_live_cached()).count();
            let surplus = live - min;

            // Under the write lock nobody can take a new reference to a
            // connection, so the counts are settled.
            let mut idle: Vec<(Instant, usize)> = connections
                .iter()
                .enumerate()
                .filter(|(_, c)| is_idle(c))
                .map(|(i, c)| (c.last_used(), i))
                .collect();
            idle.sort();
            idle.truncate(surplus);

            let mut indices: Vec<usize> = idle.into_iter().map(|(_, i)| i).collect();
            indices.sort_unstable_by(|a, b| b.cmp(a));
            indices.into_iter().map(|i| connections.remove(i)).collect()
        };

        for conn in &closed {
            let _ = conn.client.close().await;
        }
        debug!(
            agent_id = %agent_id,
            closed = closed.len(),
            idle_timeout_ms = idle_timeout.as_millis() as u64,
            "Closed idle agent connections"
        );
        closed.len()
    }

    async fn create_connection(
        &self,
        agent_id: &str,
        endpoint: &str,
        config: Option<&serde_json::Value>,
        tls: Option<&AgentTlsOptions>,
    ) -> Result<PooledConnection, AgentProtocolError> {
        // Detect transport type from endpoint
        let transport = if is_uds_endpoint(endpoint) {
            // Unix Domain Socket transport
            let socket_path = endpoint.strip_prefix("unix:").unwrap_or(endpoint);

            let mut client =
                AgentClientV2Uds::new(agent_id, socket_path, self.config.request_timeout).await?;

            // Set callbacks before connecting
            client.set_metrics_callback(Arc::clone(&self.metrics_callback));
            client.set_config_update_callback(Arc::clone(&self.config_update_callback));
            client.set_config(config.cloned());
            client.set_connect_timeout(self.config.connect_timeout);

            client.connect().await?;
            V2Transport::Uds(client)
        } else {
            // gRPC transport (default)
            // Opening the channel is bounded by the connect timeout as well:
            // its own limit is the request timeout.
            let mut client = tokio::time::timeout(
                self.config.connect_timeout,
                AgentClientV2::new_with_tls(agent_id, endpoint, self.config.request_timeout, tls),
            )
            .await
            .map_err(|_| AgentProtocolError::Timeout(self.config.connect_timeout))??;

            // Set callbacks before connecting
            client.set_metrics_callback(Arc::clone(&self.metrics_callback));
            client.set_config_update_callback(Arc::clone(&self.config_update_callback));
            client.set_config(config.cloned());
            client.set_connect_timeout(self.config.connect_timeout);

            client.connect().await?;
            V2Transport::Grpc(client)
        };

        Ok(PooledConnection::new(
            transport,
            self.config.max_concurrent_per_connection,
        ))
    }

    /// Select a connection for a request.
    ///
    /// # Performance
    ///
    /// This is the hot path. Optimizations:
    /// - Lock-free agent lookup via `DashMap::get()`
    /// - Uses `try_read()` to avoid blocking on connections lock
    /// - Cached health state (no async I/O)
    /// - All operations are synchronous
    ///
    /// # Errors
    ///
    /// Returns error if agent not found, no connections, or no healthy connections.
    fn select_connection(
        &self,
        agent_id: &str,
    ) -> Result<Arc<PooledConnection>, AgentProtocolError> {
        let entry = self.agents.get(agent_id).ok_or_else(|| {
            AgentProtocolError::InvalidMessage(format!("Agent {} not found", agent_id))
        })?;

        // Try non-blocking read first; fall back to blocking if contended
        let connections_guard = match entry.connections.try_read() {
            Ok(guard) => guard,
            Err(_) => {
                // Blocking fallback - this should be rare
                trace!(agent_id = %agent_id, "select_connection: blocking on connections lock");
                futures::executor::block_on(entry.connections.read())
            }
        };

        if connections_guard.is_empty() {
            return Err(AgentProtocolError::ConnectionFailed(format!(
                "No connections available for agent {}",
                agent_id
            )));
        }

        // Filter to healthy connections using cached health (no I/O)
        let healthy: Vec<_> = connections_guard
            .iter()
            .filter(|c| c.is_healthy_cached())
            .cloned()
            .collect();

        if healthy.is_empty() {
            return Err(AgentProtocolError::ConnectionFailed(format!(
                "No healthy connections for agent {}",
                agent_id
            )));
        }

        let selected = match self.config.load_balance_strategy {
            LoadBalanceStrategy::RoundRobin => {
                let idx = entry.round_robin_index.fetch_add(1, Ordering::Relaxed);
                healthy[idx % healthy.len()].clone()
            }
            LoadBalanceStrategy::LeastConnections => healthy
                .iter()
                .min_by_key(|c| c.in_flight())
                .cloned()
                .unwrap(),
            LoadBalanceStrategy::HealthBased => {
                // Prefer connections with lower error rates
                healthy
                    .iter()
                    .min_by(|a, b| {
                        a.error_rate()
                            .partial_cmp(&b.error_rate())
                            .unwrap_or(std::cmp::Ordering::Equal)
                    })
                    .cloned()
                    .unwrap()
            }
            LoadBalanceStrategy::Random => {
                use std::collections::hash_map::RandomState;
                use std::hash::{BuildHasher, Hasher};
                let idx = RandomState::new().build_hasher().finish() as usize % healthy.len();
                healthy[idx].clone()
            }
        };

        Ok(selected)
    }

    async fn reconnect_agent(
        &self,
        agent_id: &str,
        entry: &AgentEntry,
    ) -> Result<(), AgentProtocolError> {
        entry.mark_reconnect_attempt();
        let attempts = entry.reconnect_attempts.fetch_add(1, Ordering::Relaxed);

        // `max_reconnect_attempts` bounds the *backoff*, not the retrying.
        //
        // This used to return here, which abandoned the agent permanently:
        // `reconnect_attempts` resets only on success, so after three failures
        // -- roughly fifteen seconds at the default interval -- nothing tried
        // again for the life of the process. An agent down for longer than that
        // was gone, which covers most restarts and every rolling deploy.
        //
        // The counter now only slows retries down, so recovery stays possible
        // however long the agent was away.
        if attempts >= self.config.max_reconnect_attempts {
            trace!(
                agent_id = %agent_id,
                attempts = attempts,
                "Reconnecting at the backed-off interval"
            );
        }

        debug!(agent_id = %agent_id, attempt = attempts + 1, "Attempting reconnect");

        match self
            .create_connection(
                agent_id,
                &entry.endpoint,
                entry.config.as_ref(),
                entry.tls.as_ref(),
            )
            .await
        {
            Ok(conn) => {
                // Capabilities are learned here as well as in `add_agent`, and
                // have to be: an agent that was unreachable at startup is now
                // registered rather than refused, so this may be the first
                // connection it has ever had. Without this it would answer
                // calls while the pool believed it supported nothing, and
                // config push would never reach it.
                if entry.capabilities.read().await.is_none() {
                    if let Some(caps) = conn.client.capabilities().await {
                        self.config_pusher.register_agent(
                            agent_id,
                            &caps.name,
                            caps.features.config_push,
                        );
                        debug!(
                            agent_id = %agent_id,
                            supports_config_push = caps.features.config_push,
                            "Learned agent capabilities on reconnect"
                        );
                        *entry.capabilities.write().await = Some(caps);
                    }
                }

                let mut connections = entry.connections.write().await;
                // Replace connections that maintenance found broken rather
                // than keep them next to the new one: a connection whose agent
                // went away stays dead, and keeping it would grow the list on
                // every restart of the agent. A paused or unhealthy-reported
                // connection still works and is kept for its agent to resume.
                connections.retain(|c| c.is_live_cached());
                connections.push(Arc::new(conn));
                entry.reconnect_attempts.store(0, Ordering::Relaxed);
                entry.healthy.store(true, Ordering::Release);
                info!(agent_id = %agent_id, "Reconnected successfully");
                Ok(())
            }
            Err(e) => {
                debug!(agent_id = %agent_id, error = %e, "Reconnect failed");
                Err(e)
            }
        }
    }
}

impl Default for AgentPool {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for AgentPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AgentPool")
            .field("config", &self.config)
            .field(
                "total_requests",
                &self.total_requests.load(Ordering::Relaxed),
            )
            .field("total_errors", &self.total_errors.load(Ordering::Relaxed))
            .finish()
    }
}

/// Check if an endpoint is a Unix Domain Socket path.
///
/// Returns true for endpoints that:
/// - Start with "unix:" prefix
/// - Are absolute paths (start with "/")
/// - Have ".sock" extension
///
/// The zentinel-config crate repeats this rule in
/// `grpc_address_is_a_unix_socket` (`crates/config/src/validation.rs`) to
/// tell which `grpc` agents it refuses when they subscribe to WebSocket
/// frames or serve a guardrail; change both together.
fn is_uds_endpoint(endpoint: &str) -> bool {
    endpoint.starts_with("unix:") || endpoint.starts_with('/') || endpoint.ends_with(".sock")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pool_config_default() {
        let config = AgentPoolConfig::default();
        assert_eq!(config.connections_per_agent, 4);
        assert_eq!(
            config.load_balance_strategy,
            LoadBalanceStrategy::RoundRobin
        );
    }

    #[test]
    fn test_load_balance_strategy() {
        assert_eq!(
            LoadBalanceStrategy::default(),
            LoadBalanceStrategy::RoundRobin
        );
    }

    #[test]
    fn test_pool_creation() {
        let pool = AgentPool::new();
        assert_eq!(pool.total_requests.load(Ordering::Relaxed), 0);
        assert_eq!(pool.total_errors.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn test_pool_with_config() {
        let config = AgentPoolConfig {
            connections_per_agent: 8,
            load_balance_strategy: LoadBalanceStrategy::LeastConnections,
            ..Default::default()
        };
        let pool = AgentPool::with_config(config.clone());
        assert_eq!(pool.config.connections_per_agent, 8);
    }

    #[test]
    fn test_agent_ids_empty() {
        let pool = AgentPool::new();
        assert!(pool.agent_ids().is_empty());
    }

    #[test]
    fn test_is_agent_healthy_not_found() {
        let pool = AgentPool::new();
        assert!(!pool.is_agent_healthy("nonexistent"));
    }

    #[tokio::test]
    async fn test_stats_empty() {
        let pool = AgentPool::new();
        assert!(pool.stats().await.is_empty());
    }

    #[test]
    fn test_is_uds_endpoint() {
        // Unix prefix
        assert!(is_uds_endpoint("unix:/var/run/agent.sock"));
        assert!(is_uds_endpoint("unix:agent.sock"));
        assert!(is_uds_endpoint("unix:x"));

        // Absolute path
        assert!(is_uds_endpoint("/var/run/agent.sock"));
        assert!(is_uds_endpoint("/tmp/test.sock"));
        assert!(is_uds_endpoint("/x"));

        // .sock extension
        assert!(is_uds_endpoint("agent.sock"));

        // Not UDS
        assert!(!is_uds_endpoint("http://localhost:8080"));
        assert!(!is_uds_endpoint("localhost:50051"));
        assert!(!is_uds_endpoint("127.0.0.1:8080"));
        assert!(!is_uds_endpoint("unix"));
        // `.sock` and `unix:` inside the endpoint, not at its ends.
        assert!(!is_uds_endpoint("http://localhost:8080/x.sock/y"));
        assert!(!is_uds_endpoint("http://localhost:8080/unix:x"));
    }

    async fn test_conn() -> Arc<PooledConnection> {
        // AgentClientV2Uds::new performs no I/O, so the socket need not exist
        let client = AgentClientV2Uds::new(
            "test-agent",
            "/tmp/zentinel-test-nonexistent.sock",
            Duration::from_secs(1),
        )
        .await
        .expect("client created");
        Arc::new(PooledConnection::new(V2Transport::Uds(client), 4))
    }

    #[tokio::test]
    async fn affinity_map_enforces_capacity_bound() {
        let config = AgentPoolConfig {
            max_correlation_affinities: 3,
            ..Default::default()
        };
        let pool = AgentPool::with_config(config);
        let conn = test_conn().await;

        for i in 0..10 {
            pool.store_correlation_affinity(&format!("corr-{i}"), &conn);
        }

        assert_eq!(pool.correlation_affinity_count(), 3);
        assert_eq!(
            pool.protocol_metrics()
                .affinity_rejections_total
                .load(Ordering::Relaxed),
            7
        );
    }

    #[tokio::test]
    async fn affinity_reinsert_for_existing_key_allowed_at_capacity() {
        let config = AgentPoolConfig {
            max_correlation_affinities: 1,
            ..Default::default()
        };
        let pool = AgentPool::with_config(config);
        let conn = test_conn().await;

        pool.store_correlation_affinity("corr-a", &conn);
        // Same key again: not a rejection, map stays at 1
        pool.store_correlation_affinity("corr-a", &conn);

        assert_eq!(pool.correlation_affinity_count(), 1);
        assert_eq!(
            pool.protocol_metrics()
                .affinity_rejections_total
                .load(Ordering::Relaxed),
            0
        );
    }

    #[tokio::test]
    async fn affinity_cleared_on_request_end() {
        let pool = AgentPool::new();
        let conn = test_conn().await;

        pool.store_correlation_affinity("corr-1", &conn);
        assert_eq!(pool.correlation_affinity_count(), 1);

        pool.clear_correlation_affinity("corr-1");
        assert_eq!(pool.correlation_affinity_count(), 0);
        assert_eq!(
            pool.protocol_metrics()
                .correlation_affinities
                .load(Ordering::Relaxed),
            0
        );
    }

    #[tokio::test]
    async fn expired_affinities_are_reclaimed() {
        let config = AgentPoolConfig {
            correlation_affinity_ttl: Duration::ZERO,
            ..Default::default()
        };
        let pool = AgentPool::with_config(config);
        let conn = test_conn().await;

        pool.store_correlation_affinity("corr-1", &conn);
        pool.store_correlation_affinity("corr-2", &conn);

        let removed = pool.cleanup_expired_affinities();
        assert_eq!(removed, 2);
        assert_eq!(pool.correlation_affinity_count(), 0);
        assert_eq!(
            pool.protocol_metrics()
                .affinity_evictions_total
                .load(Ordering::Relaxed),
            2
        );
    }

    #[test]
    fn test_flow_control_mode_default() {
        assert_eq!(FlowControlMode::default(), FlowControlMode::FailClosed);
    }

    #[test]
    fn test_pool_config_flow_control_defaults() {
        let config = AgentPoolConfig::default();
        assert_eq!(config.channel_buffer_size, CHANNEL_BUFFER_SIZE);
        assert_eq!(config.flow_control_mode, FlowControlMode::FailClosed);
        assert_eq!(config.flow_control_wait_timeout, Duration::from_millis(100));
    }

    #[test]
    fn test_pool_config_custom_flow_control() {
        let config = AgentPoolConfig {
            channel_buffer_size: 128,
            flow_control_mode: FlowControlMode::FailOpen,
            flow_control_wait_timeout: Duration::from_millis(500),
            ..Default::default()
        };
        assert_eq!(config.channel_buffer_size, 128);
        assert_eq!(config.flow_control_mode, FlowControlMode::FailOpen);
        assert_eq!(config.flow_control_wait_timeout, Duration::from_millis(500));
    }

    #[test]
    fn test_pool_config_wait_and_retry() {
        let config = AgentPoolConfig {
            flow_control_mode: FlowControlMode::WaitAndRetry,
            flow_control_wait_timeout: Duration::from_millis(250),
            ..Default::default()
        };
        assert_eq!(config.flow_control_mode, FlowControlMode::WaitAndRetry);
        assert_eq!(config.flow_control_wait_timeout, Duration::from_millis(250));
    }

    #[test]
    fn test_pool_config_sticky_session_default() {
        let config = AgentPoolConfig::default();
        assert_eq!(
            config.sticky_session_timeout,
            Some(Duration::from_secs(5 * 60))
        );
    }

    #[test]
    fn test_pool_config_sticky_session_custom() {
        let config = AgentPoolConfig {
            sticky_session_timeout: Some(Duration::from_secs(60)),
            ..Default::default()
        };
        assert_eq!(config.sticky_session_timeout, Some(Duration::from_secs(60)));
    }

    #[test]
    fn test_pool_config_sticky_session_disabled() {
        let config = AgentPoolConfig {
            sticky_session_timeout: None,
            ..Default::default()
        };
        assert!(config.sticky_session_timeout.is_none());
    }

    #[test]
    fn test_sticky_session_count_empty() {
        let pool = AgentPool::new();
        assert_eq!(pool.sticky_session_count(), 0);
    }

    #[test]
    fn test_sticky_session_has_nonexistent() {
        let pool = AgentPool::new();
        assert!(!pool.has_sticky_session("nonexistent"));
    }

    #[test]
    fn test_sticky_session_clear_nonexistent() {
        let pool = AgentPool::new();
        // Should not panic
        pool.clear_sticky_session("nonexistent");
    }

    #[test]
    fn test_cleanup_expired_sessions_empty() {
        let pool = AgentPool::new();
        let removed = pool.cleanup_expired_sessions();
        assert_eq!(removed, 0);
    }

    /// An agent that cannot be reached is registered anyway, marked unhealthy.
    ///
    /// It used to be refused, which left it absent from the pool for the life
    /// of the process: maintenance reconnects the agents it holds, and there
    /// was nothing to hold. Every call answered "Agent <id> not found" while
    /// the agent sat there listening.
    #[tokio::test]
    async fn an_unreachable_agent_is_registered_unhealthy_rather_than_refused() {
        let pool = AgentPool::new();

        // Nothing is listening on this socket.
        let result = pool
            .add_agent("ghost", "unix:/nonexistent/zentinel-test.sock")
            .await;

        assert!(
            result.is_ok(),
            "registration must succeed so maintenance can heal it later: {result:?}"
        );
        assert!(
            pool.agents.contains_key("ghost"),
            "the agent must be in the pool, or nothing will ever reconnect it"
        );

        let entry = pool.agents.get("ghost").expect("registered");
        assert!(
            !entry.healthy.load(Ordering::Acquire),
            "it is registered, not pretended healthy"
        );
    }

    /// #599: an agent that accepts its connections and never answers the
    /// handshake costs `add_agent` one connect timeout, not one per pooled
    /// connection (or forever, as it did over UDS), and is registered
    /// unhealthy so maintenance keeps trying.
    #[tokio::test]
    async fn a_silent_agent_is_given_up_on_after_one_connect_timeout() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("silent.sock");
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        let accepted = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&accepted);
        let server = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((stream, _)) = listener.accept().await {
                counter.fetch_add(1, Ordering::Relaxed);
                held.push(stream);
            }
        });

        let connect_timeout = Duration::from_millis(300);
        let pool = AgentPool::with_config(AgentPoolConfig {
            connect_timeout,
            ..Default::default()
        });
        let start = Instant::now();
        let result = pool
            .add_agent("silent", format!("unix:{}", path.display()))
            .await;
        let took = start.elapsed();

        assert!(result.is_ok(), "{result:?}");
        assert!(
            took < connect_timeout * 3,
            "add_agent took {took:?} with a {connect_timeout:?} connect timeout"
        );
        assert_eq!(
            accepted.load(Ordering::Relaxed),
            pool.config.connections_per_agent,
            "every pooled connection was attempted"
        );
        let entry = pool.agents.get("silent").expect("registered");
        assert!(!entry.healthy.load(Ordering::Acquire));
        assert!(entry.connections.read().await.is_empty());
        server.abort();
    }

    /// The reconnect interval grows with consecutive failures and is capped,
    /// so an agent down for a long time is still retried.
    ///
    /// Attempts used to stop retrying entirely at `max_reconnect_attempts` --
    /// three by default, about fifteen seconds -- which covers most restarts.
    #[test]
    fn reconnect_backoff_grows_and_is_capped() {
        let entry = AgentEntry::new("unix:/tmp/x.sock".to_string(), None, None);
        entry.mark_reconnect_attempt();

        // Fresh failure: the base interval has not elapsed, so not yet.
        assert!(!entry.should_reconnect(Duration::from_secs(60)));

        // Many failures must not push the interval past the cap.
        entry.reconnect_attempts.store(1000, Ordering::Relaxed);
        assert!(
            !entry.should_reconnect(Duration::from_secs(1)),
            "still within the capped interval immediately after an attempt"
        );

        // A zero-length base interval means any elapsed time qualifies, which
        // shows the cap arithmetic does not overflow into never.
        let fresh = AgentEntry::new("unix:/tmp/y.sock".to_string(), None, None);
        assert!(
            fresh.should_reconnect(Duration::from_secs(1)),
            "an agent that has never been tried is tried"
        );
    }

    /// #906: with `idle_timeout` set, connections unused for that long are
    /// closed, down to `min_connections_per_agent` and never below it.
    mod idle_cleanup {
        use super::*;
        use crate::v2::uds::test_agent::{eventually, ControlAgent};

        async fn pool_with_agent(agent: &ControlAgent, config: AgentPoolConfig) -> AgentPool {
            let pool = AgentPool::with_config(config);
            pool.add_agent("control-agent", format!("unix:{}", agent.socket_path))
                .await
                .unwrap();
            pool
        }

        async fn connections(pool: &AgentPool) -> Vec<Arc<PooledConnection>> {
            let entry = pool.agents.get("control-agent").unwrap().clone();
            let connections = entry.connections.read().await;
            connections.clone()
        }

        async fn close_idle(pool: &AgentPool, idle_timeout: Duration, now: Instant) -> usize {
            let entry = pool.agents.get("control-agent").unwrap().clone();
            pool.close_idle_connections("control-agent", &entry, idle_timeout, now)
                .await
        }

        fn idle_config(min: usize) -> AgentPoolConfig {
            AgentPoolConfig {
                connections_per_agent: 3,
                idle_timeout: Some(Duration::from_secs(300)),
                min_connections_per_agent: min,
                health_check_interval: Duration::from_secs(3600),
                ..Default::default()
            }
        }

        #[tokio::test]
        async fn idle_connections_are_closed_down_to_the_minimum() {
            let agent = ControlAgent::start().await;
            let pool = pool_with_agent(&agent, idle_config(1)).await;
            let idle_timeout = Duration::from_secs(300);
            assert_eq!(connections(&pool).await.len(), 3);

            // Not idle yet.
            assert_eq!(close_idle(&pool, idle_timeout, Instant::now()).await, 0);
            assert_eq!(connections(&pool).await.len(), 3);

            // The most recently used connection is the one kept.
            let recent = Arc::clone(&connections(&pool).await[1]);
            recent.last_used_offset_ms.store(60_000, Ordering::Relaxed);
            let later = Instant::now() + idle_timeout + Duration::from_secs(1);
            assert_eq!(close_idle(&pool, idle_timeout, later).await, 2);
            let left = connections(&pool).await;
            assert_eq!(left.len(), 1);
            assert!(Arc::ptr_eq(&left[0], &recent));
            drop((left, recent));

            // Never below the minimum, however long it stays idle.
            let much_later = later + idle_timeout * 10;
            assert_eq!(close_idle(&pool, idle_timeout, much_later).await, 0);
            assert_eq!(connections(&pool).await.len(), 1);
        }

        #[tokio::test]
        async fn the_minimum_is_respected_and_capped_at_the_pool_size() {
            let agent = ControlAgent::start().await;
            let later = Instant::now() + Duration::from_secs(301);

            let pool = pool_with_agent(&agent, idle_config(2)).await;
            assert_eq!(close_idle(&pool, Duration::from_secs(300), later).await, 1);
            assert_eq!(connections(&pool).await.len(), 2);

            let pool = pool_with_agent(&agent, idle_config(10)).await;
            assert_eq!(close_idle(&pool, Duration::from_secs(300), later).await, 0);
            assert_eq!(connections(&pool).await.len(), 3);

            let pool = pool_with_agent(&agent, idle_config(0)).await;
            assert_eq!(close_idle(&pool, Duration::from_secs(300), later).await, 2);
            assert_eq!(connections(&pool).await.len(), 1, "one is always kept");
        }

        #[tokio::test]
        async fn a_connection_in_use_is_not_idle() {
            let agent = ControlAgent::start().await;
            let pool = pool_with_agent(&agent, idle_config(1)).await;
            let later = Instant::now() + Duration::from_secs(301);

            let all = connections(&pool).await;
            // A request in flight, and a reference held by a sticky session
            // or correlation affinity.
            all[0].in_flight.fetch_add(1, Ordering::Relaxed);
            let pinned = Arc::clone(&all[1]);
            drop(all);

            assert_eq!(close_idle(&pool, Duration::from_secs(300), later).await, 1);
            let left = connections(&pool).await;
            assert_eq!(left.len(), 2);
            assert!(left.iter().any(|c| Arc::ptr_eq(c, &pinned)));
        }

        #[tokio::test]
        async fn maintenance_closes_idle_connections_and_keeps_the_minimum() {
            let agent = ControlAgent::start().await;
            let pool = Arc::new(
                pool_with_agent(
                    &agent,
                    AgentPoolConfig {
                        connections_per_agent: 3,
                        idle_timeout: Some(Duration::from_millis(50)),
                        min_connections_per_agent: 1,
                        health_check_interval: Duration::from_millis(20),
                        reconnect_interval: Duration::from_millis(1),
                        ..Default::default()
                    },
                )
                .await,
            );
            let maintenance = Arc::clone(&pool);
            let task = tokio::spawn(async move { maintenance.run_maintenance().await });

            eventually("idle connections are closed", || async {
                connections(&pool).await.len() == 1
            })
            .await;
            // Several more rounds: the closed connections are not reopened,
            // and the last one is kept.
            tokio::time::sleep(Duration::from_millis(200)).await;
            assert_eq!(connections(&pool).await.len(), 1);
            assert!(pool.is_agent_healthy("control-agent"));
            task.abort();
        }

        #[tokio::test]
        async fn maintenance_grows_the_pool_again_when_every_connection_is_busy() {
            let agent = ControlAgent::start().await;
            let pool = Arc::new(
                pool_with_agent(
                    &agent,
                    AgentPoolConfig {
                        connections_per_agent: 3,
                        idle_timeout: Some(Duration::from_millis(300)),
                        min_connections_per_agent: 1,
                        health_check_interval: Duration::from_millis(20),
                        reconnect_interval: Duration::from_millis(1),
                        ..Default::default()
                    },
                )
                .await,
            );
            let maintenance = Arc::clone(&pool);
            let task = tokio::spawn(async move { maintenance.run_maintenance().await });
            eventually("idle connections are closed", || async {
                connections(&pool).await.len() == 1
            })
            .await;

            // The remaining connection gets busy: the pool opens another one,
            // and stops there while that one is free.
            let busy = Arc::clone(&connections(&pool).await[0]);
            let _in_flight = InFlight::enter(&busy.in_flight);
            eventually("the pool grows", || async {
                connections(&pool).await.len() == 2
            })
            .await;
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert_eq!(connections(&pool).await.len(), 2);
            task.abort();
        }

        #[tokio::test]
        async fn without_an_idle_timeout_every_connection_is_kept() {
            let agent = ControlAgent::start().await;
            let pool = Arc::new(
                pool_with_agent(
                    &agent,
                    AgentPoolConfig {
                        connections_per_agent: 3,
                        health_check_interval: Duration::from_millis(20),
                        ..Default::default()
                    },
                )
                .await,
            );
            assert_eq!(pool.config.idle_timeout, None);
            let maintenance = Arc::clone(&pool);
            let task = tokio::spawn(async move { maintenance.run_maintenance().await });
            tokio::time::sleep(Duration::from_millis(200)).await;
            assert_eq!(connections(&pool).await.len(), 3);
            task.abort();
        }
    }

    /// #904: the pool follows what the agent reports about itself. A paused
    /// or unhealthy agent is not sent requests -- the call fails, or skips
    /// the agent, as the flow control mode says -- its connection is kept
    /// rather than replaced, and the agent's resume or recovery on that
    /// connection brings it back.
    mod agent_reported_state {
        use super::*;
        use crate::v2::uds::test_agent::{eventually, ControlAgent};
        use crate::v2::uds::MessageType;
        use crate::v2::{FlowControlSignal, HealthStatus};
        use crate::{RequestHeadersEvent, RequestMetadata};
        use std::collections::HashMap;

        pub(super) fn request_headers(correlation_id: &str) -> RequestHeadersEvent {
            RequestHeadersEvent {
                metadata: RequestMetadata {
                    correlation_id: correlation_id.to_string(),
                    request_id: "req-1".to_string(),
                    client_ip: "127.0.0.1".to_string(),
                    client_port: 40000,
                    server_name: None,
                    protocol: "HTTP/1.1".to_string(),
                    tls_version: None,
                    tls_cipher: None,
                    route_id: None,
                    upstream_id: None,
                    timestamp: "2026-01-01T00:00:00Z".to_string(),
                    traceparent: None,
                    client_cert_chain: None,
                },
                method: "GET".to_string(),
                uri: "/".to_string(),
                headers: HashMap::new(),
            }
        }

        async fn pool_with_agent(
            agent: &ControlAgent,
            flow_control_mode: FlowControlMode,
        ) -> Arc<AgentPool> {
            let pool = Arc::new(AgentPool::with_config(AgentPoolConfig {
                connections_per_agent: 1,
                health_check_interval: Duration::from_millis(20),
                reconnect_interval: Duration::from_millis(1),
                flow_control_mode,
                ..Default::default()
            }));
            pool.add_agent("control-agent", format!("unix:{}", agent.socket_path))
                .await
                .unwrap();
            let maintenance = Arc::clone(&pool);
            tokio::spawn(async move { maintenance.run_maintenance().await });
            pool
        }

        pub(super) async fn the_connection(pool: &AgentPool) -> Arc<PooledConnection> {
            let entry = pool.agents.get("control-agent").unwrap().clone();
            let connections = entry.connections.read().await;
            assert_eq!(connections.len(), 1, "one connection, not replaced");
            Arc::clone(&connections[0])
        }

        #[tokio::test]
        async fn a_paused_agent_is_skipped_kept_and_restored_by_its_resume() {
            let agent = ControlAgent::start().await;
            let pool = pool_with_agent(&agent, FlowControlMode::FailClosed).await;
            let connection = the_connection(&pool).await;
            pool.send_request_headers("control-agent", "cid-1", &request_headers("cid-1"))
                .await
                .expect("an agent that has not paused is called");

            agent.send(MessageType::FlowControl, &FlowControlSignal::pause_all());
            eventually("the pool takes the agent out of selection", || async {
                !pool.is_agent_healthy("control-agent")
            })
            .await;
            assert!(matches!(
                pool.send_request_headers("control-agent", "cid-2", &request_headers("cid-2"))
                    .await,
                Err(AgentProtocolError::ConnectionFailed(_))
                    | Err(AgentProtocolError::FlowControlPaused { .. })
            ));
            // Several maintenance rounds, each of which may reconnect.
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert!(
                Arc::ptr_eq(&connection, &the_connection(&pool).await),
                "the paused connection is kept, so its resume can reach the pool"
            );

            agent.send(MessageType::FlowControl, &FlowControlSignal::resume_all());
            eventually("the pool takes the agent back", || async {
                pool.is_agent_healthy("control-agent")
            })
            .await;
            pool.send_request_headers("control-agent", "cid-3", &request_headers("cid-3"))
                .await
                .expect("a resumed agent is called again");
            assert!(Arc::ptr_eq(&connection, &the_connection(&pool).await));
        }

        #[tokio::test]
        async fn a_paused_connection_fails_closed_before_maintenance_notices() {
            let agent = ControlAgent::start().await;
            let pool = Arc::new(AgentPool::with_config(AgentPoolConfig {
                connections_per_agent: 1,
                health_check_interval: Duration::from_secs(3600),
                ..Default::default()
            }));
            pool.add_agent("control-agent", format!("unix:{}", agent.socket_path))
                .await
                .unwrap();
            let connection = the_connection(&pool).await;

            agent.send(MessageType::FlowControl, &FlowControlSignal::pause_all());
            eventually("the connection sees the pause", || async {
                !connection.client.can_accept_requests().await
            })
            .await;
            assert!(matches!(
                pool.send_request_headers("control-agent", "cid-1", &request_headers("cid-1"))
                    .await,
                Err(AgentProtocolError::FlowControlPaused { .. })
            ));
        }

        #[tokio::test]
        async fn an_unhealthy_agent_is_skipped_and_restored_by_a_healthy_report() {
            let agent = ControlAgent::start().await;
            let pool = pool_with_agent(&agent, FlowControlMode::FailClosed).await;
            let connection = the_connection(&pool).await;

            agent.send(
                MessageType::HealthStatus,
                &HealthStatus::unhealthy("control-agent", "out of memory", true),
            );
            eventually("the pool takes the agent out of selection", || async {
                !pool.is_agent_healthy("control-agent")
            })
            .await;
            assert!(pool
                .send_request_headers("control-agent", "cid-1", &request_headers("cid-1"))
                .await
                .is_err());

            agent.send(
                MessageType::HealthStatus,
                &HealthStatus::healthy("control-agent"),
            );
            eventually("the pool takes the agent back", || async {
                pool.is_agent_healthy("control-agent")
            })
            .await;
            pool.send_request_headers("control-agent", "cid-2", &request_headers("cid-2"))
                .await
                .expect("a recovered agent is called again");
            assert!(Arc::ptr_eq(&connection, &the_connection(&pool).await));
        }
    }

    /// A call refused for the size of its message never reached the agent and
    /// says nothing about the connection, so the pool does not count it among
    /// the failures that take a connection out of use (three in a row), nor
    /// in the connection's own error count.
    mod oversized_messages {
        use super::agent_reported_state::{request_headers, the_connection};
        use super::*;
        use crate::v2::uds::test_agent::ControlAgent;
        use crate::v2::uds::MAX_UDS_MESSAGE_SIZE;
        use crate::ResponseHeadersEvent;
        use std::collections::HashMap;

        /// More refused calls than the three failures that take a connection
        /// out of use.
        const REFUSED_CALLS: usize = 4;

        async fn pool_with_agent(
            agent: &ControlAgent,
            request_timeout: Duration,
        ) -> Arc<AgentPool> {
            let pool = Arc::new(AgentPool::with_config(AgentPoolConfig {
                connections_per_agent: 1,
                request_timeout,
                health_check_interval: Duration::from_secs(3600),
                ..Default::default()
            }));
            pool.add_agent("control-agent", format!("unix:{}", agent.socket_path))
                .await
                .unwrap();
            pool
        }

        fn large_request_headers(correlation_id: &str) -> RequestHeadersEvent {
            let mut event = request_headers(correlation_id);
            event.headers.insert(
                "x-large".to_string(),
                vec!["a".repeat(MAX_UDS_MESSAGE_SIZE)],
            );
            event
        }

        fn response_headers(correlation_id: &str, size: usize) -> ResponseHeadersEvent {
            let mut headers = HashMap::new();
            headers.insert("x-large".to_string(), vec!["a".repeat(size)]);
            ResponseHeadersEvent {
                correlation_id: correlation_id.to_string(),
                status: 200,
                headers,
            }
        }

        /// The test agent answers request headers only, so a call for any
        /// other event times out: an ordinary failed call.
        async fn failed_call(pool: &AgentPool, correlation_id: &str) {
            let result = pool
                .send_response_headers(
                    "control-agent",
                    correlation_id,
                    &response_headers(correlation_id, 0),
                )
                .await;
            assert!(
                matches!(result, Err(AgentProtocolError::Timeout(_))),
                "expected a timeout, got {result:?}"
            );
        }

        #[tokio::test]
        async fn calls_refused_for_their_size_leave_the_connection_healthy() {
            let agent = ControlAgent::start().await;
            let pool = pool_with_agent(&agent, Duration::from_secs(30)).await;
            let connection = the_connection(&pool).await;
            let event = large_request_headers("cid-big");

            for call in 1..=REFUSED_CALLS {
                let result = pool
                    .send_request_headers("control-agent", "cid-big", &event)
                    .await;
                assert!(
                    matches!(result, Err(AgentProtocolError::MessageTooLarge { .. })),
                    "call {call}: expected MessageTooLarge, got {result:?}"
                );
            }

            // The health logic of maintenance: connected, and fewer than three
            // failures in a row.
            assert!(connection.check_and_update_health().await);
            assert_eq!(connection.consecutive_errors.load(Ordering::Relaxed), 0);
            // Not an error of the connection (its error rate is what
            // health-based selection sorts on); the pool's total still
            // counts the call.
            assert_eq!(connection.error_count.load(Ordering::Relaxed), 0);
            assert_eq!(
                pool.total_errors.load(Ordering::Relaxed),
                REFUSED_CALLS as u64
            );

            pool.send_request_headers("control-agent", "cid-1", &request_headers("cid-1"))
                .await
                .expect("the connection is still used");
        }

        /// Another of the pool's calls, counted the same way.
        #[tokio::test]
        async fn so_do_response_headers_refused_for_their_size() {
            let agent = ControlAgent::start().await;
            let pool = pool_with_agent(&agent, Duration::from_secs(30)).await;
            let connection = the_connection(&pool).await;
            let event = response_headers("cid-big", MAX_UDS_MESSAGE_SIZE);

            for call in 1..=REFUSED_CALLS {
                let result = pool
                    .send_response_headers("control-agent", "cid-big", &event)
                    .await;
                assert!(
                    matches!(result, Err(AgentProtocolError::MessageTooLarge { .. })),
                    "call {call}: expected MessageTooLarge, got {result:?}"
                );
            }

            assert!(connection.check_and_update_health().await);
            assert_eq!(connection.consecutive_errors.load(Ordering::Relaxed), 0);
            assert_eq!(connection.error_count.load(Ordering::Relaxed), 0);
        }

        /// A refused call neither adds to a run of failures nor ends it, and
        /// three ordinary failures in a row still take the connection out of
        /// use.
        #[tokio::test]
        async fn ordinary_failures_still_take_the_connection_out_of_use() {
            let agent = ControlAgent::start().await;
            // The ordinary failures here are timeouts.
            let pool = pool_with_agent(&agent, Duration::from_millis(50)).await;
            let connection = the_connection(&pool).await;

            failed_call(&pool, "cid-1").await;
            failed_call(&pool, "cid-2").await;
            assert_eq!(connection.consecutive_errors.load(Ordering::Relaxed), 2);
            assert!(connection.check_and_update_health().await);

            let event = large_request_headers("cid-big");
            for _ in 0..REFUSED_CALLS {
                let result = pool
                    .send_request_headers("control-agent", "cid-big", &event)
                    .await;
                assert!(matches!(
                    result,
                    Err(AgentProtocolError::MessageTooLarge { .. })
                ));
            }
            assert_eq!(connection.consecutive_errors.load(Ordering::Relaxed), 2);
            assert_eq!(connection.error_count.load(Ordering::Relaxed), 2);
            assert!(connection.check_and_update_health().await);

            failed_call(&pool, "cid-3").await;
            assert_eq!(connection.consecutive_errors.load(Ordering::Relaxed), 3);
            assert!(!connection.check_and_update_health().await);
        }
    }
}
