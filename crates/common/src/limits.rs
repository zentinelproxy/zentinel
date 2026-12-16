//! Limits and rate limiting for Zentinel proxy
//!
//! This module implements bounded limits for all resources to ensure predictable
//! behavior and prevent resource exhaustion - core to "sleepable ops".

use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tracing::{debug, trace, warn};

use crate::errors::{LimitType, ZentinelError, ZentinelResult};

/// System-wide limits configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Limits {
    // Header limits
    pub max_header_size_bytes: usize,
    pub max_header_count: usize,
    pub max_header_name_bytes: usize,
    pub max_header_value_bytes: usize,

    // Body limits
    pub max_body_size_bytes: usize,
    pub max_body_buffer_bytes: usize,
    pub max_body_inspection_bytes: usize,

    // Decompression limits
    pub max_decompression_ratio: f32,
    pub max_decompressed_size_bytes: usize,

    // Connection limits. `None` is unlimited, and is the default: these
    // were parsed and never applied until #542, so a default that limits
    // would have started refusing connections on configs that never asked
    // for it. Counted per open client connection, by TCP peer address.
    pub max_connections_per_client: Option<usize>,
    pub max_connections_per_route: usize,
    pub max_total_connections: Option<usize>,
    pub max_idle_connections_per_upstream: usize,

    // Request limits. `max_in_flight_requests` is unlimited by default for
    // the same reason as the connection limits above.
    pub max_in_flight_requests: Option<usize>,
    pub max_in_flight_requests_per_worker: usize,
    pub max_queued_requests: usize,

    // Agent limits
    pub max_agent_queue_depth: usize,
    pub max_agent_body_bytes: usize,
    pub max_agent_response_bytes: usize,

    // Rate limits
    pub max_requests_per_second_global: Option<u32>,
    pub max_requests_per_second_per_client: Option<u32>,
    pub max_requests_per_second_per_route: Option<u32>,

    // Memory limits
    pub max_memory_bytes: Option<usize>,
    pub max_memory_percent: Option<f32>,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            // Conservative header limits
            max_header_size_bytes: 8192,  // 8KB total headers
            max_header_count: 100,        // Max 100 headers
            max_header_name_bytes: 256,   // 256 bytes per header name
            max_header_value_bytes: 4096, // 4KB per header value

            // Body limits - 10MB default, 1MB buffer
            max_body_size_bytes: 10 * 1024 * 1024,
            max_body_buffer_bytes: 1024 * 1024,
            max_body_inspection_bytes: 1024 * 1024,

            // Decompression protection
            max_decompression_ratio: 100.0,
            max_decompressed_size_bytes: 100 * 1024 * 1024, // 100MB

            // Connection limits
            max_connections_per_client: None,
            max_connections_per_route: 1000,
            max_total_connections: None,
            max_idle_connections_per_upstream: 100,

            // Request concurrency
            max_in_flight_requests: None,
            max_in_flight_requests_per_worker: 1000,
            max_queued_requests: 1000,

            // Agent communication
            max_agent_queue_depth: 100,
            max_agent_body_bytes: 1024 * 1024,   // 1MB to agents
            max_agent_response_bytes: 10 * 1024, // 10KB from agents

            // Rate limits (optional by default)
            max_requests_per_second_global: None,
            max_requests_per_second_per_client: None,
            max_requests_per_second_per_route: None,

            // Memory limits (optional by default)
            max_memory_bytes: None,
            max_memory_percent: None,
        }
    }
}

impl Limits {
    /// Create limits suitable for testing (more permissive)
    pub fn for_testing() -> Self {
        Self {
            max_header_size_bytes: 16384,
            max_header_count: 200,
            max_body_size_bytes: 100 * 1024 * 1024, // 100MB
            max_in_flight_requests: Some(100000),
            ..Default::default()
        }
    }

    /// Create limits suitable for production (more restrictive)
    pub fn for_production() -> Self {
        Self {
            max_header_size_bytes: 4096,
            max_header_count: 50,
            max_body_size_bytes: 1024 * 1024, // 1MB
            max_in_flight_requests: Some(5000),
            max_requests_per_second_global: Some(10000),
            max_requests_per_second_per_client: Some(100),
            max_memory_percent: Some(80.0),
            ..Default::default()
        }
    }

    /// Validate the limits configuration
    pub fn validate(&self) -> ZentinelResult<()> {
        if self.max_header_size_bytes == 0 {
            return Err(ZentinelError::Config {
                message: "max_header_size_bytes must be greater than 0".to_string(),
                source: None,
            });
        }

        if self.max_header_count == 0 {
            return Err(ZentinelError::Config {
                message: "max_header_count must be greater than 0".to_string(),
                source: None,
            });
        }

        if self.max_body_buffer_bytes > self.max_body_size_bytes {
            return Err(ZentinelError::Config {
                message: format!(
                    "limits: max-body-buffer-bytes ({}) cannot exceed max-body-size-bytes ({}); \
                     raise max-body-size-bytes or lower max-body-buffer-bytes",
                    self.max_body_buffer_bytes, self.max_body_size_bytes
                ),
                source: None,
            });
        }

        if self.max_decompression_ratio <= 0.0 {
            return Err(ZentinelError::Config {
                message: "max_decompression_ratio must be positive".to_string(),
                source: None,
            });
        }

        if let Some(pct) = self.max_memory_percent {
            if pct <= 0.0 || pct > 100.0 {
                return Err(ZentinelError::Config {
                    message: "max_memory_percent must be between 0 and 100".to_string(),
                    source: None,
                });
            }
        }

        Ok(())
    }

    /// Check if a header size exceeds limits
    pub fn check_header_size(&self, size: usize) -> ZentinelResult<()> {
        if size > self.max_header_size_bytes {
            return Err(ZentinelError::limit_exceeded(
                LimitType::HeaderSize,
                size,
                self.max_header_size_bytes,
            ));
        }
        Ok(())
    }

    /// Check if header count exceeds limits
    pub fn check_header_count(&self, count: usize) -> ZentinelResult<()> {
        if count > self.max_header_count {
            return Err(ZentinelError::limit_exceeded(
                LimitType::HeaderCount,
                count,
                self.max_header_count,
            ));
        }
        Ok(())
    }

    /// Check if body size exceeds limits
    pub fn check_body_size(&self, size: usize) -> ZentinelResult<()> {
        if size > self.max_body_size_bytes {
            return Err(ZentinelError::limit_exceeded(
                LimitType::BodySize,
                size,
                self.max_body_size_bytes,
            ));
        }
        Ok(())
    }
}

/// Token bucket rate limiter implementation
#[derive(Debug)]
pub struct RateLimiter {
    capacity: u32,
    tokens: Arc<RwLock<f64>>,
    refill_rate: f64,
    last_refill: Arc<RwLock<Instant>>,
}

impl RateLimiter {
    /// Create a new rate limiter with specified capacity and refill rate
    pub fn new(capacity: u32, refill_per_second: u32) -> Self {
        trace!(
            capacity = capacity,
            refill_per_second = refill_per_second,
            "Creating rate limiter"
        );
        Self {
            capacity,
            tokens: Arc::new(RwLock::new(capacity as f64)),
            refill_rate: refill_per_second as f64,
            last_refill: Arc::new(RwLock::new(Instant::now())),
        }
    }

    /// Try to acquire tokens, returns true if successful
    pub fn try_acquire(&self, tokens: u32) -> bool {
        self.refill();

        let mut available_tokens = self.tokens.write();
        if *available_tokens >= tokens as f64 {
            *available_tokens -= tokens as f64;
            trace!(
                tokens_requested = tokens,
                tokens_remaining = *available_tokens as u32,
                "Rate limiter: tokens acquired"
            );
            true
        } else {
            trace!(
                tokens_requested = tokens,
                tokens_available = *available_tokens as u32,
                "Rate limiter: insufficient tokens"
            );
            false
        }
    }

    /// Check if tokens are available without consuming
    pub fn check(&self, tokens: u32) -> bool {
        self.refill();
        let available_tokens = self.tokens.read();
        *available_tokens >= tokens as f64
    }

    /// Get current available tokens
    pub fn available(&self) -> u32 {
        self.refill();
        let tokens = self.tokens.read();
        *tokens as u32
    }

    /// Refill tokens based on elapsed time
    fn refill(&self) {
        let now = Instant::now();
        let mut last_refill = self.last_refill.write();
        let elapsed = now.duration_since(*last_refill).as_secs_f64();

        if elapsed > 0.0 {
            let mut tokens = self.tokens.write();
            let tokens_to_add = elapsed * self.refill_rate;
            *tokens = (*tokens + tokens_to_add).min(self.capacity as f64);
            *last_refill = now;
        }
    }

    /// Reset the rate limiter to full capacity
    pub fn reset(&self) {
        let mut tokens = self.tokens.write();
        *tokens = self.capacity as f64;
        let mut last_refill = self.last_refill.write();
        *last_refill = Instant::now();
    }

    /// Get the time of last activity (used for cleanup of idle limiters)
    pub fn last_accessed(&self) -> Instant {
        *self.last_refill.read()
    }
}

/// Multi-level rate limiter for different scopes
pub struct MultiRateLimiter {
    global: Option<RateLimiter>,
    per_client: Arc<RwLock<HashMap<String, RateLimiter>>>,
    per_route: Arc<RwLock<HashMap<String, RateLimiter>>>,
    client_limit: Option<(u32, u32)>, // (capacity, refill_per_second)
    route_limit: Option<(u32, u32)>,  // (capacity, refill_per_second)
}

impl MultiRateLimiter {
    /// Create a new multi-level rate limiter
    pub fn new(limits: &Limits) -> Self {
        let global = limits
            .max_requests_per_second_global
            .map(|rps| RateLimiter::new(rps * 10, rps)); // 10 second burst

        let client_limit = limits
            .max_requests_per_second_per_client
            .map(|rps| (rps * 10, rps));

        let route_limit = limits
            .max_requests_per_second_per_route
            .map(|rps| (rps * 10, rps));

        Self {
            global,
            per_client: Arc::new(RwLock::new(HashMap::new())),
            per_route: Arc::new(RwLock::new(HashMap::new())),
            client_limit,
            route_limit,
        }
    }

    /// Check if request is allowed for client and route
    pub fn check_request(&self, client_id: &str, route: &str) -> ZentinelResult<()> {
        trace!(
            client_id = %client_id,
            route = %route,
            "Checking rate limits"
        );

        // Check global rate limit
        if let Some(ref limiter) = self.global {
            if !limiter.try_acquire(1) {
                warn!(
                    client_id = %client_id,
                    route = %route,
                    "Global rate limit exceeded"
                );
                return Err(ZentinelError::RateLimit {
                    message: "Global rate limit exceeded".to_string(),
                    limit: limiter.capacity,
                    window_seconds: 10,
                    retry_after_seconds: Some(1),
                });
            }
        }

        // Check per-client rate limit
        if let Some((capacity, refill)) = self.client_limit {
            let mut limiters = self.per_client.write();
            let limiter = limiters
                .entry(client_id.to_string())
                .or_insert_with(|| RateLimiter::new(capacity, refill));

            if !limiter.try_acquire(1) {
                warn!(
                    client_id = %client_id,
                    route = %route,
                    "Per-client rate limit exceeded"
                );
                return Err(ZentinelError::RateLimit {
                    message: format!("Rate limit exceeded for client {}", client_id),
                    limit: capacity,
                    window_seconds: 10,
                    retry_after_seconds: Some(1),
                });
            }
        }

        // Check per-route rate limit
        if let Some((capacity, refill)) = self.route_limit {
            let mut limiters = self.per_route.write();
            let limiter = limiters
                .entry(route.to_string())
                .or_insert_with(|| RateLimiter::new(capacity, refill));

            if !limiter.try_acquire(1) {
                warn!(
                    client_id = %client_id,
                    route = %route,
                    "Per-route rate limit exceeded"
                );
                return Err(ZentinelError::RateLimit {
                    message: format!("Rate limit exceeded for route {}", route),
                    limit: capacity,
                    window_seconds: 10,
                    retry_after_seconds: Some(1),
                });
            }
        }

        trace!(
            client_id = %client_id,
            route = %route,
            "Rate limits check passed"
        );
        Ok(())
    }

    /// Clean up old rate limiters that haven't been used recently
    ///
    /// Returns the number of entries removed (clients, routes).
    pub fn cleanup(&self, max_age: Duration) -> (usize, usize) {
        let now = Instant::now();

        // Clean up per-client limiters
        let clients_before = self.per_client.read().len();
        self.per_client.write().retain(|client_id, limiter| {
            let age = now.duration_since(limiter.last_accessed());
            let keep = age < max_age;
            if !keep {
                trace!(
                    client_id = %client_id,
                    age_secs = age.as_secs(),
                    "Removing idle client rate limiter"
                );
            }
            keep
        });
        let clients_removed = clients_before - self.per_client.read().len();

        // Clean up per-route limiters
        let routes_before = self.per_route.read().len();
        self.per_route.write().retain(|route, limiter| {
            let age = now.duration_since(limiter.last_accessed());
            let keep = age < max_age;
            if !keep {
                trace!(
                    route = %route,
                    age_secs = age.as_secs(),
                    "Removing idle route rate limiter"
                );
            }
            keep
        });
        let routes_removed = routes_before - self.per_route.read().len();

        if clients_removed > 0 || routes_removed > 0 {
            debug!(
                clients_removed = clients_removed,
                routes_removed = routes_removed,
                clients_remaining = self.per_client.read().len(),
                routes_remaining = self.per_route.read().len(),
                "Rate limiter cleanup completed"
            );
        }

        (clients_removed, routes_removed)
    }

    /// Get the current number of tracked clients and routes
    pub fn entry_counts(&self) -> (usize, usize) {
        (self.per_client.read().len(), self.per_route.read().len())
    }
}

/// Why a [`ConnectionLimiter`] refused a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionRefusal {
    /// `max-total-connections` connections are already open.
    Total { limit: usize },
    /// The client already has `max-connections-per-client` connections open.
    PerClient { limit: usize },
}

impl std::fmt::Display for ConnectionRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Total { limit } => write!(f, "max-total-connections ({limit}) reached"),
            Self::PerClient { limit } => {
                write!(f, "max-connections-per-client ({limit}) reached")
            }
        }
    }
}

/// How many leading bits of an IPv6 client address identify one client, from
/// 1 to 128.
///
/// The addresses of one IPv6 prefix usually belong to the same subscriber or
/// site, so the prefix is counted as one client instead of each address
/// being a client of its own. A client is counted by its address truncated
/// to this many bits; see [`client_key`]. Where unrelated hosts share one
/// `/64` (a LAN, a hosting provider's subnet), use `128`, or raise the
/// per-client limits.
///
/// The default is 64. `128` counts each address on its own, as IPv4 is
/// counted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "u8", into = "u8")]
pub struct Ipv6PrefixLen(u8);

/// An [`Ipv6PrefixLen`] outside 1 to 128.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("an IPv6 prefix length must be a whole number of bits from 1 to 128, not {0}")]
pub struct InvalidIpv6PrefixLen(pub u8);

impl Ipv6PrefixLen {
    /// The default: one client per `/64`.
    pub const DEFAULT: Self = Self(64);

    /// `bits` leading bits, if that is from 1 to 128.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidIpv6PrefixLen`] for 0 and for anything above 128.
    pub const fn new(bits: u8) -> Result<Self, InvalidIpv6PrefixLen> {
        if bits == 0 || bits > 128 {
            Err(InvalidIpv6PrefixLen(bits))
        } else {
            Ok(Self(bits))
        }
    }

    /// The number of leading bits, from 1 to 128.
    pub const fn get(self) -> u8 {
        self.0
    }
}

impl Default for Ipv6PrefixLen {
    fn default() -> Self {
        Self::DEFAULT
    }
}

impl TryFrom<u8> for Ipv6PrefixLen {
    type Error = InvalidIpv6PrefixLen;

    fn try_from(bits: u8) -> Result<Self, Self::Error> {
        Self::new(bits)
    }
}

impl From<Ipv6PrefixLen> for u8 {
    fn from(prefix: Ipv6PrefixLen) -> u8 {
        prefix.0
    }
}

/// The address a client is counted under in the per-client limits: the
/// connection counts (`max-connections-per-client`, global, namespace and
/// service) and every rate limit that keys on the client's address.
///
/// An IPv6 address is truncated to its first `prefix` bits (the rest are set
/// to zero), so the addresses of one network are one client. An IPv4 address
/// is its own key, and so is an IPv4-mapped IPv6 address (`::ffff:a.b.c.d`),
/// which is an IPv4 client reached over a dual-stack socket and is counted
/// as that IPv4 address.
///
/// Every per-client count goes through this function, so that they cannot
/// disagree about who a client is.
pub fn client_key(ip: IpAddr, prefix: Ipv6PrefixLen) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => {
                // `prefix` is at least 1, so the shift is at most 127.
                let mask = u128::MAX << (128 - u32::from(prefix.get()));
                IpAddr::V6(Ipv6Addr::from(u128::from(v6) & mask))
            }
        },
    }
}

/// [`client_key`] for a client address held as text, as the request context
/// holds it.
///
/// Text that is not an IP address (`unknown`, say) is returned as it is, as
/// it was counted before. So is an address whose key is itself, which keeps
/// the common cases (IPv4, and IPv6 with a prefix of 128) free of
/// allocation.
pub fn client_key_str(client: &str, prefix: Ipv6PrefixLen) -> Cow<'_, str> {
    match client.parse::<IpAddr>() {
        Ok(ip) => {
            let key = client_key(ip, prefix);
            if key == ip {
                Cow::Borrowed(client)
            } else {
                Cow::Owned(key.to_string())
            }
        }
        Err(_) => Cow::Borrowed(client),
    }
}

#[derive(Default)]
struct ConnectionCounts {
    total: usize,
    per_client: HashMap<IpAddr, usize>,
}

/// Counts open client connections against `max-total-connections` and
/// `max-connections-per-client`.
///
/// A slot is taken when a connection is handed to the HTTP layer and given
/// back when the returned [`ConnectionPermit`] is dropped, which the proxy
/// ties to the end of the connection rather than of a request: a keep-alive
/// connection idling between requests still holds its slot, as it holds its
/// file descriptor. (The earlier version of this type counted per request and
/// per route, which is not a connection count at all, and nothing used it.)
///
/// The limits are passed on every acquire instead of being stored, so a
/// config reload changes them without forgetting the connections already
/// open. A client's entry is removed when its last connection closes, so the
/// map holds only clients that are connected right now.
#[derive(Default)]
pub struct ConnectionLimiter {
    counts: parking_lot::Mutex<ConnectionCounts>,
}

impl ConnectionLimiter {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Take a connection slot for `client`, or say which limit is full.
    ///
    /// `None` for a limit means unlimited. A `client` of `None` (a Unix socket
    /// peer) counts toward the total only. `client` is the key a client is
    /// counted under, not necessarily its address: pass it through
    /// [`client_key`]. The permit gives the slot back under the key it was
    /// taken with.
    pub fn try_acquire(
        self: &Arc<Self>,
        client: Option<IpAddr>,
        max_total: Option<usize>,
        max_per_client: Option<usize>,
    ) -> Result<ConnectionPermit, ConnectionRefusal> {
        self.acquire(true, client, max_total, max_per_client)
    }

    /// The total half of [`Self::try_acquire`], for a connection whose client
    /// is not known yet: one on a `proxy-protocol` listener, waiting for the
    /// header that names it. [`Self::try_acquire_per_client`] takes the other
    /// half once it is known. Each permit gives back only what it took.
    pub fn try_acquire_total(
        self: &Arc<Self>,
        max_total: Option<usize>,
    ) -> Result<ConnectionPermit, ConnectionRefusal> {
        self.acquire(true, None, max_total, None)
    }

    /// The per-client half of [`Self::try_acquire`]: counts `client` without
    /// counting toward the total, which [`Self::try_acquire_total`] has done.
    /// A `client` of `None` counts nothing.
    pub fn try_acquire_per_client(
        self: &Arc<Self>,
        client: Option<IpAddr>,
        max_per_client: Option<usize>,
    ) -> Result<ConnectionPermit, ConnectionRefusal> {
        self.acquire(false, client, None, max_per_client)
    }

    fn acquire(
        self: &Arc<Self>,
        counts_total: bool,
        client: Option<IpAddr>,
        max_total: Option<usize>,
        max_per_client: Option<usize>,
    ) -> Result<ConnectionPermit, ConnectionRefusal> {
        let mut counts = self.counts.lock();
        if let Some(limit) = max_total {
            if counts.total >= limit {
                return Err(ConnectionRefusal::Total { limit });
            }
        }
        if let (Some(ip), Some(limit)) = (client, max_per_client) {
            if counts.per_client.get(&ip).copied().unwrap_or(0) >= limit {
                return Err(ConnectionRefusal::PerClient { limit });
            }
        }
        if counts_total {
            counts.total += 1;
        }
        if let Some(ip) = client {
            *counts.per_client.entry(ip).or_insert(0) += 1;
        }
        Ok(ConnectionPermit {
            limiter: Arc::clone(self),
            counts_total,
            client,
        })
    }

    /// Connections currently holding a slot.
    pub fn total(&self) -> usize {
        self.counts.lock().total
    }

    /// Connections currently held under the key `client` (see
    /// [`client_key`]).
    pub fn for_client(&self, client: IpAddr) -> usize {
        self.counts
            .lock()
            .per_client
            .get(&client)
            .copied()
            .unwrap_or(0)
    }

    /// Clients with at least one open connection.
    pub fn tracked_clients(&self) -> usize {
        self.counts.lock().per_client.len()
    }

    fn release(&self, counts_total: bool, client: Option<IpAddr>) {
        let mut counts = self.counts.lock();
        if counts_total {
            counts.total = counts.total.saturating_sub(1);
        }
        if let Some(ip) = client {
            if let std::collections::hash_map::Entry::Occupied(mut entry) =
                counts.per_client.entry(ip)
            {
                *entry.get_mut() -= 1;
                if *entry.get() == 0 {
                    entry.remove();
                }
            }
        }
    }
}

/// An open connection's slot in a [`ConnectionLimiter`], released on drop.
pub struct ConnectionPermit {
    limiter: Arc<ConnectionLimiter>,
    /// Whether the permit holds a slot of the total: all but those of
    /// [`ConnectionLimiter::try_acquire_per_client`] do.
    counts_total: bool,
    client: Option<IpAddr>,
}

impl Drop for ConnectionPermit {
    fn drop(&mut self) {
        self.limiter.release(self.counts_total, self.client);
    }
}

/// Counts requests in flight, proxy-wide and per namespace, against
/// `max-in-flight-requests`.
///
/// Every request is counted whether or not a limit is set, so a reload that
/// adds a limit sees the requests already running. The count is released by
/// dropping the [`InFlightPermit`], which the proxy keeps in the request
/// context: Pingora drops that context however the request ends -- response
/// sent, upstream error, client gone -- so no exit path can leak a slot.
#[derive(Default)]
pub struct InFlightLimiter {
    global: Arc<AtomicUsize>,
    namespaces: parking_lot::Mutex<HashMap<String, Arc<AtomicUsize>>>,
}

impl InFlightLimiter {
    pub fn new() -> Self {
        Self::default()
    }

    /// Count a request proxy-wide, refusing it if `limit` requests are
    /// already in flight. `None` means unlimited.
    pub fn try_acquire_global(&self, limit: Option<usize>) -> Option<InFlightPermit> {
        InFlightPermit::try_take(&self.global, limit)
    }

    /// Count a request against its namespace's own limit.
    pub fn try_acquire_namespace(
        &self,
        namespace: &str,
        limit: Option<usize>,
    ) -> Option<InFlightPermit> {
        let counter = {
            let mut namespaces = self.namespaces.lock();
            match namespaces.get(namespace) {
                Some(counter) => Arc::clone(counter),
                None => Arc::clone(
                    namespaces
                        .entry(namespace.to_string())
                        .or_insert_with(|| Arc::new(AtomicUsize::new(0))),
                ),
            }
        };
        InFlightPermit::try_take(&counter, limit)
    }

    /// Requests in flight proxy-wide.
    pub fn global(&self) -> usize {
        self.global.load(Ordering::Acquire)
    }

    /// Requests in flight in `namespace`.
    pub fn namespace(&self, namespace: &str) -> usize {
        self.namespaces
            .lock()
            .get(namespace)
            .map_or(0, |c| c.load(Ordering::Acquire))
    }
}

/// One request's slot in an [`InFlightLimiter`] counter, released on drop.
pub struct InFlightPermit {
    counter: Arc<AtomicUsize>,
}

impl InFlightPermit {
    fn try_take(counter: &Arc<AtomicUsize>, limit: Option<usize>) -> Option<Self> {
        let max = limit.unwrap_or(usize::MAX);
        counter
            .try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n < max).then_some(n + 1)
            })
            .ok()?;
        Some(Self {
            counter: Arc::clone(counter),
        })
    }
}

impl Drop for InFlightPermit {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

impl std::fmt::Debug for InFlightPermit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InFlightPermit").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;
    use std::time::Duration;

    #[test]
    fn test_limits_validation() {
        let mut limits = Limits::default();
        assert!(limits.validate().is_ok());

        limits.max_header_size_bytes = 0;
        assert!(limits.validate().is_err());

        limits = Limits::default();
        limits.max_body_buffer_bytes = limits.max_body_size_bytes + 1;
        assert!(limits.validate().is_err());
    }

    #[test]
    fn test_rate_limiter() {
        let limiter = RateLimiter::new(10, 10);

        // Should allow initial burst
        for _ in 0..10 {
            assert!(limiter.try_acquire(1));
        }

        // Should be exhausted
        assert!(!limiter.try_acquire(1));

        // Wait for refill
        thread::sleep(Duration::from_millis(200));

        // Should have some tokens refilled (approximately 2)
        assert!(limiter.try_acquire(1));
        assert!(limiter.available() > 0);
    }

    #[test]
    fn connection_limiter_enforces_total_and_per_client_and_releases_on_drop() {
        let limiter = ConnectionLimiter::new();
        let a: IpAddr = "192.0.2.1".parse().unwrap();
        let b: IpAddr = "192.0.2.2".parse().unwrap();

        let a1 = limiter.try_acquire(Some(a), Some(3), Some(2)).unwrap();
        let a2 = limiter.try_acquire(Some(a), Some(3), Some(2)).unwrap();
        assert_eq!(
            limiter.try_acquire(Some(a), Some(3), Some(2)).err(),
            Some(ConnectionRefusal::PerClient { limit: 2 })
        );
        let b1 = limiter.try_acquire(Some(b), Some(3), Some(2)).unwrap();
        assert_eq!(
            limiter.try_acquire(Some(b), Some(3), Some(2)).err(),
            Some(ConnectionRefusal::Total { limit: 3 })
        );
        // A refused attempt must not have taken anything.
        assert_eq!(limiter.total(), 3);
        assert_eq!(limiter.for_client(a), 2);

        drop(a1);
        assert_eq!(limiter.for_client(a), 1);
        let _a3 = limiter.try_acquire(Some(a), Some(3), Some(2)).unwrap();
        drop((a2, b1));
        drop(_a3);
        assert_eq!(limiter.total(), 0);
        // Clients with no open connection are forgotten, so the map cannot
        // grow with every address that ever connected.
        assert_eq!(limiter.tracked_clients(), 0);
    }

    /// The two halves count what `try_acquire` counts, at different times,
    /// and each permit gives back only its own half.
    #[test]
    fn connection_limiter_takes_the_total_and_the_per_client_slot_apart() {
        let limiter = ConnectionLimiter::new();
        let a: IpAddr = "192.0.2.1".parse().unwrap();

        let total_1 = limiter.try_acquire_total(Some(2)).unwrap();
        let total_2 = limiter.try_acquire_total(Some(2)).unwrap();
        assert_eq!(
            limiter.try_acquire_total(Some(2)).err(),
            Some(ConnectionRefusal::Total { limit: 2 })
        );
        assert_eq!((limiter.total(), limiter.tracked_clients()), (2, 0));

        // Counted toward its client without taking a second total slot, so
        // a full total does not refuse it.
        let client_1 = limiter.try_acquire_per_client(Some(a), Some(1)).unwrap();
        assert_eq!((limiter.total(), limiter.for_client(a)), (2, 1));
        assert_eq!(
            limiter.try_acquire_per_client(Some(a), Some(1)).err(),
            Some(ConnectionRefusal::PerClient { limit: 1 })
        );
        // And it counts toward the same client as a whole permit does.
        assert_eq!(
            limiter.try_acquire(Some(a), None, Some(1)).err(),
            Some(ConnectionRefusal::PerClient { limit: 1 })
        );

        drop(client_1);
        assert_eq!((limiter.total(), limiter.tracked_clients()), (2, 0));
        drop(total_1);
        assert_eq!(limiter.total(), 1);
        // No client, nothing counted.
        let nobody = limiter.try_acquire_per_client(None, Some(0)).unwrap();
        assert_eq!((limiter.total(), limiter.tracked_clients()), (1, 0));
        drop((nobody, total_2));
        assert_eq!(limiter.total(), 0);
    }

    #[test]
    fn connection_limiter_without_limits_counts_but_never_refuses() {
        let limiter = ConnectionLimiter::new();
        let permits: Vec<_> = (0..1000)
            .map(|_| limiter.try_acquire(None, None, None).unwrap())
            .collect();
        assert_eq!(limiter.total(), 1000);
        drop(permits);
        assert_eq!(limiter.total(), 0);
    }

    #[test]
    fn in_flight_limiter_refuses_at_the_limit_and_recovers() {
        let limiter = InFlightLimiter::new();
        let p1 = limiter.try_acquire_global(Some(2)).unwrap();
        let p2 = limiter.try_acquire_global(Some(2)).unwrap();
        assert!(limiter.try_acquire_global(Some(2)).is_none());
        assert_eq!(limiter.global(), 2);
        drop(p1);
        let p3 = limiter.try_acquire_global(Some(2)).unwrap();
        drop((p2, p3));
        assert_eq!(limiter.global(), 0);
    }

    #[test]
    fn in_flight_namespaces_are_counted_separately() {
        let limiter = InFlightLimiter::new();
        let a = limiter.try_acquire_namespace("a", Some(1)).unwrap();
        assert!(limiter.try_acquire_namespace("a", Some(1)).is_none());
        let b = limiter.try_acquire_namespace("b", Some(1)).unwrap();
        assert_eq!((limiter.namespace("a"), limiter.namespace("b")), (1, 1));
        drop((a, b));
        assert_eq!((limiter.namespace("a"), limiter.namespace("b")), (0, 0));
    }

    #[test]
    fn test_rate_limiter_last_accessed() {
        let limiter = RateLimiter::new(10, 10);
        let before = Instant::now();

        // Access the limiter
        limiter.try_acquire(1);

        let last_accessed = limiter.last_accessed();
        assert!(last_accessed >= before);
        assert!(last_accessed <= Instant::now());
    }

    #[test]
    fn test_multi_rate_limiter_entry_counts() {
        let limits = Limits {
            max_requests_per_second_per_client: Some(100),
            max_requests_per_second_per_route: Some(1000),
            ..Default::default()
        };

        let limiter = MultiRateLimiter::new(&limits);

        // Initially empty
        assert_eq!(limiter.entry_counts(), (0, 0));

        // Make requests from different clients/routes
        let _ = limiter.check_request("client1", "route1");
        let _ = limiter.check_request("client2", "route1");
        let _ = limiter.check_request("client1", "route2");

        // Should have 2 clients and 2 routes
        assert_eq!(limiter.entry_counts(), (2, 2));
    }

    #[test]
    fn test_multi_rate_limiter_cleanup() {
        let limits = Limits {
            max_requests_per_second_per_client: Some(100),
            max_requests_per_second_per_route: Some(1000),
            ..Default::default()
        };

        let limiter = MultiRateLimiter::new(&limits);

        // Make requests to create entries
        let _ = limiter.check_request("client1", "route1");
        let _ = limiter.check_request("client2", "route2");

        assert_eq!(limiter.entry_counts(), (2, 2));

        // Cleanup with very long max_age should remove nothing
        let (clients_removed, routes_removed) = limiter.cleanup(Duration::from_secs(3600));
        assert_eq!(clients_removed, 0);
        assert_eq!(routes_removed, 0);
        assert_eq!(limiter.entry_counts(), (2, 2));

        // Wait a bit
        thread::sleep(Duration::from_millis(50));

        // Cleanup with very short max_age should remove all
        let (clients_removed, routes_removed) = limiter.cleanup(Duration::from_millis(10));
        assert_eq!(clients_removed, 2);
        assert_eq!(routes_removed, 2);
        assert_eq!(limiter.entry_counts(), (0, 0));
    }

    #[test]
    fn test_multi_rate_limiter_cleanup_partial() {
        let limits = Limits {
            max_requests_per_second_per_client: Some(100),
            max_requests_per_second_per_route: Some(1000),
            ..Default::default()
        };

        let limiter = MultiRateLimiter::new(&limits);

        // Create old entry
        let _ = limiter.check_request("old_client", "old_route");

        // Wait
        thread::sleep(Duration::from_millis(60));

        // Create new entry
        let _ = limiter.check_request("new_client", "new_route");

        assert_eq!(limiter.entry_counts(), (2, 2));

        // Cleanup with age that only removes old entries
        let (clients_removed, routes_removed) = limiter.cleanup(Duration::from_millis(30));
        assert_eq!(clients_removed, 1);
        assert_eq!(routes_removed, 1);
        assert_eq!(limiter.entry_counts(), (1, 1));

        // Verify the new entries remain
        // (they were accessed recently so should still exist)
    }

    fn prefix(bits: u8) -> Ipv6PrefixLen {
        Ipv6PrefixLen::new(bits).unwrap()
    }

    fn key(ip: &str, bits: u8) -> String {
        client_key(ip.parse().unwrap(), prefix(bits)).to_string()
    }

    #[test]
    fn a_prefix_length_is_from_1_to_128_bits() {
        assert_eq!(Ipv6PrefixLen::default().get(), 64);
        assert_eq!(Ipv6PrefixLen::new(1).unwrap().get(), 1);
        assert_eq!(Ipv6PrefixLen::new(128).unwrap().get(), 128);
        for bad in [0, 129, 255] {
            assert_eq!(Ipv6PrefixLen::new(bad), Err(InvalidIpv6PrefixLen(bad)));
        }
        assert!(InvalidIpv6PrefixLen(0).to_string().contains("1 to 128"));
    }

    #[test]
    fn a_prefix_length_is_checked_when_deserialized() {
        assert_eq!(
            serde_json::from_str::<Ipv6PrefixLen>("56").unwrap().get(),
            56
        );
        for bad in ["0", "129", "-1", "300", "\"64\"", "64.5"] {
            assert!(
                serde_json::from_str::<Ipv6PrefixLen>(bad).is_err(),
                "{bad} was accepted"
            );
        }
        assert_eq!(serde_json::to_string(&prefix(48)).unwrap(), "48");
    }

    #[test]
    fn client_key_truncates_ipv6_to_the_prefix() {
        let addr = "2001:db8:1234:5678:9abc:def0:1122:3344";
        assert_eq!(key(addr, 64), "2001:db8:1234:5678::");
        assert_eq!(key(addr, 48), "2001:db8:1234::");
        assert_eq!(key(addr, 32), "2001:db8::");
        // Partial groups: 60 bits keep the first nibble of `5678`.
        assert_eq!(key(addr, 60), "2001:db8:1234:5670::");
        // 127 bits clear only the last one.
        assert_eq!(key("2001:db8::3", 127), "2001:db8::2");
        // The full address is its own key.
        assert_eq!(key(addr, 128), addr);
    }

    #[test]
    fn client_key_prefix_boundaries() {
        // Neighbouring prefixes: a /63 holds two /64s, and a /65 splits one.
        assert_eq!(key("2001:db8:0:2::1", 63), key("2001:db8:0:3::1", 63));
        assert_ne!(key("2001:db8:0:1::1", 63), key("2001:db8:0:2::1", 63));
        assert_eq!(key("2001:db8:0:1::1", 64), key("2001:db8:0:1:7fff::1", 64));
        assert_ne!(key("2001:db8:0:1::1", 65), key("2001:db8:0:1:8000::1", 65));
        assert_eq!(key("2001:db8:0:1:8000::1", 65), "2001:db8:0:1:8000::");
        // Loopback is an IPv6 address like any other.
        assert_eq!(key("::1", 64), "::");
        assert_eq!(key("::1", 128), "::1");
        // An IPv4-compatible address (`::a.b.c.d`, deprecated) is not an
        // IPv4-mapped one: it is cut like any other IPv6 address.
        assert_eq!(key("::192.0.2.1", 64), "::");
        assert_eq!(key("::192.0.2.1", 128), "::c000:201");
        // One bit keeps only the top bit of the address.
        assert_eq!(key("ffff::1", 1), "8000::");
        assert_eq!(key("7fff::1", 1), "::");
        assert_eq!(key("2001:db8::1", 1), "::");
        // The key is the same for every address of the prefix and for no
        // address outside it.
        assert_eq!(key("2001:db8:0:1::1", 64), key("2001:db8:0:1:ffff::9", 64));
        assert_ne!(key("2001:db8:0:1::1", 64), key("2001:db8:0:2::1", 64));
        assert_eq!(key("2001:db8:0:1::1", 48), key("2001:db8:0:2::1", 48));
        assert_ne!(key("2001:db8:0:1::1", 128), key("2001:db8:0:1::2", 128));
    }

    #[test]
    fn client_key_leaves_ipv4_and_ipv4_mapped_addresses_alone() {
        for bits in [1, 64, 128] {
            assert_eq!(key("192.0.2.1", bits), "192.0.2.1");
            assert_eq!(key("192.0.2.2", bits), "192.0.2.2");
            // A mapped address is the IPv4 client it carries, not an IPv6
            // network: truncated, every IPv4 client would share `::`.
            assert_eq!(key("::ffff:192.0.2.1", bits), "192.0.2.1");
            assert_eq!(key("::ffff:192.0.2.2", bits), "192.0.2.2");
        }
    }

    #[test]
    fn client_key_str_is_borrowed_when_the_key_is_the_text() {
        for (text, bits) in [
            ("192.0.2.1", 64),
            ("2001:db8::1", 128),
            // Not an IP address: counted as it was.
            ("unknown", 64),
            ("[2001:db8::1]:443", 64),
            ("", 64),
        ] {
            let got = client_key_str(text, prefix(bits));
            assert_eq!(got, text);
            assert!(matches!(got, Cow::Borrowed(_)), "{text} was copied");
        }
    }

    #[test]
    fn client_key_str_groups_ipv6_text() {
        assert_eq!(
            client_key_str("2001:db8:0:1::7", Ipv6PrefixLen::DEFAULT),
            client_key_str("2001:db8:0:1:aaaa::1", Ipv6PrefixLen::DEFAULT),
        );
        assert_eq!(
            client_key_str("2001:db8:0:1::7", Ipv6PrefixLen::DEFAULT),
            "2001:db8:0:1::"
        );
        assert_eq!(
            client_key_str("::ffff:192.0.2.1", Ipv6PrefixLen::DEFAULT),
            "192.0.2.1"
        );
        assert_eq!(client_key_str("2001:db8:0:1::7", prefix(48)), "2001:db8::");
    }

    /// The per-client count is by key: two addresses of one prefix hold one
    /// client's slots, and the slot comes back under the key it was taken
    /// with.
    #[test]
    fn connections_are_counted_by_client_key() {
        let limiter = ConnectionLimiter::new();
        let by = |ip: &str, bits: u8| Some(client_key(ip.parse().unwrap(), prefix(bits)));

        let first = limiter
            .try_acquire(by("2001:db8:0:1::1", 64), None, Some(2))
            .unwrap();
        let second = limiter
            .try_acquire(by("2001:db8:0:1::2", 64), None, Some(2))
            .unwrap();
        assert_eq!(limiter.tracked_clients(), 1);
        assert_eq!(
            limiter
                .try_acquire(by("2001:db8:0:1::3", 64), None, Some(2))
                .err(),
            Some(ConnectionRefusal::PerClient { limit: 2 })
        );
        // Another prefix is another client.
        let other = limiter
            .try_acquire(by("2001:db8:0:2::1", 64), None, Some(2))
            .unwrap();
        assert_eq!(limiter.tracked_clients(), 2);

        drop(first);
        drop(second);
        drop(other);
        assert_eq!((limiter.total(), limiter.tracked_clients()), (0, 0));
    }

    /// A connection taken under one prefix length is given back under that
    /// one even if later connections are counted under another, so the counts
    /// return to zero whatever happened in between.
    #[test]
    fn a_permit_is_released_under_the_key_it_was_taken_with() {
        let limiter = ConnectionLimiter::new();
        let ip = "2001:db8:0:1::1";
        let wide = limiter
            .try_acquire(
                Some(client_key(ip.parse().unwrap(), Ipv6PrefixLen::DEFAULT)),
                None,
                None,
            )
            .unwrap();
        let narrow = limiter
            .try_acquire(
                Some(client_key(ip.parse().unwrap(), prefix(128))),
                None,
                None,
            )
            .unwrap();
        assert_eq!(limiter.tracked_clients(), 2);
        drop(wide);
        assert_eq!(limiter.tracked_clients(), 1);
        drop(narrow);
        assert_eq!((limiter.total(), limiter.tracked_clients()), (0, 0));
    }
}
