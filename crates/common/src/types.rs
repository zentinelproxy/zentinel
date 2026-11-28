//! Common type definitions for Zentinel proxy.
//!
//! This module provides shared type definitions used throughout the platform,
//! with a focus on type safety and operational clarity.
//!
//! For identifier types (CorrelationId, RequestId, etc.), see the `ids` module.

use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;
use std::time::Duration;

/// HTTP method wrapper with validation
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum HttpMethod {
    GET,
    POST,
    PUT,
    DELETE,
    HEAD,
    OPTIONS,
    PATCH,
    CONNECT,
    TRACE,
    #[serde(untagged)]
    Custom(String),
}

impl FromStr for HttpMethod {
    type Err = std::convert::Infallible;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(match s.to_uppercase().as_str() {
            "GET" => Self::GET,
            "POST" => Self::POST,
            "PUT" => Self::PUT,
            "DELETE" => Self::DELETE,
            "HEAD" => Self::HEAD,
            "OPTIONS" => Self::OPTIONS,
            "PATCH" => Self::PATCH,
            "CONNECT" => Self::CONNECT,
            "TRACE" => Self::TRACE,
            other => Self::Custom(other.to_string()),
        })
    }
}

impl fmt::Display for HttpMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::GET => write!(f, "GET"),
            Self::POST => write!(f, "POST"),
            Self::PUT => write!(f, "PUT"),
            Self::DELETE => write!(f, "DELETE"),
            Self::HEAD => write!(f, "HEAD"),
            Self::OPTIONS => write!(f, "OPTIONS"),
            Self::PATCH => write!(f, "PATCH"),
            Self::CONNECT => write!(f, "CONNECT"),
            Self::TRACE => write!(f, "TRACE"),
            Self::Custom(method) => write!(f, "{}", method),
        }
    }
}

/// TLS version
///
/// Versions are ordered from oldest to newest: `Tls12 < Tls13`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum TlsVersion {
    #[serde(rename = "TLS1.2")]
    Tls12,
    #[serde(rename = "TLS1.3")]
    Tls13,
}

impl fmt::Display for TlsVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tls12 => write!(f, "TLS1.2"),
            Self::Tls13 => write!(f, "TLS1.3"),
        }
    }
}

/// Trace ID format selection.
///
/// Controls how trace IDs are generated for request tracing.
///
/// # Formats
///
/// - **TinyFlake** (default): 11-character Base58 encoded ID with time prefix.
///   Operator-friendly format designed for easy copying and log correlation.
///   Example: `k7BxR3nVp2Ym`
///
/// - **UUID**: Standard 36-character UUID v4 format with dashes.
///   Guaranteed unique, widely compatible.
///   Example: `550e8400-e29b-41d4-a716-446655440000`
///
/// # Configuration
///
/// ```kdl
/// server {
///     trace-id-format "tinyflake"  // or "uuid"
/// }
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TraceIdFormat {
    /// TinyFlake format: 11-char Base58, time-prefixed (default)
    #[default]
    TinyFlake,

    /// UUID v4 format: 36-char with dashes
    Uuid,
}

impl TraceIdFormat {
    /// Parse format from string (case-insensitive)
    pub fn from_str_loose(s: &str) -> Self {
        match s.to_lowercase().as_str() {
            "uuid" | "uuid4" | "uuidv4" => TraceIdFormat::Uuid,
            _ => TraceIdFormat::TinyFlake, // Default to TinyFlake
        }
    }
}

impl fmt::Display for TraceIdFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TraceIdFormat::TinyFlake => write!(f, "tinyflake"),
            TraceIdFormat::Uuid => write!(f, "uuid"),
        }
    }
}

/// Load balancing algorithm
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LoadBalancingAlgorithm {
    RoundRobin,
    LeastConnections,
    Random,
    IpHash,
    Weighted,
    ConsistentHash,
    PowerOfTwoChoices,
    Adaptive,
    /// Least tokens queued - for inference/LLM workloads
    ///
    /// Selects the upstream with the fewest estimated tokens currently
    /// being processed. Useful for LLM inference backends where token
    /// throughput varies significantly between requests.
    LeastTokensQueued,
    /// Maglev consistent hashing - Google's load balancing algorithm
    ///
    /// Provides minimal disruption when backend servers are added/removed,
    /// with better load distribution than traditional consistent hashing.
    /// Uses a permutation-based lookup table for O(1) selection.
    Maglev,
    /// Locality-aware load balancing
    ///
    /// Prefers targets in the same zone/region as the proxy, falling back
    /// to other zones when local targets are unhealthy or overloaded.
    /// Useful for multi-region deployments to minimize latency.
    LocalityAware,
    /// Peak EWMA (Exponentially Weighted Moving Average)
    ///
    /// Twitter Finagle's algorithm that tracks latency using EWMA and selects
    /// the backend with the lowest predicted completion time. Reacts quickly
    /// to latency spikes by using the peak of EWMA and recent latency.
    PeakEwma,
    /// Deterministic Subsetting
    ///
    /// For very large clusters (1000+ backends), limits each proxy instance
    /// to a deterministic subset of backends. Reduces connection overhead
    /// while ensuring even distribution across all proxies.
    DeterministicSubset,
    /// Weighted Least Connections
    ///
    /// Combines weight with connection counting. Selects the backend with
    /// the lowest ratio of active connections to weight. Useful when backends
    /// have different capacities.
    WeightedLeastConnections,
    /// Cookie-based sticky sessions
    ///
    /// Routes requests to the same backend based on an affinity cookie.
    /// Falls back to a configurable algorithm when no cookie is present or
    /// the target is unavailable. Useful for stateful applications that
    /// require session affinity.
    Sticky,
}

/// Health check type
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HealthCheckType {
    Http {
        path: String,
        expected_status: u16,
        #[serde(skip_serializing_if = "Option::is_none")]
        host: Option<String>,
    },
    Tcp,
    Grpc {
        service: String,
    },
    /// Inference health check for LLM/AI backends
    ///
    /// Probes the `/v1/models` endpoint (or custom endpoint) to verify
    /// the inference server is running and expected models are available.
    /// Optionally includes enhanced readiness checks for model availability.
    Inference {
        /// Endpoint to probe (default: "/v1/models")
        endpoint: String,
        /// Expected models that must be available (optional)
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        expected_models: Vec<String>,
        /// Enhanced readiness checks (optional)
        #[serde(default, skip_serializing_if = "Option::is_none")]
        readiness: Option<Box<crate::inference::InferenceReadinessConfig>>,
    },
    /// Model Context Protocol health check.
    ///
    /// Speaks MCP rather than checking that a socket is open: sends
    /// `initialize`, and with `expected_tools` set also asks `tools/list` and
    /// requires those tools to be present. A server that is listening but can
    /// no longer enumerate the tools a route depends on is marked unhealthy
    /// instead of being left in rotation to fail real calls.
    Mcp {
        /// Path to POST to (default: "/").
        path: String,
        /// Tools that must be present. Empty stops the check after
        /// `initialize`.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        expected_tools: Vec<String>,
    },
    /// Agent2Agent health check.
    ///
    /// Fetches the agent card and requires it to be one: a JSON object with a
    /// `name` and a `skills` array. With `expected_skills` set, those skill
    /// ids must be listed. An agent that answers but no longer offers the
    /// skills a route depends on is marked unhealthy instead of being left in
    /// rotation to fail real calls.
    A2a {
        /// Path of the agent card (default: "/.well-known/agent-card.json").
        path: String,
        /// Skill ids that must be present. Empty checks only that a card is
        /// served.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        expected_skills: Vec<String>,
    },
}

/// Retry policy
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RetryPolicy {
    /// Total attempts, including the first. `3` means one try and two retries.
    pub max_attempts: u32,

    /// Upstream status codes that cause the response to be discarded and the
    /// request retried.
    ///
    /// Empty by default: retrying on a status code replays the request, and
    /// which codes are safe to replay depends on the application. `503` from
    /// a load shedder is worth retrying; `500` from a handler that already
    /// charged a card is not.
    #[serde(default)]
    pub retryable_status_codes: Vec<u16>,

    /// Delay before the first retry. Doubles each attempt, capped at
    /// `max_backoff`.
    #[serde(default = "default_retry_backoff")]
    pub backoff: Duration,

    /// Ceiling for the doubling backoff.
    #[serde(default = "default_retry_max_backoff")]
    pub max_backoff: Duration,

    /// Connection timeout applied to each attempt.
    ///
    /// Without this, three attempts against a black-holed upstream each wait
    /// the full connect timeout, so a policy meant to improve availability
    /// triples the worst-case latency instead.
    #[serde(default)]
    pub per_attempt_timeout: Option<Duration>,

    /// Whether a request may be retried when its method is not idempotent.
    ///
    /// Off by default. Replaying a POST can duplicate a side effect the
    /// origin already performed, and the proxy cannot tell whether it did.
    #[serde(default)]
    pub retry_non_idempotent: bool,
}

fn default_retry_backoff() -> Duration {
    Duration::from_millis(100)
}

fn default_retry_max_backoff() -> Duration {
    Duration::from_secs(2)
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            max_attempts: 3,
            retryable_status_codes: Vec::new(),
            backoff: default_retry_backoff(),
            max_backoff: default_retry_max_backoff(),
            per_attempt_timeout: None,
            retry_non_idempotent: false,
        }
    }
}

impl RetryPolicy {
    /// Backoff before `attempt` (1-based: the delay before attempt 2 is
    /// `backoff`, before attempt 3 is `backoff * 2`, and so on).
    pub fn backoff_for(&self, attempt: u32) -> Duration {
        if attempt <= 1 {
            return Duration::ZERO;
        }
        let doublings = attempt.saturating_sub(2).min(16);
        let scaled = self
            .backoff
            .saturating_mul(1u32.checked_shl(doublings).unwrap_or(u32::MAX));
        scaled.min(self.max_backoff)
    }

    /// Whether this status code should cause a retry.
    pub fn is_retryable_status(&self, status: u16) -> bool {
        self.retryable_status_codes.contains(&status)
    }

    /// Whether a request using `method` may be replayed.
    ///
    /// Idempotent methods (see [`is_idempotent_method`]) are safe by
    /// definition. Anything else needs `retry_non_idempotent`, because
    /// replaying it can duplicate a side effect the origin already performed.
    pub fn may_retry_method(&self, method: &str) -> bool {
        self.retry_non_idempotent || is_idempotent_method(method)
    }
}

/// Whether `method` is idempotent in the sense of RFC 9110 section 9.2.2: GET,
/// HEAD, OPTIONS, TRACE, PUT or DELETE.
///
/// Method names are case-sensitive (RFC 9110 section 9.1), so `get` is not
/// GET. A method RFC 9110 does not define, QUERY for one, is not idempotent
/// here, although `http::Method::is_idempotent` says it is.
///
/// This is the one definition the proxy uses to decide whether a request may
/// be sent again, after an error and after a retryable status code alike.
#[must_use]
pub fn is_idempotent_method(method: &str) -> bool {
    matches!(
        method,
        "GET" | "HEAD" | "OPTIONS" | "TRACE" | "PUT" | "DELETE"
    )
}

/// Circuit breaker configuration
#[derive(Debug, Clone, Serialize, Deserialize, Copy)]
pub struct CircuitBreakerConfig {
    pub failure_threshold: u32,
    pub success_threshold: u32,
    pub timeout_seconds: u64,
    pub half_open_max_requests: u32,
}

impl Default for CircuitBreakerConfig {
    fn default() -> Self {
        Self {
            failure_threshold: 5,
            success_threshold: 2,
            timeout_seconds: 30,
            half_open_max_requests: 1,
        }
    }
}

/// Circuit breaker state
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CircuitBreakerState {
    Closed,
    Open,
    HalfOpen,
}

/// Route evaluation priority.
///
/// Routes are sorted in descending priority order — higher values are
/// evaluated first. Any `i32` value is accepted; the named constants
/// ([`LOW`](Self::LOW), [`NORMAL`](Self::NORMAL), [`HIGH`](Self::HIGH),
/// [`CRITICAL`](Self::CRITICAL)) exist as conveniences for common cases, but
/// gap-based values like `Priority(500)` are fully supported so routes can be
/// finely ordered between named tiers.
///
/// KDL syntax accepts either an integer (`priority 100`) or one of the named
/// string aliases (`priority "high"`), with the aliases resolving to the
/// matching constant defined below.
///
/// # Examples
///
/// ```
/// use zentinel_common::types::Priority;
///
/// assert!(Priority::HIGH > Priority::NORMAL);
/// assert!(Priority(500) > Priority::HIGH);
/// assert_eq!(Priority::default(), Priority::NORMAL);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Priority(pub i32);

impl Priority {
    /// Low-priority routes (default weight: `10`). Evaluated after normal routes.
    pub const LOW: Self = Self(10);
    /// Normal-priority routes (default weight: `50`). The default for routes
    /// that do not specify an explicit priority.
    pub const NORMAL: Self = Self(50);
    /// High-priority routes (default weight: `100`). Evaluated before normal routes.
    pub const HIGH: Self = Self(100);
    /// Critical-priority routes (default weight: `1000`). Evaluated first; intended
    /// for health checks and other infrastructure-critical routes.
    pub const CRITICAL: Self = Self(1000);

    /// Returns the underlying integer weight.
    #[inline]
    pub const fn as_i32(self) -> i32 {
        self.0
    }
}

impl Default for Priority {
    fn default() -> Self {
        Self::NORMAL
    }
}

impl std::fmt::Display for Priority {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl From<i32> for Priority {
    fn from(value: i32) -> Self {
        Self(value)
    }
}

/// Time window for rate limiting and metrics
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimeWindow {
    pub seconds: u64,
}

impl TimeWindow {
    pub fn new(seconds: u64) -> Self {
        Self { seconds }
    }

    pub fn as_duration(&self) -> std::time::Duration {
        std::time::Duration::from_secs(self.seconds)
    }
}

/// Byte size with human-readable serialization
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ByteSize(pub usize);

impl ByteSize {
    pub const KB: usize = 1024;
    pub const MB: usize = 1024 * 1024;
    pub const GB: usize = 1024 * 1024 * 1024;

    pub fn from_kb(kb: usize) -> Self {
        Self(kb * Self::KB)
    }

    pub fn from_mb(mb: usize) -> Self {
        Self(mb * Self::MB)
    }

    pub fn from_gb(gb: usize) -> Self {
        Self(gb * Self::GB)
    }

    pub fn as_bytes(&self) -> usize {
        self.0
    }
}

impl fmt::Display for ByteSize {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0 >= Self::GB {
            write!(f, "{:.2}GB", self.0 as f64 / Self::GB as f64)
        } else if self.0 >= Self::MB {
            write!(f, "{:.2}MB", self.0 as f64 / Self::MB as f64)
        } else if self.0 >= Self::KB {
            write!(f, "{:.2}KB", self.0 as f64 / Self::KB as f64)
        } else {
            write!(f, "{}B", self.0)
        }
    }
}

impl Serialize for ByteSize {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for ByteSize {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        Self::from_str(&s).map_err(serde::de::Error::custom)
    }
}

impl FromStr for ByteSize {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let s = s.trim();
        if s.is_empty() {
            return Err("Empty byte size string".to_string());
        }

        // Try to parse as plain number (bytes)
        if let Ok(bytes) = s.parse::<usize>() {
            return Ok(Self(bytes));
        }

        // Parse with unit suffix
        let (num_part, unit_part) = s
            .chars()
            .position(|c| c.is_alphabetic())
            .map(|i| s.split_at(i))
            .ok_or_else(|| format!("Invalid byte size format: {}", s))?;

        let value: f64 = num_part
            .trim()
            .parse()
            .map_err(|_| format!("Invalid number: {}", num_part))?;

        let multiplier = match unit_part.to_uppercase().as_str() {
            "B" => 1,
            "KB" | "K" => Self::KB,
            "MB" | "M" => Self::MB,
            "GB" | "G" => Self::GB,
            _ => return Err(format!("Invalid unit: {}", unit_part)),
        };

        Ok(Self((value * multiplier as f64) as usize))
    }
}

/// IP address wrapper with additional metadata
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ClientIp {
    pub address: std::net::IpAddr,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub forwarded_for: Option<Vec<std::net::IpAddr>>,
}

impl fmt::Display for ClientIp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.address)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_http_method_parsing() {
        assert_eq!(HttpMethod::from_str("GET").unwrap(), HttpMethod::GET);
        assert_eq!(HttpMethod::from_str("post").unwrap(), HttpMethod::POST);
        assert_eq!(
            HttpMethod::from_str("PROPFIND").unwrap(),
            HttpMethod::Custom("PROPFIND".to_string())
        );
    }

    #[test]
    fn tls_versions_are_ordered_oldest_first() {
        assert!(TlsVersion::Tls12 < TlsVersion::Tls13);
        assert_eq!(TlsVersion::Tls13.max(TlsVersion::Tls12), TlsVersion::Tls13);
    }

    #[test]
    fn test_byte_size_parsing() {
        assert_eq!(ByteSize::from_str("1024").unwrap().0, 1024);
        assert_eq!(ByteSize::from_str("10KB").unwrap().0, 10 * 1024);
        assert_eq!(
            ByteSize::from_str("5.5MB").unwrap().0,
            (5.5 * 1024.0 * 1024.0) as usize
        );
        assert_eq!(ByteSize::from_str("2GB").unwrap().0, 2 * 1024 * 1024 * 1024);
        assert_eq!(ByteSize::from_str("100 B").unwrap().0, 100);
    }

    #[test]
    fn test_byte_size_display() {
        assert_eq!(ByteSize(512).to_string(), "512B");
        assert_eq!(ByteSize(2048).to_string(), "2.00KB");
        assert_eq!(ByteSize(1024 * 1024).to_string(), "1.00MB");
        assert_eq!(ByteSize(1024 * 1024 * 1024).to_string(), "1.00GB");
    }

    #[test]
    fn test_trace_id_format() {
        assert_eq!(TraceIdFormat::from_str_loose("uuid"), TraceIdFormat::Uuid);
        assert_eq!(
            TraceIdFormat::from_str_loose("tinyflake"),
            TraceIdFormat::TinyFlake
        );
        assert_eq!(
            TraceIdFormat::from_str_loose("unknown"),
            TraceIdFormat::TinyFlake
        );
    }
}

#[cfg(test)]
mod retry_policy_tests {
    use super::*;

    fn policy() -> RetryPolicy {
        RetryPolicy {
            backoff: Duration::from_millis(100),
            max_backoff: Duration::from_secs(2),
            ..RetryPolicy::default()
        }
    }

    /// `backoff_for` takes the attempt number the delay precedes, so attempt 1
    /// (the first try) has no delay and attempt 2 waits the base backoff.
    /// Getting this off by one silently skips the first retry's backoff, which
    /// is the difference between spacing retries out and hammering a struggling
    /// upstream three times in a millisecond.
    #[test]
    fn backoff_doubles_from_the_second_attempt() {
        let p = policy();
        assert_eq!(p.backoff_for(1), Duration::ZERO);
        assert_eq!(p.backoff_for(2), Duration::from_millis(100));
        assert_eq!(p.backoff_for(3), Duration::from_millis(200));
        assert_eq!(p.backoff_for(4), Duration::from_millis(400));
    }

    #[test]
    fn backoff_is_capped() {
        let p = policy();
        assert_eq!(p.backoff_for(20), Duration::from_secs(2));
        // And does not overflow at absurd attempt counts.
        assert_eq!(p.backoff_for(u32::MAX), Duration::from_secs(2));
    }

    #[test]
    fn zero_backoff_stays_zero() {
        let p = RetryPolicy {
            backoff: Duration::ZERO,
            ..RetryPolicy::default()
        };
        assert_eq!(p.backoff_for(3), Duration::ZERO);
    }

    #[test]
    fn only_configured_status_codes_are_retryable() {
        let p = RetryPolicy {
            retryable_status_codes: vec![502, 503],
            ..RetryPolicy::default()
        };
        assert!(p.is_retryable_status(503));
        assert!(!p.is_retryable_status(500));
        assert!(!p.is_retryable_status(200));
    }

    /// Nothing is retryable by default. Replaying a request has side effects
    /// the proxy cannot see, so it should take a deliberate choice.
    #[test]
    fn no_status_code_is_retryable_by_default() {
        let p = RetryPolicy::default();
        for status in [500, 502, 503, 504] {
            assert!(!p.is_retryable_status(status));
        }
    }

    #[test]
    fn only_idempotent_methods_are_replayed_by_default() {
        let p = RetryPolicy::default();
        for method in ["GET", "HEAD", "PUT", "DELETE", "OPTIONS", "TRACE"] {
            assert!(p.may_retry_method(method), "{method} should be retryable");
        }
        for method in ["POST", "PATCH", "post", "LOCK", "QUERY"] {
            assert!(
                !p.may_retry_method(method),
                "{method} must not be replayed without opting in"
            );
        }
    }

    /// RFC 9110 section 9.1: method names are case-sensitive.
    #[test]
    fn a_method_in_another_case_is_not_idempotent() {
        for method in ["get", "Get", "head", "put", "delete", "options", "trace"] {
            assert!(
                !is_idempotent_method(method),
                "{method} is not an RFC 9110 method name"
            );
            assert!(!RetryPolicy::default().may_retry_method(method));
        }
    }

    /// QUERY is not in RFC 9110, although `http::Method::is_idempotent` says
    /// it is.
    #[test]
    fn query_is_not_idempotent() {
        assert!(!is_idempotent_method("QUERY"));
    }

    #[test]
    fn the_six_methods_of_rfc_9110_are_idempotent() {
        for method in ["GET", "HEAD", "OPTIONS", "TRACE", "PUT", "DELETE"] {
            assert!(is_idempotent_method(method), "{method}");
        }
        for method in ["POST", "PATCH", "CONNECT", ""] {
            assert!(!is_idempotent_method(method), "{method}");
        }
    }

    #[test]
    fn opting_in_allows_replaying_any_method() {
        let p = RetryPolicy {
            retry_non_idempotent: true,
            ..RetryPolicy::default()
        };
        assert!(p.may_retry_method("POST"));
        assert!(p.may_retry_method("PATCH"));
    }
}
