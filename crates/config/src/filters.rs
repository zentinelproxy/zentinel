//! Filter chain configuration for Zentinel proxy
//!
//! Filters provide an ordered pipeline for request/response processing.
//! They can be built-in (rate-limit, headers, compress) or external agents.
//!
//! Filter instances are defined centrally in the `filters` block with unique IDs,
//! then referenced by name in route configurations. This allows reuse of filter
//! configurations across multiple routes.
//!
//! Example:
//! ```kdl
//! filters {
//!     filter "strict-auth" {
//!         type "agent"
//!         agent "auth-agent"
//!         timeout-ms 100
//!         failure-mode "closed"
//!     }
//!     filter "api-rate-limit" {
//!         type "rate-limit"
//!         max-rps 100
//!         key "client-ip"
//!     }
//! }
//!
//! routes {
//!     route "api" {
//!         filters ["strict-auth" "api-rate-limit"]
//!     }
//! }
//! ```

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

use crate::FailureMode;

// =============================================================================
// Filter Instance Configuration
// =============================================================================

/// A named filter instance that can be referenced by routes.
///
/// Filter instances are defined in the top-level `filters` block and
/// referenced by ID in route configurations.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FilterConfig {
    /// Unique identifier for this filter instance
    pub id: String,

    /// The filter type and its configuration
    #[serde(flatten)]
    pub filter: Filter,
}

impl FilterConfig {
    /// Create a new filter configuration
    pub fn new(id: impl Into<String>, filter: Filter) -> Self {
        Self {
            id: id.into(),
            filter,
        }
    }

    /// Get the execution phase for this filter
    pub fn phase(&self) -> FilterPhase {
        self.filter.phase()
    }

    /// Get the filter type name for logging/metrics
    pub fn filter_type(&self) -> &'static str {
        self.filter.type_name()
    }

    /// Validate this filter configuration
    pub fn validate(&self, available_agents: &[String]) -> Result<(), String> {
        self.filter.validate(available_agents)
    }
}

// =============================================================================
// Filter Types
// =============================================================================

/// Filter execution phase
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum FilterPhase {
    /// Execute during request processing (before upstream)
    #[default]
    Request,
    /// Execute during response processing (after upstream)
    Response,
    /// Execute during both request and response
    Both,
}

/// A filter type with its configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum Filter {
    /// Rate limiting filter (built-in)
    RateLimit(RateLimitFilter),

    /// Header manipulation filter (built-in)
    Headers(HeadersFilter),

    /// Response compression filter (built-in)
    Compress(CompressFilter),

    /// CORS handling filter (built-in)
    Cors(CorsFilter),

    /// Timeout override filter (built-in)
    Timeout(TimeoutFilter),

    /// Request/response logging filter (built-in)
    Log(LogFilter),

    /// GeoIP filtering (built-in)
    Geo(GeoFilter),

    /// External agent filter
    Agent(AgentFilter),

    /// Request redirect filter (returns a redirect response)
    Redirect(RedirectFilter),

    /// URL rewrite filter (modifies request path/host before forwarding)
    UrlRewrite(UrlRewriteFilter),
}

impl Filter {
    /// Get the execution phase for this filter
    pub fn phase(&self) -> FilterPhase {
        match self {
            Filter::RateLimit(_) => FilterPhase::Request,
            Filter::Headers(h) => h.phase,
            Filter::Compress(_) => FilterPhase::Response,
            Filter::Cors(_) => FilterPhase::Both,
            Filter::Timeout(_) => FilterPhase::Request,
            Filter::Log(l) => {
                match (l.log_request, l.log_response) {
                    (true, true) => FilterPhase::Both,
                    (true, false) => FilterPhase::Request,
                    (false, true) => FilterPhase::Response,
                    (false, false) => FilterPhase::Request, // default to request
                }
            }
            Filter::Geo(_) => FilterPhase::Request,
            Filter::Agent(a) => a.phase.unwrap_or(FilterPhase::Request),
            Filter::Redirect(_) => FilterPhase::Request,
            Filter::UrlRewrite(_) => FilterPhase::Request,
        }
    }

    /// Get the filter type name for logging/metrics
    pub fn type_name(&self) -> &'static str {
        match self {
            Filter::RateLimit(_) => "rate-limit",
            Filter::Headers(_) => "headers",
            Filter::Compress(_) => "compress",
            Filter::Cors(_) => "cors",
            Filter::Timeout(_) => "timeout",
            Filter::Log(_) => "log",
            Filter::Geo(_) => "geo",
            Filter::Agent(_) => "agent",
            Filter::Redirect(_) => "redirect",
            Filter::UrlRewrite(_) => "url-rewrite",
        }
    }

    /// Check if this filter executes during request phase
    pub fn runs_on_request(&self) -> bool {
        matches!(self.phase(), FilterPhase::Request | FilterPhase::Both)
    }

    /// Check if this filter executes during response phase
    pub fn runs_on_response(&self) -> bool {
        matches!(self.phase(), FilterPhase::Response | FilterPhase::Both)
    }

    /// Validate the filter configuration
    pub fn validate(&self, available_agents: &[String]) -> Result<(), String> {
        match self {
            Filter::RateLimit(r) if r.max_rps == 0 => {
                return Err("rate-limit max-rps must be > 0".into());
            }
            Filter::Compress(c) => c.validate()?,
            Filter::Geo(g) => g.validate()?,
            Filter::Agent(a) if !available_agents.contains(&a.agent) => {
                return Err(format!(
                    "agent filter references unknown agent '{}'. Available: {:?}",
                    a.agent, available_agents
                ));
            }
            _ => {}
        }
        Ok(())
    }
}

// =============================================================================
// Rate Limit Filter
// =============================================================================

/// Rate limiting configuration using token bucket algorithm
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RateLimitFilter {
    /// Maximum requests per second
    #[serde(rename = "max-rps")]
    pub max_rps: u32,

    /// Burst size (number of tokens in bucket)
    #[serde(default = "default_burst")]
    pub burst: u32,

    /// Key to rate limit by
    #[serde(default)]
    pub key: RateLimitKey,

    /// Action when rate limit is exceeded
    #[serde(default, rename = "on-limit")]
    pub on_limit: RateLimitAction,

    /// Custom response status code when limited
    #[serde(default = "default_limit_status", rename = "status-code")]
    pub status_code: u16,

    /// Custom response message when limited
    #[serde(rename = "limit-message")]
    pub limit_message: Option<String>,

    /// Backend for rate limiting storage
    #[serde(default)]
    pub backend: RateLimitBackend,

    /// Maximum delay in milliseconds before rejecting (for Delay action)
    #[serde(default = "default_max_delay_ms", rename = "max-delay-ms")]
    pub max_delay_ms: u64,

    /// Maximum number of distinct rate-limit keys tracked in memory
    ///
    /// Bounds per-key limiter state (e.g. one entry per client IP). When the
    /// cap is reached, idle entries are evicted; if none are idle, the oldest
    /// entries are evicted and an eviction metric is incremented.
    #[serde(default = "default_max_keys", rename = "max-keys")]
    pub max_keys: usize,
}

fn default_max_delay_ms() -> u64 {
    5000 // 5 seconds max delay
}

pub(crate) fn default_max_keys() -> usize {
    100_000
}

// =============================================================================
// Global Rate Limit Configuration
// =============================================================================

/// Global rate limit configuration applied server-wide
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct GlobalRateLimitConfig {
    /// Default requests per second for routes without explicit rate limiting
    #[serde(default, rename = "default-rps")]
    pub default_rps: Option<u32>,

    /// Default burst size for routes without explicit rate limiting
    #[serde(default, rename = "default-burst")]
    pub default_burst: Option<u32>,

    /// Default rate limit key
    #[serde(default)]
    pub key: RateLimitKey,

    /// Global rate limit applied to all requests before route-specific limits
    #[serde(default)]
    pub global: Option<GlobalLimitConfig>,
}

/// Global rate limit that applies to all requests
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GlobalLimitConfig {
    /// Maximum requests per second globally
    #[serde(rename = "max-rps")]
    pub max_rps: u32,

    /// Burst size for global limit
    #[serde(default = "default_burst")]
    pub burst: u32,

    /// Key for global rate limiting (usually client-ip)
    #[serde(default)]
    pub key: RateLimitKey,
}

/// Backend storage for rate limit state
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum RateLimitBackend {
    /// Local in-memory storage (single-instance only)
    #[default]
    Local,
    /// Redis backend for distributed rate limiting
    Redis(RedisBackendConfig),
    /// Memcached backend for distributed rate limiting
    Memcached(MemcachedBackendConfig),
}

/// Redis backend configuration for distributed rate limiting
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RedisBackendConfig {
    /// Redis connection URL (e.g., "redis://127.0.0.1:6379")
    pub url: String,

    /// Key prefix for rate limit keys (default: "zentinel:ratelimit:")
    #[serde(default = "default_redis_prefix", rename = "key-prefix")]
    pub key_prefix: String,

    /// Connection pool size
    #[serde(default = "default_redis_pool_size", rename = "pool-size")]
    pub pool_size: u32,

    /// Connection timeout in milliseconds
    #[serde(default = "default_redis_timeout_ms", rename = "timeout-ms")]
    pub timeout_ms: u64,

    /// Fallback to local rate limiting if Redis is unavailable
    #[serde(default = "default_true", rename = "fallback-local")]
    pub fallback_local: bool,
}

impl Default for RedisBackendConfig {
    fn default() -> Self {
        Self {
            url: "redis://127.0.0.1:6379".to_string(),
            key_prefix: default_redis_prefix(),
            pool_size: default_redis_pool_size(),
            timeout_ms: default_redis_timeout_ms(),
            fallback_local: true,
        }
    }
}

fn default_redis_prefix() -> String {
    "zentinel:ratelimit:".to_string()
}

fn default_redis_pool_size() -> u32 {
    10
}

fn default_redis_timeout_ms() -> u64 {
    50
}

/// Memcached backend configuration for distributed rate limiting
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MemcachedBackendConfig {
    /// Memcached server URL (e.g., "memcache://127.0.0.1:11211")
    pub url: String,

    /// Key prefix for rate limit keys (default: "zentinel:ratelimit:")
    #[serde(default = "default_memcached_prefix", rename = "key-prefix")]
    pub key_prefix: String,

    /// Connection pool size
    #[serde(default = "default_memcached_pool_size", rename = "pool-size")]
    pub pool_size: u32,

    /// Connection timeout in milliseconds
    #[serde(default = "default_memcached_timeout_ms", rename = "timeout-ms")]
    pub timeout_ms: u64,

    /// Fallback to local rate limiting if Memcached is unavailable
    #[serde(default = "default_true", rename = "fallback-local")]
    pub fallback_local: bool,

    /// TTL for rate limit keys in seconds (default: 2 seconds, covers the window)
    #[serde(default = "default_memcached_ttl", rename = "ttl-secs")]
    pub ttl_secs: u32,
}

impl Default for MemcachedBackendConfig {
    fn default() -> Self {
        Self {
            url: "memcache://127.0.0.1:11211".to_string(),
            key_prefix: default_memcached_prefix(),
            pool_size: default_memcached_pool_size(),
            timeout_ms: default_memcached_timeout_ms(),
            fallback_local: true,
            ttl_secs: default_memcached_ttl(),
        }
    }
}

fn default_memcached_prefix() -> String {
    "zentinel:ratelimit:".to_string()
}

fn default_memcached_pool_size() -> u32 {
    10
}

fn default_memcached_timeout_ms() -> u64 {
    50
}

fn default_memcached_ttl() -> u32 {
    2
}

fn default_burst() -> u32 {
    10
}

fn default_limit_status() -> u16 {
    429
}

/// Key for rate limit bucketing
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum RateLimitKey {
    /// Rate limit by client IP address
    #[default]
    ClientIp,
    /// Rate limit by specific header value
    Header(String),
    /// Rate limit by request path
    Path,
    /// Rate limit by route ID (global per-route limit)
    Route,
    /// Combination of client IP and path
    ClientIpAndPath,
    /// Rate limit by the MCP tool or resource named in the request body.
    ///
    /// Resolved from the body, never from the mirrored `Mcp-Name` header: a
    /// client can send `Mcp-Name: cheap_tool` alongside a body calling
    /// something expensive, and a limit keyed on the header would never apply
    /// to what the server actually runs. That is the same defect the MCP policy
    /// engine exists to close.
    ///
    /// Because the tool is only known once the body has been parsed, limits
    /// keyed this way are evaluated after the body arrives rather than on
    /// headers, and only on routes carrying an `mcp` block.
    McpTool,
    /// Combination of client IP and the MCP tool named in the request body.
    ClientIpAndMcpTool,
    /// Rate limit by the A2A method named in the request body.
    ///
    /// A2A has no header mirroring the method, so the body is the only source
    /// for it; like the MCP keys, limits keyed this way are evaluated once the
    /// body has been read, and only on routes carrying an `a2a` block. A
    /// request whose method could not be read counts against `unknown`.
    A2aMethod,
    /// Combination of client IP and the A2A method named in the request body.
    ClientIpAndA2aMethod,
}

/// Action to take when rate limit is exceeded
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum RateLimitAction {
    /// Reject the request with 429 status
    #[default]
    Reject,
    /// Delay the request (queue it)
    Delay,
    /// Log but allow the request
    LogOnly,
}

// =============================================================================
// Headers Filter
// =============================================================================

/// Header manipulation filter
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct HeadersFilter {
    /// Phase to apply header modifications
    #[serde(default)]
    pub phase: FilterPhase,

    /// Headers to rename (old_name -> new_name, applied before set/add/remove)
    #[serde(default)]
    pub rename: HashMap<String, String>,

    /// Headers to set (overwrites existing values)
    #[serde(default)]
    pub set: HashMap<String, String>,

    /// Headers to add (appends to existing)
    #[serde(default)]
    pub add: HashMap<String, String>,

    /// Headers to remove
    #[serde(default)]
    pub remove: Vec<String>,
}

// =============================================================================
// Compress Filter
// =============================================================================

/// Response compression filter
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompressFilter {
    /// Compression algorithms in preference order
    #[serde(default = "default_algorithms")]
    pub algorithms: Vec<CompressionAlgorithm>,

    /// Minimum response size to compress (bytes)
    #[serde(default = "default_min_size", rename = "min-size")]
    pub min_size: usize,

    /// Content types to compress (MIME types)
    #[serde(default = "default_content_types", rename = "content-types")]
    pub content_types: Vec<String>,

    /// Compression level (1-9, algorithm-specific)
    #[serde(default = "default_compression_level")]
    pub level: u8,
}

impl Default for CompressFilter {
    fn default() -> Self {
        Self {
            algorithms: default_algorithms(),
            min_size: default_min_size(),
            content_types: default_content_types(),
            level: default_compression_level(),
        }
    }
}

impl CompressFilter {
    /// Check that the proxy can do what this filter asks for.
    ///
    /// The proxy compresses with gzip, Brotli and zstd. It cannot produce
    /// `deflate`, so a filter that lists it is rejected rather than having the
    /// entry silently skipped.
    pub fn validate(&self) -> Result<(), String> {
        if self.algorithms.is_empty() {
            return Err("compress filter requires at least one algorithm".into());
        }
        if self.algorithms.contains(&CompressionAlgorithm::Deflate) {
            return Err(
                "compress filter: algorithm 'deflate' is not supported; the proxy can produce \
                 gzip, br (brotli) and zstd. gzip uses the same DEFLATE compression and every \
                 client that accepts deflate also accepts gzip."
                    .into(),
            );
        }
        if !(1..=9).contains(&self.level) {
            return Err(format!(
                "compress filter: level {} is out of range (1-9)",
                self.level
            ));
        }
        Ok(())
    }
}

/// gzip only: Brotli is not produced yet (see `CompressionAlgorithm::Brotli`).
fn default_algorithms() -> Vec<CompressionAlgorithm> {
    vec![CompressionAlgorithm::Gzip]
}

fn default_min_size() -> usize {
    1024 // 1KB
}

fn default_content_types() -> Vec<String> {
    vec![
        "text/html".into(),
        "text/css".into(),
        "text/plain".into(),
        "text/xml".into(),
        "application/json".into(),
        "application/javascript".into(),
        "application/xml".into(),
        "image/svg+xml".into(),
    ]
}

fn default_compression_level() -> u8 {
    6
}

/// Compression algorithm
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CompressionAlgorithm {
    Gzip,
    /// Accepted but not produced: Pingora's Brotli encoder never finishes
    /// its stream (it flushes instead of closing it), so its output is
    /// rejected by decoders. The proxy skips it and uses the next listed
    /// algorithm; configuration checking warns about it.
    Brotli,
    /// Parsed so that a config naming it gets a clear error; the proxy cannot
    /// produce it and [`CompressFilter::validate`] rejects it.
    Deflate,
    Zstd,
}

impl CompressionAlgorithm {
    /// The content coding token for this algorithm (RFC 9110 section 8.4.1).
    pub fn content_coding(&self) -> &'static str {
        match self {
            CompressionAlgorithm::Gzip => "gzip",
            CompressionAlgorithm::Brotli => "br",
            CompressionAlgorithm::Deflate => "deflate",
            CompressionAlgorithm::Zstd => "zstd",
        }
    }
}

// =============================================================================
// CORS Filter
// =============================================================================

/// CORS (Cross-Origin Resource Sharing) filter
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CorsFilter {
    /// Allowed origins (use "*" for any)
    #[serde(default, rename = "allowed-origins")]
    pub allowed_origins: Vec<String>,

    /// Allowed HTTP methods
    #[serde(default = "default_cors_methods", rename = "allowed-methods")]
    pub allowed_methods: Vec<String>,

    /// Allowed request headers
    #[serde(default, rename = "allowed-headers")]
    pub allowed_headers: Vec<String>,

    /// Headers to expose to the client
    #[serde(default, rename = "exposed-headers")]
    pub exposed_headers: Vec<String>,

    /// Allow credentials (cookies, auth headers)
    #[serde(default, rename = "allow-credentials")]
    pub allow_credentials: bool,

    /// Max age for preflight cache (seconds)
    #[serde(default = "default_cors_max_age", rename = "max-age-secs")]
    pub max_age_secs: u64,
}

impl Default for CorsFilter {
    fn default() -> Self {
        Self {
            allowed_origins: vec!["*".into()],
            allowed_methods: default_cors_methods(),
            allowed_headers: vec![],
            exposed_headers: vec![],
            allow_credentials: false,
            max_age_secs: default_cors_max_age(),
        }
    }
}

fn default_cors_methods() -> Vec<String> {
    vec![
        "GET".into(),
        "POST".into(),
        "PUT".into(),
        "DELETE".into(),
        "OPTIONS".into(),
        "HEAD".into(),
        "PATCH".into(),
    ]
}

fn default_cors_max_age() -> u64 {
    86400 // 24 hours
}

// =============================================================================
// Timeout Filter
// =============================================================================

/// Timeout override filter
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct TimeoutFilter {
    /// Request timeout override (seconds)
    #[serde(rename = "request-timeout-secs")]
    pub request_timeout_secs: Option<u64>,

    /// Upstream/backend timeout override (seconds)
    #[serde(rename = "upstream-timeout-secs")]
    pub upstream_timeout_secs: Option<u64>,

    /// Connect timeout override (seconds)
    #[serde(rename = "connect-timeout-secs")]
    pub connect_timeout_secs: Option<u64>,
}

// =============================================================================
// Log Filter
// =============================================================================

/// Request/response logging filter
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogFilter {
    /// Log request details
    #[serde(default = "default_true", rename = "log-request")]
    pub log_request: bool,

    /// Log response details
    #[serde(default = "default_true", rename = "log-response")]
    pub log_response: bool,

    /// Log request/response body (up to max size)
    #[serde(default, rename = "log-body")]
    pub log_body: bool,

    /// Maximum body size to log (bytes)
    #[serde(default = "default_max_body_log", rename = "max-body-log-size")]
    pub max_body_log_size: usize,

    /// Additional fields to include in log
    #[serde(default)]
    pub fields: Vec<String>,

    /// Log level (trace, debug, info, warn, error)
    #[serde(default = "default_log_level")]
    pub level: String,
}

impl Default for LogFilter {
    fn default() -> Self {
        Self {
            log_request: true,
            log_response: true,
            log_body: false,
            max_body_log_size: default_max_body_log(),
            fields: vec![],
            level: default_log_level(),
        }
    }
}

fn default_true() -> bool {
    true
}

fn default_max_body_log() -> usize {
    4096 // 4KB
}

fn default_log_level() -> String {
    "info".into()
}

// =============================================================================
// Geo Filter
// =============================================================================

/// GeoIP database type
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum GeoDatabaseType {
    /// MaxMind GeoLite2/GeoIP2 database (.mmdb format)
    MaxMind,
    /// IP2Location database (.bin format)
    Ip2Location,
}

impl GeoDatabaseType {
    /// The type a database file name says it is: `.mmdb` is MaxMind and
    /// `.bin` is IP2Location, in any case. `None` for any other name.
    #[must_use]
    pub fn from_path(path: &str) -> Option<Self> {
        let path = path.to_ascii_lowercase();
        if path.ends_with(".mmdb") {
            Some(Self::MaxMind)
        } else if path.ends_with(".bin") {
            Some(Self::Ip2Location)
        } else {
            None
        }
    }
}

/// Action to take based on geo filter result
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum GeoFilterAction {
    /// Block requests from matching countries (blocklist mode)
    #[default]
    Block,
    /// Allow only requests from matching countries (allowlist mode)
    Allow,
    /// Log country info but don't block (monitoring mode)
    LogOnly,
}

/// Behavior when geo lookup fails
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum GeoFailureMode {
    /// Allow request on lookup failure (fail-open)
    #[default]
    Open,
    /// Block request on lookup failure (fail-closed)
    Closed,
}

/// GeoIP filtering configuration
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeoFilter {
    /// Path to GeoIP database file (.mmdb or .bin)
    #[serde(rename = "database-path")]
    pub database_path: String,

    /// Database type (auto-detected from extension if not specified)
    #[serde(default, rename = "database-type")]
    pub database_type: Option<GeoDatabaseType>,

    /// Filter action (block, allow, log-only)
    #[serde(default)]
    pub action: GeoFilterAction,

    /// ISO 3166-1 alpha-2 country codes to match
    #[serde(default)]
    pub countries: Vec<String>,

    /// Behavior when lookup fails
    #[serde(default, rename = "on-failure")]
    pub on_failure: GeoFailureMode,

    /// HTTP status code for blocked requests
    #[serde(default = "default_geo_status", rename = "status-code")]
    pub status_code: u16,

    /// Custom response message for blocked requests
    #[serde(rename = "block-message")]
    pub block_message: Option<String>,

    /// Cache TTL for IP lookups (seconds)
    #[serde(default = "default_geo_cache_ttl", rename = "cache-ttl-secs")]
    pub cache_ttl_secs: u64,

    /// Add X-GeoIP-Country header to response
    #[serde(default = "default_true", rename = "add-country-header")]
    pub add_country_header: bool,
}

impl Default for GeoFilter {
    fn default() -> Self {
        Self {
            database_path: String::new(),
            database_type: None,
            action: GeoFilterAction::Block,
            countries: Vec::new(),
            on_failure: GeoFailureMode::Open,
            status_code: default_geo_status(),
            block_message: None,
            cache_ttl_secs: default_geo_cache_ttl(),
            add_country_header: true,
        }
    }
}

impl GeoFilter {
    /// The database type: `database-type` when it is set, else the one the
    /// extension of `database-path` says (see [`GeoDatabaseType::from_path`]).
    #[must_use]
    pub fn resolved_database_type(&self) -> Option<GeoDatabaseType> {
        self.database_type
            .clone()
            .or_else(|| GeoDatabaseType::from_path(&self.database_path))
    }

    /// Validate the geo filter configuration.
    ///
    /// # Errors
    ///
    /// Returns a message when `database-path` is empty, when the database type
    /// is not set and the extension of `database-path` does not say it, when a
    /// country code is not two uppercase ASCII letters, or when `action` is
    /// `allow` and `countries` is empty: such a filter would either allow
    /// nobody or everybody, and nothing in the setting says which.
    pub fn validate(&self) -> Result<(), String> {
        if self.database_path.is_empty() {
            return Err("geo filter requires 'database-path'".into());
        }
        if self.resolved_database_type().is_none() {
            return Err(format!(
                "geo filter: cannot tell the database type of '{}' from its extension (.mmdb \
                 or .bin); set 'database-type' to \"maxmind\" or \"ip2location\"",
                self.database_path
            ));
        }
        for code in &self.countries {
            if code.len() != 2 || !code.chars().all(|c| c.is_ascii_uppercase()) {
                return Err(format!(
                    "geo filter: invalid country code '{}' (expected two uppercase ASCII \
                     letters, an ISO 3166-1 alpha-2 code like 'US' or 'CN')",
                    code
                ));
            }
        }
        if self.action == GeoFilterAction::Allow && self.countries.is_empty() {
            return Err(
                "geo filter: action \"allow\" requires at least one entry in 'countries'; list \
                 the countries to allow, or use action \"block\" or \"log-only\""
                    .into(),
            );
        }
        Ok(())
    }
}

fn default_geo_status() -> u16 {
    403
}

fn default_geo_cache_ttl() -> u64 {
    3600 // 1 hour
}

// =============================================================================
// Agent Filter
// =============================================================================

/// External agent filter - references an agent defined in the agents section
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentFilter {
    /// Agent ID (must match an agent in the agents configuration)
    pub agent: String,

    /// Execution phase for this agent filter.
    ///
    /// Not applied: the agent block's `events` decide which events the agent
    /// receives, and `zentinel lint` reports a `phase` as ignored.
    #[serde(default)]
    pub phase: Option<FilterPhase>,

    /// Timeout for this filter's request-headers call (milliseconds).
    ///
    /// Shortens the agent's own `timeout-ms` and cannot extend it; see
    /// `kdl::filters::resolve_agent_filter_timeout`.
    #[serde(rename = "timeout-ms")]
    pub timeout_ms: Option<u64>,

    /// Failure mode override for this filter invocation
    #[serde(rename = "failure-mode")]
    pub failure_mode: Option<FailureMode>,

    /// Whether this route sends the request body to the agent.
    ///
    /// `Some(false)` keeps request-body events from the agent on routes using
    /// this filter. `None` and `Some(true)` leave it to the agent's `events`:
    /// a filter cannot make an agent receive events it did not ask for.
    #[serde(default, rename = "inspect-body")]
    pub inspect_body: Option<bool>,

    /// Largest request body this filter sends to its agent, in bytes.
    ///
    /// Narrows the agent's own `max-request-body-bytes` and cannot widen it;
    /// a larger body is handled as for the agent's own limit (skipped when
    /// the agent fails open, 413 when it fails closed).
    #[serde(default, rename = "max-body-bytes")]
    pub max_body_bytes: Option<usize>,
}

impl AgentFilter {
    /// Create a new agent filter referencing an agent
    pub fn new(agent: impl Into<String>) -> Self {
        Self {
            agent: agent.into(),
            phase: None,
            timeout_ms: None,
            failure_mode: None,
            inspect_body: None,
            max_body_bytes: None,
        }
    }

    /// Get the referenced agent ID
    pub fn agent_id(&self) -> &str {
        &self.agent
    }

    /// Whether routes using this filter send the request body to its agent.
    ///
    /// Only an explicit `inspect-body #false` withholds it; whether the agent
    /// receives request bodies at all is decided by its own `events`.
    pub fn sends_request_body(&self) -> bool {
        self.inspect_body != Some(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_filter_phases() {
        assert_eq!(
            Filter::RateLimit(RateLimitFilter {
                max_rps: 100,
                burst: 10,
                key: RateLimitKey::ClientIp,
                on_limit: RateLimitAction::Reject,
                status_code: 429,
                limit_message: None,
                backend: RateLimitBackend::Local,
                max_delay_ms: 5000,
                max_keys: 100_000,
            })
            .phase(),
            FilterPhase::Request
        );

        assert_eq!(
            Filter::Compress(CompressFilter::default()).phase(),
            FilterPhase::Response
        );

        assert_eq!(
            Filter::Cors(CorsFilter::default()).phase(),
            FilterPhase::Both
        );
    }

    #[test]
    fn test_agent_filter_validation() {
        let filter = Filter::Agent(AgentFilter::new("auth-agent"));
        assert!(filter.validate(&["auth-agent".into()]).is_ok());
        assert!(filter.validate(&["other-agent".into()]).is_err());
    }

    #[test]
    fn test_filter_config() {
        let config = FilterConfig::new(
            "my-rate-limit",
            Filter::RateLimit(RateLimitFilter {
                max_rps: 100,
                burst: 10,
                key: RateLimitKey::ClientIp,
                on_limit: RateLimitAction::Reject,
                status_code: 429,
                limit_message: None,
                backend: RateLimitBackend::Local,
                max_delay_ms: 5000,
                max_keys: 100_000,
            }),
        );

        assert_eq!(config.id, "my-rate-limit");
        assert_eq!(config.filter_type(), "rate-limit");
        assert_eq!(config.phase(), FilterPhase::Request);
    }

    #[test]
    fn test_redis_backend_config() {
        let config = RedisBackendConfig::default();
        assert_eq!(config.url, "redis://127.0.0.1:6379");
        assert_eq!(config.key_prefix, "zentinel:ratelimit:");
        assert_eq!(config.pool_size, 10);
        assert_eq!(config.timeout_ms, 50);
        assert!(config.fallback_local);
    }

    #[test]
    fn test_global_rate_limit_config_default() {
        let config = GlobalRateLimitConfig::default();
        assert!(config.default_rps.is_none());
        assert!(config.default_burst.is_none());
        assert_eq!(config.key, RateLimitKey::ClientIp);
        assert!(config.global.is_none());
    }

    #[test]
    fn test_global_rate_limit_config_with_values() {
        let config = GlobalRateLimitConfig {
            default_rps: Some(100),
            default_burst: Some(20),
            key: RateLimitKey::Path,
            global: Some(GlobalLimitConfig {
                max_rps: 10000,
                burst: 1000,
                key: RateLimitKey::ClientIp,
            }),
        };

        assert_eq!(config.default_rps, Some(100));
        assert_eq!(config.default_burst, Some(20));
        assert_eq!(config.key, RateLimitKey::Path);
        assert!(config.global.is_some());

        let global = config.global.unwrap();
        assert_eq!(global.max_rps, 10000);
        assert_eq!(global.burst, 1000);
        assert_eq!(global.key, RateLimitKey::ClientIp);
    }

    #[test]
    fn test_rate_limit_filter_max_delay_ms() {
        let filter = RateLimitFilter {
            max_rps: 100,
            burst: 10,
            key: RateLimitKey::ClientIp,
            on_limit: RateLimitAction::Delay,
            status_code: 429,
            limit_message: None,
            backend: RateLimitBackend::Local,
            max_delay_ms: 3000,
            max_keys: 100_000,
        };

        assert_eq!(filter.max_delay_ms, 3000);
        assert_eq!(filter.on_limit, RateLimitAction::Delay);
    }

    #[test]
    fn test_rate_limit_filter_default_max_delay() {
        // When creating with default, max_delay_ms should be 5000
        let filter = RateLimitFilter {
            max_rps: 100,
            burst: 10,
            key: RateLimitKey::ClientIp,
            on_limit: RateLimitAction::Reject,
            status_code: 429,
            limit_message: None,
            backend: RateLimitBackend::Local,
            max_delay_ms: 5000, // default value
            max_keys: 100_000,
        };

        assert_eq!(filter.max_delay_ms, 5000);
    }

    #[test]
    fn test_geo_filter_default() {
        let filter = GeoFilter::default();
        assert!(filter.database_path.is_empty());
        assert!(filter.database_type.is_none());
        assert_eq!(filter.action, GeoFilterAction::Block);
        assert!(filter.countries.is_empty());
        assert_eq!(filter.on_failure, GeoFailureMode::Open);
        assert_eq!(filter.status_code, 403);
        assert!(filter.block_message.is_none());
        assert_eq!(filter.cache_ttl_secs, 3600);
        assert!(filter.add_country_header);
    }

    #[test]
    fn test_geo_filter_action_enum() {
        assert_eq!(GeoFilterAction::default(), GeoFilterAction::Block);
        assert_ne!(GeoFilterAction::Allow, GeoFilterAction::Block);
        assert_ne!(GeoFilterAction::LogOnly, GeoFilterAction::Block);
    }

    #[test]
    fn test_geo_failure_mode_enum() {
        assert_eq!(GeoFailureMode::default(), GeoFailureMode::Open);
        assert_ne!(GeoFailureMode::Closed, GeoFailureMode::Open);
    }

    #[test]
    fn test_geo_database_type_enum() {
        let maxmind = GeoDatabaseType::MaxMind;
        let ip2loc = GeoDatabaseType::Ip2Location;
        assert_ne!(maxmind, ip2loc);
    }

    #[test]
    fn test_geo_filter_validation_missing_path() {
        let filter = Filter::Geo(GeoFilter::default());
        let result = filter.validate(&[]);
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("database-path"));
    }

    #[test]
    fn test_geo_filter_validation_invalid_country_code() {
        let filter = Filter::Geo(GeoFilter {
            database_path: "/path/to/db.mmdb".to_string(),
            countries: vec!["invalid".to_string()],
            ..Default::default()
        });
        let result = filter.validate(&[]);
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("invalid country code"));
    }

    #[test]
    fn test_geo_filter_validation_allow_requires_countries() {
        let filter = |countries: Vec<String>, action: GeoFilterAction| {
            Filter::Geo(GeoFilter {
                database_path: "/path/to/db.mmdb".to_string(),
                database_type: None,
                action,
                countries,
                on_failure: GeoFailureMode::Open,
                status_code: 403,
                block_message: None,
                cache_ttl_secs: 3600,
                add_country_header: true,
            })
        };

        let err = filter(vec![], GeoFilterAction::Allow)
            .validate(&[])
            .expect_err("an allowlist without countries must not validate");
        assert!(err.contains("'countries'"), "{err}");

        let us = vec!["US".to_string()];
        assert!(filter(us, GeoFilterAction::Allow).validate(&[]).is_ok());
        assert!(filter(vec![], GeoFilterAction::Block).validate(&[]).is_ok());
        assert!(filter(vec![], GeoFilterAction::LogOnly)
            .validate(&[])
            .is_ok());
    }

    #[test]
    fn test_geo_filter_validation_valid() {
        let filter = Filter::Geo(GeoFilter {
            database_path: "/path/to/db.mmdb".to_string(),
            countries: vec!["US".to_string(), "CA".to_string()],
            ..Default::default()
        });
        assert!(filter.validate(&[]).is_ok());
    }

    #[test]
    fn test_geo_filter_phase() {
        let filter = Filter::Geo(GeoFilter::default());
        assert_eq!(filter.phase(), FilterPhase::Request);
    }

    #[test]
    fn test_geo_filter_type_name() {
        let filter = Filter::Geo(GeoFilter::default());
        assert_eq!(filter.type_name(), "geo");
    }

    #[test]
    fn test_geo_filter_config() {
        let config = FilterConfig::new(
            "block-countries",
            Filter::Geo(GeoFilter {
                database_path: "/etc/zentinel/GeoLite2-Country.mmdb".to_string(),
                database_type: Some(GeoDatabaseType::MaxMind),
                action: GeoFilterAction::Block,
                countries: vec!["RU".to_string(), "CN".to_string()],
                on_failure: GeoFailureMode::Closed,
                status_code: 403,
                block_message: Some("Access denied from your region".to_string()),
                cache_ttl_secs: 7200,
                add_country_header: true,
            }),
        );

        assert_eq!(config.id, "block-countries");
        assert_eq!(config.filter_type(), "geo");
        assert_eq!(config.phase(), FilterPhase::Request);
    }
}

// =============================================================================
// Redirect Filter
// =============================================================================

/// Responds to the request with an HTTP redirect.
///
/// Used to implement Gateway API's `RequestRedirect` filter. A part that is
/// set here is used as written; one that is not is taken from the request and
/// from the listener that accepted it, as described on each field. The
/// request's query string is not part of the `Location`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RedirectFilter {
    /// Hostname to use in the `Location` header.
    /// When empty, the host of the request's authority is used (HTTP/2
    /// `:authority`, else the `Host` header), without its port; an IPv6
    /// literal keeps its brackets. A request with no authority gets
    /// `localhost`, and so does one whose authority does not parse (a `Host`
    /// with a space, a `/`, two `:` or an empty host, or a port that is not 1
    /// to 65535 in up to 5 digits).
    #[serde(default)]
    pub hostname: Option<String>,

    /// HTTP status code for the redirect (301 or 302).
    #[serde(default = "default_redirect_status", rename = "status-code")]
    pub status_code: u16,

    /// Scheme to use in the `Location` header: `http` or `https`; any other
    /// string is written as given (it has no well-known port).
    /// When empty, the scheme the client used: `https` if its connection to
    /// the listener is TLS, else `http`; from a peer in the listener's
    /// `trusted-proxies`, the scheme in the `X-Forwarded-Proto` it sent (the
    /// first, leftmost element when it lists several, so the peer should
    /// overwrite the header rather than append to one a client sent). What any
    /// other client writes (`X-Forwarded-Proto`, an HTTP/2 `:scheme`) is not
    /// used.
    #[serde(default)]
    pub scheme: Option<String>,

    /// Port to use in the `Location` header.
    /// When empty: the well-known port of `scheme` if that is set (a scheme
    /// with none, such as `ws`, is handled as if `scheme` were not set), else
    /// the port of the listener that accepted the connection, or with
    /// `authority_port` the port in the request's authority. The port is left
    /// out of the `Location` when it is the well-known port of the
    /// `Location`'s scheme (80 for `http`, 443 for `https`). For a request
    /// from a peer in the listener's `trusted-proxies` (a load balancer) the
    /// listener's port is not the one the client used, whether or not the
    /// peer changes the scheme, so there is no port unless `port` or
    /// `authority_port` gives one.
    #[serde(default)]
    pub port: Option<u16>,

    /// Take the port from the request's authority (`Host`, or HTTP/2
    /// `:authority`; none: the scheme's default) instead of the listener's,
    /// where `port` and `scheme` do not decide it. Off by default. It is for
    /// a proxy that listens on another port than the one clients use (NAT, a
    /// published container port, a Gateway listener mapped to a container
    /// port): the port the client used is the one in its authority. The port
    /// is then a value the client wrote, so a shared cache whose key leaves
    /// out the `Host` port can store one client's redirect and serve it to
    /// others.
    #[serde(default, rename = "authority-port")]
    pub authority_port: bool,

    /// Path modification for the redirect.
    #[serde(default)]
    pub path: Option<PathModifier>,
}

impl RedirectFilter {
    /// Refuse settings that cannot take effect together, rather than ignore
    /// one of them.
    ///
    /// `authority_port` only chooses the port where `port` and a `scheme`
    /// with a well-known port (`http`, `https`) do not.
    ///
    /// # Errors
    ///
    /// A message naming the settings and how to fix them when `authority_port`
    /// is set together with `port`, or with a `scheme` of `http` or `https`.
    pub fn validate(&self) -> Result<(), String> {
        if self.authority_port && self.port.is_some() {
            return Err(
                "redirect filter: 'authority-port' has no effect with 'port', which sets the \
                 port; remove one of them"
                    .into(),
            );
        }
        if self.authority_port
            && self.scheme.as_deref().is_some_and(|scheme| {
                scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https")
            })
        {
            return Err(
                "redirect filter: 'authority-port' has no effect with 'scheme' \"http\" or \
                 \"https\", whose well-known port (80 or 443) is used; remove \
                 'authority-port' to keep that, or remove 'scheme' to use the port in the \
                 request"
                    .into(),
            );
        }
        Ok(())
    }
}

fn default_redirect_status() -> u16 {
    302
}

// =============================================================================
// URL Rewrite Filter
// =============================================================================

/// Modifies the request URL before forwarding to the backend.
///
/// Used to implement Gateway API's `URLRewrite` filter.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UrlRewriteFilter {
    /// Hostname to set on the request's `Host` header before forwarding.
    #[serde(default)]
    pub hostname: Option<String>,

    /// Path modification for the rewrite.
    #[serde(default)]
    pub path: Option<PathModifier>,
}

// =============================================================================
// Path Modifier (shared by Redirect and URL Rewrite)
// =============================================================================

/// Defines how to modify a request path for redirects or rewrites.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum PathModifier {
    /// Replace the full request path with the given value.
    ReplaceFullPath {
        /// The replacement path.
        value: String,
    },
    /// Replace a matched path prefix with a new prefix.
    ReplacePrefixMatch {
        /// The replacement prefix.
        value: String,
    },
}
