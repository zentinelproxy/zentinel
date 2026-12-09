//! Route configuration types
//!
//! This module contains configuration types for routing requests
//! to upstreams or static file handlers.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::PathBuf;
use validator::Validate;

use zentinel_common::budget::{
    CostAttributionConfig, InferenceLimitKey, MissingKeyAction, TokenBudgetConfig,
};
use zentinel_common::types::{ByteSize, Priority, RetryPolicy};

use crate::filters::RateLimitKey;

// ============================================================================
// Route Configuration
// ============================================================================

/// Default `websocket-max-frame-size`: 1 MiB.
pub const DEFAULT_WEBSOCKET_MAX_FRAME_SIZE: usize = 1024 * 1024;

/// Largest accepted `websocket-max-frame-size`: 16 MiB.
///
/// This is the largest message the agent protocol carries over a Unix
/// socket in one piece. The proxy also buffers a frame whole before
/// inspecting it, so the limit is the memory one frame can take, several
/// times over, per direction and connection.
pub const MAX_WEBSOCKET_MAX_FRAME_SIZE: usize = 16 * 1024 * 1024;

fn default_websocket_max_frame_size() -> usize {
    DEFAULT_WEBSOCKET_MAX_FRAME_SIZE
}

/// Route configuration
#[derive(Debug, Clone, Serialize, Deserialize, Validate)]
pub struct RouteConfig {
    /// Unique route identifier
    pub id: String,

    /// Route priority (higher = evaluated first)
    #[serde(default)]
    pub priority: Priority,

    /// Match conditions
    pub matches: Vec<MatchCondition>,

    /// Target upstream (optional for static file serving)
    pub upstream: Option<String>,

    /// Service type for this route
    #[serde(default)]
    pub service_type: ServiceType,

    /// Route-specific policies
    #[serde(default)]
    pub policies: RoutePolicies,

    /// Filter chain for this route - list of filter IDs (executed in order)
    /// References filters defined in the top-level `filters` block
    #[serde(default)]
    pub filters: Vec<String>,

    /// Built-in handler (for service_type = Builtin)
    #[serde(default, rename = "builtin-handler")]
    pub builtin_handler: Option<BuiltinHandler>,

    /// What the purges of a `cache-purge` route can reach (`purge-scope`).
    ///
    /// `None` when it is not written, which is [`PurgeScope::Namespace`]. It
    /// is kept apart from that value because the setting is refused on a route
    /// without `builtin-handler "cache-purge"`, whatever its value.
    #[serde(default, rename = "purge-scope", alias = "purge_scope")]
    pub purge_scope: Option<PurgeScope>,

    /// WAF enabled for this route (shorthand for adding WAF agent filter)
    #[serde(default)]
    pub waf_enabled: bool,

    /// Retry policy
    #[serde(default)]
    pub retry_policy: Option<RetryPolicy>,

    /// Static file serving configuration (for service_type = Static)
    #[serde(default)]
    pub static_files: Option<StaticFileConfig>,

    /// API schema validation configuration (for service_type = Api)
    #[serde(default)]
    pub api_schema: Option<ApiSchemaConfig>,

    /// Inference configuration (for service_type = Inference)
    #[serde(default)]
    pub inference: Option<InferenceConfig>,

    /// Model Context Protocol policy for this route.
    ///
    /// Present means the route carries MCP traffic and the proxy inspects the
    /// JSON-RPC envelope. Absent means it is forwarded as ordinary HTTP.
    #[serde(default)]
    pub mcp: Option<crate::agentic::McpConfig>,

    /// Agent2Agent policy for this route.
    #[serde(default)]
    pub a2a: Option<crate::agentic::A2aConfig>,

    /// Error page configuration
    #[serde(default)]
    pub error_pages: Option<ErrorPageConfig>,

    /// Enable WebSocket upgrade support for this route (default: false)
    /// When enabled, HTTP Upgrade requests with "websocket" protocol are allowed.
    /// Pingora handles the actual WebSocket tunneling transparently.
    #[serde(default)]
    pub websocket: bool,

    /// Enable WebSocket frame inspection (default: false)
    /// When enabled, individual WebSocket frames are sent to agents for inspection.
    /// Agents can allow, drop, or close the connection based on frame content.
    /// Requires `websocket: true` to have any effect.
    /// The proxy decodes the frames itself, so no WebSocket extension (such as
    /// `permessage-deflate`) is negotiated on the route: the `Sec-WebSocket-Extensions`
    /// offer is not passed to the upstream. A frame it cannot decode closes the
    /// connection instead of being forwarded.
    #[serde(default)]
    pub websocket_inspection: bool,

    /// Largest WebSocket frame payload, in bytes, that the route's frame inspection
    /// decodes (default: 1 MiB, see [`DEFAULT_WEBSOCKET_MAX_FRAME_SIZE`]).
    /// A larger frame closes the connection with status 1009. Has no effect unless
    /// `websocket_inspection` is enabled. Each connection may buffer one frame of
    /// this size per direction, and a frame is sent to agents base64-encoded, so
    /// one too large for the agent's transport to carry in one message fails the
    /// call to the agent and follows its filter's `failure-mode`.
    #[serde(default = "default_websocket_max_frame_size")]
    pub websocket_max_frame_size: usize,

    /// Traffic mirroring / shadowing configuration
    /// Mirrors requests to a shadow upstream for safe canary testing
    #[serde(default)]
    pub shadow: Option<ShadowConfig>,

    /// Fallback routing configuration
    /// Enables automatic failover to alternative upstreams on failure
    #[serde(default)]
    pub fallback: Option<FallbackConfig>,
}

// ============================================================================
// Match Conditions
// ============================================================================

/// Match condition for route selection
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MatchCondition {
    /// Match by path prefix
    PathPrefix(String),

    /// Match by exact path
    Path(String),

    /// Match by regex pattern
    PathRegex(String),

    /// Match by host header
    Host(String),

    /// Match by header presence
    Header { name: String, value: Option<String> },

    /// Match by method
    Method(Vec<String>),

    /// Match by query parameter
    QueryParam { name: String, value: Option<String> },
}

// ============================================================================
// Service Types
// ============================================================================

/// Service type for route handling
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
#[derive(Default)]
pub enum ServiceType {
    /// Traditional web service (default)
    #[default]
    Web,
    /// REST API service with JSON responses
    Api,
    /// Static file hosting
    Static,
    /// Built-in handler (status page, health check, etc.)
    Builtin,
    /// LLM/AI inference endpoint with token-based rate limiting
    Inference,
}

/// Built-in handler types for ServiceType::Builtin routes
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BuiltinHandler {
    /// JSON status page with version and uptime
    Status,
    /// Health check endpoint (returns 200 OK if healthy)
    Health,
    /// Prometheus metrics endpoint
    Metrics,
    /// 404 Not Found handler
    NotFound,
    /// Configuration dump endpoint (admin only)
    Config,
    /// Upstream health status endpoint (admin only)
    Upstreams,
    /// Cache purge endpoint (admin only, accepts PURGE method)
    CachePurge,
    /// Cache statistics endpoint (admin only)
    CacheStats,
}

/// The stored responses the purges of a `cache-purge` route can reach.
///
/// Only the configuration sets it: no header of a purge request widens it.
/// Within it, a purge covers the host of its request, or every host with
/// `X-Purge-All-Hosts: true`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PurgeScope {
    /// Those of the namespace or service the purge route is in, or every one
    /// for a top-level route.
    #[default]
    Namespace,
    /// Those of every route, in every namespace and at the top level.
    All,
}

impl RouteConfig {
    /// Whether the response cache can store the responses of this route: it
    /// has a `cache` block with `enabled #true`, and forwards its requests.
    ///
    /// A static or a builtin route answers from the proxy itself, so the
    /// response cache never holds an entry for it.
    pub fn stores_responses(&self) -> bool {
        !matches!(
            self.service_type,
            ServiceType::Static | ServiceType::Builtin
        ) && self.policies.cache.as_ref().is_some_and(|c| c.enabled)
    }
}

// ============================================================================
// Route Policies
// ============================================================================

/// Route-specific policies
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RoutePolicies {
    /// Request header modifications
    #[serde(default)]
    pub request_headers: HeaderModifications,

    /// Response header modifications
    #[serde(default)]
    pub response_headers: HeaderModifications,

    /// Request timeout override
    pub timeout_secs: Option<u64>,

    /// Body size limit override
    pub max_body_size: Option<ByteSize>,

    /// Rate limit override
    pub rate_limit: Option<RateLimitPolicy>,

    /// Failure mode (fail-open or fail-closed)
    #[serde(default = "default_failure_mode")]
    pub failure_mode: FailureMode,

    // `buffer_requests` and `buffer_responses` were removed here (#366). They
    // had no KDL key, were read by nothing in the proxy, and could therefore
    // never be true for any configuration a person could write — while their
    // names promised control over body buffering. Agents that inspect bodies
    // do not need a flag; the proxy already buffers what it forwards.
    /// HTTP caching configuration
    #[serde(default)]
    pub cache: Option<RouteCacheConfig>,
}

// ============================================================================
// Cache Configuration
// ============================================================================

/// Route-level HTTP caching configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouteCacheConfig {
    /// Enable caching for this route
    #[serde(default)]
    pub enabled: bool,

    /// Default TTL in seconds if no Cache-Control header
    #[serde(default = "default_cache_ttl")]
    pub default_ttl_secs: u64,

    /// Largest response the route stores, in bytes (`max-size-bytes`; 10 MiB
    /// when the `cache` block does not set it). A response whose
    /// `Content-Length` is larger is sent to the client and not stored; one
    /// without a `Content-Length` when it reaches the cache, such as a chunked
    /// one or one the route's `compress` filter compresses, is not counted
    /// against the limit and is stored.
    ///
    /// This is the limit of one response. The size of the cache storage is
    /// [`CacheStorageConfig::max_size_bytes`].
    #[serde(default = "default_max_cache_size")]
    pub max_size_bytes: usize,

    /// Whether to cache private responses
    #[serde(default)]
    pub cache_private: bool,

    /// Stale-while-revalidate grace period in seconds
    #[serde(default = "default_stale_while_revalidate")]
    pub stale_while_revalidate_secs: u64,

    /// Stale-if-error grace period in seconds
    #[serde(default = "default_stale_if_error")]
    pub stale_if_error_secs: u64,

    /// HTTP methods that are cacheable
    #[serde(default = "default_cacheable_methods")]
    pub cacheable_methods: Vec<String>,

    /// Status codes that are cacheable
    #[serde(default = "default_cacheable_status_codes")]
    pub cacheable_status_codes: Vec<u16>,

    /// Vary headers to include in cache key
    #[serde(default)]
    pub vary_headers: Vec<String>,

    /// Query parameters to exclude from cache key
    #[serde(default)]
    pub ignore_query_params: Vec<String>,

    /// File extensions to exclude from caching (without dot, e.g., "php", "html")
    #[serde(default)]
    pub exclude_extensions: Vec<String>,

    /// Path patterns to exclude from caching (glob: *, **, ?)
    #[serde(default)]
    pub exclude_paths: Vec<String>,
}

impl Default for RouteCacheConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            default_ttl_secs: default_cache_ttl(),
            max_size_bytes: default_max_cache_size(),
            cache_private: false,
            stale_while_revalidate_secs: default_stale_while_revalidate(),
            stale_if_error_secs: default_stale_if_error(),
            cacheable_methods: default_cacheable_methods(),
            cacheable_status_codes: default_cacheable_status_codes(),
            vary_headers: Vec::new(),
            ignore_query_params: Vec::new(),
            exclude_extensions: Vec::new(),
            exclude_paths: Vec::new(),
        }
    }
}

fn default_cache_ttl() -> u64 {
    3600 // 1 hour
}

fn default_max_cache_size() -> usize {
    10 * 1024 * 1024 // 10MB
}

fn default_stale_while_revalidate() -> u64 {
    60 // 1 minute
}

fn default_stale_if_error() -> u64 {
    300 // 5 minutes
}

fn default_cacheable_methods() -> Vec<String> {
    vec!["GET".to_string(), "HEAD".to_string()]
}

fn default_cacheable_status_codes() -> Vec<u16> {
    vec![200, 203, 204, 206, 300, 301, 308, 404, 410]
}

// ============================================================================
// Global Cache Storage Configuration
// ============================================================================

/// Global cache storage configuration
///
/// Controls the underlying storage backend for HTTP caching.
/// This is separate from per-route cache policies which control
/// what gets cached and for how long.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CacheStorageConfig {
    /// Enable HTTP caching globally (default: true when cache block is present)
    #[serde(default = "default_cache_enabled")]
    pub enabled: bool,

    /// Storage backend type
    #[serde(default)]
    pub backend: CacheBackend,

    /// Maximum cache size in bytes (default: 100MB)
    #[serde(default = "default_cache_storage_size")]
    pub max_size_bytes: usize,

    /// Eviction limit in bytes (when to start evicting, default: same as max_size)
    #[serde(default)]
    pub eviction_limit_bytes: Option<usize>,

    /// Cache lock timeout in seconds (prevents thundering herd)
    #[serde(default = "default_cache_lock_timeout")]
    pub lock_timeout_secs: u64,

    /// Path for disk-based cache (only used with Disk backend)
    #[serde(default)]
    pub disk_path: Option<PathBuf>,

    /// Number of shards for disk cache (improves concurrent access)
    #[serde(default = "default_disk_shards")]
    pub disk_shards: u32,

    /// Maximum size for the disk tier in hybrid mode (defaults to max_size_bytes)
    #[serde(default)]
    pub disk_max_size_bytes: Option<usize>,

    /// Add Cache-Status response header (RFC 9211) for cache observability
    #[serde(default)]
    pub status_header: bool,

    /// Custom name for the Cache-Status header value (RFC 9211 cache identifier)
    /// Defaults to "zentinel" if not set
    #[serde(default = "default_status_header_name")]
    pub status_header_name: String,
}

fn default_status_header_name() -> String {
    "zentinel".to_string()
}

impl Default for CacheStorageConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            backend: CacheBackend::Memory,
            max_size_bytes: default_cache_storage_size(),
            eviction_limit_bytes: None,
            lock_timeout_secs: default_cache_lock_timeout(),
            disk_path: None,
            disk_shards: default_disk_shards(),
            disk_max_size_bytes: None,
            status_header: false,
            status_header_name: default_status_header_name(),
        }
    }
}

/// Cache storage backend type
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum CacheBackend {
    /// In-memory cache (fast, but lost on restart)
    #[default]
    Memory,
    /// Disk-based cache (persistent, larger capacity)
    Disk,
    /// Hybrid: memory for hot entries, disk for cold
    Hybrid,
}

fn default_cache_enabled() -> bool {
    true
}

fn default_cache_storage_size() -> usize {
    100 * 1024 * 1024 // 100MB
}

fn default_cache_lock_timeout() -> u64 {
    10 // 10 seconds
}

fn default_disk_shards() -> u32 {
    16
}

/// Header modification rules
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct HeaderModifications {
    /// Headers to rename (old_name -> new_name, applied before set/add/remove)
    #[serde(default)]
    pub rename: HashMap<String, String>,

    /// Headers to add/set
    #[serde(default)]
    pub set: HashMap<String, String>,

    /// Headers to append
    #[serde(default)]
    pub add: HashMap<String, String>,

    /// Headers to remove
    #[serde(default)]
    pub remove: Vec<String>,
}

/// Rate limit policy (legacy - prefer using rate-limit filter)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RateLimitPolicy {
    /// Requests per second
    pub requests_per_second: u32,

    /// Burst size
    pub burst: u32,

    /// Key to rate limit by
    pub key: RateLimitKey,
}

/// Failure mode for degraded operation
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum FailureMode {
    Open, // Allow traffic through on failure
    #[default]
    Closed, // Block traffic on failure (default for security)
}

pub(crate) fn default_failure_mode() -> FailureMode {
    FailureMode::Closed
}

// ============================================================================
// Static File Configuration
// ============================================================================

/// Static file serving configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StaticFileConfig {
    /// Root directory for static files
    pub root: PathBuf,

    /// Index file name (default: index.html)
    #[serde(default = "default_index_file")]
    pub index: String,

    /// Enable directory listing
    #[serde(default)]
    pub directory_listing: bool,

    /// Cache control header value
    #[serde(default = "default_cache_control")]
    pub cache_control: String,

    /// Compress responses
    #[serde(default = "default_true")]
    pub compress: bool,

    /// Additional MIME type mappings
    #[serde(default)]
    pub mime_types: HashMap<String, String>,

    /// Fallback file for SPA routing (e.g., index.html)
    pub fallback: Option<String>,
}

fn default_index_file() -> String {
    "index.html".to_string()
}

fn default_cache_control() -> String {
    "public, max-age=3600".to_string()
}

fn default_true() -> bool {
    true
}

// ============================================================================
// API Schema Configuration
// ============================================================================

/// API schema validation configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiSchemaConfig {
    /// OpenAPI/Swagger schema file path (mutually exclusive with schema_content)
    pub schema_file: Option<PathBuf>,

    /// Inline OpenAPI/Swagger schema content (YAML or JSON string)
    /// Mutually exclusive with schema_file
    pub schema_content: Option<String>,

    /// JSON Schema for request validation
    pub request_schema: Option<serde_json::Value>,

    /// JSON Schema for response validation
    pub response_schema: Option<serde_json::Value>,

    /// Validate requests against schema
    #[serde(default = "default_true")]
    pub validate_requests: bool,

    /// Validate responses against schema
    #[serde(default)]
    pub validate_responses: bool,

    /// Strict validation mode (fail on additional properties)
    #[serde(default)]
    pub strict_mode: bool,
}

// ============================================================================
// Error Page Configuration
// ============================================================================

/// Error page configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ErrorPageConfig {
    /// Custom error pages by status code
    #[serde(default)]
    pub pages: HashMap<u16, ErrorPage>,

    /// Default error page format
    #[serde(default)]
    pub default_format: ErrorFormat,

    /// Include stack traces in errors (development only)
    #[serde(default)]
    pub include_stack_trace: bool,

    /// Custom error template directory
    pub template_dir: Option<PathBuf>,
}

impl ErrorPageConfig {
    /// The file `page`'s template is read from, if it has one.
    ///
    /// A relative template is taken from `template_dir` when one is set, and
    /// otherwise stands as written. The proxy used to read templates only
    /// when `template_dir` was set, so an absolute `template` on its own --
    /// the form the docs showed -- was never read. The config parser checks
    /// the same path, so what it reports missing is what the proxy would fail
    /// to read.
    pub fn template_path(&self, page: &ErrorPage) -> Option<PathBuf> {
        let template = page.template.as_ref()?;
        Some(match &self.template_dir {
            Some(dir) if template.is_relative() => dir.join(template),
            _ => template.clone(),
        })
    }
}

/// Individual error page configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ErrorPage {
    /// Error page format
    pub format: ErrorFormat,

    /// Custom template or static file path
    pub template: Option<PathBuf>,

    /// Custom error message
    pub message: Option<String>,

    /// Additional headers to include
    #[serde(default)]
    pub headers: HashMap<String, String>,
}

/// Error response format
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
#[derive(Default)]
pub enum ErrorFormat {
    /// HTML error page
    #[default]
    Html,
    /// JSON error response
    Json,
    /// Plain text error
    Text,
    /// XML error response
    Xml,
}

// ============================================================================
// Shadow / Traffic Mirroring Configuration
// ============================================================================

/// Traffic mirroring (shadow) configuration
///
/// Enables fire-and-forget request duplication to a shadow upstream
/// for safe canary deployments and testing.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShadowConfig {
    /// Shadow target upstream ID
    pub upstream: String,

    /// Sampling percentage (0.0-100.0)
    /// Only this percentage of requests will be mirrored
    #[serde(default = "default_shadow_percentage")]
    pub percentage: f64,

    /// Only shadow requests with this header match
    /// Format: (header_name, header_value)
    pub sample_header: Option<(String, String)>,

    /// Shadow request timeout in milliseconds
    #[serde(default = "default_shadow_timeout_ms")]
    pub timeout_ms: u64,

    /// Whether to buffer request bodies for mirroring
    /// Required for POST/PUT/PATCH requests with bodies
    #[serde(default)]
    pub buffer_body: bool,

    /// Maximum body size to mirror (bytes)
    #[serde(default = "default_shadow_max_body_bytes")]
    pub max_body_bytes: usize,
}

fn default_shadow_percentage() -> f64 {
    100.0 // Mirror all requests by default
}

fn default_shadow_timeout_ms() -> u64 {
    5000 // 5 seconds
}

fn default_shadow_max_body_bytes() -> usize {
    1048576 // 1 MB
}

// ============================================================================
// Inference Configuration (for ServiceType::Inference)
// ============================================================================

/// Inference routing configuration for LLM/AI endpoints
///
/// Provides token-based rate limiting, model-aware load balancing,
/// and multi-provider support for inference traffic.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct InferenceConfig {
    /// Inference provider (determines token extraction strategy)
    #[serde(default)]
    pub provider: InferenceProvider,

    /// Header containing model name (optional, provider-specific default)
    pub model_header: Option<String>,

    /// Token-based rate limiting configuration (per-minute)
    pub rate_limit: Option<TokenRateLimit>,

    /// Token budget configuration (per-period cumulative tracking)
    pub budget: Option<TokenBudgetConfig>,

    /// Cost attribution configuration (per-model pricing)
    pub cost_attribution: Option<CostAttributionConfig>,

    /// Inference-aware routing configuration
    pub routing: Option<InferenceRouting>,

    /// Model-based upstream routing configuration
    pub model_routing: Option<ModelRoutingConfig>,

    /// Semantic guardrails configuration (prompt injection, PII detection)
    pub guardrails: Option<GuardrailsConfig>,

    /// Virtual keys: the keys clients present to this route instead of a
    /// provider key, each with the provider credential it is replaced by.
    /// See [`InferenceKey`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub keys: Vec<InferenceKey>,

    /// What happens to a request without a key `keys` lists. Only allowed
    /// with `keys`.
    #[serde(default, skip_serializing_if = "UnknownKeyAction::is_default")]
    pub unknown_key: UnknownKeyAction,

    /// Exact-match response caching (#941). Off unless set. See
    /// [`InferenceResponseCacheConfig`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_cache: Option<InferenceResponseCacheConfig>,
}

// ============================================================================
// Exact-match response caching
// ============================================================================

/// Default `ttl-seconds` of an inference `response-cache`: 5 minutes.
pub const DEFAULT_INFERENCE_CACHE_TTL_SECS: u64 = 300;

/// Largest `ttl-seconds` of an inference `response-cache`: 30 days.
pub const MAX_INFERENCE_CACHE_TTL_SECS: u64 = 30 * 24 * 60 * 60;

/// Default `max-entry-bytes` of an inference `response-cache`: 1 MiB.
pub const DEFAULT_INFERENCE_CACHE_MAX_ENTRY_BYTES: usize = 1024 * 1024;

/// Default `max-size-bytes` of the top-level `inference-cache`: 64 MiB.
pub const DEFAULT_INFERENCE_CACHE_MAX_SIZE_BYTES: usize = 64 * 1024 * 1024;

fn default_inference_cache_ttl_secs() -> u64 {
    DEFAULT_INFERENCE_CACHE_TTL_SECS
}

fn default_inference_cache_max_entry_bytes() -> usize {
    DEFAULT_INFERENCE_CACHE_MAX_ENTRY_BYTES
}

fn default_inference_cache_max_size_bytes() -> usize {
    DEFAULT_INFERENCE_CACHE_MAX_SIZE_BYTES
}

/// The `response-cache` block of an inference route (#941): a response to a
/// request identical to an earlier one is answered from memory, without the
/// provider.
///
/// Identical means the same route, provider, request path, requested model,
/// tenant (the virtual key's name; without one, the client address and a hash
/// of the credential the client presented), the provider's response-affecting
/// request headers and request body,
/// compared with JSON object keys sorted and whitespace removed. Tenants never
/// share an entry. Only non-streamed requests with `temperature` set to `0`
/// are cached, unless `cache_sampled` is set; only `200` JSON responses that
/// are not streamed are stored. All routes share one store, sized by the
/// top-level [`InferenceCacheConfig`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InferenceResponseCacheConfig {
    /// How long a stored response is served, in seconds. At most
    /// [`MAX_INFERENCE_CACHE_TTL_SECS`].
    #[serde(default = "default_inference_cache_ttl_secs")]
    pub ttl_seconds: u64,

    /// The largest response body stored, in bytes. A larger response is
    /// passed on and not stored.
    #[serde(default = "default_inference_cache_max_entry_bytes")]
    pub max_entry_bytes: usize,

    /// Also cache requests that sample: `temperature` above `0`, or unset
    /// (the providers' default is above `0`). Off by default: such a
    /// request is not meant to give the same answer twice.
    #[serde(default)]
    pub cache_sampled: bool,
}

impl InferenceResponseCacheConfig {
    /// Check the values, whatever format the configuration was read from.
    /// Returns every problem found.
    pub fn validate(&self) -> Vec<String> {
        let mut errors = Vec::new();
        if self.ttl_seconds == 0 {
            errors.push(
                "inference response-cache 'ttl-seconds' is 0: no response would be served from \
                 the cache. Remove the response-cache block to turn caching off"
                    .to_string(),
            );
        }
        if self.ttl_seconds > MAX_INFERENCE_CACHE_TTL_SECS {
            errors.push(format!(
                "inference response-cache 'ttl-seconds' is {}: at most \
                 {MAX_INFERENCE_CACHE_TTL_SECS} (30 days)",
                self.ttl_seconds
            ));
        }
        if self.max_entry_bytes == 0 {
            errors.push(
                "inference response-cache 'max-entry-bytes' is 0: no response would be stored"
                    .to_string(),
            );
        }
        errors
    }
}

impl Default for InferenceResponseCacheConfig {
    fn default() -> Self {
        Self {
            ttl_seconds: DEFAULT_INFERENCE_CACHE_TTL_SECS,
            max_entry_bytes: DEFAULT_INFERENCE_CACHE_MAX_ENTRY_BYTES,
            cache_sampled: false,
        }
    }
}

/// The top-level `inference-cache` block: the one store the `response-cache`
/// of every inference route uses (#941).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InferenceCacheConfig {
    /// The most bytes the stored responses take, together. The least
    /// recently used are evicted to make room.
    #[serde(default = "default_inference_cache_max_size_bytes")]
    pub max_size_bytes: usize,
}

impl Default for InferenceCacheConfig {
    fn default() -> Self {
        Self {
            max_size_bytes: DEFAULT_INFERENCE_CACHE_MAX_SIZE_BYTES,
        }
    }
}

// ============================================================================
// Virtual keys
// ============================================================================

/// A virtual key of an inference route (#940).
///
/// A client presents the key in `Authorization: Bearer <key>`, `x-api-key`
/// or `api-key`. The proxy hashes it with SHA-256 and looks the digest up
/// among the route's keys; the key itself is never stored. A request with a
/// known key is sent upstream with the key's provider credential in place of
/// whatever credential the client sent, and is counted against the key's
/// name by the route's token rate limit, budget and cost attribution.
///
/// This holds only the hash and where the provider credential is read from,
/// never a secret, so it can be logged and serialized like the rest of the
/// configuration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InferenceKey {
    /// The key's name: the tenant its requests are counted against, in
    /// metrics, logs and audit records.
    pub name: String,

    /// `sha256:` and the 64 lowercase hex digits of the SHA-256 of the key.
    pub hash: String,

    /// The provider credential sent upstream for this key's requests.
    pub credential: InferenceKeyCredential,

    /// The models this key may request, by exact name. Empty allows every
    /// model.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub models: Vec<String>,

    /// The key's own token rate limit, in place of the route's. Its `key`
    /// and `missing-key` must be left unset: the key is the tenant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate_limit: Option<TokenRateLimit>,

    /// The key's own token budget, in place of the route's. Its `key` and
    /// `missing-key` must be left unset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub budget: Option<TokenBudgetConfig>,
}

/// Where the provider credential of a virtual key is read from: exactly one
/// of `bearer_env` and `bearer_file`. Read when the configuration is loaded
/// and on every reload, as an MCP upstream's static credential is.
///
/// It is sent as the route's provider expects: `Authorization: Bearer
/// <token>` for `openai` and `generic`, `x-api-key: <token>` for
/// `anthropic`. `header` names another header (`api-key` for Azure
/// OpenAI); the token is then sent as it is, except in `Authorization`,
/// where it follows `Bearer `.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InferenceKeyCredential {
    /// The environment variable holding the token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bearer_env: Option<String>,
    /// The file holding the token. Surrounding whitespace (a trailing
    /// newline) is ignored.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bearer_file: Option<PathBuf>,
    /// The header the token is sent in, instead of the provider's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header: Option<String>,
}

impl InferenceKeyCredential {
    /// Where the token is read from, for messages: `bearer-env "X"` or
    /// `bearer-file "/p"`. Never the token.
    pub fn source(&self) -> String {
        match (&self.bearer_env, &self.bearer_file) {
            (Some(var), _) => format!("bearer-env \"{var}\""),
            (_, Some(path)) => format!("bearer-file \"{}\"", path.display()),
            _ => "no source".to_string(),
        }
    }

    /// The header the token is sent in for `provider`, in lowercase.
    pub fn header_for(&self, provider: InferenceProvider) -> String {
        match &self.header {
            Some(header) => header.to_ascii_lowercase(),
            None => match provider {
                InferenceProvider::Anthropic => "x-api-key".to_string(),
                InferenceProvider::OpenAi | InferenceProvider::Generic => {
                    "authorization".to_string()
                }
            },
        }
    }
}

/// What happens to a request on a route with `keys` that presents no key,
/// or one the route does not list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum UnknownKeyAction {
    /// Refuse it with `401 Unauthorized`, before any upstream is contacted.
    #[default]
    Reject,
    /// Forward it as if the route had no keys, with the client's own
    /// credential. Meant only for migrating clients to virtual keys.
    Pass,
}

impl UnknownKeyAction {
    /// How it is written in configuration.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Reject => "reject",
            Self::Pass => "pass",
        }
    }

    fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// Longest virtual key name accepted.
pub const MAX_INFERENCE_KEY_NAME_LEN: usize = 64;

/// Whether `value` is an RFC 9110 header name (a token).
fn is_header_name(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

/// The 32 bytes of a `sha256:<64 lowercase hex>` key hash, or why it is not
/// one.
pub fn parse_inference_key_hash(hash: &str) -> Result<[u8; 32], String> {
    let malformed = || {
        "hash must be 'sha256:' followed by 64 lowercase hex digits (printf %s \"$KEY\" | \
         shasum -a 256)"
            .to_string()
    };
    let hex = hash.strip_prefix("sha256:").ok_or_else(malformed)?;
    if hex.len() != 64 || !hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(malformed());
    }
    let mut digest = [0u8; 32];
    for (i, byte) in digest.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).map_err(|_| malformed())?;
    }
    Ok(digest)
}

/// Whether a `rate-limit` or `budget` keys its requests by something other
/// than the client address (`key` or `missing-key` set).
fn names_a_tenant(key: &InferenceLimitKey, missing: MissingKeyAction) -> bool {
    *key != InferenceLimitKey::ClientIp || missing != MissingKeyAction::ClientIp
}

impl InferenceConfig {
    /// Check `keys` and `unknown-key`, whatever format the configuration was
    /// read from. Returns every problem found, each naming the key.
    ///
    /// - every key has a usable name (unique on the route), a well-formed
    ///   hash (unique on the route) and exactly one credential source;
    /// - a key's own `rate-limit` or `budget` sets no `key` or `missing-key`
    ///   (the key is the tenant);
    /// - with keys, the route's own `rate-limit` and `budget` set no `key` or
    ///   `missing-key` either: both would name the tenant;
    /// - `unknown-key` is only set with `keys`.
    pub fn validate_keys(&self) -> Vec<String> {
        let mut errors = Vec::new();
        if self.keys.is_empty() {
            if self.unknown_key != UnknownKeyAction::default() {
                errors.push(format!(
                    "inference 'unknown-key \"{}\"' has no effect without 'keys'",
                    self.unknown_key.as_str()
                ));
            }
            return errors;
        }
        let route_limits = [
            (
                "rate-limit",
                self.rate_limit.as_ref().map(|r| (&r.key, r.missing_key)),
            ),
            (
                "budget",
                self.budget.as_ref().map(|b| (&b.key, b.missing_key)),
            ),
        ];
        for (block, limit_key) in route_limits {
            if limit_key.is_some_and(|(key, missing)| names_a_tenant(key, missing)) {
                errors.push(format!(
                    "inference {block} sets 'key' or 'missing-key', but the route has 'keys': \
                     a request with a virtual key is counted against the key's name, so the \
                     tenant would be named twice. Remove 'key' and 'missing-key' from the \
                     {block} block"
                ));
            }
        }
        let mut names = std::collections::HashSet::new();
        let mut hashes: HashMap<[u8; 32], &str> = HashMap::new();
        for key in &self.keys {
            let name = key.name.as_str();
            let place = format!("inference key '{name}'");
            if name.is_empty() {
                errors.push("inference key has an empty name".to_string());
            } else if name.len() > MAX_INFERENCE_KEY_NAME_LEN
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.:".contains(&b))
            {
                errors.push(format!(
                    "{place}: a key name is at most {MAX_INFERENCE_KEY_NAME_LEN} characters of \
                     letters, digits, '-', '_', '.' and ':'"
                ));
            }
            if !names.insert(name) {
                errors.push(format!("{place} is listed twice"));
            }
            match parse_inference_key_hash(&key.hash) {
                Ok(digest) => {
                    if let Some(first) = hashes.insert(digest, name) {
                        errors.push(format!(
                            "{place} has the same hash as key '{first}': one key cannot belong \
                             to two tenants"
                        ));
                    }
                }
                Err(e) => errors.push(format!("{place}: {e}")),
            }
            let credential = &key.credential;
            match (&credential.bearer_env, &credential.bearer_file) {
                (Some(_), Some(_)) | (None, None) => errors.push(format!(
                    "{place}: credential takes exactly one of bearer-env and bearer-file"
                )),
                (Some(var), None) => {
                    if let Err(e) = crate::agentic::check_env_name("credential bearer-env", var) {
                        errors.push(format!("{place}: {e}"));
                    }
                }
                (None, Some(path)) => {
                    if path.as_os_str().is_empty() {
                        errors.push(format!("{place}: credential bearer-file names no file"));
                    }
                }
            }
            if let Some(header) = &credential.header {
                if !is_header_name(header) {
                    errors.push(format!(
                        "{place}: credential header '{header}' is not a valid header name"
                    ));
                }
            }
            if key.models.iter().any(|m| m.trim().is_empty()) {
                errors.push(format!("{place}: models lists an empty name"));
            }
            let key_limits = [
                (
                    "rate-limit",
                    key.rate_limit.as_ref().map(|r| (&r.key, r.missing_key)),
                ),
                (
                    "budget",
                    key.budget.as_ref().map(|b| (&b.key, b.missing_key)),
                ),
            ];
            for (block, limit_key) in key_limits {
                if limit_key.is_some_and(|(key, missing)| names_a_tenant(key, missing)) {
                    errors.push(format!(
                        "{place}: its {block} cannot set 'key' or 'missing-key': it is counted \
                         against the key's name"
                    ));
                }
            }
        }
        errors
    }
}

/// Inference provider type (determines token counting strategy)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum InferenceProvider {
    /// Generic provider (uses x-tokens-used header or estimation)
    #[default]
    Generic,
    /// OpenAI API (uses x-ratelimit-remaining-tokens header)
    OpenAi,
    /// Anthropic API (uses anthropic-ratelimit-tokens-remaining header)
    Anthropic,
}

impl InferenceProvider {
    /// Returns the string label for this provider (for metrics and logging).
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Generic => "generic",
            Self::OpenAi => "openai",
            Self::Anthropic => "anthropic",
        }
    }
}

/// Token-based rate limiting configuration
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TokenRateLimit {
    /// Maximum tokens per minute
    pub tokens_per_minute: u64,

    /// Maximum requests per minute (optional, dual tracking)
    pub requests_per_minute: Option<u64>,

    /// Burst tokens allowed above rate
    #[serde(default = "default_burst_tokens")]
    pub burst_tokens: u64,

    /// Token estimation method (fallback when headers unavailable)
    #[serde(default)]
    pub estimation_method: TokenEstimation,

    /// What a request is counted against: its client address (the default)
    /// or the value of a request header
    #[serde(default)]
    pub key: InferenceLimitKey,

    /// What to do with a request that lacks the `key` header
    #[serde(default)]
    pub missing_key: MissingKeyAction,
}

fn default_burst_tokens() -> u64 {
    10000
}

/// Token estimation method for request sizing
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum TokenEstimation {
    /// Character count / 4 (fast, rough estimate)
    #[default]
    Chars,
    /// Word count * 1.3 (slightly more accurate)
    Words,
    /// Actual tiktoken encoding (accurate but slower, feature-gated)
    Tiktoken,
}

/// Inference-aware routing configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InferenceRouting {
    /// Load balancing strategy for inference traffic
    #[serde(default)]
    pub strategy: InferenceRoutingStrategy,

    /// Header to read queue depth from upstream (optional)
    pub queue_depth_header: Option<String>,
}

/// Inference-specific load balancing strategies
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum InferenceRoutingStrategy {
    /// Route to upstream with least tokens queued (default)
    #[default]
    LeastTokensQueued,
    /// Standard round-robin
    RoundRobin,
    /// Route to upstream with lowest observed latency
    LeastLatency,
}

// ============================================================================
// Model-Based Routing Configuration
// ============================================================================

/// Model-based routing configuration for inference requests.
///
/// Routes requests to different upstreams based on the model name in the request.
/// Supports glob patterns for flexible model matching (e.g., `gpt-4*`, `claude-*`).
///
/// # Example KDL Configuration
/// ```kdl
/// model-routing {
///     model "gpt-4" upstream="openai-primary"
///     model "gpt-4*" upstream="openai-primary"
///     model "claude-*" upstream="anthropic-backend" provider="anthropic"
///     default-upstream "openai-primary"
/// }
/// ```
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ModelRoutingConfig {
    /// Ordered list of model-to-upstream mappings (first match wins).
    /// Supports exact matches and glob patterns with `*` wildcard.
    #[serde(default)]
    pub mappings: Vec<ModelUpstreamMapping>,

    /// Default upstream when no mapping matches (overrides route's upstream).
    /// If not set, falls back to the route's configured upstream.
    pub default_upstream: Option<String>,
}

/// A single model-to-upstream mapping.
///
/// Maps a model name (or pattern) to a specific upstream pool.
/// Optionally overrides the inference provider for cross-provider routing.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelUpstreamMapping {
    /// Model name pattern. Can be:
    /// - Exact match: `"gpt-4"`, `"claude-3-opus"`
    /// - Glob pattern: `"gpt-4*"`, `"claude-*"`, `"*-turbo"`
    pub model_pattern: String,

    /// Target upstream pool for requests matching this model.
    pub upstream: String,

    /// Optional provider override for cross-provider routing.
    /// When set, the inference provider will be switched for token
    /// extraction and rate limiting purposes.
    pub provider: Option<InferenceProvider>,
}

// ============================================================================
// Fallback Routing Configuration
// ============================================================================

/// Fallback routing configuration for automatic failover
///
/// Enables requests to automatically fail over to alternative upstreams
/// when the primary upstream is unhealthy, exhausted, or returns errors.
/// Supports cross-provider failback with model mapping.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct FallbackConfig {
    /// Ordered list of fallback upstreams (tried in order)
    #[serde(default)]
    pub upstreams: Vec<FallbackUpstream>,

    /// Triggers that activate fallback behavior
    #[serde(default)]
    pub triggers: FallbackTriggers,

    /// Maximum number of fallback attempts before giving up
    #[serde(default = "default_max_fallback_attempts")]
    pub max_attempts: u32,
}

/// A single fallback upstream with optional model mapping
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FallbackUpstream {
    /// Upstream pool ID to fallback to
    pub upstream: String,

    /// The provider this upstream speaks, for reading the tokens of its
    /// responses once the request has fallen back to it. `None` keeps the
    /// route's `inference` provider.
    #[serde(default)]
    pub provider: Option<InferenceProvider>,

    /// Model mapping from primary model to this provider's equivalent
    /// Key: original model name (or pattern with * wildcard), Value: replacement model name
    #[serde(default)]
    pub model_mapping: HashMap<String, String>,

    /// Skip this fallback if its health check reports unhealthy
    #[serde(default)]
    pub skip_if_unhealthy: bool,
}

/// Triggers that activate fallback routing
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FallbackTriggers {
    /// Trigger on health check failure of primary upstream
    #[serde(default = "default_true")]
    pub on_health_failure: bool,

    /// Trigger when token budget is exhausted
    #[serde(default)]
    pub on_budget_exhausted: bool,

    /// Trigger when latency exceeds threshold (milliseconds). Read and not
    /// applied: nothing times the upstream's response header on its own, and
    /// the setting is reported as such when the configuration is loaded.
    #[serde(default)]
    pub on_latency_threshold_ms: Option<u64>,

    /// Trigger on specific HTTP error codes from upstream: an answer with one
    /// of them is discarded before any of it reaches the client, and the
    /// request is sent to the next fallback upstream.
    #[serde(default)]
    pub on_error_codes: Vec<u16>,

    /// Trigger on connection errors (refused, timeout, etc.): a connection
    /// that cannot be made, or fails before the upstream answers, sends the
    /// request to the next fallback upstream.
    #[serde(default = "default_true")]
    pub on_connection_error: bool,
}

impl Default for FallbackTriggers {
    fn default() -> Self {
        Self {
            on_health_failure: true,
            on_budget_exhausted: false,
            on_latency_threshold_ms: None,
            on_error_codes: Vec::new(),
            on_connection_error: true,
        }
    }
}

fn default_max_fallback_attempts() -> u32 {
    3
}

// ============================================================================
// Semantic Guardrails Configuration
// ============================================================================

/// Semantic guardrails configuration for inference routes.
///
/// Enables content inspection via external agents for security:
/// - Prompt injection detection on requests
/// - PII detection on responses
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct GuardrailsConfig {
    /// Prompt injection detection configuration
    pub prompt_injection: Option<PromptInjectionConfig>,

    /// PII detection configuration
    pub pii_detection: Option<PiiDetectionConfig>,
}

/// Prompt injection detection configuration.
///
/// Detects and optionally blocks requests containing prompt injection attempts.
/// Uses an external agent for content analysis.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PromptInjectionConfig {
    /// Enable prompt injection detection
    #[serde(default)]
    pub enabled: bool,

    /// Name of the agent to use for inspection
    pub agent: String,

    /// Action to take when injection is detected
    #[serde(default)]
    pub action: GuardrailAction,

    /// HTTP status code when blocking (default: 400)
    #[serde(default = "default_guardrail_block_status")]
    pub block_status: u16,

    /// Custom message when blocking
    pub block_message: Option<String>,

    /// Agent timeout in milliseconds (default: 500)
    #[serde(default = "default_prompt_injection_timeout_ms")]
    pub timeout_ms: u64,

    /// Behavior when agent times out or fails
    #[serde(default)]
    pub failure_mode: GuardrailFailureMode,
}

/// PII detection configuration.
///
/// Detects sensitive data (SSN, credit cards, emails, etc.) through an
/// external agent. With `action "block"` the request body (the prompt) is
/// checked before an upstream is chosen, and a request with PII in it is
/// refused. Under any action, a streamed (SSE) response of a route that
/// counts tokens is checked after it was sent, and a detection is logged
/// and counted.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PiiDetectionConfig {
    /// Enable PII detection
    #[serde(default)]
    pub enabled: bool,

    /// Name of the agent to use for inspection
    pub agent: String,

    /// Action to take when PII is detected
    #[serde(default)]
    pub action: PiiAction,

    /// HTTP status code when a request is refused for PII (default: 400)
    #[serde(default = "default_guardrail_block_status")]
    pub block_status: u16,

    /// Custom message when a request is refused for PII
    #[serde(default)]
    pub block_message: Option<String>,

    /// PII categories to detect (e.g., "ssn", "credit-card", "email", "phone")
    #[serde(default)]
    pub categories: Vec<String>,

    /// Agent timeout in milliseconds (default: 1000)
    #[serde(default = "default_pii_detection_timeout_ms")]
    pub timeout_ms: u64,

    /// Behavior when agent times out or fails
    #[serde(default)]
    pub failure_mode: GuardrailFailureMode,
}

/// Action to take when a guardrail detects an issue
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum GuardrailAction {
    /// Block the request and return an error
    Block,
    /// Log the detection but allow the request (default)
    #[default]
    Log,
    /// Allow request but add warning header to response
    Warn,
}

/// Action to take when PII is detected.
///
/// There is no `redact`: the agent is sent the text extracted from the body,
/// not the body, so what it could give back cannot be put back into the
/// request. `action "redact"` is refused when the config is loaded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum PiiAction {
    /// Log and count the detection only (default). The request body is not
    /// checked; a streamed response is, after it was sent.
    #[default]
    Log,
    /// Check the request body before an upstream is chosen and refuse a
    /// request with PII in it.
    Block,
}

/// Failure mode for guardrail agents (when agent times out or errors)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum GuardrailFailureMode {
    /// Allow request to proceed on agent failure (fail-open, default)
    #[default]
    Open,
    /// Block request on agent failure (fail-closed)
    Closed,
}

fn default_guardrail_block_status() -> u16 {
    400
}

fn default_prompt_injection_timeout_ms() -> u64 {
    500
}

fn default_pii_detection_timeout_ms() -> u64 {
    1000
}
