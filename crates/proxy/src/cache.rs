//! HTTP caching infrastructure for Zentinel
//!
//! This module provides the foundation for HTTP response caching using
//! Pingora's cache infrastructure.
//!
//! Current features:
//! - Cache configuration per route
//! - Cache statistics tracking
//! - Cache key generation
//! - TTL calculation from Cache-Control headers
//! - In-memory cache storage backend (for development/testing)
//!
//! # Storage Backends
//!
//! The default storage is an in-memory cache suitable for development and
//! single-instance deployments. For production with large cache sizes or
//! persistence needs, consider implementing a disk-based storage backend.

use once_cell::sync::{Lazy, OnceCell};
use parking_lot::RwLock;
use pingora_cache::eviction::simple_lru::Manager as LruEvictionManager;
use pingora_cache::eviction::EvictionManager;
use pingora_cache::key::CacheKey;
use pingora_cache::lock::CacheLock;
use pingora_cache::storage::Storage;
use pingora_cache::MemCache;
use regex::Regex;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tracing::{debug, error, info, trace, warn};

use crate::disk_cache::DiskCacheStorage;
use crate::hybrid_cache::HybridCacheStorage;
use zentinel_config::{CacheBackend, CacheStorageConfig};

// ============================================================================
// Cache Configuration
// ============================================================================

/// The longest freshness lifetime the cache applies, in seconds: 2^31, about
/// 68 years.
///
/// A longer lifetime, from `max-age`, `s-maxage` or a route's
/// `default-ttl-secs`, is applied as this one. RFC 9111 section 1.2.2 allows
/// a cache to treat a delta-seconds value it cannot represent, or one whose
/// calculations overflow, as 2147483648; the cache uses that value as its
/// limit for every lifetime. A lifetime of `u64::MAX` seconds cannot be
/// added to the current time.
pub const MAX_FRESHNESS_LIFETIME_SECS: u64 = 2_147_483_648;

/// Global cache configuration holder
///
/// This should be set during proxy startup, before the cache is accessed.
/// If not set, default values will be used.
static CACHE_CONFIG: OnceCell<CacheStorageConfig> = OnceCell::new();

/// Configure the global cache storage settings.
///
/// This must be called before the first cache access to take effect.
/// If called after cache initialization, returns false and logs a warning.
///
/// # Example
/// ```ignore
/// use zentinel_config::CacheStorageConfig;
/// use zentinel_proxy::cache::configure_cache;
///
/// let config = CacheStorageConfig {
///     max_size_bytes: 200 * 1024 * 1024, // 200MB
///     lock_timeout_secs: 15,
///     ..Default::default()
/// };
/// configure_cache(config);
/// ```
pub fn configure_cache(config: CacheStorageConfig) -> bool {
    match CACHE_CONFIG.set(config) {
        Ok(()) => {
            info!("Cache storage configured");
            true
        }
        Err(_) => {
            warn!("Cache already initialized, configuration ignored");
            false
        }
    }
}

/// Get the current cache configuration
fn get_cache_config() -> &'static CacheStorageConfig {
    CACHE_CONFIG.get_or_init(CacheStorageConfig::default)
}

/// Check if caching is globally enabled
pub fn is_cache_enabled() -> bool {
    get_cache_config().enabled
}

// ============================================================================
// Static Cache Storage
// ============================================================================

/// Static cache storage instance with dynamic backend dispatch.
///
/// Uses `Box::leak` to obtain a `&'static` reference required by Pingora's
/// cache API. The backend is selected based on the `CacheBackend` config value.
static HTTP_CACHE_STORAGE: Lazy<&'static (dyn Storage + Sync)> = Lazy::new(|| {
    let config = get_cache_config();
    info!(
        cache_size_mb = config.max_size_bytes / 1024 / 1024,
        backend = ?config.backend,
        "Initializing HTTP cache storage"
    );
    match config.backend {
        CacheBackend::Memory => Box::leak(Box::new(MemCache::new())),
        CacheBackend::Disk => {
            let path = config
                .disk_path
                .as_ref()
                .expect("disk-path is required for disk backend (validated by config parser)");
            Box::leak(Box::new(DiskCacheStorage::new(
                path,
                config.disk_shards,
                config.max_size_bytes,
            )))
        }
        CacheBackend::Hybrid => {
            let path = config
                .disk_path
                .as_ref()
                .expect("disk-path is required for hybrid backend (validated by config parser)");
            let disk_max = config.disk_max_size_bytes.unwrap_or(config.max_size_bytes);
            let memory: &'static MemCache = Box::leak(Box::new(MemCache::new()));
            let disk: &'static DiskCacheStorage = Box::leak(Box::new(DiskCacheStorage::new(
                path,
                config.disk_shards,
                disk_max,
            )));
            Box::leak(Box::new(HybridCacheStorage::new(memory, disk)))
        }
    }
});

/// Static LRU eviction manager for cache entries
static HTTP_CACHE_EVICTION: Lazy<LruEvictionManager> = Lazy::new(|| {
    let config = get_cache_config();
    let limit = config.eviction_limit_bytes.unwrap_or(config.max_size_bytes);
    info!(
        eviction_limit_mb = limit / 1024 / 1024,
        "Initializing HTTP cache eviction manager"
    );
    LruEvictionManager::new(limit)
});

/// Static cache lock for preventing thundering herd
static HTTP_CACHE_LOCK: Lazy<CacheLock> = Lazy::new(|| {
    let config = get_cache_config();
    info!(
        lock_timeout_secs = config.lock_timeout_secs,
        "Initializing HTTP cache lock"
    );
    CacheLock::new(Duration::from_secs(config.lock_timeout_secs))
});

/// Get a static reference to the HTTP cache storage
///
/// This is used by the ProxyHttp implementation to enable caching.
pub fn get_cache_storage() -> &'static (dyn Storage + Sync) {
    *HTTP_CACHE_STORAGE
}

/// Get a static reference to the cache eviction manager
pub fn get_cache_eviction() -> &'static LruEvictionManager {
    &HTTP_CACHE_EVICTION
}

/// Get a static reference to the cache lock
pub fn get_cache_lock() -> &'static CacheLock {
    &HTTP_CACHE_LOCK
}

/// Initialize disk cache eviction state at startup.
///
/// Loads saved eviction state if available, then scans disk entries to
/// register them with the eviction manager. No-op for non-disk backends.
pub async fn init_disk_cache_state() {
    let config = get_cache_config();
    if matches!(config.backend, CacheBackend::Disk | CacheBackend::Hybrid) {
        let path = config.disk_path.as_ref().unwrap();
        let eviction = get_cache_eviction();

        // Try loading saved eviction state
        let eviction_dir = path.join("eviction");
        if eviction_dir.exists() {
            if let Err(e) = eviction
                .load(eviction_dir.to_str().unwrap_or_default())
                .await
            {
                warn!(error = %e, "Failed to load saved eviction state, rebuilding from disk");
            } else {
                info!("Loaded saved eviction state");
            }
        }

        // Scan disk entries and register with eviction manager
        crate::disk_cache::rebuild_eviction_state(path, config.disk_shards, eviction).await;
    }
}

/// Save disk cache eviction state for faster recovery on next startup.
///
/// No-op for non-disk backends.
pub async fn save_disk_cache_state() {
    let config = get_cache_config();
    if matches!(config.backend, CacheBackend::Disk | CacheBackend::Hybrid) {
        let eviction_path = config.disk_path.as_ref().unwrap().join("eviction");
        if let Err(e) = std::fs::create_dir_all(&eviction_path) {
            error!(error = %e, "Failed to create eviction state directory");
            return;
        }
        if let Err(e) = get_cache_eviction()
            .save(eviction_path.to_str().unwrap_or_default())
            .await
        {
            error!(error = %e, "Failed to save eviction state");
        } else {
            info!("Saved disk cache eviction state");
        }
    }
}

/// Cache configuration for a route
#[derive(Debug, Clone)]
pub struct CacheConfig {
    /// Whether caching is enabled for this route
    pub enabled: bool,
    /// Default TTL in seconds if no Cache-Control header
    pub default_ttl_secs: u64,
    /// Largest response the route stores, in bytes: the route's
    /// `max-size-bytes`. A response whose `Content-Length` is larger is sent
    /// to the client and not stored; one without a `Content-Length` when it
    /// reaches the cache, such as a chunked one or one the route's `compress`
    /// filter compresses, is not counted against the limit and is stored.
    ///
    /// This is not the size of the cache storage; that is the `max-size` of
    /// the top-level `cache` block.
    pub max_size_bytes: usize,
    /// Whether to cache private responses
    pub cache_private: bool,
    /// Stale-while-revalidate grace period in seconds
    pub stale_while_revalidate_secs: u64,
    /// Stale-if-error grace period in seconds
    pub stale_if_error_secs: u64,
    /// Methods that are cacheable (GET, HEAD)
    pub cacheable_methods: Vec<String>,
    /// Status codes that are cacheable
    pub cacheable_status_codes: Vec<u16>,
    /// File extensions to exclude from caching (without dot, lowercase)
    pub exclude_extensions: Vec<String>,
    /// Path patterns to exclude from caching (pre-compiled from globs)
    pub exclude_paths: Vec<Regex>,
}

impl Default for CacheConfig {
    fn default() -> Self {
        Self {
            enabled: false, // Disabled by default for safety
            default_ttl_secs: 3600,
            max_size_bytes: 10 * 1024 * 1024, // 10MB
            cache_private: false,
            stale_while_revalidate_secs: 60,
            stale_if_error_secs: 300,
            cacheable_methods: vec!["GET".to_string(), "HEAD".to_string()],
            cacheable_status_codes: vec![200, 203, 204, 206, 300, 301, 308, 404, 410],
            exclude_extensions: Vec::new(),
            exclude_paths: Vec::new(),
        }
    }
}

impl CacheConfig {
    /// `default_ttl_secs` as [`CacheManager::calculate_ttl`] applies it: at
    /// most [`MAX_FRESHNESS_LIFETIME_SECS`].
    pub(crate) fn applied_default_ttl_secs(&self) -> u64 {
        self.default_ttl_secs.min(MAX_FRESHNESS_LIFETIME_SECS)
    }

    /// The `Content-Length` of a response, when it is larger than
    /// `max_size_bytes`: the response is not stored.
    ///
    /// `None` means the response may be stored as far as its size goes: its
    /// declared length is at most `max_size_bytes`, or it declares none (see
    /// [`declared_content_length`]). The body is not counted as it passes.
    pub(crate) fn content_length_over_max_size(&self, headers: &http::HeaderMap) -> Option<usize> {
        declared_content_length(headers).filter(|length| *length > self.max_size_bytes)
    }
}

/// The body length a response declares in its `Content-Length` field, in
/// bytes, or `None` when it declares none.
///
/// Only ASCII digits are a length: `+5`, `-1`, `1.5` and an empty value are
/// read as no length. Equal values on several lines, or in a comma-separated
/// list, are read as one value, as the proxy's upstream clients pass them on.
/// Digits too many for `usize` are read as `usize::MAX`, which is over any
/// limit.
pub(crate) fn declared_content_length(headers: &http::HeaderMap) -> Option<usize> {
    headers
        .get_all(http::header::CONTENT_LENGTH)
        .iter()
        .filter_map(|line| line.to_str().ok())
        .flat_map(|line| line.split(','))
        .filter_map(|value| {
            let value = value.trim();
            if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            Some(value.parse::<usize>().unwrap_or(usize::MAX))
        })
        // Values that differ do not reach here; the largest stores less.
        .max()
}

/// A stale grace period, in seconds, as the `u32` that Pingora's `CacheMeta`
/// takes.
///
/// The config parser reads `stale-while-revalidate-secs` and
/// `stale-if-error-secs` as at most `u32::MAX`. A longer period, which only a
/// config built in code can hold, is passed on as the longest one there is,
/// not as the few seconds its low 32 bits would make.
pub(crate) fn grace_period_secs(secs: u64) -> u32 {
    u32::try_from(secs).unwrap_or(u32::MAX)
}

/// HTTP cache statistics
#[derive(Debug, Default)]
pub struct HttpCacheStats {
    hits: std::sync::atomic::AtomicU64,
    misses: std::sync::atomic::AtomicU64,
    stores: std::sync::atomic::AtomicU64,
    evictions: std::sync::atomic::AtomicU64,
    memory_hits: std::sync::atomic::AtomicU64,
    disk_hits: std::sync::atomic::AtomicU64,
}

impl HttpCacheStats {
    /// Record a cache hit
    pub fn record_hit(&self) {
        self.hits.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    /// Record a cache miss
    pub fn record_miss(&self) {
        self.misses
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    /// Record a cache store
    pub fn record_store(&self) {
        self.stores
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    /// Record an eviction
    pub fn record_eviction(&self) {
        self.evictions
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    /// Get current hit count
    pub fn hits(&self) -> u64 {
        self.hits.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Get current miss count
    pub fn misses(&self) -> u64 {
        self.misses.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Get hit ratio (0.0 to 1.0)
    pub fn hit_ratio(&self) -> f64 {
        let hits = self.hits() as f64;
        let total = hits + self.misses() as f64;
        if total == 0.0 {
            0.0
        } else {
            hits / total
        }
    }

    /// Get current store count
    pub fn stores(&self) -> u64 {
        self.stores.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Get current eviction count
    pub fn evictions(&self) -> u64 {
        self.evictions.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Record a memory-tier cache hit
    pub fn record_memory_hit(&self) {
        self.memory_hits
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    /// Record a disk-tier cache hit
    pub fn record_disk_hit(&self) {
        self.disk_hits
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    /// Get current memory-tier hit count
    pub fn memory_hits(&self) -> u64 {
        self.memory_hits.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Get current disk-tier hit count
    pub fn disk_hits(&self) -> u64 {
        self.disk_hits.load(std::sync::atomic::Ordering::Relaxed)
    }
}

/// Purge entry with expiration tracking
#[derive(Debug, Clone)]
struct PurgeEntry {
    /// When this purge was registered
    created_at: Instant,
    /// Pattern for wildcard matching (None for exact key purges)
    #[allow(dead_code)] // Kept for the Debug output; matching uses `compiled_patterns`.
    pattern: Option<String>,
}

/// Default purge entry lifetime (how long a purge entry stays active)
const PURGE_ENTRY_LIFETIME: Duration = Duration::from_secs(60);

/// Cache manager for HTTP responses
///
/// This provides a foundation for HTTP caching that can be extended
/// to use pingora-cache's full capabilities when they stabilize.
pub struct CacheManager {
    /// Per-route cache configurations
    route_configs: RwLock<HashMap<String, CacheConfig>>,
    /// Global cache statistics
    stats: Arc<HttpCacheStats>,
    /// Exact keys that have been purged (with timestamp for cleanup)
    purged_keys: RwLock<HashMap<String, Instant>>,
    /// Wildcard patterns for purging (with timestamp for cleanup)
    purge_patterns: RwLock<Vec<PurgeEntry>>,
    /// Compiled regex patterns for efficient matching
    compiled_patterns: RwLock<Vec<(Regex, Instant)>>,
}

impl CacheManager {
    /// Create a new cache manager
    pub fn new() -> Self {
        Self {
            route_configs: RwLock::new(HashMap::new()),
            stats: Arc::new(HttpCacheStats::default()),
            purged_keys: RwLock::new(HashMap::new()),
            purge_patterns: RwLock::new(Vec::new()),
            compiled_patterns: RwLock::new(Vec::new()),
        }
    }

    /// Get cache statistics
    pub fn stats(&self) -> Arc<HttpCacheStats> {
        self.stats.clone()
    }

    /// Register cache configuration for a route
    pub fn register_route(&self, route_id: &str, config: CacheConfig) {
        trace!(
            route_id = route_id,
            enabled = config.enabled,
            default_ttl = config.default_ttl_secs,
            "Registering cache configuration for route"
        );
        self.route_configs
            .write()
            .insert(route_id.to_string(), config);
    }

    /// Register the cache configuration of every route in `new`, replacing
    /// the one a route already has.
    ///
    /// All of them go in under one write lock. A route `new` does not list
    /// keeps its configuration: the routes of the previous configuration may
    /// still be serving, and their requests are still decided by it. Drop
    /// those with [`Self::remove_unlisted`] once the new routes are live.
    ///
    /// Only the per-route settings change. Responses already in the cache
    /// storage, the purge state and the statistics are left as they are.
    pub fn add_listed(&self, new: &HashMap<String, CacheConfig>) {
        let mut configs = self.route_configs.write();
        for (route_id, config) in new {
            configs.insert(route_id.clone(), config.clone());
        }
    }

    /// Remove the cache configuration of every route `new` does not list.
    /// Returns how many were removed.
    ///
    /// Call this once the route matcher no longer selects the routes it drops,
    /// so no request is still decided by their settings.
    pub fn remove_unlisted(&self, new: &HashMap<String, CacheConfig>) -> usize {
        let mut configs = self.route_configs.write();
        let before = configs.len();
        configs.retain(|route_id, _| new.contains_key(route_id));
        before - configs.len()
    }

    /// Get cache configuration for a route
    pub fn get_route_config(&self, route_id: &str) -> Option<CacheConfig> {
        self.route_configs.read().get(route_id).cloned()
    }

    /// Check if caching is enabled for a route
    pub fn is_enabled(&self, route_id: &str) -> bool {
        self.route_configs
            .read()
            .get(route_id)
            .map(|c| c.enabled)
            .unwrap_or(false)
    }

    /// Generate a cache key string from request info
    pub fn generate_cache_key(method: &str, host: &str, path: &str, query: Option<&str>) -> String {
        match query {
            Some(q) => format!("{}:{}:{}?{}", method, host, path, q),
            None => format!("{}:{}:{}", method, host, path),
        }
    }

    /// Check if a method is cacheable for a route
    pub fn is_method_cacheable(&self, route_id: &str, method: &str) -> bool {
        self.route_configs
            .read()
            .get(route_id)
            .map(|c| {
                c.cacheable_methods
                    .iter()
                    .any(|m| m.eq_ignore_ascii_case(method))
            })
            .unwrap_or(false)
    }

    /// Check if a request path is cacheable for a route.
    ///
    /// Returns `false` if the path's file extension matches `exclude_extensions`
    /// or if the path matches any `exclude_paths` pattern. Returns `true` otherwise.
    pub fn is_path_cacheable(&self, route_id: &str, path: &str) -> bool {
        let configs = self.route_configs.read();
        let config = match configs.get(route_id) {
            Some(c) => c,
            None => return true,
        };

        // Check extension exclusion
        if !config.exclude_extensions.is_empty() {
            if let Some(ext) = path.rsplit('.').next() {
                // Only treat it as an extension if there was actually a dot
                if path.contains('.') {
                    let ext_lower = ext.to_lowercase();
                    if config
                        .exclude_extensions
                        .iter()
                        .any(|e| e.eq_ignore_ascii_case(&ext_lower))
                    {
                        trace!(
                            route_id = route_id,
                            path = path,
                            extension = %ext_lower,
                            "Path excluded from cache by extension"
                        );
                        return false;
                    }
                }
            }
        }

        // Check path pattern exclusion
        for regex in &config.exclude_paths {
            if regex.is_match(path) {
                trace!(
                    route_id = route_id,
                    path = path,
                    pattern = %regex.as_str(),
                    "Path excluded from cache by pattern"
                );
                return false;
            }
        }

        true
    }

    /// Check if a status code is cacheable for a route
    pub fn is_status_cacheable(&self, route_id: &str, status: u16) -> bool {
        self.route_configs
            .read()
            .get(route_id)
            .map(|c| c.cacheable_status_codes.contains(&status))
            .unwrap_or(false)
    }

    /// Parse max-age from Cache-Control header value
    ///
    /// A number too large for `u64` is read as `u64::MAX`. A value that is
    /// not made of digits only (`-1`, `1.5`, `5s`) is ignored.
    pub fn parse_max_age(header_value: &str) -> Option<u64> {
        // Simple parsing of max-age directive
        for directive in header_value.split(',') {
            let directive = directive.trim();
            if let Some(secs) = directive
                .strip_prefix("max-age=")
                .and_then(parse_delta_seconds)
            {
                return Some(secs);
            }
            if let Some(secs) = directive
                .strip_prefix("s-maxage=")
                .and_then(parse_delta_seconds)
            {
                return Some(secs);
            }
        }
        None
    }

    /// Check if Cache-Control indicates no caching
    pub fn is_no_cache(header_value: &str) -> bool {
        let lower = header_value.to_lowercase();
        lower.contains("no-store") || lower.contains("no-cache") || lower.contains("private")
    }

    /// Calculate TTL from Cache-Control or use default
    ///
    /// The result is at most [`MAX_FRESHNESS_LIFETIME_SECS`], so it can always
    /// be added to the current time.
    pub fn calculate_ttl(&self, route_id: &str, cache_control: Option<&str>) -> Duration {
        let config = self.get_route_config(route_id).unwrap_or_default();

        if let Some(cc) = cache_control {
            // Check for no-store or no-cache
            if Self::is_no_cache(cc) && !config.cache_private {
                return Duration::ZERO;
            }

            // Use max-age if present
            if let Some(max_age) = Self::parse_max_age(cc) {
                return Duration::from_secs(max_age.min(MAX_FRESHNESS_LIFETIME_SECS));
            }
        }

        // Fall back to default TTL
        Duration::from_secs(config.applied_default_ttl_secs())
    }

    /// Determine if response should be served stale
    pub fn should_serve_stale(
        &self,
        route_id: &str,
        stale_duration: Duration,
        is_error: bool,
    ) -> bool {
        let config = self.get_route_config(route_id).unwrap_or_default();

        if is_error {
            stale_duration.as_secs() <= config.stale_if_error_secs
        } else {
            stale_duration.as_secs() <= config.stale_while_revalidate_secs
        }
    }

    /// Get count of registered routes with caching
    pub fn route_count(&self) -> usize {
        self.route_configs.read().len()
    }

    // ========================================================================
    // Cache Purge API
    // ========================================================================

    /// Purge a single cache entry by exact key (path).
    ///
    /// Returns the number of entries purged (0 or 1).
    /// The purge is tracked so that subsequent cache hits for this key
    /// will be invalidated via `ForcedInvalidationKind`.
    pub fn purge(&self, path: &str) -> usize {
        // Generate cache key for common methods
        // Since we don't know the exact method/host, we purge all variants
        let keys_to_purge: Vec<String> =
            vec![format!("GET:*:{}", path), format!("HEAD:*:{}", path)];

        let now = Instant::now();
        let mut purged = self.purged_keys.write();

        for key in &keys_to_purge {
            purged.insert(key.clone(), now);
        }

        // Also add the raw path for flexible matching
        purged.insert(path.to_string(), now);

        debug!(
            path = %path,
            purged_keys = keys_to_purge.len() + 1,
            "Purged cache entry"
        );

        self.stats.record_eviction();
        1
    }

    /// Purge cache entries matching a wildcard pattern.
    ///
    /// Supports glob-style patterns:
    /// - `*` matches any sequence of characters except `/`
    /// - `**` matches any sequence of characters including `/`
    /// - `?` matches any single character
    ///
    /// Returns the number of pattern registrations (actual purges happen on cache hit).
    pub fn purge_wildcard(&self, pattern: &str) -> usize {
        // Convert glob pattern to regex
        let regex_pattern = glob_to_regex(pattern);

        match Regex::new(&regex_pattern) {
            Ok(regex) => {
                let now = Instant::now();

                // Store the compiled pattern
                self.compiled_patterns.write().push((regex, now));

                // Store the original pattern for debugging
                self.purge_patterns.write().push(PurgeEntry {
                    created_at: now,
                    pattern: Some(pattern.to_string()),
                });

                debug!(
                    pattern = %pattern,
                    regex = %regex_pattern,
                    "Registered wildcard cache purge"
                );

                self.stats.record_eviction();
                1
            }
            Err(e) => {
                warn!(
                    pattern = %pattern,
                    error = %e,
                    "Failed to compile purge pattern as regex"
                );
                0
            }
        }
    }

    /// Check if a cache key should be invalidated due to a purge request.
    ///
    /// This is called from `cache_hit_filter` to determine if a cached
    /// response should be re-fetched from upstream.
    pub fn should_invalidate(&self, cache_key: &str) -> bool {
        // First, cleanup expired entries
        self.cleanup_expired_purges();

        // Check exact key matches
        {
            let purged = self.purged_keys.read();
            if purged.contains_key(cache_key) {
                trace!(cache_key = %cache_key, "Cache key matches purged key");
                return true;
            }

            // Also check if the path portion matches
            // Cache key format: "METHOD:HOST:PATH" or "METHOD:HOST:PATH?QUERY"
            if let Some(path) = extract_path_from_cache_key(cache_key) {
                if purged.contains_key(path) {
                    trace!(cache_key = %cache_key, path = %path, "Cache path matches purged path");
                    return true;
                }
            }
        }

        // Check wildcard patterns
        {
            let patterns = self.compiled_patterns.read();
            let path = extract_path_from_cache_key(cache_key).unwrap_or(cache_key);

            for (regex, _) in patterns.iter() {
                if regex.is_match(path) {
                    trace!(
                        cache_key = %cache_key,
                        path = %path,
                        pattern = %regex.as_str(),
                        "Cache key matches purge pattern"
                    );
                    return true;
                }
            }
        }

        false
    }

    /// Remove expired purge entries to prevent memory growth.
    fn cleanup_expired_purges(&self) {
        let now = Instant::now();

        // Cleanup exact keys
        {
            let mut purged = self.purged_keys.write();
            purged.retain(|_, created_at| now.duration_since(*created_at) < PURGE_ENTRY_LIFETIME);
        }

        // Cleanup patterns
        {
            let mut patterns = self.purge_patterns.write();
            patterns.retain(|entry| now.duration_since(entry.created_at) < PURGE_ENTRY_LIFETIME);
        }

        // Cleanup compiled patterns
        {
            let mut compiled = self.compiled_patterns.write();
            compiled
                .retain(|(_, created_at)| now.duration_since(*created_at) < PURGE_ENTRY_LIFETIME);
        }
    }

    /// Get count of active purge entries (for stats/debugging)
    pub fn active_purge_count(&self) -> usize {
        self.purged_keys.read().len() + self.purge_patterns.read().len()
    }

    /// Clear all purge entries (for testing)
    #[cfg(test)]
    pub fn clear_purges(&self) {
        self.purged_keys.write().clear();
        self.purge_patterns.write().clear();
        self.compiled_patterns.write().clear();
    }
}

/// Convert a glob-style pattern to a regex pattern.
///
/// - `*` becomes `[^/]*` (match any except /)
/// - `**` becomes `.*` (match anything)
/// - `?` becomes `.` (match single char)
/// - Other regex special chars are escaped
///
/// Public alias for use by route initialization code.
pub fn compile_glob_to_regex(pattern: &str) -> String {
    glob_to_regex(pattern)
}

/// Convert a glob-style pattern to a regex pattern.
fn glob_to_regex(pattern: &str) -> String {
    let mut regex = String::with_capacity(pattern.len() * 2);
    regex.push('^');

    let chars: Vec<char> = pattern.chars().collect();
    let mut i = 0;

    while i < chars.len() {
        let c = chars[i];
        match c {
            '*' => {
                // Check for ** (match anything including /)
                if i + 1 < chars.len() && chars[i + 1] == '*' {
                    regex.push_str(".*");
                    i += 2;
                } else {
                    // Single * matches anything except /
                    regex.push_str("[^/]*");
                    i += 1;
                }
            }
            '?' => {
                regex.push('.');
                i += 1;
            }
            // Escape regex special characters
            '.' | '+' | '^' | '$' | '(' | ')' | '[' | ']' | '{' | '}' | '|' | '\\' => {
                regex.push('\\');
                regex.push(c);
                i += 1;
            }
            _ => {
                regex.push(c);
                i += 1;
            }
        }
    }

    regex.push('$');
    regex
}

/// Extract the path portion from a cache key.
///
/// Cache key format: "METHOD:HOST:PATH" or "METHOD:HOST:PATH?QUERY"
fn extract_path_from_cache_key(cache_key: &str) -> Option<&str> {
    // Find the second colon (after METHOD:HOST:)
    let mut colon_count = 0;
    for (i, c) in cache_key.char_indices() {
        if c == ':' {
            colon_count += 1;
            if colon_count == 2 {
                // Return everything after this colon
                return Some(&cache_key[i + 1..]);
            }
        }
    }
    None
}

/// Build the key under which a request's response is stored and looked up.
///
/// The key is made of the route, the method, the host, the path and the query:
///
/// * The route is part of the key because the response depends on which route
///   handled the request: its upstream, filters and headers. Two routes that
///   match the same host, path and query keep separate entries.
/// * The host is normalized with the same rules route matching uses (port and
///   trailing dot removed, lowercased), so requests for different hosts never
///   share an entry, while spellings of one host do.
/// * `HEAD` uses the key of `GET`. Pingora fetches a cacheable `HEAD` from the
///   upstream as a `GET`, stores the full response, and answers `HEAD` from
///   that entry without a body. Any other method gets an entry of its own.
/// * Each component is length-prefixed, so two requests that differ in any
///   component can never encode to the same bytes, whatever characters the
///   components contain.
///
/// Only the primary key is hashed by Pingora. The user tag is left empty
/// because `rebuild_eviction_state` in `disk_cache.rs` re-admits entries found
/// on disk at startup with an empty tag; a different tag here would make the
/// eviction state disagree with the keys requests use.
///
/// This is the key of the stored response. [`CacheManager::generate_cache_key`]
/// builds a different, readable string that purge requests are matched against.
pub(crate) fn response_cache_key(
    route_id: &str,
    method: &str,
    host: &str,
    path: &str,
    query: Option<&str>,
) -> CacheKey {
    let method = if method == "HEAD" { "GET" } else { method };
    let host = crate::routing::normalize_host(host);

    // Four 8-byte lengths (route, method, host, path), plus the 1-byte query
    // marker and, if there is a query, its 8-byte length: 32 + 1 + 8 = 41.
    let mut primary = Vec::with_capacity(
        route_id.len() + method.len() + host.len() + path.len() + query.map_or(0, str::len) + 41,
    );
    push_length_prefixed(&mut primary, route_id.as_bytes());
    push_length_prefixed(&mut primary, method.as_bytes());
    push_length_prefixed(&mut primary, host.as_bytes());
    push_length_prefixed(&mut primary, path.as_bytes());
    match query {
        None => primary.push(0),
        Some(query) => {
            primary.push(1);
            push_length_prefixed(&mut primary, query.as_bytes());
        }
    }

    CacheKey::new(primary, "")
}

/// Append `component` to `buf`, preceded by its length as eight big-endian bytes.
fn push_length_prefixed(buf: &mut Vec<u8>, component: &[u8]) {
    buf.extend_from_slice(&(component.len() as u64).to_be_bytes());
    buf.extend_from_slice(component);
}

impl Default for CacheManager {
    fn default() -> Self {
        Self::new()
    }
}

/// Parse a delta-seconds value: digits only. A number too large for `u64` is
/// `u64::MAX`; anything else is `None`.
fn parse_delta_seconds(value: &str) -> Option<u64> {
    let value = value.trim();
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(value.parse::<u64>().unwrap_or(u64::MAX))
}

#[cfg(test)]
mod tests {
    use super::*;
    use pingora_cache::key::{CacheHashKey, HashBinary};

    #[test]
    fn test_cache_key_generation() {
        let key = CacheManager::generate_cache_key("GET", "example.com", "/api/users", None);
        assert_eq!(key, "GET:example.com:/api/users");

        let key_with_query = CacheManager::generate_cache_key(
            "GET",
            "example.com",
            "/api/users",
            Some("page=1&limit=10"),
        );
        assert_eq!(key_with_query, "GET:example.com:/api/users?page=1&limit=10");
    }

    /// The storage hash of the key, which is what a cache lookup compares.
    fn stored_in(
        route_id: &str,
        method: &str,
        host: &str,
        path: &str,
        query: Option<&str>,
    ) -> HashBinary {
        response_cache_key(route_id, method, host, path, query).primary_bin()
    }

    /// The same, for a request handled by the route `api`.
    fn stored(method: &str, host: &str, path: &str, query: Option<&str>) -> HashBinary {
        stored_in("api", method, host, path, query)
    }

    #[test]
    fn response_cache_key_is_stable_for_identical_requests() {
        assert_eq!(
            stored("GET", "example.com", "/api/users", Some("page=1")),
            stored("GET", "example.com", "/api/users", Some("page=1")),
        );
    }

    #[test]
    fn response_cache_key_differs_when_only_the_host_differs() {
        assert_ne!(
            stored("GET", "a.example", "/api/users", None),
            stored("GET", "b.example", "/api/users", None),
        );
        assert_ne!(
            stored("GET", "a.example", "/api/users", Some("page=1")),
            stored("GET", "b.example", "/api/users", Some("page=1")),
        );
    }

    #[test]
    fn response_cache_key_differs_when_only_the_route_differs() {
        assert_ne!(
            stored_in("alpha", "GET", "example.com", "/x", None),
            stored_in("beta", "GET", "example.com", "/x", None),
        );
        assert_eq!(
            stored_in("alpha", "GET", "example.com", "/x", None),
            stored_in("alpha", "GET", "example.com", "/x", None),
        );
    }

    #[test]
    fn response_cache_key_differs_when_only_the_path_or_query_differs() {
        let base = stored("GET", "example.com", "/api/users", Some("page=1"));
        assert_ne!(
            base,
            stored("GET", "example.com", "/api/posts", Some("page=1"))
        );
        assert_ne!(
            base,
            stored("GET", "example.com", "/api/users", Some("page=2"))
        );
        assert_ne!(base, stored("GET", "example.com", "/api/users", None));
    }

    #[test]
    fn response_cache_key_ignores_host_case_port_and_trailing_dot() {
        let canonical = stored("GET", "example.com", "/x", None);
        for host in [
            "Example.COM",
            "example.com:8080",
            "example.com.",
            "EXAMPLE.com.:443",
        ] {
            assert_eq!(canonical, stored("GET", host, "/x", None), "host {host:?}");
        }
        assert_eq!(
            stored("GET", "[::1]", "/x", None),
            stored("GET", "[::1]:8080", "/x", None),
        );
    }

    #[test]
    fn response_cache_key_does_not_merge_hosts_that_normalize_differently() {
        assert_ne!(
            stored("GET", "example.com", "/x", None),
            stored("GET", "www.example.com", "/x", None),
        );
        assert_ne!(
            stored("GET", "[::1]", "/x", None),
            stored("GET", "[::2]", "/x", None),
        );
    }

    #[test]
    fn response_cache_key_keeps_host_path_and_query_boundaries_distinct() {
        // The same characters split differently between components.
        assert_ne!(
            stored("GET", "ab", "/c", None),
            stored("GET", "a", "b/c", None),
        );
        assert_ne!(
            stored("GET", "a", "/b/c", None),
            stored("GET", "a/b", "/c", None),
        );
        assert_ne!(
            stored("GET", "a", "/b", Some("c")),
            stored("GET", "a", "/b?c", None),
        );
        assert_ne!(
            stored("GET", "a", "/b", Some("c:d")),
            stored("GET", "a", "/b:c", Some("d")),
        );
        // An empty query is not the same request as no query.
        assert_ne!(
            stored("GET", "a", "/b", Some("")),
            stored("GET", "a", "/b", None),
        );
        // The method and host boundary, for methods other than GET and HEAD.
        assert_ne!(stored("X", "ab", "/c", None), stored("Xa", "b", "/c", None));
        // The route and method boundary.
        assert_ne!(
            stored_in("r", "GETx", "a", "/b", None),
            stored_in("rGET", "x", "a", "/b", None),
        );
    }

    #[test]
    fn response_cache_key_shares_one_entry_between_get_and_head() {
        assert_eq!(
            stored("GET", "example.com", "/x", Some("q=1")),
            stored("HEAD", "example.com", "/x", Some("q=1")),
        );
    }

    #[test]
    fn response_cache_key_separates_other_methods_from_get() {
        let get = stored("GET", "example.com", "/x", None);
        assert_ne!(get, stored("POST", "example.com", "/x", None));
        assert_ne!(
            stored("POST", "example.com", "/x", None),
            stored("PUT", "example.com", "/x", None)
        );
    }

    #[test]
    fn response_cache_key_carries_no_user_tag() {
        assert_eq!(
            response_cache_key("api", "GET", "example.com", "/x", None).user_tag(),
            ""
        );
    }

    #[test]
    fn purge_matches_a_path_whatever_host_the_cached_entry_was_requested_for() {
        let manager = CacheManager::new();
        manager.purge("/api/users/123");

        for host in ["a.example", "b.example", "localhost"] {
            let cache_key = CacheManager::generate_cache_key("GET", host, "/api/users/123", None);
            assert!(manager.should_invalidate(&cache_key), "host {host:?}");
        }
        let other = CacheManager::generate_cache_key("GET", "a.example", "/api/users/456", None);
        assert!(!manager.should_invalidate(&other));
    }

    #[test]
    fn a_grace_period_that_fits_u32_is_passed_on_as_it_is() {
        assert_eq!(grace_period_secs(0), 0);
        assert_eq!(grace_period_secs(60), 60);
        assert_eq!(grace_period_secs(u64::from(u32::MAX)), u32::MAX);
    }

    #[test]
    fn a_grace_period_longer_than_u32_is_the_longest_one_not_a_wrapped_one() {
        // 2^32 is 0 and 2^32 + 5 is 5 under `as u32`.
        assert_eq!(grace_period_secs(u64::from(u32::MAX) + 1), u32::MAX);
        assert_eq!(grace_period_secs(u64::from(u32::MAX) + 6), u32::MAX);
        assert_eq!(grace_period_secs(u64::MAX), u32::MAX);
    }

    #[test]
    fn test_cache_config_defaults() {
        let config = CacheConfig::default();
        assert!(!config.enabled);
        assert_eq!(config.default_ttl_secs, 3600);
        assert!(config.cacheable_methods.contains(&"GET".to_string()));
        assert!(config.cacheable_status_codes.contains(&200));
    }

    #[test]
    fn test_route_config_registration() {
        let manager = CacheManager::new();

        manager.register_route(
            "api",
            CacheConfig {
                enabled: true,
                default_ttl_secs: 300,
                ..Default::default()
            },
        );

        assert!(manager.is_enabled("api"));
        assert!(!manager.is_enabled("unknown"));
    }

    fn listed(routes: &[(&str, bool, u64)]) -> HashMap<String, CacheConfig> {
        routes
            .iter()
            .map(|&(id, enabled, default_ttl_secs)| {
                (
                    id.to_string(),
                    CacheConfig {
                        enabled,
                        default_ttl_secs,
                        ..Default::default()
                    },
                )
            })
            .collect()
    }

    /// A reload registers what the new configuration lists, replacing the
    /// settings of a route it changes, and removes what it no longer lists
    /// only when asked to, so the previous routes keep theirs until then.
    #[test]
    fn add_listed_adds_and_replaces_and_remove_unlisted_removes_the_rest() {
        let manager = CacheManager::new();
        manager.add_listed(&listed(&[
            ("kept", true, 60),
            ("changed", true, 60),
            ("dropped", true, 60),
        ]));
        assert_eq!(manager.route_count(), 3);

        let new = listed(&[
            ("kept", true, 60),
            ("changed", false, 5),
            ("added", true, 10),
        ]);
        manager.add_listed(&new);
        // Added and replaced, and the one the new configuration drops stays.
        assert!(manager.is_enabled("added"));
        assert!(!manager.is_enabled("changed"));
        assert_eq!(
            manager
                .get_route_config("changed")
                .unwrap()
                .default_ttl_secs,
            5
        );
        assert!(manager.is_enabled("kept"));
        assert!(manager.is_enabled("dropped"));

        assert_eq!(manager.remove_unlisted(&new), 1);
        assert!(!manager.is_enabled("dropped"));
        assert!(manager.get_route_config("dropped").is_none());
        assert_eq!(manager.route_count(), 3);
        assert_eq!(manager.remove_unlisted(&new), 0);
    }

    /// Only the per-route settings change: the statistics and the purges stay.
    #[test]
    fn add_listed_and_remove_unlisted_keep_statistics_and_purges() {
        let manager = CacheManager::new();
        manager.add_listed(&listed(&[("a", true, 60), ("b", true, 60)]));
        manager.stats().record_hit();
        manager.stats().record_store();
        manager.purge("/x");

        let new = listed(&[("a", false, 60)]);
        manager.add_listed(&new);
        assert_eq!(manager.remove_unlisted(&new), 1);

        assert_eq!(manager.stats().hits(), 1);
        assert_eq!(manager.stats().stores(), 1);
        assert!(manager.should_invalidate("/x"));
    }

    #[test]
    fn test_method_cacheability() {
        let manager = CacheManager::new();

        manager.register_route(
            "api",
            CacheConfig {
                enabled: true,
                cacheable_methods: vec!["GET".to_string(), "HEAD".to_string()],
                ..Default::default()
            },
        );

        assert!(manager.is_method_cacheable("api", "GET"));
        assert!(manager.is_method_cacheable("api", "get"));
        assert!(!manager.is_method_cacheable("api", "POST"));
    }

    #[test]
    fn test_parse_max_age() {
        assert_eq!(CacheManager::parse_max_age("max-age=3600"), Some(3600));
        assert_eq!(
            CacheManager::parse_max_age("public, max-age=300"),
            Some(300)
        );
        assert_eq!(
            CacheManager::parse_max_age("s-maxage=600, max-age=300"),
            Some(600)
        );
        assert_eq!(CacheManager::parse_max_age("no-store"), None);
    }

    #[test]
    fn test_is_no_cache() {
        assert!(CacheManager::is_no_cache("no-store"));
        assert!(CacheManager::is_no_cache("no-cache"));
        assert!(CacheManager::is_no_cache("private"));
        assert!(CacheManager::is_no_cache("private, max-age=300"));
        assert!(!CacheManager::is_no_cache("public, max-age=3600"));
    }

    #[test]
    fn test_cache_stats() {
        let stats = HttpCacheStats::default();

        stats.record_hit();
        stats.record_hit();
        stats.record_miss();

        assert_eq!(stats.hits(), 2);
        assert_eq!(stats.misses(), 1);
        assert!((stats.hit_ratio() - 0.666).abs() < 0.01);
    }

    #[test]
    fn test_calculate_ttl() {
        let manager = CacheManager::new();
        manager.register_route(
            "api",
            CacheConfig {
                enabled: true,
                default_ttl_secs: 600,
                ..Default::default()
            },
        );

        // Uses max-age from header
        let ttl = manager.calculate_ttl("api", Some("max-age=3600"));
        assert_eq!(ttl.as_secs(), 3600);

        // Falls back to default
        let ttl = manager.calculate_ttl("api", None);
        assert_eq!(ttl.as_secs(), 600);

        // No-store returns zero
        let ttl = manager.calculate_ttl("api", Some("no-store"));
        assert_eq!(ttl.as_secs(), 0);
    }

    /// 2^31 seconds, written out so the tests do not depend on the constant.
    const LARGEST_LIFETIME: Duration = Duration::from_secs(2_147_483_648);

    fn manager_with_default_ttl(default_ttl_secs: u64) -> CacheManager {
        let manager = CacheManager::new();
        manager.register_route(
            "api",
            CacheConfig {
                enabled: true,
                default_ttl_secs,
                ..Default::default()
            },
        );
        manager
    }

    #[test]
    fn parse_max_age_reads_a_value_too_large_for_u64_as_the_largest_value() {
        for value in [
            "max-age=18446744073709551615",
            "max-age=18446744073709551616",
            "public, s-maxage=99999999999999999999999",
        ] {
            assert_eq!(
                CacheManager::parse_max_age(value),
                Some(u64::MAX),
                "{value}"
            );
        }
        // Values that are not a number are ignored, however long they are.
        for value in [
            "max-age=-1",
            "max-age=1.5",
            "max-age=",
            "max-age=99999999999999999999999x",
            "max-age=99999999999999999999999.5",
        ] {
            assert_eq!(CacheManager::parse_max_age(value), None, "{value}");
        }
    }

    #[test]
    fn calculate_ttl_applies_a_longer_lifetime_as_2_pow_31_seconds() {
        let manager = manager_with_default_ttl(600);
        for cache_control in [
            "max-age=18446744073709551615",
            "s-maxage=18446744073709551615",
            "max-age=9223372036854775807",
            "max-age=2147483649",
            "public, max-age=99999999999999999999999",
        ] {
            assert_eq!(
                manager.calculate_ttl("api", Some(cache_control)),
                LARGEST_LIFETIME,
                "{cache_control}"
            );
        }
    }

    #[test]
    fn calculate_ttl_leaves_lifetimes_up_to_2_pow_31_seconds_as_they_are() {
        let manager = manager_with_default_ttl(600);
        assert_eq!(
            manager.calculate_ttl("api", Some("max-age=2147483648")),
            LARGEST_LIFETIME
        );
        assert_eq!(
            manager.calculate_ttl("api", Some("s-maxage=2147483647")),
            Duration::from_secs(2_147_483_647)
        );
        assert_eq!(
            manager.calculate_ttl("api", Some("max-age=31536000")),
            Duration::from_secs(31_536_000)
        );
    }

    #[test]
    fn calculate_ttl_applies_a_longer_route_default_as_2_pow_31_seconds() {
        for default_ttl_secs in [2_147_483_649, u64::MAX] {
            let manager = manager_with_default_ttl(default_ttl_secs);
            assert_eq!(manager.calculate_ttl("api", None), LARGEST_LIFETIME);
            // A `Cache-Control` without `max-age` falls back to the same default.
            assert_eq!(
                manager.calculate_ttl("api", Some("public")),
                LARGEST_LIFETIME
            );
        }
    }

    #[test]
    fn a_calculated_lifetime_can_always_be_added_to_the_current_time() {
        let now = std::time::SystemTime::now();
        let manager = manager_with_default_ttl(u64::MAX);
        for cache_control in [
            None,
            Some("max-age=18446744073709551615"),
            Some("s-maxage=18446744073709551615"),
            Some("max-age=9223372036854775807"),
            Some("max-age=2147483648"),
            Some("max-age=2147483649"),
            Some("max-age=99999999999999999999999"),
        ] {
            let ttl = manager.calculate_ttl("api", cache_control);
            assert!(
                now.checked_add(ttl).is_some(),
                "{cache_control:?} gave a lifetime of {ttl:?}, which does not fit after the current time"
            );
        }
    }

    // ========================================================================
    // Cache Purge Tests
    // ========================================================================

    #[test]
    fn test_purge_single_entry() {
        let manager = CacheManager::new();

        // Purge a single path
        let count = manager.purge("/api/users/123");
        assert_eq!(count, 1);

        // Should have active purge entries
        assert!(manager.active_purge_count() > 0);

        // Should invalidate matching cache key
        let cache_key =
            CacheManager::generate_cache_key("GET", "example.com", "/api/users/123", None);
        assert!(manager.should_invalidate(&cache_key));

        // Should not invalidate non-matching cache key
        let other_key =
            CacheManager::generate_cache_key("GET", "example.com", "/api/users/456", None);
        assert!(!manager.should_invalidate(&other_key));

        // Clean up for next test
        manager.clear_purges();
    }

    #[test]
    fn test_purge_wildcard_pattern() {
        let manager = CacheManager::new();

        // Purge with wildcard pattern
        let count = manager.purge_wildcard("/api/users/*");
        assert_eq!(count, 1);

        // Should invalidate matching paths
        assert!(manager.should_invalidate("/api/users/123"));
        assert!(manager.should_invalidate("/api/users/456"));
        assert!(manager.should_invalidate("/api/users/abc"));

        // Should not invalidate non-matching paths
        assert!(!manager.should_invalidate("/api/posts/123"));
        assert!(!manager.should_invalidate("/api/users")); // No trailing /

        manager.clear_purges();
    }

    #[test]
    fn test_purge_double_wildcard() {
        let manager = CacheManager::new();

        // Purge with ** pattern (matches anything including /)
        let count = manager.purge_wildcard("/api/**");
        assert_eq!(count, 1);

        // Should match any path under /api/
        assert!(manager.should_invalidate("/api/users/123"));
        assert!(manager.should_invalidate("/api/posts/456/comments"));
        assert!(manager.should_invalidate("/api/deep/nested/path"));

        // Should not match other paths
        assert!(!manager.should_invalidate("/other/path"));

        manager.clear_purges();
    }

    #[test]
    fn test_glob_to_regex() {
        // Test single * pattern
        let regex = glob_to_regex("/api/users/*");
        assert_eq!(regex, "^/api/users/[^/]*$");

        // Test ** pattern
        let regex = glob_to_regex("/api/**");
        assert_eq!(regex, "^/api/.*$");

        // Test ? pattern
        let regex = glob_to_regex("/api/user?");
        assert_eq!(regex, "^/api/user.$");

        // Test escaping special chars
        let regex = glob_to_regex("/api/v1.0/users");
        assert_eq!(regex, "^/api/v1\\.0/users$");
    }

    #[test]
    fn test_extract_path_from_cache_key() {
        // Test standard cache key
        let path = extract_path_from_cache_key("GET:example.com:/api/users");
        assert_eq!(path, Some("/api/users"));

        // Test cache key with query
        let path = extract_path_from_cache_key("GET:example.com:/api/users?page=1");
        assert_eq!(path, Some("/api/users?page=1"));

        // Test invalid cache key (no second colon)
        let path = extract_path_from_cache_key("invalid");
        assert_eq!(path, None);
    }

    #[test]
    fn test_purge_eviction_stats() {
        let manager = CacheManager::new();

        let initial_evictions = manager.stats().evictions();

        // Each purge should record an eviction
        manager.purge("/path1");
        manager.purge("/path2");
        manager.purge_wildcard("/pattern/*");

        assert_eq!(manager.stats().evictions(), initial_evictions + 3);

        manager.clear_purges();
    }

    // ---- `max-size-bytes`: the Content-Length of a response against the limit

    fn config_with_max_size(max_size_bytes: usize) -> CacheConfig {
        CacheConfig {
            enabled: true,
            default_ttl_secs: 60,
            max_size_bytes,
            cache_private: false,
            stale_while_revalidate_secs: 0,
            stale_if_error_secs: 0,
            cacheable_methods: vec!["GET".to_string()],
            cacheable_status_codes: vec![200],
            exclude_extensions: Vec::new(),
            exclude_paths: Vec::new(),
        }
    }

    /// A header map with one `Content-Length` line for each of `lines`.
    fn headers_with_content_length(lines: &[&str]) -> http::HeaderMap {
        let mut headers = http::HeaderMap::new();
        for line in lines {
            headers.append(
                http::header::CONTENT_LENGTH,
                http::HeaderValue::from_str(line).unwrap(),
            );
        }
        headers
    }

    #[test]
    fn a_content_length_over_max_size_bytes_is_reported() {
        let config = config_with_max_size(1024);
        assert_eq!(
            config.content_length_over_max_size(&headers_with_content_length(&["1025"])),
            Some(1025)
        );
        assert_eq!(
            config.content_length_over_max_size(&headers_with_content_length(&["2048"])),
            Some(2048)
        );
    }

    #[test]
    fn a_content_length_at_max_size_bytes_is_not_over_it() {
        let config = config_with_max_size(1024);
        assert_eq!(
            config.content_length_over_max_size(&headers_with_content_length(&["1024"])),
            None
        );
    }

    #[test]
    fn a_content_length_under_max_size_bytes_is_not_over_it() {
        let config = config_with_max_size(1024);
        for value in ["0", "1", "1023", "000100"] {
            assert_eq!(
                config.content_length_over_max_size(&headers_with_content_length(&[value])),
                None,
                "{value}"
            );
        }
    }

    #[test]
    fn a_response_without_content_length_is_not_over_max_size_bytes() {
        let config = config_with_max_size(0);
        assert_eq!(
            config.content_length_over_max_size(&http::HeaderMap::new()),
            None
        );

        // A chunked response declares no length.
        let mut headers = http::HeaderMap::new();
        headers.insert(
            http::header::TRANSFER_ENCODING,
            http::HeaderValue::from_static("chunked"),
        );
        assert_eq!(config.content_length_over_max_size(&headers), None);
    }

    #[test]
    fn a_content_length_that_cannot_be_read_is_not_over_max_size_bytes() {
        let config = config_with_max_size(10);
        for value in [
            "",
            " ",
            "abc",
            "-1",
            "+5000",
            "1.5e3",
            "5000 bytes",
            "0x2000",
        ] {
            assert_eq!(
                declared_content_length(&headers_with_content_length(&[value])),
                None,
                "{value:?}"
            );
            assert_eq!(
                config.content_length_over_max_size(&headers_with_content_length(&[value])),
                None,
                "{value:?}"
            );
        }
    }

    #[test]
    fn a_content_length_that_is_not_text_cannot_be_read() {
        let mut headers = http::HeaderMap::new();
        headers.insert(
            http::header::CONTENT_LENGTH,
            http::HeaderValue::from_bytes(b"20\xff48").unwrap(),
        );
        assert_eq!(declared_content_length(&headers), None);
    }

    #[test]
    fn a_content_length_with_spaces_around_it_is_read() {
        assert_eq!(
            declared_content_length(&headers_with_content_length(&[" 2048 "])),
            Some(2048)
        );
    }

    #[test]
    fn equal_content_length_values_on_several_lines_or_in_a_list_are_read_as_one() {
        let config = config_with_max_size(1024);
        for lines in [&["2048", "2048"][..], &["2048, 2048"][..]] {
            assert_eq!(
                declared_content_length(&headers_with_content_length(lines)),
                Some(2048),
                "{lines:?}"
            );
            assert_eq!(
                config.content_length_over_max_size(&headers_with_content_length(lines)),
                Some(2048),
                "{lines:?}"
            );
        }
    }

    #[test]
    fn a_content_length_too_large_for_usize_is_over_any_max_size() {
        let config = config_with_max_size(usize::MAX - 1);
        for value in ["18446744073709551616", "99999999999999999999999"] {
            assert_eq!(
                declared_content_length(&headers_with_content_length(&[value])),
                Some(usize::MAX),
                "{value}"
            );
            assert_eq!(
                config.content_length_over_max_size(&headers_with_content_length(&[value])),
                Some(usize::MAX),
                "{value}"
            );
        }
    }

    #[test]
    fn with_a_max_size_of_zero_a_non_empty_content_length_is_over_it() {
        let config = config_with_max_size(0);
        assert_eq!(
            config.content_length_over_max_size(&headers_with_content_length(&["0"])),
            None
        );
        assert_eq!(
            config.content_length_over_max_size(&headers_with_content_length(&["1"])),
            Some(1)
        );
    }

    #[test]
    fn the_default_max_size_is_10_mib() {
        let config = CacheConfig::default();
        let ten_mib = 10 * 1024 * 1024;
        assert_eq!(config.max_size_bytes, ten_mib);
        assert_eq!(
            config.content_length_over_max_size(&headers_with_content_length(&[
                &ten_mib.to_string()
            ])),
            None
        );
        assert_eq!(
            config.content_length_over_max_size(&headers_with_content_length(&[
                &(ten_mib + 1).to_string()
            ])),
            Some(ten_mib + 1)
        );
    }
}
