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
use prometheus::{IntCounterVec, Opts};
use regex::Regex;
use std::borrow::Cow;
use std::collections::hash_map::Entry;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant, SystemTime};
use tracing::{debug, error, info, trace, warn};

use crate::disk_cache::DiskCacheStorage;
use crate::hybrid_cache::HybridCacheStorage;
use crate::routing::normalized_host;
use zentinel_common::ids::Scope;
use zentinel_config::{CacheBackend, CacheStorageConfig};

mod purge_glob;

use purge_glob::PurgeGlob;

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

/// The most exact purges the cache manager remembers for one scope: the top
/// level, a namespace or a service.
///
/// A purge is remembered until the proxy restarts: no time limit would be
/// right, because a stored response can be served for as long as its
/// freshness lifetime (up to [`MAX_FRESHNESS_LIFETIME_SECS`]) and its stale
/// periods allow, and a purge forgotten before then lets such a response be
/// served again. The number of purges is limited instead.
///
/// When another purge is registered beyond the limit, the one registered
/// longest ago is dropped, and every response the scope covers that was
/// created before the time of the newest purge dropped is treated as purged,
/// whatever its host and URL: it is fetched again when next requested.
/// Reaching the limit therefore costs cache misses, and never serves a purged
/// response. The purges of one namespace cannot cost another one its entries,
/// because each scope has its own records. A warning is logged, at most once
/// a minute for each scope.
pub const MAX_EXACT_PURGES: usize = 10_000;

/// The most wildcard purges the cache manager remembers for one scope. Every
/// cache hit on a response created before a wildcard purge is matched against
/// its pattern, so this limit is lower than [`MAX_EXACT_PURGES`]. Beyond it,
/// the oldest is dropped, as for exact purges.
pub const MAX_WILDCARD_PURGES: usize = 256;

/// The longest URL or glob a purge can name, in bytes: 4 KiB.
///
/// A purge is kept for the life of the process, and a request line is only
/// limited by the request head, so the length of what is kept is limited
/// here. A longer purge is refused and nothing is recorded or parsed. An
/// entry whose URL is longer than this can be purged with a glob.
pub const MAX_PURGE_URL_BYTES: usize = 4 * 1024;

/// The longest host a purge can be limited to, in bytes, without its port.
///
/// A host name has at most 253. A purge for a longer one is refused and
/// nothing is recorded. Entries stored for such a host can be purged with a
/// purge for every host.
pub const MAX_PURGE_HOST_BYTES: usize = 255;

/// How often the cache manager logs that it dropped purges.
const DROP_WARNING_INTERVAL: Duration = Duration::from_secs(60);

/// The URL of a request, as a purge names it: its path and, after the first
/// `?`, its query, as sent. A path never contains `?`, so this string tells
/// `/p` (no query) from `/p?` (an empty query) as the entries differ.
///
/// The percent-encoding is not normalized: `/a%2Fb` and `/a%2fb` are two URLs.
pub(crate) fn request_url(uri: &http::Uri) -> &str {
    uri.path_and_query()
        .map_or_else(|| uri.path(), http::uri::PathAndQuery::as_str)
}

/// The stored responses a purge can reach, before its URL or glob is compared.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PurgeCoverage {
    scope: Scope,
    host: Option<String>,
}

impl PurgeCoverage {
    /// The responses of `scope` stored for `host`, which is normalized as it
    /// is for the cache key: without its port and a trailing dot, in lower
    /// case.
    ///
    /// A scope covers the routes in it. A namespace also covers the routes of
    /// its services, and [`Scope::Global`] covers every route.
    pub fn host(scope: Scope, host: &str) -> Self {
        Self {
            scope,
            host: Some(normalized_host(host).into_owned()),
        }
    }

    /// The responses of `scope` (see [`Self::host`]), whatever their host.
    pub fn all_hosts(scope: Scope) -> Self {
        Self { scope, host: None }
    }

    /// The scope whose responses are covered.
    pub fn scope(&self) -> &Scope {
        &self.scope
    }

    /// The normalized host whose responses are covered, or `None` for all.
    pub fn host_name(&self) -> Option<&str> {
        self.host.as_deref()
    }
}

/// A stored response, as [`CacheManager::should_invalidate`] looks it up.
#[derive(Debug, Clone, Copy)]
pub struct StoredResponse<'a> {
    /// The namespace of the route the response is stored for, if it has one.
    pub namespace: Option<&'a str>,
    /// The service of that route, if it has one.
    pub service: Option<&'a str>,
    /// The host of the request, not necessarily normalized.
    pub host: &'a str,
    /// The path and query of the request (`uri.path_and_query()`).
    pub url: &'a str,
    /// When the response was created, which is `CacheMeta::created`.
    pub created_at: SystemTime,
}

/// Why a stored response counts as purged (see
/// [`CacheManager::invalidation_reason`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InvalidationReason {
    /// A purge of the response's URL was recorded after it was created.
    Exact,
    /// A wildcard purge matching the response's URL was recorded after it was
    /// created.
    Wildcard,
    /// The response was created before a purge that was dropped for the
    /// limit (see [`MAX_EXACT_PURGES`]); its URL is not necessarily purged.
    DroppedPurges,
    /// The response was created before a reload added the namespace or
    /// service of its route. It was stored when an earlier configuration had
    /// that scope, and the purges made then are not kept (see
    /// [`CacheManager::add_listed_purge_scopes`]).
    ScopeAdded,
    /// The response's route is in a namespace or service that is no longer
    /// in the configuration, whose purges are not kept, and a purge in any
    /// scope, or a reload that added a namespace or service, came after the
    /// response was created (see [`CacheManager::remove_unlisted_purge_scopes`]).
    ScopeRemoved,
}

impl InvalidationReason {
    const ALL: [Self; 5] = [
        Self::Exact,
        Self::Wildcard,
        Self::DroppedPurges,
        Self::ScopeAdded,
        Self::ScopeRemoved,
    ];

    /// The name logged for this reason.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Exact => "exact",
            Self::Wildcard => "wildcard",
            Self::DroppedPurges => "dropped_purges",
            Self::ScopeAdded => "scope_added",
            Self::ScopeRemoved => "scope_removed",
        }
    }
}

/// The kinds of purge, as the `kind` label of the purge counters.
const PURGE_KINDS: [&str; 2] = ["exact", "wildcard"];

/// The counters of purges and of the hits they invalidate. All of their label
/// values are fixed, and every series exists from the start.
#[derive(Clone)]
struct PurgeCounters {
    recorded: IntCounterVec,
    dropped: IntCounterVec,
    invalidated: IntCounterVec,
}

impl PurgeCounters {
    /// Counters that are not registered anywhere.
    fn unregistered() -> prometheus::Result<Self> {
        let counters = Self {
            recorded: IntCounterVec::new(
                Opts::new(
                    "zentinel_cache_purges_recorded_total",
                    "Cache purges recorded, by kind (exact URL or wildcard glob)",
                ),
                &["kind"],
            )?,
            dropped: IntCounterVec::new(
                Opts::new(
                    "zentinel_cache_purges_dropped_total",
                    "Cache purges dropped because the limit on purges kept was reached, by kind",
                ),
                &["kind"],
            )?,
            invalidated: IntCounterVec::new(
                Opts::new(
                    "zentinel_cache_hits_invalidated_total",
                    "Cache hits treated as misses because of a purge, by reason",
                ),
                &["reason"],
            )?,
        };
        for kind in PURGE_KINDS {
            counters.recorded.with_label_values(&[kind]);
            counters.dropped.with_label_values(&[kind]);
        }
        for reason in InvalidationReason::ALL {
            counters.invalidated.with_label_values(&[reason.as_str()]);
        }
        Ok(counters)
    }

    /// Counters in the default registry, which the metrics route renders.
    fn registered() -> Option<Self> {
        let counters = Self::unregistered()
            .and_then(|counters| {
                for family in [&counters.recorded, &counters.dropped, &counters.invalidated] {
                    prometheus::register(Box::new(family.clone()))?;
                }
                Ok(counters)
            })
            .map_err(|e| warn!(error = %e, "Failed to register the cache purge counters"))
            .ok()?;
        Some(counters)
    }
}

/// The purge counters in the default registry, shared by every cache manager.
static PURGE_COUNTERS: LazyLock<Option<PurgeCounters>> = LazyLock::new(PurgeCounters::registered);

/// A wildcard purge: the glob it was given, ready to be matched, the host it
/// is limited to, and when it was recorded.
#[derive(Debug)]
struct WildcardPurge {
    host: Option<String>,
    pattern: String,
    glob: PurgeGlob,
    recorded_at: SystemTime,
}

/// When a purge was recorded, and a sequence number that orders the purges
/// recorded at the same time.
type PurgeAge = (SystemTime, u64);

/// The purges recorded in one scope.
///
/// A purge is a record of the time it was made. A stored response is
/// invalidated when a purge that matches its host and URL was recorded at or
/// after the time the response was created.
#[derive(Debug, Default)]
struct PurgeRecords {
    /// Exact purges for every host, by URL. Purging a URL again replaces its
    /// record.
    exact: HashMap<Arc<str>, PurgeAge>,
    /// Exact purges for one host, by host and URL. No host is kept without a
    /// purge.
    exact_by_host: HashMap<Arc<str>, HashMap<Arc<str>, PurgeAge>>,
    /// The host and URL of every exact purge, oldest purge first, so that the
    /// oldest is dropped without a scan.
    exact_by_age: BTreeMap<PurgeAge, (Option<Arc<str>>, Arc<str>)>,
    next_sequence: u64,
    /// Wildcard purges. Purging a pattern again for the same host, or again
    /// for every host, replaces its record.
    wildcard: Vec<WildcardPurge>,
    /// The latest time any purge was recorded at, kept when a record is
    /// dropped, or the time a reload added the scope if that is later. A
    /// response created after it matches no purge, so it is decided without
    /// looking at a record.
    latest: Option<SystemTime>,
    /// The latest time of a purge that was dropped for the limit. A response
    /// created at or before it counts as purged, whatever its host and URL.
    floor: Option<SystemTime>,
    /// When a reload added the scope. A response created at or before it
    /// counts as purged, whatever its host and URL.
    added_at: Option<SystemTime>,
    /// The purges dropped for the limit, to log them.
    drop_log: DropLog,
}

impl PurgeRecords {
    /// The records of a scope that a reload added at `added_at`: no purge,
    /// and every response created before then counts as purged.
    fn added(added_at: SystemTime) -> Self {
        Self {
            latest: Some(added_at),
            added_at: Some(added_at),
            ..Self::default()
        }
    }

    fn note(&mut self, recorded_at: SystemTime) {
        self.latest = Some(self.latest.map_or(recorded_at, |t| t.max(recorded_at)));
    }

    fn raise_floor(&mut self, dropped_at: SystemTime) {
        self.floor = Some(self.floor.map_or(dropped_at, |t| t.max(dropped_at)));
    }

    /// The number of purges held: exact and wildcard ones, one each.
    fn len(&self) -> usize {
        self.exact_by_age.len() + self.wildcard.len()
    }

    /// Record a purge of `url`, for `host` or for every host. Returns how
    /// many records were dropped for the limit.
    fn insert_exact(&mut self, host: Option<&str>, url: &str, recorded_at: SystemTime) -> usize {
        self.note(recorded_at);
        let host = host.map(|host| held_key(&self.exact_by_host, host));
        let urls = match &host {
            Some(host) => self.exact_by_host.entry(Arc::clone(host)).or_default(),
            None => &mut self.exact,
        };
        let url = held_key(urls, url);
        // The later time is kept: a purge takes its time before it takes the
        // lock, so two of one URL can be recorded in the other order.
        let mut age = (recorded_at, self.next_sequence);
        self.next_sequence += 1;
        if let Some(replaced) = urls.get(&url) {
            self.exact_by_age.remove(replaced);
            age.0 = age.0.max(replaced.0);
        }
        urls.insert(Arc::clone(&url), age);
        self.exact_by_age.insert(age, (host, url));

        let mut dropped = 0;
        while self.exact_by_age.len() > MAX_EXACT_PURGES {
            let Some(((oldest_at, _), (host, url))) = self.exact_by_age.pop_first() else {
                break;
            };
            self.remove_exact(host.as_deref(), &url);
            self.raise_floor(oldest_at);
            dropped += 1;
        }
        dropped
    }

    /// Take an exact purge out of the map it is looked up in.
    fn remove_exact(&mut self, host: Option<&str>, url: &str) {
        let Some(host) = host else {
            self.exact.remove(url);
            return;
        };
        if let Some(urls) = self.exact_by_host.get_mut(host) {
            urls.remove(url);
            if urls.is_empty() {
                self.exact_by_host.remove(host);
            }
        }
    }

    /// Record a purge of the URLs `glob` matches, for `host` or for every
    /// host. Returns how many records were dropped for the limit.
    fn insert_wildcard(
        &mut self,
        host: Option<&str>,
        pattern: &str,
        glob: PurgeGlob,
        recorded_at: SystemTime,
    ) -> usize {
        self.note(recorded_at);
        // The later time is kept, as for an exact purge.
        let mut recorded_at = recorded_at;
        self.wildcard.retain(|purge| {
            let replaced = purge.pattern == pattern && purge.host.as_deref() == host;
            if replaced {
                recorded_at = recorded_at.max(purge.recorded_at);
            }
            !replaced
        });

        let mut dropped = 0;
        // At most `MAX_WILDCARD_PURGES` records: finding the oldest is cheap.
        while self.wildcard.len() >= MAX_WILDCARD_PURGES {
            let Some(oldest) = self
                .wildcard
                .iter()
                .enumerate()
                .min_by_key(|(_, purge)| purge.recorded_at)
                .map(|(index, _)| index)
            else {
                break;
            };
            let purge = self.wildcard.remove(oldest);
            self.raise_floor(purge.recorded_at);
            dropped += 1;
        }
        self.wildcard.push(WildcardPurge {
            host: host.map(str::to_string),
            pattern: pattern.to_string(),
            glob,
            recorded_at,
        });
        dropped
    }

    /// Whether any purge is as new as a response created at `created_at`.
    /// When none is, no record can cover the response.
    fn any_since(&self, created_at: SystemTime) -> bool {
        self.latest.is_some_and(|latest| latest >= created_at)
    }

    /// Why a response created at `created_at` for `host` (normalized) and
    /// `url` is purged, if it is.
    fn invalidation_reason(
        &self,
        host: &str,
        url: &str,
        created_at: SystemTime,
    ) -> Option<InvalidationReason> {
        if self.added_at.is_some_and(|added_at| created_at <= added_at) {
            trace!(url = %url, "Cache entry is older than the reload that added its scope");
            return Some(InvalidationReason::ScopeAdded);
        }
        if self.floor.is_some_and(|floor| created_at <= floor) {
            trace!(url = %url, "Cache entry is older than the purges that were dropped");
            return Some(InvalidationReason::DroppedPurges);
        }
        if [Some(&self.exact), self.exact_by_host.get(host)]
            .into_iter()
            .flatten()
            .filter_map(|urls| urls.get(url))
            .any(|(recorded_at, _)| *recorded_at >= created_at)
        {
            trace!(host = %host, url = %url, "Cache entry matches purged URL");
            return Some(InvalidationReason::Exact);
        }

        // A glob is matched against the path, and against the path with its
        // query when the URL has one.
        let matched = self
            .wildcard
            .iter()
            .filter(|purge| purge.recorded_at >= created_at)
            .filter(|purge| purge.host.as_deref().is_none_or(|purged| purged == host))
            .find(|purge| purge.glob.matches_path_or_url(url));
        if let Some(purge) = matched {
            trace!(
                host = %host,
                url = %url,
                pattern = %purge.pattern,
                "Cache entry matches purge pattern"
            );
            return Some(InvalidationReason::Wildcard);
        }
        None
    }
}

/// The key `map` holds for `key`, or a new one, so that a string that is
/// already held is not stored twice.
fn held_key<V>(map: &HashMap<Arc<str>, V>, key: &str) -> Arc<str> {
    map.get_key_value(key)
        .map_or_else(|| Arc::from(key), |(held, _)| Arc::clone(held))
}

/// The purges recorded in a namespace and in its services.
#[derive(Debug, Default)]
struct NamespacePurges {
    namespace: PurgeRecords,
    services: HashMap<String, PurgeRecords>,
}

/// The purges a [`CacheManager`] remembers, by the scope they were made in.
///
/// Each scope has records, limits and a floor of its own, so a purge, and
/// purges past the limit, only affect the responses its scope covers. The
/// memory the records can take is therefore limited for each scope, and the
/// configuration limits how many scopes there are: the records of the
/// namespaces and services a reload takes out are dropped, and the ones a
/// reload adds start with every earlier response counting as purged (see
/// [`CacheManager::add_listed_purge_scopes`] and
/// [`CacheManager::remove_unlisted_purge_scopes`]).
#[derive(Debug, Default)]
struct ScopedPurges {
    global: PurgeRecords,
    namespaces: HashMap<String, NamespacePurges>,
    /// The latest time any purge was recorded at, or a scope was added at, in
    /// any scope. A response created after it is decided without looking up
    /// the scopes of its route.
    latest: Option<SystemTime>,
    /// The namespaces and services whose routes can be selected, `None`
    /// before the first configuration is given: every one is then taken as
    /// listed.
    listed: Option<ListedScopes>,
}

/// Namespaces, each with its services.
type ListedScopes = HashMap<String, HashSet<String>>;

/// The namespaces and services of `scopes`, the top level left out.
fn listed_scopes(scopes: &HashSet<Scope>) -> ListedScopes {
    let mut listed = ListedScopes::new();
    for scope in scopes {
        match scope {
            Scope::Global => {}
            Scope::Namespace(namespace) => {
                listed.entry(namespace.clone()).or_default();
            }
            Scope::Service { namespace, service } => {
                listed
                    .entry(namespace.clone())
                    .or_default()
                    .insert(service.clone());
            }
        }
    }
    listed
}

impl ScopedPurges {
    /// The records of `scope`, created if it has none.
    fn records_mut(&mut self, scope: &Scope) -> &mut PurgeRecords {
        match scope {
            Scope::Global => &mut self.global,
            Scope::Namespace(namespace) => {
                &mut self
                    .namespaces
                    .entry(namespace.clone())
                    .or_default()
                    .namespace
            }
            Scope::Service { namespace, service } => self
                .namespaces
                .entry(namespace.clone())
                .or_default()
                .services
                .entry(service.clone())
                .or_default(),
        }
    }

    /// The records of `scope`, if it has any.
    fn records(&self, scope: &Scope) -> Option<&PurgeRecords> {
        match scope {
            Scope::Global => Some(&self.global),
            Scope::Namespace(namespace) => self.namespaces.get(namespace).map(|ns| &ns.namespace),
            Scope::Service { namespace, service } => {
                self.namespaces.get(namespace)?.services.get(service)
            }
        }
    }

    /// Why `response` is purged, if it is: by a purge made at the top level,
    /// in the namespace of its route, or in the service of its route.
    fn invalidation_reason(&self, response: &StoredResponse<'_>) -> Option<InvalidationReason> {
        if self
            .latest
            .is_none_or(|latest| latest < response.created_at)
        {
            return None;
        }
        if !self.is_listed(response) {
            trace!(
                url = %response.url,
                "Cache entry belongs to a namespace or service that is no longer configured"
            );
            return Some(InvalidationReason::ScopeRemoved);
        }
        let namespace = response.namespace.and_then(|id| self.namespaces.get(id));
        let service = namespace
            .zip(response.service)
            .and_then(|(ns, id)| ns.services.get(id));

        // The host is normalized once a purge could cover the response.
        let mut host: Option<Cow<'_, str>> = None;
        [
            Some(&self.global),
            namespace.map(|ns| &ns.namespace),
            service,
        ]
        .into_iter()
        .flatten()
        .filter(|records| records.any_since(response.created_at))
        .find_map(|records| {
            let host = host.get_or_insert_with(|| normalized_host(response.host));
            records.invalidation_reason(host, response.url, response.created_at)
        })
    }

    /// Whether the namespace and service of `response`'s route are listed.
    fn is_listed(&self, response: &StoredResponse<'_>) -> bool {
        let (Some(listed), Some(namespace)) = (&self.listed, response.namespace) else {
            return true;
        };
        listed.get(namespace).is_some_and(|services| {
            response
                .service
                .is_none_or(|service| services.contains(service))
        })
    }

    /// Start anew, as added at `added_at`, the records of every namespace and
    /// service in `new` that is not listed, and list them along with the
    /// ones that are. The first configuration adds nothing and is listed as
    /// it is. Returns the scopes added and the records they replaced.
    fn add_listed(
        &mut self,
        new: ListedScopes,
        added_at: SystemTime,
    ) -> (Vec<Scope>, Vec<PurgeRecords>) {
        let Some(listed) = &mut self.listed else {
            self.listed = Some(new);
            return (Vec::new(), Vec::new());
        };
        let mut added = Vec::new();
        for (namespace, services) in new {
            let known = match listed.entry(namespace.clone()) {
                Entry::Occupied(known) => known.into_mut(),
                Entry::Vacant(unknown) => {
                    added.push(Scope::Namespace(namespace.clone()));
                    unknown.insert(HashSet::new())
                }
            };
            for service in services {
                if known.insert(service.clone()) {
                    added.push(Scope::Service {
                        namespace: namespace.clone(),
                        service,
                    });
                }
            }
        }
        let replaced = added
            .iter()
            .map(|scope| std::mem::replace(self.records_mut(scope), PurgeRecords::added(added_at)))
            .collect();
        if !added.is_empty() {
            self.latest = self.latest.max(Some(added_at));
        }
        (added, replaced)
    }

    /// List the namespaces and services of `new` only, and take out the
    /// records of every one it does not have. Returns the scopes that were
    /// listed before and the records taken out.
    fn remove_unlisted(&mut self, new: ListedScopes) -> (Option<ListedScopes>, Vec<PurgeRecords>) {
        let mut removed = Vec::new();
        self.namespaces.retain(|id, ns| {
            let Some(services) = new.get(id) else {
                removed.push(std::mem::take(&mut ns.namespace));
                removed.extend(ns.services.drain().map(|(_, records)| records));
                return false;
            };
            let gone = ns
                .services
                .extract_if(|service, _| !services.contains(service));
            removed.extend(gone.map(|(_, records)| records));
            true
        });
        (self.listed.replace(new), removed)
    }
}

/// Counts the purges dropped for the limit, to log them at most once per
/// [`DROP_WARNING_INTERVAL`].
#[derive(Debug, Default)]
struct DropLog {
    last_warned: Option<Instant>,
    unreported: u64,
}

impl DropLog {
    /// Count `dropped` purges. Returns how many have not been reported yet
    /// when a warning is due at `now`, and `None` when one was logged less
    /// than [`DROP_WARNING_INTERVAL`] ago.
    fn count(&mut self, dropped: u64, now: Instant) -> Option<u64> {
        self.unreported += dropped;
        let due = self
            .last_warned
            .is_none_or(|at| now.saturating_duration_since(at) >= DROP_WARNING_INTERVAL);
        due.then(|| {
            self.last_warned = Some(now);
            std::mem::take(&mut self.unreported)
        })
    }
}

/// Cache manager for HTTP responses
///
/// This provides a foundation for HTTP caching that can be extended
/// to use pingora-cache's full capabilities when they stabilize.
pub struct CacheManager {
    /// Per-route cache configurations
    route_configs: RwLock<HashMap<String, CacheConfig>>,
    /// Global cache statistics
    stats: Arc<HttpCacheStats>,
    /// Purges that apply to responses created before them
    purges: RwLock<ScopedPurges>,
    /// Counters of purges and of the hits they invalidate
    purge_counters: Option<PurgeCounters>,
}

impl CacheManager {
    /// Create a new cache manager
    pub fn new() -> Self {
        Self {
            route_configs: RwLock::new(HashMap::new()),
            stats: Arc::new(HttpCacheStats::default()),
            purges: RwLock::new(ScopedPurges::default()),
            purge_counters: PURGE_COUNTERS.clone(),
        }
    }

    /// A cache manager whose purge counters are its own, so that a test can
    /// count exactly what it does.
    #[cfg(test)]
    fn with_private_purge_counters() -> Self {
        Self {
            purge_counters: Some(PurgeCounters::unregistered().unwrap()),
            ..Self::new()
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

    /// The `max-size-bytes` a route is registered with, without copying the
    /// rest of its configuration. `None` for a route that is not registered.
    pub(crate) fn max_size_bytes(&self, route_id: &str) -> Option<usize> {
        self.route_configs
            .read()
            .get(route_id)
            .map(|c| c.max_size_bytes)
    }

    /// Check if caching is enabled for a route
    pub fn is_enabled(&self, route_id: &str) -> bool {
        self.route_configs
            .read()
            .get(route_id)
            .map(|c| c.enabled)
            .unwrap_or(false)
    }

    /// Generate a readable cache key string from request info.
    ///
    /// This is a label for logs and diagnostics. The stored response is found
    /// by its own key (`response_cache_key`), and a purge is matched on the path and query
    /// of the entry, not on this string.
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

    /// Parse the freshness lifetime from a Cache-Control header value
    ///
    /// The response cache is shared by every client of a route, so `s-maxage`
    /// is used when there is one, and `max-age` otherwise (RFC 9111
    /// section 5.2.2.10). Directive names are compared without regard to case,
    /// and a value may be a quoted string, as in `s-maxage="0"` (section 5.2:
    /// recipients ought to accept both forms), in which a backslash stands for
    /// the character after it (RFC 9110 section 5.6.4). A comma inside a
    /// quoted string does not end a directive, so nothing in a quoted string
    /// is read as one. A repeated directive is read at its first occurrence
    /// that is a number (RFC 9111 section 4.2.1 allows the first occurrence,
    /// or treating the response as stale).
    ///
    /// A number too large for `u64` is read as `u64::MAX`. A value that is not
    /// made of digits only (`-1`, `1.5`, `5s`), that is missing (`s-maxage`,
    /// `s-maxage=`) or that opens a quote it does not close is ignored, as if
    /// the occurrence were not there. So an `s-maxage` that cannot be read
    /// leaves the lifetime to `max-age`, and `None` is returned when neither
    /// can be read.
    pub fn parse_max_age(header_value: &str) -> Option<u64> {
        let mut max_age = None;
        let mut s_maxage = None;
        for (name, value) in crate::cache_policy::directives(header_value) {
            let slot = if name.eq_ignore_ascii_case("s-maxage") {
                &mut s_maxage
            } else if name.eq_ignore_ascii_case("max-age") {
                &mut max_age
            } else {
                continue;
            };
            if slot.is_none() {
                *slot = value
                    .and_then(unquote)
                    .and_then(|number| parse_delta_seconds(&number));
            }
        }
        s_maxage.or(max_age)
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

            // Use s-maxage, or else max-age, if present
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

    /// Purge the cache entries of one URL.
    ///
    /// `path_and_query` names the URL as a request line does: the path and,
    /// after the first `?`, the query, as `uri.path_and_query()` gives it. An
    /// entry is purged when its path and its query are both equal to it and
    /// `coverage` covers its route and host, whatever its method, so `/p`
    /// purges the entry of `/p` and leaves the entry of `/p?x=1`.
    ///
    /// Returns the number of purge records registered: 1, or 0 when the URL
    /// is longer than [`MAX_PURGE_URL_BYTES`] or the host longer than
    /// [`MAX_PURGE_HOST_BYTES`], in which case nothing is recorded. No entry
    /// is removed here. A stored response is fetched again when it is next
    /// requested, if it was created before the purge (see
    /// [`Self::should_invalidate`]).
    pub fn purge(&self, coverage: &PurgeCoverage, path_and_query: &str) -> usize {
        self.purge_at(coverage, path_and_query, SystemTime::now())
    }

    fn purge_at(
        &self,
        coverage: &PurgeCoverage,
        path_and_query: &str,
        recorded_at: SystemTime,
    ) -> usize {
        if path_and_query.len() > MAX_PURGE_URL_BYTES {
            warn!(
                url_bytes = path_and_query.len(),
                limit = MAX_PURGE_URL_BYTES,
                "Cache purge refused: the URL is too long"
            );
            return 0;
        }
        if !host_fits(coverage) {
            return 0;
        }
        self.record_purge(coverage, "exact", MAX_EXACT_PURGES, |records| {
            records.insert_exact(coverage.host_name(), path_and_query, recorded_at)
        });

        debug!(
            scope = %coverage.scope,
            host = coverage.host_name().unwrap_or("*"),
            url = %path_and_query,
            "Registered cache purge"
        );
        1
    }

    /// Purge cache entries whose URL matches a glob.
    ///
    /// The glob is matched against an entry's path, and, for an entry with a
    /// query, also against its path and query joined by `?`. So `/p*` purges
    /// `/p` and `/p?x=1`, and `/p/*` purges `/p/a?x=1` but not `/p/a/b`.
    ///
    /// Supports glob-style patterns:
    /// - `*` matches any sequence of characters except `/`
    /// - `**` matches any sequence of characters including `/`
    /// - `?` matches any single character
    ///
    /// The glob is matched without a regex against the URL of each hit on an
    /// entry created before it, in time proportional to the length of that
    /// URL (up to 64 KiB) times the length of the glob divided by 64, and
    /// nothing is kept between matches.
    ///
    /// The glob does not name the route or the host: `coverage` does, as for
    /// [`Self::purge`].
    ///
    /// Returns the number of purge records registered: 1, or 0 when nothing
    /// is recorded because the glob is longer than [`MAX_PURGE_URL_BYTES`] or
    /// the host longer than [`MAX_PURGE_HOST_BYTES`]. No entry is removed
    /// here; see [`Self::purge`].
    pub fn purge_wildcard(&self, coverage: &PurgeCoverage, pattern: &str) -> usize {
        self.purge_wildcard_at(coverage, pattern, SystemTime::now())
    }

    fn purge_wildcard_at(
        &self,
        coverage: &PurgeCoverage,
        pattern: &str,
        recorded_at: SystemTime,
    ) -> usize {
        if pattern.len() > MAX_PURGE_URL_BYTES {
            warn!(
                pattern_bytes = pattern.len(),
                limit = MAX_PURGE_URL_BYTES,
                "Cache purge refused: the glob is too long"
            );
            return 0;
        }
        if !host_fits(coverage) {
            return 0;
        }

        // Only a glob over the length checked above is refused.
        let Some(glob) = PurgeGlob::new(pattern) else {
            warn!(
                pattern_bytes = pattern.len(),
                "Cache purge refused: the glob cannot be matched"
            );
            return 0;
        };

        self.record_purge(coverage, "wildcard", MAX_WILDCARD_PURGES, |records| {
            records.insert_wildcard(coverage.host_name(), pattern, glob, recorded_at)
        });

        debug!(
            scope = %coverage.scope,
            host = coverage.host_name().unwrap_or("*"),
            pattern = %pattern,
            "Registered wildcard cache purge"
        );
        1
    }

    /// Record a purge in the scope of `coverage` with `insert`, which returns
    /// how many records it dropped for `limit`, and count it.
    ///
    /// Drops are logged at most once per [`DROP_WARNING_INTERVAL`] for each
    /// scope, after the purge lock is released.
    fn record_purge(
        &self,
        coverage: &PurgeCoverage,
        kind: &str,
        limit: usize,
        insert: impl FnOnce(&mut PurgeRecords) -> usize,
    ) {
        let (dropped, unreported, floor) = {
            let mut purges = self.purges.write();
            let records = purges.records_mut(&coverage.scope);
            let dropped = insert(records) as u64;
            let unreported = if dropped > 0 {
                records.drop_log.count(dropped, Instant::now())
            } else {
                None
            };
            let (floor, latest) = (records.floor, records.latest);
            purges.latest = purges.latest.max(latest);
            (dropped, unreported, floor)
        };

        if let Some(counters) = &self.purge_counters {
            counters.recorded.with_label_values(&[kind]).inc();
            counters.dropped.with_label_values(&[kind]).inc_by(dropped);
        }
        self.stats.record_eviction();

        if let Some(unreported) = unreported {
            let floor =
                floor.map(|floor| chrono::DateTime::<chrono::Utc>::from(floor).to_rfc3339());
            warn!(
                scope = %coverage.scope,
                kind = kind,
                dropped = unreported,
                limit = limit,
                created_before = floor.as_deref().unwrap_or(""),
                "Cache purges dropped at the limit: responses of the scope created before the time shown are fetched again when requested"
            );
        }
    }

    /// Whether a stored response must be fetched again because of a purge.
    ///
    /// It must when a purge that covers the response's route and host and
    /// matches its URL was recorded at or after the time it was created, or
    /// when a purge dropped for the limit of a scope that covers its route was
    /// (see [`MAX_EXACT_PURGES`]). A response created after the purge, such as
    /// the one fetched because of it, is not invalidated.
    ///
    /// This is called from `cache_hit_filter`. It takes a read lock, allocates
    /// only to put a host in lower case, and looks up nothing when no purge of
    /// any scope is newer than the response.
    pub fn should_invalidate(&self, response: &StoredResponse<'_>) -> bool {
        self.invalidation_reason(response).is_some()
    }

    /// [`Self::should_invalidate`], with the reason when the answer is yes.
    pub fn invalidation_reason(&self, response: &StoredResponse<'_>) -> Option<InvalidationReason> {
        self.purges.read().invalidation_reason(response)
    }

    /// Take the namespaces and services of a new configuration, `listed`, and
    /// start each one that the configuration before did not have as added
    /// now: every response created for its routes until now counts as purged,
    /// whatever its host and URL. Returns the scopes added.
    ///
    /// The stored responses outlive a reload, so a namespace or service that
    /// a later configuration has again can find responses stored for its
    /// routes before, and the purges made then are not kept (see
    /// [`Self::remove_unlisted_purge_scopes`]). Call this before the routes
    /// of `listed` go live, so that none of them serves such a response. The
    /// scopes of the configuration before stay listed, with their purges,
    /// until [`Self::remove_unlisted_purge_scopes`].
    ///
    /// The first configuration given, the one the proxy starts with, adds
    /// nothing: a `disk` or `hybrid` cache keeps its responses over a restart,
    /// and they are served as before.
    pub fn add_listed_purge_scopes(&self, listed: &HashSet<Scope>) -> Vec<Scope> {
        self.add_listed_purge_scopes_at(listed, SystemTime::now())
    }

    fn add_listed_purge_scopes_at(
        &self,
        listed: &HashSet<Scope>,
        added_at: SystemTime,
    ) -> Vec<Scope> {
        let listed = listed_scopes(listed);
        // Freed after the lock is released, as below.
        let (added, _replaced) = self.purges.write().add_listed(listed, added_at);
        added
    }

    /// List the namespaces and services of the new configuration, `listed`,
    /// and no others, and drop the purge records of every one it does not
    /// have. Returns how many records were dropped.
    ///
    /// Call this once the routes of the configuration before are no longer
    /// selected. A request that was matched to one of them before the reload
    /// can still reach the cache after it, for example once an agent answers.
    /// From now on, a response of a namespace or service that is not listed
    /// counts as purged when a purge in any scope, or a reload that added a
    /// namespace or service, came after it was created, and is served
    /// otherwise: no purge covers a response created after every purge. A
    /// purge that a route of the configuration before records after this
    /// call is kept until the next reload. A namespace or service that a
    /// later configuration has again starts as added (see
    /// [`Self::add_listed_purge_scopes`]), so nothing has to be kept for it.
    pub fn remove_unlisted_purge_scopes(&self, listed: &HashSet<Scope>) -> usize {
        let listed = listed_scopes(listed);
        // Freed after the lock is released: cache hits wait for it, and there
        // can be 10,000 records for each scope.
        let (_listed_before, removed) = self.purges.write().remove_unlisted(listed);
        removed.iter().map(PurgeRecords::len).sum()
    }

    /// Count a cache hit that `cache_hit_filter` treated as a miss because of
    /// a purge, with the reason [`Self::invalidation_reason`] gave.
    pub fn record_invalidated_hit(&self, reason: InvalidationReason) {
        if let Some(counters) = &self.purge_counters {
            counters
                .invalidated
                .with_label_values(&[reason.as_str()])
                .inc();
        }
    }

    /// Get count of purge records held for `scope` (for stats/debugging):
    /// exact purges and wildcard purges, one each. The purges of the services
    /// in a namespace are not counted for the namespace.
    pub fn active_purge_count(&self, scope: &Scope) -> usize {
        self.purges
            .read()
            .records(scope)
            .map_or(0, PurgeRecords::len)
    }

    /// Clear all purge entries (for testing)
    #[cfg(test)]
    pub fn clear_purges(&self) {
        *self.purges.write() = ScopedPurges::default();
    }
}

/// Whether the host of `coverage` is within [`MAX_PURGE_HOST_BYTES`]; logs a
/// warning when it is not.
fn host_fits(coverage: &PurgeCoverage) -> bool {
    let host_bytes = coverage.host_name().map_or(0, str::len);
    if host_bytes > MAX_PURGE_HOST_BYTES {
        warn!(
            host_bytes = host_bytes,
            limit = MAX_PURGE_HOST_BYTES,
            "Cache purge refused: the host is too long"
        );
    }
    host_bytes <= MAX_PURGE_HOST_BYTES
}

/// Convert a glob-style pattern to a regex pattern.
///
/// - `*` becomes `[^/]*` (match any except /)
/// - `**` becomes `.*` (match anything)
/// - `?` becomes `.` (match single char)
/// - Other regex special chars are escaped
///
/// Public alias for use by route initialization code (`exclude-paths`).
/// Purge globs have the same syntax but are matched without a regex; the
/// tests in `purge_glob` check them against this function, so a change to
/// one belongs in the other.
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
/// builds a different, readable string that is not used to find a response.
/// A purge does not use a key: it names the scope, the host, and the path and
/// query of the entries to invalidate (see [`CacheManager::purge`]).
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

/// `value` without one pair of surrounding double quotes, if it has them, with
/// each quoted-pair (`\x`) replaced by the character after the backslash (RFC
/// 9110 section 5.6.4). `None` if it opens a quote that it does not close, which
/// includes a closing quote that is escaped.
fn unquote(value: &str) -> Option<Cow<'_, str>> {
    let Some(rest) = value.strip_prefix('"') else {
        return Some(Cow::Borrowed(value));
    };
    if !rest.contains('\\') {
        return rest.strip_suffix('"').map(Cow::Borrowed);
    }
    let mut unescaped = String::with_capacity(rest.len());
    let mut chars = rest.chars();
    loop {
        match chars.next()? {
            // The closing quote ends the value, so nothing follows it.
            '"' => return chars.as_str().is_empty().then_some(Cow::Owned(unescaped)),
            '\\' => unescaped.push(chars.next()?),
            c => unescaped.push(c),
        }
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
        manager.purge(&everything(), "/x");

        let new = listed(&[("a", false, 60)]);
        manager.add_listed(&new);
        assert_eq!(manager.remove_unlisted(&new), 1);

        assert_eq!(manager.stats().hits(), 1);
        assert_eq!(manager.stats().stores(), 1);
        assert!(manager.should_invalidate(&stored_at("/x", SystemTime::UNIX_EPOCH)));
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
    fn parse_max_age_prefers_s_maxage_over_max_age_in_either_order() {
        for value in [
            "max-age=60, s-maxage=3600",
            "s-maxage=3600, max-age=60",
            "public, max-age=60, must-revalidate, s-maxage=3600",
        ] {
            assert_eq!(CacheManager::parse_max_age(value), Some(3600), "{value}");
        }
        // A shorter `s-maxage` wins too, down to zero.
        assert_eq!(
            CacheManager::parse_max_age("max-age=3600, s-maxage=60"),
            Some(60)
        );
        assert_eq!(
            CacheManager::parse_max_age("max-age=3600, s-maxage=0"),
            Some(0)
        );
    }

    #[test]
    fn parse_max_age_reads_either_directive_alone() {
        assert_eq!(CacheManager::parse_max_age("s-maxage=3600"), Some(3600));
        assert_eq!(CacheManager::parse_max_age("max-age=60"), Some(60));
        assert_eq!(CacheManager::parse_max_age("public, s-maxage=30"), Some(30));
    }

    #[test]
    fn parse_max_age_compares_directive_names_without_regard_to_case() {
        assert_eq!(CacheManager::parse_max_age("Max-Age=60"), Some(60));
        assert_eq!(CacheManager::parse_max_age("MAX-AGE=60"), Some(60));
        assert_eq!(CacheManager::parse_max_age("S-MAXAGE=10"), Some(10));
        assert_eq!(
            CacheManager::parse_max_age("Public, Max-Age=60, S-MaxAge=10"),
            Some(10)
        );
    }

    #[test]
    fn parse_max_age_uses_the_first_of_a_repeated_directive() {
        assert_eq!(
            CacheManager::parse_max_age("max-age=60, max-age=120"),
            Some(60)
        );
        assert_eq!(
            CacheManager::parse_max_age("s-maxage=10, s-maxage=20, max-age=5"),
            Some(10)
        );
        assert_eq!(
            CacheManager::parse_max_age("max-age=5, s-maxage=10, s-maxage=20"),
            Some(10)
        );
    }

    #[test]
    fn parse_max_age_ignores_a_directive_that_is_not_a_number() {
        assert_eq!(
            CacheManager::parse_max_age("s-maxage=soon, max-age=60"),
            Some(60)
        );
        assert_eq!(
            CacheManager::parse_max_age("max-age=soon, s-maxage=10"),
            Some(10)
        );
        assert_eq!(
            CacheManager::parse_max_age("s-maxage=soon, max-age=soon"),
            None
        );
    }

    #[test]
    fn parse_max_age_leaves_out_every_value_that_is_not_a_number() {
        // A directive with such a value is read as if it were not there: the
        // other one is used, and with neither readable there is no lifetime.
        for suffix in ["=-1", "=1.5", "=5s", "=soon", "=", "", "=\"soon\""] {
            let s_maxage = format!("s-maxage{suffix}");
            let max_age = format!("max-age{suffix}");
            for list in [
                format!("{s_maxage}, max-age=60"),
                format!("max-age=60, {s_maxage}"),
            ] {
                assert_eq!(CacheManager::parse_max_age(&list), Some(60), "{list}");
            }
            for list in [
                format!("{max_age}, s-maxage=10"),
                format!("s-maxage=10, {max_age}"),
            ] {
                assert_eq!(CacheManager::parse_max_age(&list), Some(10), "{list}");
            }
            assert_eq!(CacheManager::parse_max_age(&s_maxage), None, "{s_maxage}");
            assert_eq!(CacheManager::parse_max_age(&max_age), None, "{max_age}");
            let both = format!("{s_maxage}, {max_age}");
            assert_eq!(CacheManager::parse_max_age(&both), None, "{both}");
        }
    }

    #[test]
    fn parse_max_age_reads_the_first_occurrence_that_is_a_number() {
        for (value, expected) in [
            ("max-age=soon, max-age=60", 60),
            ("max-age=, max-age=60, max-age=120", 60),
            ("s-maxage=soon, s-maxage=30, max-age=5", 30),
            ("max-age=5, s-maxage=soon, s-maxage=30", 30),
            ("s-maxage=\"soon\", s-maxage=\"30\", max-age=5", 30),
        ] {
            assert_eq!(
                CacheManager::parse_max_age(value),
                Some(expected),
                "{value}"
            );
        }
    }

    #[test]
    fn parse_max_age_skips_list_members_that_are_empty() {
        for value in ["max-age=60,, public", ", ,max-age=60,", "max-age=60,"] {
            assert_eq!(CacheManager::parse_max_age(value), Some(60), "{value}");
        }
        for value in ["", ",", " , ,"] {
            assert_eq!(CacheManager::parse_max_age(value), None, "{value:?}");
        }
    }

    #[test]
    fn parse_max_age_reads_a_quoted_value() {
        // RFC 9111 section 5.2: a recipient accepts both forms.
        for (value, expected) in [
            ("max-age=\"60\"", 60),
            ("s-maxage=\"60\"", 60),
            ("s-maxage=\"0\", max-age=3600", 0),
            ("max-age=3600, S-MaxAge=\"60\"", 60),
            ("max-age=\"3600\", s-maxage=\"60\"", 60),
            ("max-age=\"18446744073709551615\"", u64::MAX),
        ] {
            assert_eq!(
                CacheManager::parse_max_age(value),
                Some(expected),
                "{value}"
            );
        }
    }

    #[test]
    fn parse_max_age_undoes_a_quoted_pair() {
        // RFC 9110 section 5.6.4: `\x` in a quoted string stands for `x`.
        for (value, expected) in [
            ("s-maxage=\"\\0\", max-age=3600", Some(0)),
            ("max-age=\"\\6\\0\"", Some(60)),
            ("max-age=\"6\\0\"", Some(60)),
            // The closing quote is escaped, so the string is not closed; a
            // backslash at the end has nothing to stand for.
            ("max-age=\"60\\\"", None),
            ("max-age=\"60\\", None),
            // The quote that is escaped is the value, and not a number.
            ("max-age=\"\\\"\"", None),
            ("max-age=\"\\a\"", None),
        ] {
            assert_eq!(CacheManager::parse_max_age(value), expected, "{value}");
        }
    }

    #[test]
    fn parse_max_age_ignores_a_quoted_value_that_is_not_a_number() {
        // An opening quote that is not closed is not a number, and neither
        // are a closing quote alone, an empty string, or text in the quotes.
        for value in [
            "max-age=\"60",
            "max-age=60\"",
            "max-age=\"",
            "max-age=\"\"",
            "max-age=\"6\"0\"",
            "max-age=\"-1\"",
            "max-age=\"5s\"",
        ] {
            assert_eq!(CacheManager::parse_max_age(value), None, "{value}");
        }
    }

    #[test]
    fn parse_max_age_does_not_read_a_directive_inside_a_quoted_string() {
        for (value, expected) in [
            ("max-age=3600, ext=\"a, s-maxage=0, b\"", Some(3600)),
            ("ext=\"a, max-age=1\", s-maxage=7", Some(7)),
            ("ext=\"a, max-age=1\"", None),
            ("max-age=3600, ext=\"a\\\", s-maxage=0\"", Some(3600)),
            ("ext=\"s-maxage=0\", max-age=3600", Some(3600)),
        ] {
            assert_eq!(CacheManager::parse_max_age(value), expected, "{value}");
        }
    }

    #[test]
    fn parse_max_age_allows_spaces_around_the_equals_sign() {
        for value in ["max-age = 60", "max-age= 60", "max-age =60", " max-age=60 "] {
            assert_eq!(CacheManager::parse_max_age(value), Some(60), "{value}");
        }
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

    #[test]
    fn calculate_ttl_uses_s_maxage_when_both_are_present() {
        let manager = manager_with_default_ttl(600);
        for (cache_control, secs) in [
            ("max-age=60, s-maxage=3600", 3600),
            ("s-maxage=3600, max-age=60", 3600),
            ("max-age=3600, s-maxage=60", 60),
            ("Max-Age=3600, S-MaxAge=60", 60),
        ] {
            assert_eq!(
                manager.calculate_ttl("api", Some(cache_control)),
                Duration::from_secs(secs),
                "{cache_control}"
            );
        }
        // `s-maxage=0` ends freshness at once, whatever `max-age` says.
        assert_eq!(
            manager.calculate_ttl("api", Some("max-age=3600, s-maxage=0")),
            Duration::ZERO
        );
    }

    #[test]
    fn calculate_ttl_reads_directive_names_without_regard_to_case() {
        let manager = manager_with_default_ttl(600);
        for (cache_control, secs) in [
            ("Max-Age=60", 60),
            ("MAX-AGE=0", 0),
            ("S-MAXAGE=10", 10),
            ("Public, MAX-AGE=60", 60),
        ] {
            assert_eq!(
                manager.calculate_ttl("api", Some(cache_control)),
                Duration::from_secs(secs),
                "{cache_control}"
            );
        }
    }

    #[test]
    fn calculate_ttl_reads_a_quoted_lifetime() {
        let manager = manager_with_default_ttl(600);
        for (cache_control, secs) in [
            ("max-age=\"60\"", 60),
            ("max-age=3600, s-maxage=\"0\"", 0),
            ("s-maxage=\"30\", max-age=3600", 30),
        ] {
            assert_eq!(
                manager.calculate_ttl("api", Some(cache_control)),
                Duration::from_secs(secs),
                "{cache_control}"
            );
        }
    }

    #[test]
    fn calculate_ttl_uses_max_age_when_s_maxage_is_not_a_number_and_the_default_for_neither() {
        let manager = manager_with_default_ttl(600);
        for (cache_control, secs) in [
            ("s-maxage=soon, max-age=60", 60),
            ("max-age=60, s-maxage", 60),
            ("s-maxage=soon, max-age=soon", 600),
            ("s-maxage, max-age=", 600),
            ("public", 600),
        ] {
            assert_eq!(
                manager.calculate_ttl("api", Some(cache_control)),
                Duration::from_secs(secs),
                "{cache_control}"
            );
        }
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

    /// A response created at the epoch is older than any purge made now.
    const CREATED_LONG_AGO: SystemTime = SystemTime::UNIX_EPOCH;

    /// A purge made at the top level, for every host.
    fn everything() -> PurgeCoverage {
        PurgeCoverage::all_hosts(Scope::Global)
    }

    /// A response of a top-level route, stored for `example.com` and `url`.
    fn stored_at(url: &str, created_at: SystemTime) -> StoredResponse<'_> {
        StoredResponse {
            namespace: None,
            service: None,
            host: "example.com",
            url,
            created_at,
        }
    }

    /// `secs` seconds after the epoch, for purges and responses with a time
    /// of their own.
    fn t(secs: u64) -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(secs)
    }

    #[test]
    fn test_purge_single_entry() {
        let manager = CacheManager::new();

        // Purge a single path
        let count = manager.purge(&everything(), "/api/users/123");
        assert_eq!(count, 1);

        // Should have active purge entries
        assert!(manager.active_purge_count(&Scope::Global) > 0);

        // Should invalidate the matching entry
        assert!(manager.should_invalidate(&stored_at("/api/users/123", CREATED_LONG_AGO)));

        // Should not invalidate a non-matching entry
        assert!(!manager.should_invalidate(&stored_at("/api/users/456", CREATED_LONG_AGO)));

        // Clean up for next test
        manager.clear_purges();
    }

    #[test]
    fn test_purge_wildcard_pattern() {
        let manager = CacheManager::new();

        // Purge with wildcard pattern
        let count = manager.purge_wildcard(&everything(), "/api/users/*");
        assert_eq!(count, 1);

        // Should invalidate matching paths
        assert!(manager.should_invalidate(&stored_at("/api/users/123", CREATED_LONG_AGO)));
        assert!(manager.should_invalidate(&stored_at("/api/users/456", CREATED_LONG_AGO)));
        assert!(manager.should_invalidate(&stored_at("/api/users/abc", CREATED_LONG_AGO)));

        // Should not invalidate non-matching paths
        assert!(!manager.should_invalidate(&stored_at("/api/posts/123", CREATED_LONG_AGO)));
        assert!(!manager.should_invalidate(&stored_at("/api/users", CREATED_LONG_AGO))); // No trailing /

        manager.clear_purges();
    }

    #[test]
    fn test_purge_double_wildcard() {
        let manager = CacheManager::new();

        // Purge with ** pattern (matches anything including /)
        let count = manager.purge_wildcard(&everything(), "/api/**");
        assert_eq!(count, 1);

        // Should match any path under /api/
        assert!(manager.should_invalidate(&stored_at("/api/users/123", CREATED_LONG_AGO)));
        assert!(manager.should_invalidate(&stored_at("/api/posts/456/comments", CREATED_LONG_AGO)));
        assert!(manager.should_invalidate(&stored_at("/api/deep/nested/path", CREATED_LONG_AGO)));

        // Should not match other paths
        assert!(!manager.should_invalidate(&stored_at("/other/path", CREATED_LONG_AGO)));

        manager.clear_purges();
    }

    #[test]
    fn an_exact_purge_names_a_path_without_a_query() {
        let manager = CacheManager::new();
        manager.purge_at(&everything(), "/p", t(100));

        assert!(manager.should_invalidate(&stored_at("/p", t(1))));
        // The entries of the same path with a query are other entries.
        assert!(!manager.should_invalidate(&stored_at("/p?x=1", t(1))));
        assert!(!manager.should_invalidate(&stored_at("/p?", t(1))));
        // Neither a longer path nor a shorter one is the URL.
        assert!(!manager.should_invalidate(&stored_at("/p/a", t(1))));
        assert!(!manager.should_invalidate(&stored_at("/pp", t(1))));
        assert!(!manager.should_invalidate(&stored_at("/", t(1))));
    }

    #[test]
    fn an_exact_purge_names_a_path_with_a_query() {
        let manager = CacheManager::new();
        manager.purge_at(&everything(), "/p?x=1", t(100));

        assert!(manager.should_invalidate(&stored_at("/p?x=1", t(1))));
        assert!(!manager.should_invalidate(&stored_at("/p?x=2", t(1))));
        assert!(!manager.should_invalidate(&stored_at("/p?x=1&y=2", t(1))));
        assert!(!manager.should_invalidate(&stored_at("/p", t(1))));
        assert!(!manager.should_invalidate(&stored_at("/q?x=1", t(1))));
    }

    #[test]
    fn an_exact_purge_of_an_empty_query_is_not_a_purge_of_no_query() {
        let manager = CacheManager::new();
        manager.purge_at(&everything(), "/p?", t(100));

        assert!(manager.should_invalidate(&stored_at("/p?", t(1))));
        assert!(!manager.should_invalidate(&stored_at("/p", t(1))));
    }

    /// The URL is compared as it is, so a `:` or a bracket in it, as in an
    /// IPv6 literal, does not change where the path ends, and the
    /// percent-encoding is not normalized.
    #[test]
    fn an_exact_purge_compares_urls_as_they_are_written() {
        let manager = CacheManager::new();
        manager.purge_at(&everything(), "/a:b/[::1]:80?host=[::1]:80", t(100));
        manager.purge_at(&everything(), "/a%2Fb", t(100));

        assert!(manager.should_invalidate(&stored_at("/a:b/[::1]:80?host=[::1]:80", t(1))));
        assert!(!manager.should_invalidate(&stored_at("/[::1]:80?host=[::1]:80", t(1))));
        assert!(!manager.should_invalidate(&stored_at("/a:b/[::1]:80", t(1))));
        assert!(manager.should_invalidate(&stored_at("/a%2Fb", t(1))));
        assert!(!manager.should_invalidate(&stored_at("/a%2fb", t(1))));
        assert!(!manager.should_invalidate(&stored_at("/a/b", t(1))));
    }

    #[test]
    fn the_url_of_a_request_is_its_path_and_query_as_sent() {
        let url = |target: &str| {
            let uri: http::Uri = target.parse().unwrap();
            request_url(&uri).to_string()
        };
        assert_eq!(url("/p"), "/p");
        assert_eq!(url("/p?x=1"), "/p?x=1");
        assert_eq!(url("/p?"), "/p?");
        assert_eq!(url("/p?a=b?c"), "/p?a=b?c");
        assert_eq!(url("http://[::1]:8080/p?x=1"), "/p?x=1");
        assert_eq!(url("/a%2Fb"), "/a%2Fb");
        assert_eq!(url("http://example.com"), "/");
    }

    #[test]
    fn a_wildcard_purge_matches_the_path_and_the_path_with_its_query() {
        let manager = CacheManager::new();
        manager.purge_wildcard_at(&everything(), "/p*", t(100));

        assert!(manager.should_invalidate(&stored_at("/p", t(1))));
        assert!(manager.should_invalidate(&stored_at("/p?x=1", t(1))));
        assert!(manager.should_invalidate(&stored_at("/pq?x=1", t(1))));
        // `*` does not cross a `/` of the path.
        assert!(!manager.should_invalidate(&stored_at("/p/a", t(1))));
        assert!(!manager.should_invalidate(&stored_at("/q?x=1", t(1))));
    }

    #[test]
    fn a_wildcard_purge_can_name_the_query() {
        let manager = CacheManager::new();
        manager.purge_wildcard_at(&everything(), "/p?x=*", t(100));

        assert!(manager.should_invalidate(&stored_at("/p?x=1", t(1))));
        assert!(manager.should_invalidate(&stored_at("/p?x=", t(1))));
        assert!(!manager.should_invalidate(&stored_at("/p?y=1", t(1))));
        // The pattern needs a query to match.
        assert!(!manager.should_invalidate(&stored_at("/p", t(1))));
    }

    #[test]
    fn a_wildcard_purge_without_wildcards_covers_the_entries_with_a_query_too() {
        let manager = CacheManager::new();
        manager.purge_wildcard_at(&everything(), "/p", t(100));

        assert!(manager.should_invalidate(&stored_at("/p", t(1))));
        assert!(manager.should_invalidate(&stored_at("/p?x=1", t(1))));
        assert!(!manager.should_invalidate(&stored_at("/p/a", t(1))));
    }

    #[test]
    fn a_double_wildcard_purge_crosses_slashes_in_the_path_and_the_query() {
        let manager = CacheManager::new();
        manager.purge_wildcard_at(&everything(), "/a/**", t(100));

        assert!(manager.should_invalidate(&stored_at("/a/b/c?next=/x/y", t(1))));
        assert!(!manager.should_invalidate(&stored_at("/b/c?next=/a/y", t(1))));
    }

    #[test]
    fn a_response_created_before_a_purge_is_invalidated_and_one_created_after_is_not() {
        let manager = CacheManager::new();
        manager.purge_at(&everything(), "/p", t(100));
        manager.purge_wildcard_at(&everything(), "/w/*", t(100));

        for url in ["/p", "/w/a?x=1"] {
            assert!(manager.should_invalidate(&stored_at(url, t(99))), "{url}");
            // At the very time of the purge, the response is taken as older.
            assert!(manager.should_invalidate(&stored_at(url, t(100))), "{url}");
            assert!(!manager.should_invalidate(&stored_at(url, t(101))), "{url}");
        }
    }

    #[test]
    fn a_purge_applies_only_to_responses_created_before_it_whatever_the_other_purges() {
        let manager = CacheManager::new();
        manager.purge_at(&everything(), "/old", t(10));
        manager.purge_at(&everything(), "/new", t(200));
        manager.purge_wildcard_at(&everything(), "/w/*", t(300));

        // Created at 100: after the purge of /old, before the others.
        assert!(!manager.should_invalidate(&stored_at("/old", t(100))));
        assert!(manager.should_invalidate(&stored_at("/new", t(100))));
        assert!(manager.should_invalidate(&stored_at("/w/a", t(100))));
        // Created at 250: after /new, before the wildcard.
        assert!(!manager.should_invalidate(&stored_at("/new", t(250))));
        assert!(manager.should_invalidate(&stored_at("/w/a", t(250))));
        // Created at 400: after every purge.
        assert!(!manager.should_invalidate(&stored_at("/w/a", t(400))));
    }

    /// Two purges of one URL at the same moment: the one with the later time
    /// can be recorded first, and its time must not be lost.
    #[test]
    fn purging_a_url_again_with_an_earlier_time_keeps_the_later_one() {
        let manager = CacheManager::new();
        for at in [200, 100] {
            manager.purge_at(&everything(), "/p", t(at));
            manager.purge_wildcard_at(&everything(), "/w/*", t(at));
        }
        for url in ["/p", "/w/a"] {
            assert!(manager.should_invalidate(&stored_at(url, t(200))), "{url}");
            assert!(!manager.should_invalidate(&stored_at(url, t(201))), "{url}");
        }
        assert_eq!(manager.active_purge_count(&Scope::Global), 2);
        assert_eq!(manager.purges.read().global.exact_by_age.len(), 1);
    }

    #[test]
    fn purging_a_url_again_replaces_the_time_of_its_purge() {
        let manager = CacheManager::new();
        manager.purge_at(&everything(), "/p", t(100));
        assert!(!manager.should_invalidate(&stored_at("/p", t(150))));

        manager.purge_at(&everything(), "/p", t(200));
        assert!(manager.should_invalidate(&stored_at("/p", t(150))));
        assert_eq!(manager.active_purge_count(&Scope::Global), 1);

        manager.purge_wildcard_at(&everything(), "/w/*", t(100));
        manager.purge_wildcard_at(&everything(), "/w/*", t(200));
        assert!(manager.should_invalidate(&stored_at("/w/a", t(150))));
        assert_eq!(manager.active_purge_count(&Scope::Global), 2);
    }

    /// The purge of 60 seconds ago stood for 60 seconds, and only on a hit.
    /// Now the time that decides is the one of the response, however long
    /// after the purge it is requested.
    #[test]
    fn a_purge_applies_to_a_response_requested_long_after_it() {
        let manager = CacheManager::new();
        let day = Duration::from_secs(24 * 60 * 60);
        let now = SystemTime::now();
        manager.purge_at(&everything(), "/p", now - day);
        manager.purge_wildcard_at(&everything(), "/w/*", now - day);

        assert!(manager.should_invalidate(&stored_at("/p", now - 2 * day)));
        assert!(manager.should_invalidate(&stored_at("/w/a", now - 2 * day)));
        assert!(!manager.should_invalidate(&stored_at("/p", now)));
        assert_eq!(manager.active_purge_count(&Scope::Global), 2);
    }

    #[test]
    fn nothing_is_invalidated_without_a_purge() {
        let manager = CacheManager::new();
        assert!(!manager.should_invalidate(&stored_at("/p", CREATED_LONG_AGO)));
        assert_eq!(manager.active_purge_count(&Scope::Global), 0);
    }

    /// Records are dropped oldest first, and everything created before the
    /// newest one dropped counts as purged.
    #[test]
    fn dropping_exact_purges_for_the_limit_purges_what_was_created_before_them() {
        let manager = CacheManager::new();
        for i in 0..MAX_EXACT_PURGES as u64 {
            manager.purge_at(&everything(), &format!("/p/{i}"), t(1_000 + i));
        }
        assert_eq!(manager.active_purge_count(&Scope::Global), MAX_EXACT_PURGES);
        // No record is dropped yet: an unrelated URL created before them all
        // is not purged.
        assert!(!manager.should_invalidate(&stored_at("/other", t(1))));

        // Purging a URL that is held again drops nothing.
        manager.purge_at(&everything(), "/p/0", t(2_000_000));
        assert_eq!(manager.active_purge_count(&Scope::Global), MAX_EXACT_PURGES);
        assert!(!manager.should_invalidate(&stored_at("/other", t(1))));

        // Another URL drops the purge made longest ago, which is now /p/1, at
        // 1,001 seconds.
        manager.purge_at(&everything(), "/p/new", t(2_000_001));
        assert_eq!(manager.active_purge_count(&Scope::Global), MAX_EXACT_PURGES);
        assert!(manager.should_invalidate(&stored_at("/p/new", t(1))));
        // The dropped purge still purges what it purged, as part of the floor.
        assert!(manager.should_invalidate(&stored_at("/p/1", t(1_001))));
        // So does every response created before the floor, whatever its URL.
        assert!(manager.should_invalidate(&stored_at("/other", t(1_001))));
        assert!(manager.should_invalidate(&stored_at("/other", t(1))));
        // Not a response created after it: that one is newer than the purge it
        // could have been purged by.
        assert!(!manager.should_invalidate(&stored_at("/other", t(1_002))));
        assert!(!manager.should_invalidate(&stored_at("/p/1", t(1_002))));
        // The records that are kept still apply.
        assert!(manager.should_invalidate(&stored_at("/p/5", t(1_004))));
        assert!(!manager.should_invalidate(&stored_at("/p/5", t(1_006))));
        assert!(!manager.should_invalidate(&stored_at("/p/6", t(1_007))));
    }

    #[test]
    fn the_floor_is_the_newest_purge_dropped() {
        let manager = CacheManager::new();
        for i in 0..MAX_EXACT_PURGES as u64 {
            manager.purge_at(&everything(), &format!("/p/{i}"), t(1_000 + i));
        }
        manager.purge_at(&everything(), "/new/1", t(100_000));
        manager.purge_at(&everything(), "/new/2", t(100_001));
        // /p/0 and /p/1 are dropped; the floor is the time of /p/1.
        assert!(manager.should_invalidate(&stored_at("/other", t(1_001))));
        assert!(!manager.should_invalidate(&stored_at("/other", t(1_002))));
    }

    #[test]
    fn dropping_wildcard_purges_for_the_limit_purges_what_was_created_before_them() {
        let manager = CacheManager::new();
        for i in 0..MAX_WILDCARD_PURGES as u64 {
            manager.purge_wildcard_at(&everything(), &format!("/w{i}/*"), t(1_000 + i));
        }
        assert_eq!(
            manager.active_purge_count(&Scope::Global),
            MAX_WILDCARD_PURGES
        );
        assert!(!manager.should_invalidate(&stored_at("/other", t(1))));

        manager.purge_wildcard_at(&everything(), "/new/*", t(60_000));
        assert_eq!(
            manager.active_purge_count(&Scope::Global),
            MAX_WILDCARD_PURGES
        );
        assert!(manager.should_invalidate(&stored_at("/new/a", t(1))));
        // /w0/* was dropped, at 1,000 seconds.
        assert!(manager.should_invalidate(&stored_at("/w0/a", t(1_000))));
        assert!(manager.should_invalidate(&stored_at("/other", t(1_000))));
        assert!(!manager.should_invalidate(&stored_at("/w0/a", t(1_001))));
        assert!(!manager.should_invalidate(&stored_at("/other", t(1_001))));
        assert!(manager.should_invalidate(&stored_at("/w1/a", t(1_001))));
    }

    fn namespace(id: &str) -> Scope {
        Scope::Namespace(id.to_string())
    }

    fn service(namespace: &str, id: &str) -> Scope {
        Scope::Service {
            namespace: namespace.to_string(),
            service: id.to_string(),
        }
    }

    /// The response of [`stored_at`], stored for `host`.
    fn for_host<'a>(host: &'a str, url: &'a str, created_at: SystemTime) -> StoredResponse<'a> {
        StoredResponse {
            host,
            ..stored_at(url, created_at)
        }
    }

    /// The response of [`stored_at`], stored for a route of `scope`.
    fn in_scope<'a>(scope: &'a Scope, url: &'a str, created_at: SystemTime) -> StoredResponse<'a> {
        StoredResponse {
            namespace: scope.namespace(),
            service: scope.service(),
            ..stored_at(url, created_at)
        }
    }

    /// A purge takes its time before it takes the lock, so one scope can
    /// record an older purge after another scope recorded a newer one.
    #[test]
    fn an_older_purge_recorded_later_in_another_scope_hides_no_newer_one() {
        let manager = CacheManager::new();
        let (blog, shop) = (namespace("blog"), namespace("shop"));
        manager.purge_at(&PurgeCoverage::all_hosts(blog.clone()), "/p", t(200));
        manager.purge_at(&PurgeCoverage::all_hosts(shop.clone()), "/p", t(100));

        for (scope, purged_at) in [(&blog, 200), (&shop, 100)] {
            assert!(manager.should_invalidate(&in_scope(scope, "/p", t(purged_at))));
            assert!(!manager.should_invalidate(&in_scope(scope, "/p", t(purged_at + 1))));
        }
    }

    #[test]
    fn a_purge_for_a_host_leaves_the_entries_of_other_hosts() {
        let manager = CacheManager::new();
        let a = PurgeCoverage::host(Scope::Global, "a.example");
        manager.purge_at(&a, "/p", t(100));
        manager.purge_wildcard_at(&a, "/w/*", t(100));

        for url in ["/p", "/w/1"] {
            assert!(manager.should_invalidate(&for_host("a.example", url, t(1))));
            for other in ["b.example", "www.a.example", "example", ""] {
                assert!(
                    !manager.should_invalidate(&for_host(other, url, t(1))),
                    "{other}{url}"
                );
            }
        }
    }

    #[test]
    fn a_purge_for_every_host_covers_each_of_them() {
        let manager = CacheManager::new();
        manager.purge_at(&everything(), "/p", t(100));
        manager.purge_wildcard_at(&everything(), "/w/*", t(100));

        for host in ["a.example", "B.example:8080", "[::1]:80", ""] {
            for url in ["/p", "/w/1"] {
                assert!(
                    manager.should_invalidate(&for_host(host, url, t(1))),
                    "{host}{url}"
                );
            }
        }
    }

    /// The host of a purge and the host of an entry are compared as the cache
    /// key compares them.
    #[test]
    fn a_purge_normalizes_its_host_as_the_cache_key_does() {
        let spellings = [
            "example.com",
            "Example.COM:80",
            "example.com.",
            "EXAMPLE.com",
        ];
        for purged in spellings {
            let manager = CacheManager::new();
            let coverage = PurgeCoverage::host(Scope::Global, purged);
            assert_eq!(coverage.host_name(), Some("example.com"));
            manager.purge_at(&coverage, "/p", t(100));
            for stored in spellings {
                assert!(
                    manager.should_invalidate(&for_host(stored, "/p", t(1))),
                    "{purged} {stored}"
                );
            }
        }

        let manager = CacheManager::new();
        let ipv6 = PurgeCoverage::host(Scope::Global, "[2001:DB8::1]:8080");
        manager.purge_at(&ipv6, "/p", t(100));
        assert!(manager.should_invalidate(&for_host("[2001:db8::1]", "/p", t(1))));
        assert!(!manager.should_invalidate(&for_host("[2001:db8::2]", "/p", t(1))));
    }

    /// A request without a host has an entry of its own, and a purge without
    /// one covers that entry, not those of every host.
    #[test]
    fn a_purge_without_a_host_is_not_a_purge_for_every_host() {
        let manager = CacheManager::new();
        manager.purge_at(&PurgeCoverage::host(Scope::Global, ""), "/p", t(100));

        assert!(manager.should_invalidate(&for_host("", "/p", t(1))));
        assert!(!manager.should_invalidate(&for_host("example.com", "/p", t(1))));
    }

    #[test]
    fn purges_of_one_url_for_different_hosts_are_kept_apart() {
        let manager = CacheManager::new();
        let a = PurgeCoverage::host(Scope::Global, "a.example");
        let b = PurgeCoverage::host(Scope::Global, "b.example");
        for (coverage, at) in [(&a, 100), (&b, 200), (&everything(), 50)] {
            manager.purge_at(coverage, "/p", t(at));
            manager.purge_wildcard_at(coverage, "/w/*", t(at));
        }
        assert_eq!(manager.active_purge_count(&Scope::Global), 6);

        for url in ["/p", "/w/1"] {
            assert!(!manager.should_invalidate(&for_host("a.example", url, t(150))));
            assert!(manager.should_invalidate(&for_host("b.example", url, t(150))));
            assert!(!manager.should_invalidate(&for_host("c.example", url, t(150))));
            assert!(manager.should_invalidate(&for_host("c.example", url, t(50))));
        }

        // Again for a host: its record is replaced, the others stay.
        manager.purge_at(&a, "/p", t(300));
        manager.purge_wildcard_at(&a, "/w/*", t(300));
        assert_eq!(manager.active_purge_count(&Scope::Global), 6);
        for url in ["/p", "/w/1"] {
            assert!(manager.should_invalidate(&for_host("a.example", url, t(250))));
            assert!(!manager.should_invalidate(&for_host("b.example", url, t(250))));
        }
    }

    #[test]
    fn a_purge_for_a_host_over_the_limit_is_not_recorded() {
        let manager = CacheManager::new();
        let longest = "a".repeat(MAX_PURGE_HOST_BYTES);
        let longer = "a".repeat(MAX_PURGE_HOST_BYTES + 1);

        let coverage = PurgeCoverage::host(Scope::Global, &longer);
        assert_eq!(manager.purge(&coverage, "/p"), 0);
        assert_eq!(manager.purge_wildcard(&coverage, "/p/*"), 0);
        assert_eq!(manager.active_purge_count(&Scope::Global), 0);

        // The port is not part of the host that is recorded.
        let coverage = PurgeCoverage::host(Scope::Global, &format!("{longest}:8080"));
        assert_eq!(manager.purge(&coverage, "/p"), 1);
        assert_eq!(manager.purge_wildcard(&coverage, "/p/*"), 1);
    }

    /// Each purge covers the entries of its own scope and of the scopes
    /// inside it.
    #[test]
    fn a_purge_covers_the_scope_it_is_made_in_and_the_scopes_inside_it() {
        let scopes = [
            Scope::Global,
            namespace("shop"),
            service("shop", "api"),
            service("shop", "web"),
            namespace("blog"),
            service("blog", "api"),
        ];
        for purged in &scopes {
            let manager = CacheManager::new();
            let coverage = PurgeCoverage::all_hosts(purged.clone());
            manager.purge_at(&coverage, "/p", t(100));
            manager.purge_wildcard_at(&coverage, "/w/**", t(100));
            for stored in &scopes {
                let covered = stored.chain().contains(purged);
                for url in ["/p", "/w/1"] {
                    assert_eq!(
                        manager.should_invalidate(&in_scope(stored, url, t(1))),
                        covered,
                        "a purge in {purged}, an entry in {stored}"
                    );
                }
            }
        }
    }

    #[test]
    fn a_purge_in_a_namespace_is_limited_to_its_host_too() {
        let manager = CacheManager::new();
        let shop = namespace("shop");
        manager.purge_at(
            &PurgeCoverage::host(shop.clone(), "a.example"),
            "/p",
            t(100),
        );

        let entry = |scope, host| StoredResponse {
            host,
            ..in_scope(scope, "/p", t(1))
        };
        assert!(manager.should_invalidate(&entry(&shop, "a.example")));
        assert!(!manager.should_invalidate(&entry(&shop, "b.example")));
        assert!(!manager.should_invalidate(&entry(&Scope::Global, "a.example")));
    }

    /// Purges past the limit of one scope refetch what that scope covers, and
    /// leave the other entries and the records of every other scope.
    #[test]
    fn purges_past_the_limit_stay_in_their_scope() {
        let shop = namespace("shop");
        let api = service("shop", "api");
        let blog = namespace("blog");
        for flooded in [&shop, &api] {
            for wildcard in [false, true] {
                let manager = CacheManager::new();
                let kept = PurgeCoverage::all_hosts(blog.clone());
                manager.purge_at(&kept, "/kept", t(10));

                let coverage = PurgeCoverage::all_hosts(flooded.clone());
                let limit = if wildcard {
                    MAX_WILDCARD_PURGES
                } else {
                    MAX_EXACT_PURGES
                };
                for i in 0..=limit as u64 {
                    if wildcard {
                        manager.purge_wildcard_at(&coverage, &format!("/{i}/*"), t(1_000 + i));
                    } else {
                        manager.purge_at(&coverage, &format!("/{i}"), t(1_000 + i));
                    }
                }
                assert_eq!(manager.active_purge_count(flooded), limit);
                assert_eq!(manager.active_purge_count(&blog), 1);

                assert_eq!(
                    manager.invalidation_reason(&in_scope(&api, "/other", t(1_000))),
                    Some(InvalidationReason::DroppedPurges)
                );
                assert_eq!(
                    manager.should_invalidate(&in_scope(&shop, "/other", t(1_000))),
                    flooded == &shop
                );
                for untouched in [&Scope::Global, &blog, &service("shop", "web")] {
                    if untouched.chain().contains(flooded) {
                        continue;
                    }
                    assert!(
                        !manager.should_invalidate(&in_scope(untouched, "/other", t(1_000))),
                        "{flooded} past the limit, an entry in {untouched}"
                    );
                }
                assert!(manager.should_invalidate(&in_scope(&blog, "/kept", t(1))));
            }
        }
    }

    /// The limit counts the purges of a scope, whatever their hosts, and the
    /// hosts of dropped purges are not kept.
    #[test]
    fn the_limit_on_exact_purges_counts_the_purges_of_every_host() {
        let manager = CacheManager::new();
        for i in 0..MAX_EXACT_PURGES as u64 {
            let coverage = PurgeCoverage::host(Scope::Global, &format!("h{i}.example"));
            manager.purge_at(&coverage, "/p", t(1_000 + i));
        }
        assert_eq!(manager.active_purge_count(&Scope::Global), MAX_EXACT_PURGES);
        assert!(!manager.should_invalidate(&stored_at("/other", t(1))));

        manager.purge_at(&everything(), "/new", t(100_000));
        manager.purge_at(&everything(), "/newer", t(100_001));
        assert_eq!(manager.active_purge_count(&Scope::Global), MAX_EXACT_PURGES);
        assert!(manager.should_invalidate(&stored_at("/other", t(1_001))));
        assert!(!manager.should_invalidate(&stored_at("/other", t(1_002))));

        let purges = manager.purges.read();
        let records = &purges.global;
        assert_eq!(records.exact.len(), 2);
        assert_eq!(records.exact_by_host.len(), MAX_EXACT_PURGES - 2);
        assert!(!records.exact_by_host.contains_key("h1.example"));
        assert!(records.exact_by_host.contains_key("h2.example"));
    }

    /// The scopes of a configuration, as `ZentinelProxy::purge_scopes` lists
    /// them.
    fn scopes<const N: usize>(listed: [&Scope; N]) -> HashSet<Scope> {
        listed.into_iter().cloned().collect()
    }

    /// A reload keeps the purges of the scopes it takes out until the routes
    /// of the configuration before are no longer selected, then drops them.
    /// A response of such a scope that a request matched to an old route
    /// still looks up counts as purged if any purge is newer than it.
    #[test]
    fn the_purges_of_a_scope_a_reload_takes_out_are_dropped() {
        let manager = CacheManager::new();
        let shop = namespace("shop");
        let api = service("shop", "api");
        let blog = namespace("blog");
        let all = scopes([&shop, &api, &blog]);
        assert!(manager.add_listed_purge_scopes_at(&all, t(1)).is_empty());
        for (scope, at) in [
            (&Scope::Global, 10),
            (&shop, 100),
            (&api, 200),
            (&blog, 300),
        ] {
            let coverage = PurgeCoverage::host(scope.clone(), "a.example");
            manager.purge_at(&coverage, "/p", t(at - 5));
            manager.purge_wildcard_at(&coverage, "/w/*", t(at));
        }

        // The service goes, its namespace stays. Until the routes swap, it is
        // still listed and keeps its purges.
        let without_api = scopes([&shop, &blog]);
        assert!(manager
            .add_listed_purge_scopes_at(&without_api, t(400))
            .is_empty());
        assert_eq!(manager.active_purge_count(&api), 2);
        assert_eq!(
            manager.invalidation_reason(&in_scope(&api, "/other", t(250))),
            None
        );
        assert_eq!(manager.remove_unlisted_purge_scopes(&without_api), 2);
        assert!(manager.purges.read().records(&api).is_none());
        assert_eq!(
            manager.invalidation_reason(&in_scope(&api, "/other", t(250))),
            Some(InvalidationReason::ScopeRemoved)
        );
        assert!(!manager.should_invalidate(&in_scope(&api, "/other", t(301))));
        for kept in [&Scope::Global, &shop, &blog] {
            assert_eq!(manager.active_purge_count(kept), 2, "{kept}");
            assert!(!manager.should_invalidate(&in_scope(kept, "/other", t(1))));
        }

        // A purge made on a route of the service as it goes is recorded, and
        // dropped with the namespace.
        manager.purge_at(&PurgeCoverage::all_hosts(api.clone()), "/late", t(450));
        assert_eq!(manager.active_purge_count(&api), 1);
        let only_blog = scopes([&blog]);
        assert!(manager
            .add_listed_purge_scopes_at(&only_blog, t(500))
            .is_empty());
        assert_eq!(manager.remove_unlisted_purge_scopes(&only_blog), 3);
        assert!(!manager.purges.read().namespaces.contains_key("shop"));
        assert_eq!(
            manager.invalidation_reason(&in_scope(&shop, "/other", t(1))),
            Some(InvalidationReason::ScopeRemoved)
        );
        for kept in [&Scope::Global, &blog] {
            assert_eq!(manager.active_purge_count(kept), 2, "{kept}");
        }
    }

    /// A namespace or service that a reload adds counts every response
    /// created before the reload as purged: one stored when an earlier
    /// configuration had it may have been purged then. The first
    /// configuration adds nothing.
    #[test]
    fn a_scope_a_reload_adds_starts_with_every_earlier_response_purged() {
        let manager = CacheManager::new();
        let shop = namespace("shop");
        let api = service("shop", "api");
        let web = service("shop", "web");
        let blog = namespace("blog");
        let added = |listed: &HashSet<Scope>, at: u64| -> HashSet<Scope> {
            manager
                .add_listed_purge_scopes_at(listed, t(at))
                .into_iter()
                .collect()
        };
        assert!(added(&scopes([&blog]), 10).is_empty());
        assert!(!manager.should_invalidate(&in_scope(&blog, "/p", t(1))));

        let all = scopes([&shop, &api, &blog]);
        assert_eq!(added(&all, 100), scopes([&shop, &api]));
        manager.remove_unlisted_purge_scopes(&all);
        for scope in [&shop, &api] {
            assert_eq!(
                manager.invalidation_reason(&in_scope(scope, "/p", t(100))),
                Some(InvalidationReason::ScopeAdded),
                "{scope}"
            );
            assert!(!manager.should_invalidate(&in_scope(scope, "/p", t(101))));
        }
        for kept in [&Scope::Global, &blog] {
            assert!(!manager.should_invalidate(&in_scope(kept, "/p", t(1))));
        }

        // The same configuration again adds nothing.
        assert!(added(&all, 200).is_empty());
        assert!(!manager.should_invalidate(&in_scope(&shop, "/p", t(150))));

        // A purge made after the reload counts for itself.
        manager.purge_at(&PurgeCoverage::all_hosts(shop.clone()), "/p", t(300));
        assert_eq!(
            manager.invalidation_reason(&in_scope(&shop, "/p", t(250))),
            Some(InvalidationReason::Exact)
        );
        assert!(!manager.should_invalidate(&in_scope(&shop, "/other", t(250))));

        // A service added on its own, in a namespace that stays.
        let with_web = scopes([&shop, &api, &web, &blog]);
        assert_eq!(added(&with_web, 350), scopes([&web]));
        assert_eq!(
            manager.invalidation_reason(&in_scope(&web, "/other", t(340))),
            Some(InvalidationReason::ScopeAdded)
        );
        assert!(!manager.should_invalidate(&in_scope(&api, "/other", t(340))));

        // Taken out and put back, the namespace starts again from the reload
        // that adds it, and nothing it held is kept.
        let only_blog = scopes([&blog]);
        assert!(added(&only_blog, 400).is_empty());
        assert_eq!(manager.remove_unlisted_purge_scopes(&only_blog), 1);
        manager.purge_at(&PurgeCoverage::all_hosts(shop.clone()), "/late", t(450));
        assert_eq!(added(&all, 500), scopes([&shop, &api]));
        assert_eq!(manager.active_purge_count(&shop), 0);
        assert_eq!(
            manager.invalidation_reason(&in_scope(&shop, "/other", t(460))),
            Some(InvalidationReason::ScopeAdded)
        );
        assert!(!manager.should_invalidate(&in_scope(&shop, "/late", t(501))));
    }

    #[test]
    fn the_reason_tells_a_matching_purge_from_the_dropped_ones() {
        let manager = CacheManager::new();
        assert_eq!(manager.invalidation_reason(&stored_at("/p", t(1))), None);

        manager.purge_at(&everything(), "/p", t(100));
        manager.purge_wildcard_at(&everything(), "/w/*", t(100));
        assert_eq!(
            manager.invalidation_reason(&stored_at("/p", t(1))),
            Some(InvalidationReason::Exact)
        );
        assert_eq!(
            manager.invalidation_reason(&stored_at("/w/a", t(1))),
            Some(InvalidationReason::Wildcard)
        );
        assert_eq!(manager.invalidation_reason(&stored_at("/p", t(101))), None);
        assert_eq!(InvalidationReason::Exact.as_str(), "exact");
        assert_eq!(InvalidationReason::Wildcard.as_str(), "wildcard");
        assert_eq!(InvalidationReason::DroppedPurges.as_str(), "dropped_purges");
        assert_eq!(InvalidationReason::ScopeAdded.as_str(), "scope_added");
        assert_eq!(InvalidationReason::ScopeRemoved.as_str(), "scope_removed");

        for i in 0..MAX_EXACT_PURGES as u64 {
            manager.purge_at(&everything(), &format!("/q/{i}"), t(1_000 + i));
        }
        // The first purge made is dropped (/p at 100): its floor is reported
        // for any URL, even one that no purge names.
        assert_eq!(
            manager.invalidation_reason(&stored_at("/other", t(1))),
            Some(InvalidationReason::DroppedPurges)
        );
        assert_eq!(
            manager.invalidation_reason(&stored_at("/p", t(1))),
            Some(InvalidationReason::DroppedPurges)
        );
        // Created after the floor, a purge that is still kept is reported as
        // itself.
        assert_eq!(
            manager.invalidation_reason(&stored_at("/q/5", t(1_004))),
            Some(InvalidationReason::Exact)
        );
    }

    #[test]
    fn a_purge_url_over_the_limit_is_refused_and_nothing_is_recorded() {
        let manager = CacheManager::with_private_purge_counters();
        let at_limit = format!("/{}", "a".repeat(MAX_PURGE_URL_BYTES - 1));
        let over_limit = format!("{at_limit}a");
        assert_eq!(at_limit.len(), MAX_PURGE_URL_BYTES);

        assert_eq!(manager.purge_at(&everything(), &over_limit, t(100)), 0);
        assert_eq!(manager.active_purge_count(&Scope::Global), 0);
        assert!(!manager.should_invalidate(&stored_at(&over_limit, t(1))));
        assert_eq!(counted(&manager, Counter::Recorded, "exact"), 0);

        assert_eq!(manager.purge_at(&everything(), &at_limit, t(100)), 1);
        assert!(manager.should_invalidate(&stored_at(&at_limit, t(1))));
    }

    #[test]
    fn a_glob_over_the_limit_is_refused_and_nothing_is_recorded() {
        let manager = CacheManager::with_private_purge_counters();
        let at_limit = "a".repeat(MAX_PURGE_URL_BYTES);

        assert_eq!(
            manager.purge_wildcard_at(&everything(), &format!("{at_limit}a"), t(100)),
            0
        );
        assert_eq!(manager.active_purge_count(&Scope::Global), 0);
        assert_eq!(counted(&manager, Counter::Recorded, "wildcard"), 0);

        // The longest glob that is not refused for its length is recorded.
        assert_eq!(
            manager.purge_wildcard_at(&everything(), &at_limit, t(100)),
            1
        );
        assert!(manager.should_invalidate(&stored_at(&at_limit, t(1))));
    }

    /// A regex of the glob was limited to 256 KiB, which refused a glob of
    /// more than about 250 `?` or `**`. Matching without a regex needs no
    /// such limit.
    #[test]
    fn a_glob_of_any_wildcards_within_the_length_is_recorded() {
        let a = |n: usize| format!("/{}", "a".repeat(n));
        let stars = (MAX_PURGE_URL_BYTES - 1) / 3;
        for (glob, purged, kept) in [
            // Any URL of 4096 characters.
            (
                format!("/{}", "?".repeat(MAX_PURGE_URL_BYTES - 1)),
                vec![a(MAX_PURGE_URL_BYTES - 1)],
                vec![a(stars), a(MAX_PURGE_URL_BYTES)],
            ),
            // Any URL with 1365 `a` after its first `/`, across slashes.
            (
                format!("/{}", "**a".repeat(stars)),
                vec![a(stars), format!("/{}", "x/a".repeat(stars))],
                vec![a(stars - 1), format!("/{}", "x/b".repeat(stars))],
            ),
        ] {
            let manager = CacheManager::with_private_purge_counters();
            assert_eq!(manager.purge_wildcard_at(&everything(), &glob, t(100)), 1);
            assert_eq!(counted(&manager, Counter::Recorded, "wildcard"), 1);
            for url in &purged {
                assert!(manager.should_invalidate(&stored_at(url, t(1))));
            }
            for url in &kept {
                assert!(!manager.should_invalidate(&stored_at(url, t(1))));
            }
        }
    }

    #[derive(Clone, Copy)]
    enum Counter {
        Recorded,
        Dropped,
        Invalidated,
    }

    /// What the purge counter of a manager with private counters counts.
    fn counted(manager: &CacheManager, counter: Counter, label: &str) -> u64 {
        let counters = manager.purge_counters.as_ref().unwrap();
        match counter {
            Counter::Recorded => counters.recorded.with_label_values(&[label]).get(),
            Counter::Dropped => counters.dropped.with_label_values(&[label]).get(),
            Counter::Invalidated => counters.invalidated.with_label_values(&[label]).get(),
        }
    }

    #[test]
    fn recorded_purges_are_counted_by_kind() {
        let manager = CacheManager::with_private_purge_counters();
        manager.purge_at(&everything(), "/p", t(100));
        manager.purge_at(&everything(), "/p", t(101));
        manager.purge_at(&everything(), "/q?x=1", t(102));
        manager.purge_wildcard_at(&everything(), "/w/*", t(103));

        assert_eq!(counted(&manager, Counter::Recorded, "exact"), 3);
        assert_eq!(counted(&manager, Counter::Recorded, "wildcard"), 1);
        assert_eq!(counted(&manager, Counter::Dropped, "exact"), 0);
        assert_eq!(counted(&manager, Counter::Dropped, "wildcard"), 0);
    }

    #[test]
    fn purges_dropped_at_the_limit_are_counted_by_kind() {
        let manager = CacheManager::with_private_purge_counters();
        for i in 0..MAX_EXACT_PURGES as u64 + 2 {
            manager.purge_at(&everything(), &format!("/p/{i}"), t(1_000 + i));
        }
        for i in 0..MAX_WILDCARD_PURGES as u64 + 1 {
            manager.purge_wildcard_at(&everything(), &format!("/w{i}/*"), t(1_000 + i));
        }

        // Every drop is counted, though the warning is logged once a minute.
        assert_eq!(counted(&manager, Counter::Dropped, "exact"), 2);
        assert_eq!(counted(&manager, Counter::Dropped, "wildcard"), 1);
        assert_eq!(
            counted(&manager, Counter::Recorded, "exact"),
            MAX_EXACT_PURGES as u64 + 2
        );
    }

    #[test]
    fn invalidated_hits_are_counted_by_reason() {
        let manager = CacheManager::with_private_purge_counters();
        manager.record_invalidated_hit(InvalidationReason::Exact);
        manager.record_invalidated_hit(InvalidationReason::Exact);
        manager.record_invalidated_hit(InvalidationReason::Wildcard);
        manager.record_invalidated_hit(InvalidationReason::DroppedPurges);

        assert_eq!(counted(&manager, Counter::Invalidated, "exact"), 2);
        assert_eq!(counted(&manager, Counter::Invalidated, "wildcard"), 1);
        assert_eq!(counted(&manager, Counter::Invalidated, "dropped_purges"), 1);
        // Asking why does not count.
        manager.purge_at(&everything(), "/p", t(100));
        assert!(manager.should_invalidate(&stored_at("/p", t(1))));
        assert_eq!(counted(&manager, Counter::Invalidated, "exact"), 2);
    }

    /// A cache manager made for the proxy registers the counters, with every
    /// series present from the start, as the metrics route renders them.
    #[test]
    fn the_purge_counters_are_registered_with_fixed_labels() {
        let _manager = CacheManager::new();

        let labels = |name: &str, label: &str| -> Vec<String> {
            let mut values: Vec<String> = prometheus::gather()
                .iter()
                .filter(|family| family.name() == name)
                .flat_map(|family| family.get_metric())
                .flat_map(|metric| metric.get_label())
                .filter(|l| l.name() == label)
                .map(|l| l.value().to_string())
                .collect();
            values.sort();
            values
        };
        assert_eq!(
            labels("zentinel_cache_purges_recorded_total", "kind"),
            ["exact", "wildcard"]
        );
        assert_eq!(
            labels("zentinel_cache_purges_dropped_total", "kind"),
            ["exact", "wildcard"]
        );
        assert_eq!(
            labels("zentinel_cache_hits_invalidated_total", "reason"),
            [
                "dropped_purges",
                "exact",
                "scope_added",
                "scope_removed",
                "wildcard"
            ]
        );
    }

    #[test]
    fn dropped_purges_are_logged_at_most_once_a_minute() {
        let mut log = DropLog::default();
        let start = Instant::now();
        let second = Duration::from_secs(1);

        assert_eq!(log.count(1, start), Some(1));
        assert_eq!(log.count(1, start + second), None);
        assert_eq!(log.count(3, start + 59 * second), None);
        // The next warning reports everything dropped since the last one.
        assert_eq!(log.count(1, start + 60 * second), Some(5));
        assert_eq!(log.count(1, start + 61 * second), None);
        assert_eq!(log.count(1, start + 120 * second), Some(2));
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
    fn test_purge_eviction_stats() {
        let manager = CacheManager::new();

        let initial_evictions = manager.stats().evictions();

        // Each purge should record an eviction
        manager.purge(&everything(), "/path1");
        manager.purge(&everything(), "/path2");
        manager.purge_wildcard(&everything(), "/pattern/*");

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
