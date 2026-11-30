//! The signing keys of an authorization server, fetched and kept fresh in the
//! background.
//!
//! Bounded in every direction, because the server on the other end is outside
//! the proxy's control:
//!
//! - a fetch takes at most [`FETCH_TIMEOUT`], reads at most [`MAX_JWKS_BYTES`]
//!   and accepts at most [`super::jwt::MAX_KEYS`] keys, and follows no
//!   redirect;
//! - the set is refreshed every [`DEFAULT_REFRESH`], or as `Cache-Control:
//!   max-age` says within [`MIN_REFRESH`]..[`MAX_STALE`];
//! - a failed refresh keeps the last good set, and is retried with a backoff;
//! - a token naming a key the set does not hold forces one refresh, at most
//!   every [`FORCED_REFRESH_INTERVAL`], however many such tokens arrive;
//! - a set never fetched, or older than [`MAX_STALE`], is not used at all.
//!
//! Nothing here runs at configuration load: the first fetch is started then and
//! not waited for.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use tokio::sync::{watch, Notify};
use tracing::{debug, info, warn};
use zentinel_common::observability::RequestMetrics;

use super::jwt::KeySet;

/// Largest key set read.
pub const MAX_JWKS_BYTES: usize = 64 * 1024;
/// How long one fetch may take.
pub const FETCH_TIMEOUT: Duration = Duration::from_secs(5);
/// Refresh interval when the server says nothing.
pub const DEFAULT_REFRESH: Duration = Duration::from_secs(300);
/// Shortest refresh interval a `Cache-Control` header can ask for.
pub const MIN_REFRESH: Duration = Duration::from_secs(60);
/// A key set older than this is not used; also the longest refresh interval.
pub const MAX_STALE: Duration = Duration::from_secs(24 * 60 * 60);
/// Least time between two refreshes forced by unknown key ids.
pub const FORCED_REFRESH_INTERVAL: Duration = Duration::from_secs(30);
/// First retry after a failed fetch; doubled up to [`MAX_RETRY`].
const FIRST_RETRY: Duration = Duration::from_secs(1);
/// Longest wait between retries of a failing fetch.
const MAX_RETRY: Duration = Duration::from_secs(60);
/// How often the age gauge is brought up to date between fetches.
const GAUGE_TICK: Duration = Duration::from_secs(15);
/// How long a request waits for a fetch in flight before giving up on it.
const WAIT_FOR_FETCH: Duration = Duration::from_secs(6);

/// The HTTP client for key sets, and for the token requests of upstream
/// credentials ([`crate::agentic::credentials`]): one for the process, so
/// connections to an authorization server are reused across refreshes.
pub(crate) fn client() -> &'static reqwest::Client {
    static CLIENT: std::sync::OnceLock<reqwest::Client> = std::sync::OnceLock::new();
    CLIENT.get_or_init(|| {
        reqwest::Client::builder()
            .timeout(FETCH_TIMEOUT)
            .connect_timeout(FETCH_TIMEOUT)
            // A redirect could lead from https to plain http, or to a host the
            // operator never named.
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap_or_default()
    })
}

/// A key set and when it was fetched.
#[derive(Debug)]
pub struct Fetched {
    pub keys: KeySet,
    pub at: Instant,
}

/// What a request can learn about the keys.
pub enum Keys {
    /// A usable key set.
    Ready(Arc<Fetched>),
    /// None usable: never fetched, or too old. Try again in this long.
    Unavailable { retry_after: Duration },
}

/// Signals shared with the refresh task, which must not keep the cache alive.
struct Signals {
    wake: Notify,
    closed: AtomicBool,
}

/// The keys of one `jwks-uri`, for one route.
pub struct JwksCache {
    route: String,
    uri: String,
    keys: Mutex<Option<Arc<Fetched>>>,
    /// Bumped after every fetch, successful or not.
    generation: watch::Sender<u64>,
    /// A fetch is running.
    in_flight: AtomicBool,
    /// A refresh has been asked for and not yet started.
    pending: AtomicBool,
    last_forced: Mutex<Option<Instant>>,
    next_attempt: Mutex<Instant>,
    signals: Arc<Signals>,
    metrics: Option<Arc<RequestMetrics>>,
}

impl JwksCache {
    /// A cache for `uri`, with its refresh task started.
    ///
    /// Must be called inside a Tokio runtime that outlives the cache. Returns
    /// at once: the first fetch runs in the background.
    pub fn start(route: &str, uri: &str, metrics: Option<Arc<RequestMetrics>>) -> Arc<Self> {
        let signals = Arc::new(Signals {
            wake: Notify::new(),
            closed: AtomicBool::new(false),
        });
        let cache = Arc::new(Self {
            route: route.to_string(),
            uri: uri.to_string(),
            keys: Mutex::new(None),
            generation: watch::Sender::new(0),
            // The task fetches straight away; a request arriving before it
            // finishes waits for it rather than forcing a second fetch.
            in_flight: AtomicBool::new(true),
            pending: AtomicBool::new(false),
            last_forced: Mutex::new(None),
            next_attempt: Mutex::new(Instant::now()),
            signals: Arc::clone(&signals),
            metrics,
        });
        tokio::spawn(refresh_loop(Arc::downgrade(&cache), signals));
        cache
    }

    /// The `jwks-uri` this cache fetches.
    pub fn uri(&self) -> &str {
        &self.uri
    }

    /// The current key set, waiting for a fetch already running (or one
    /// started here, if nothing was ever fetched) to finish first.
    pub async fn keys(&self) -> Keys {
        if let Some(keys) = self.usable() {
            return Keys::Ready(keys);
        }
        // Nothing usable. Wait for a fetch in flight, or start one -- within
        // the forced-refresh budget, so a flood of requests during an outage
        // does not become a flood of fetches.
        self.refresh(true).await;
        match self.usable() {
            Some(keys) => Keys::Ready(keys),
            None => Keys::Unavailable {
                retry_after: self.retry_after(),
            },
        }
    }

    /// Fetch again because a token named a key the set does not hold.
    ///
    /// At most one such fetch per [`FORCED_REFRESH_INTERVAL`]; a request that
    /// finds one running waits for it. Returns the key set afterwards.
    pub async fn refresh_for_unknown_kid(&self) -> Option<Arc<Fetched>> {
        self.refresh(true).await;
        self.usable()
    }

    /// Put `keys` in place as a fetch would.
    #[cfg(test)]
    pub fn seed(&self, keys: KeySet) {
        *self.keys.lock() = Some(Arc::new(Fetched {
            keys,
            at: Instant::now(),
        }));
    }

    fn usable(&self) -> Option<Arc<Fetched>> {
        self.keys
            .lock()
            .as_ref()
            .filter(|k| k.at.elapsed() <= MAX_STALE)
            .cloned()
    }

    fn retry_after(&self) -> Duration {
        let next = *self.next_attempt.lock();
        next.saturating_duration_since(Instant::now())
            .clamp(Duration::from_secs(1), MAX_RETRY)
    }

    /// Wait for a fetch: one in flight or already asked for, or else one
    /// asked for here when `force` and the forced-refresh budget allow.
    async fn refresh(&self, force: bool) {
        let mut rx = self.generation.subscribe();
        let running = self.in_flight.load(Ordering::SeqCst) || self.pending.load(Ordering::SeqCst);
        if !running {
            if !force {
                return;
            }
            {
                let mut last = self.last_forced.lock();
                if last.is_some_and(|t| t.elapsed() < FORCED_REFRESH_INTERVAL) {
                    return;
                }
                *last = Some(Instant::now());
            }
            debug!(route = %self.route, jwks_uri = %self.uri, "Forcing a key set refresh");
            self.pending.store(true, Ordering::SeqCst);
            self.signals.wake.notify_one();
        }
        let _ = tokio::time::timeout(WAIT_FOR_FETCH, rx.changed()).await;
    }

    fn set_age_gauge(&self) {
        if let (Some(metrics), Some(keys)) = (&self.metrics, self.keys.lock().as_ref()) {
            metrics.set_mcp_auth_jwks_age(&self.route, keys.at.elapsed().as_secs() as i64);
        }
    }
}

impl Drop for JwksCache {
    fn drop(&mut self) {
        self.signals.closed.store(true, Ordering::SeqCst);
        self.signals.wake.notify_one();
        if let Some(metrics) = &self.metrics {
            metrics.clear_mcp_auth_jwks_age(&self.route);
        }
    }
}

async fn refresh_loop(cache: Weak<JwksCache>, signals: Arc<Signals>) {
    let mut retry = FIRST_RETRY;
    loop {
        let Some(this) = cache.upgrade() else { return };
        if signals.closed.load(Ordering::SeqCst) {
            return;
        }
        this.in_flight.store(true, Ordering::SeqCst);
        this.pending.store(false, Ordering::SeqCst);
        let result = fetch(&this.uri).await;
        let delay = match result {
            Ok((keys, ttl)) => {
                let count = keys.keys.len();
                let first = this.keys.lock().is_none();
                *this.keys.lock() = Some(Arc::new(Fetched {
                    keys,
                    at: Instant::now(),
                }));
                retry = FIRST_RETRY;
                if let Some(m) = &this.metrics {
                    m.record_mcp_auth_jwks_refresh(&this.route, "success");
                }
                if first {
                    info!(route = %this.route, jwks_uri = %this.uri, keys = count, "Key set fetched");
                } else {
                    debug!(route = %this.route, jwks_uri = %this.uri, keys = count, "Key set refreshed");
                }
                ttl
            }
            Err(e) => {
                if let Some(m) = &this.metrics {
                    m.record_mcp_auth_jwks_refresh(&this.route, "failure");
                }
                let kept = this.keys.lock().is_some();
                warn!(
                    route = %this.route,
                    jwks_uri = %this.uri,
                    error = %e,
                    retry_in_secs = retry.as_secs(),
                    kept_previous_keys = kept,
                    "Key set fetch failed"
                );
                let delay = retry;
                retry = (retry * 2).min(MAX_RETRY);
                delay
            }
        };
        let due = Instant::now() + delay;
        *this.next_attempt.lock() = due;
        this.in_flight.store(false, Ordering::SeqCst);
        this.generation.send_modify(|g| *g += 1);
        this.set_age_gauge();
        drop(this);

        // Sleep until the next refresh is due or one is asked for, waking now
        // and then to keep the age gauge current.
        loop {
            let tick = due.min(Instant::now() + GAUGE_TICK);
            tokio::select! {
                () = tokio::time::sleep_until(tick.into()) => {}
                () = signals.wake.notified() => break,
            }
            if signals.closed.load(Ordering::SeqCst) {
                return;
            }
            match cache.upgrade() {
                Some(this) => this.set_age_gauge(),
                None => return,
            }
            if Instant::now() >= due {
                break;
            }
        }
    }
}

/// Fetch and parse a key set, with how long it may be kept before the next
/// refresh.
async fn fetch(uri: &str) -> Result<(KeySet, Duration), String> {
    let mut resp = client()
        .get(uri)
        .header("accept", "application/jwk-set+json, application/json")
        .send()
        .await
        .map_err(|e| e.to_string())?;
    if resp.status() != reqwest::StatusCode::OK {
        return Err(format!("HTTP {}", resp.status()));
    }
    if resp
        .content_length()
        .is_some_and(|len| len > MAX_JWKS_BYTES as u64)
    {
        return Err(format!("larger than {MAX_JWKS_BYTES} bytes"));
    }
    let ttl = resp
        .headers()
        .get(reqwest::header::CACHE_CONTROL)
        .and_then(|v| v.to_str().ok())
        .map(refresh_interval)
        .unwrap_or(DEFAULT_REFRESH);
    let body = read_bounded(&mut resp, MAX_JWKS_BYTES).await?;
    let keys = KeySet::parse(&body)?;
    if keys.keys.is_empty() {
        return Err("no usable signing key".to_string());
    }
    Ok((keys, ttl))
}

/// Read a response body of at most `max` bytes, refusing a larger one as
/// soon as it is seen to be larger.
pub(crate) async fn read_bounded(
    resp: &mut reqwest::Response,
    max: usize,
) -> Result<Vec<u8>, String> {
    if resp.content_length().is_some_and(|len| len > max as u64) {
        return Err(format!("larger than {max} bytes"));
    }
    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|e| e.to_string())? {
        if body.len() + chunk.len() > max {
            return Err(format!("larger than {max} bytes"));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// The refresh interval a `Cache-Control` value asks for, within
/// [`MIN_REFRESH`]..=[`MAX_STALE`]. `no-cache`/`no-store` ask for the
/// shortest; a value without `max-age` gets [`DEFAULT_REFRESH`].
pub fn refresh_interval(cache_control: &str) -> Duration {
    let mut interval = None;
    for directive in cache_control.split(',') {
        let directive = directive.trim();
        let (name, value) = directive.split_once('=').unwrap_or((directive, ""));
        let name = name.trim().to_ascii_lowercase();
        match name.as_str() {
            "no-cache" | "no-store" => return MIN_REFRESH,
            "max-age" => {
                if let Ok(secs) = value.trim().trim_matches('"').parse::<u64>() {
                    interval = Some(Duration::from_secs(secs));
                }
            }
            _ => {}
        }
    }
    interval
        .unwrap_or(DEFAULT_REFRESH)
        .clamp(MIN_REFRESH, MAX_STALE)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_control_is_honoured_within_bounds() {
        assert_eq!(refresh_interval("max-age=600"), Duration::from_secs(600));
        assert_eq!(refresh_interval("public, max-age=10"), MIN_REFRESH);
        assert_eq!(refresh_interval("max-age=9999999"), MAX_STALE);
        assert_eq!(refresh_interval("no-store"), MIN_REFRESH);
        assert_eq!(refresh_interval("public"), DEFAULT_REFRESH);
        assert_eq!(refresh_interval("max-age=abc"), DEFAULT_REFRESH);
    }
}
