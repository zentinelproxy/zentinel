//! Responses the response cache refused for their size, remembered.
//!
//! With a route's cache on, Pingora fetches a `HEAD`, a `Range` request or a
//! conditional request from the upstream as a plain `GET`, so that the
//! response can be stored. A response longer than the route's
//! `max-size-bytes` is not stored (`NoCacheReason::ResponseTooLarge`), so that
//! fetch only to answer a `206` or a `304` would repeat for every such request.
//!
//! [`SizePredictor`] remembers the keys whose response was refused for its
//! size. A request for a remembered key skips the cache: no lookup, and the
//! request goes to the upstream as the client sent it. It is the one
//! `CacheablePredictor` of the process, passed to every request that enables
//! the cache:
//!
//! - It remembers `ResponseTooLarge` and nothing else. Every other reason is
//!   answered "cacheable", so a response refused for another reason, such as
//!   `no-store`, is looked up again by the next request.
//! - It remembers the limit the response was refused under, not the response's
//!   length: `mark_uncacheable` is given the key and the reason, and the key
//!   carries the limit in force ([`tag_key`]). A key is predicted too large
//!   while the route's current `max-size-bytes` is not above the remembered
//!   one, so raising the limit takes effect at once, for the keys it affects,
//!   lowering it needs nothing, and a reload that changes nothing about a
//!   route's limit drops nothing.
//! - It is a sharded LRU of at most [`SHARDS`] x [`KEYS_PER_SHARD`] keys. It
//!   has no setting.
//! - The key does not tell the variants of a `Vary` response apart, so the
//!   refusal of a response with `Vary` is not remembered ([`refusal`]):
//!   remembering the large variant would stop a stored small one from being
//!   served.
//! - A stored response that a lowered limit refuses when the upstream confirms
//!   it with a `304` is not remembered either: each request for it costs a
//!   `304`, and without the lookup it would cost the whole body. A new response
//!   that the upstream sends in its place is remembered like any other.
//! - A key is dropped when a response for it is within the limit.
//!
//! While a request skips the cache, `response_cache_filter` still sees its
//! response, and decides whether the key is dropped: see [`whole_length`].
//!
//! [`record_skipped`] counts the requests that skipped the cache for it, in
//! `zentinel_cache_too_large_predicted_total`.

use std::sync::LazyLock;

use http::header::{HeaderMap, CONTENT_RANGE, VARY};
use http::StatusCode;
use pingora_cache::hashtable::ConcurrentLruCache;
use pingora_cache::key::{CacheHashKey, CacheKey};
use pingora_cache::predictor::CacheablePredictor;
use pingora_cache::NoCacheReason;
use prometheus::{register_int_counter_vec, IntCounterVec};
use tracing::warn;

/// Number of LRU shards.
pub(crate) const SHARDS: usize = 16;

/// Number of keys each shard remembers: [`SHARDS`] x this many in all.
pub(crate) const KEYS_PER_SHARD: usize = 1024;

/// The reason `response_cache_filter` gives for a response over the limit
/// that has a `Vary` field. It is not `ResponseTooLarge`, so it is not
/// remembered; the cache lock is released the same way (`GiveUp`).
pub(crate) const TOO_LARGE_VARY: &str = "too_large_vary";

/// The same, for a stored response over the limit that the upstream confirmed
/// with a `304`.
pub(crate) const TOO_LARGE_REVALIDATED: &str = "too_large_revalidated";

/// The `max-size-bytes` a route had when a request's cache key was built,
/// carried in [`CacheKey::extensions`] (not written to the cache's storage).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct KeyLimit(pub(crate) usize);

/// Record the route's `max-size-bytes` on `key`, for the predictor.
pub(crate) fn tag_key(key: &mut CacheKey, max_size_bytes: usize) {
    key.extensions.insert(KeyLimit(max_size_bytes));
}

fn key_limit(key: &CacheKey) -> Option<usize> {
    key.extensions.get::<KeyLimit>().map(|limit| limit.0)
}

fn key_hash(key: &CacheKey) -> u128 {
    // The variance is not part of it: a prediction is made before the lookup,
    // when the variant is not known. Endianness does not matter.
    u128::from_be_bytes(key.primary_bin())
}

/// The keys whose response was refused for its size, each with the
/// `max-size-bytes` it was refused under.
pub(crate) struct SizePredictor {
    refused_under: ConcurrentLruCache<usize, SHARDS>,
}

impl SizePredictor {
    fn new() -> Self {
        Self {
            refused_under: ConcurrentLruCache::new(KEYS_PER_SHARD),
        }
    }
}

/// The predictor of the process.
pub(crate) fn predictor() -> &'static SizePredictor {
    static PREDICTOR: LazyLock<SizePredictor> = LazyLock::new(SizePredictor::new);
    &PREDICTOR
}

/// Drop `key` from the predictor of the process, if it is remembered.
pub(crate) fn forget(key: &CacheKey) {
    predictor().mark_cacheable(key);
}

/// `predicted_uncacheable_reason` is left at its default, `None`: Pingora asks
/// for it after every `false` prediction, which would hash the key again, and
/// uses it only with its own file size limit, which this proxy does not set.
impl CacheablePredictor for SizePredictor {
    /// `false` while `key` is remembered and the route's limit is not above
    /// the one it was refused under. Without a limit on the key, which only a
    /// key not built by `cache_key_callback` lacks, nothing is predicted.
    fn cacheable_prediction(&self, key: &CacheKey) -> bool {
        let Some(current) = key_limit(key) else {
            return true;
        };
        let hash = key_hash(key);
        // Most keys are not remembered, and need the read lock only.
        let too_large = self
            .refused_under
            .read(hash)
            .peek(&hash)
            .is_some_and(|refused_under| current <= *refused_under);
        if too_large {
            // A key that keeps being skipped stays among the most recent ones.
            self.refused_under.write(hash).promote(&hash);
        }
        !too_large
    }

    fn mark_cacheable(&self, key: &CacheKey) -> bool {
        let hash = key_hash(key);
        // Called for every response that is stored, and few of their keys are
        // remembered. Like the stock predictor: `false` when the key was.
        if !self.refused_under.read(hash).contains(&hash) {
            return true;
        }
        self.refused_under.write(hash).pop(&hash).is_none()
    }

    fn mark_uncacheable(&self, key: &CacheKey, reason: NoCacheReason) -> Option<bool> {
        if reason != NoCacheReason::ResponseTooLarge {
            return None;
        }
        // A key without a limit cannot be tied to one.
        let limit = key_limit(key)?;
        let hash = key_hash(key);
        let mut remembered = self.refused_under.write(hash);
        // The larger of the two: a limit lowered by a reload since the key
        // was built must not make the key forget a refusal under a higher one.
        let limit = remembered
            .peek(&hash)
            .map_or(limit, |refused_under| limit.max(*refused_under));
        Some(remembered.put(hash, limit).is_none())
    }
}

/// The reason to refuse a response over the limit with: `ResponseTooLarge`,
/// which is remembered, except for a stored response that the upstream
/// confirmed with a `304` (`revalidated`) and for a response with a `Vary`
/// field, which are not (see the module documentation).
pub(crate) fn refusal(response: &HeaderMap, revalidated: bool) -> NoCacheReason {
    if revalidated {
        NoCacheReason::Custom(TOO_LARGE_REVALIDATED)
    } else if response.contains_key(VARY) {
        NoCacheReason::Custom(TOO_LARGE_VARY)
    } else {
        NoCacheReason::ResponseTooLarge
    }
}

/// The length of the whole response a response is part of, in bytes, as far as
/// the response says; `None` when it does not.
///
/// A request that skips the cache goes upstream as the client sent it, so its
/// response is not always a whole one, and `Content-Length` is not always its
/// length:
///
/// - A `206`: the complete length of its `Content-Range`. That is not the
///   `Content-Length`, which is the length of the part. A `*` complete length,
///   a field that is not `bytes first-last/length` with the range inside the
///   length, and a `multipart/byteranges` response, which has no
///   `Content-Range`, say nothing.
/// - A `304` says nothing: it has no body, and what it may carry is not the
///   length of anything.
/// - Any other response is a whole one, so its `Content-Length` is its length,
///   if it has a usable one. That is the length the cache would store, for a
///   `404` as for a `200`, and for a `HEAD` the length of the `GET`.
///
/// `response_cache_filter` uses it to decide whether a remembered key is
/// dropped: only a length that is known, and within the limit, drops it.
pub(crate) fn whole_length(status: StatusCode, response: &HeaderMap) -> Option<usize> {
    match status {
        StatusCode::PARTIAL_CONTENT => content_range_length(response),
        StatusCode::NOT_MODIFIED => None,
        _ => crate::cache::declared_content_length(response),
    }
}

/// The complete length of a `Content-Range: bytes first-last/length` field.
fn content_range_length(response: &HeaderMap) -> Option<usize> {
    let mut lines = response.get_all(CONTENT_RANGE).iter();
    let line = lines.next()?;
    // Two lines do not say one thing.
    if lines.next().is_some() {
        return None;
    }
    let (unit, rest) = line.to_str().ok()?.trim().split_once(' ')?;
    if !unit.eq_ignore_ascii_case("bytes") {
        return None;
    }
    let (range, complete) = rest.trim().split_once('/')?;
    let (first, last) = range.split_once('-')?;
    let (first, last, complete) = (digits(first)?, digits(last)?, digits(complete)?);
    (first <= last && last < complete).then_some(complete)
}

/// A value of ASCII digits only; one too long for `usize` is `usize::MAX`,
/// which is over any limit.
fn digits(value: &str) -> Option<usize> {
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(value.parse().unwrap_or(usize::MAX))
}

/// Requests that skipped the response cache, by route.
static SKIPPED: LazyLock<Option<IntCounterVec>> = LazyLock::new(|| {
    register_int_counter_vec!(
        "zentinel_cache_too_large_predicted_total",
        "Requests that skipped the response cache because their key was remembered as too large for the route's max-size-bytes",
        &["route"]
    )
    .map_err(|e| warn!(error = %e, "Failed to register zentinel_cache_too_large_predicted_total"))
    .ok()
});

/// Count a request for `route_id` that skipped the response cache because its
/// key was remembered as too large. The `route` label is a configured route ID.
pub(crate) fn record_skipped(route_id: &str) {
    if let Some(counter) = SKIPPED.as_ref() {
        counter.with_label_values(&[route_id]).inc();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::header::{HeaderValue, CONTENT_LENGTH};

    fn key(name: &str, limit: usize) -> CacheKey {
        let mut key = CacheKey::new(name, "");
        tag_key(&mut key, limit);
        key
    }

    fn untagged_key(name: &str) -> CacheKey {
        CacheKey::new(name, "")
    }

    #[test]
    fn a_key_is_cacheable_until_a_too_large_response_is_remembered() {
        let predictor = SizePredictor::new();
        let key = key("a", 1000);
        assert!(predictor.cacheable_prediction(&key));

        assert_eq!(
            predictor.mark_uncacheable(&key, NoCacheReason::ResponseTooLarge),
            Some(true)
        );
        assert!(!predictor.cacheable_prediction(&key));
        // Marking again is not a new key.
        assert_eq!(
            predictor.mark_uncacheable(&key, NoCacheReason::ResponseTooLarge),
            Some(false)
        );
    }

    #[test]
    fn every_other_reason_is_ignored() {
        let predictor = SizePredictor::new();
        let key = key("a", 1000);
        for reason in [
            NoCacheReason::NeverEnabled,
            NoCacheReason::OriginNotCache,
            NoCacheReason::PredictedResponseTooLarge,
            NoCacheReason::StorageError,
            NoCacheReason::InternalError,
            NoCacheReason::Deferred,
            NoCacheReason::DeclinedToUpstream,
            NoCacheReason::UpstreamError,
            NoCacheReason::CacheLockGiveUp,
            NoCacheReason::CacheLockTimeout,
            NoCacheReason::CacheLockRetryLimit,
            NoCacheReason::Custom("set_cookie"),
            NoCacheReason::Custom(TOO_LARGE_VARY),
            NoCacheReason::Custom(TOO_LARGE_REVALIDATED),
        ] {
            assert_eq!(predictor.mark_uncacheable(&key, reason), None, "{reason:?}");
            assert!(predictor.cacheable_prediction(&key), "{reason:?}");
        }
    }

    #[test]
    fn another_reason_does_not_replace_a_remembered_refusal() {
        let predictor = SizePredictor::new();
        let key = key("a", 1000);
        predictor.mark_uncacheable(&key, NoCacheReason::ResponseTooLarge);
        predictor.mark_uncacheable(&key, NoCacheReason::OriginNotCache);
        assert!(!predictor.cacheable_prediction(&key));
    }

    #[test]
    fn a_key_is_dropped_by_mark_cacheable() {
        let predictor = SizePredictor::new();
        let key = key("a", 1000);
        // Nothing to drop: `true`, as the stock predictor answers.
        assert!(predictor.mark_cacheable(&key));
        predictor.mark_uncacheable(&key, NoCacheReason::ResponseTooLarge);
        assert!(!predictor.mark_cacheable(&key));
        assert!(predictor.cacheable_prediction(&key));
        assert!(predictor.mark_cacheable(&key));
    }

    #[test]
    fn a_key_stays_too_large_while_the_limit_is_not_raised() {
        let predictor = SizePredictor::new();
        predictor.mark_uncacheable(&key("a", 1000), NoCacheReason::ResponseTooLarge);
        // Equal, and lowered: the response is still over the limit.
        assert!(!predictor.cacheable_prediction(&key("a", 1000)));
        assert!(!predictor.cacheable_prediction(&key("a", 999)));
        assert!(!predictor.cacheable_prediction(&key("a", 0)));
    }

    #[test]
    fn a_raised_limit_makes_the_key_cacheable_at_once() {
        let predictor = SizePredictor::new();
        predictor.mark_uncacheable(&key("a", 1000), NoCacheReason::ResponseTooLarge);
        assert!(predictor.cacheable_prediction(&key("a", 1001)));
        // A refusal under the new limit is remembered under it.
        predictor.mark_uncacheable(&key("a", 1001), NoCacheReason::ResponseTooLarge);
        assert!(!predictor.cacheable_prediction(&key("a", 1001)));
        assert!(!predictor.cacheable_prediction(&key("a", 1000)));
        assert!(predictor.cacheable_prediction(&key("a", 1002)));
    }

    #[test]
    fn a_refusal_under_a_lower_limit_does_not_lower_what_is_remembered() {
        let predictor = SizePredictor::new();
        predictor.mark_uncacheable(&key("a", 1000), NoCacheReason::ResponseTooLarge);
        // A key built before a reload that lowered the limit.
        assert_eq!(
            predictor.mark_uncacheable(&key("a", 500), NoCacheReason::ResponseTooLarge),
            Some(false)
        );
        assert!(!predictor.cacheable_prediction(&key("a", 1000)));
        assert!(predictor.cacheable_prediction(&key("a", 1001)));
        // A higher one replaces it.
        predictor.mark_uncacheable(&key("a", 2000), NoCacheReason::ResponseTooLarge);
        assert!(!predictor.cacheable_prediction(&key("a", 2000)));
    }

    #[test]
    fn keys_are_remembered_one_by_one() {
        let predictor = SizePredictor::new();
        predictor.mark_uncacheable(&key("a", 1000), NoCacheReason::ResponseTooLarge);
        assert!(predictor.cacheable_prediction(&key("b", 1000)));
    }

    #[test]
    fn a_key_without_a_limit_is_neither_remembered_nor_predicted() {
        let predictor = SizePredictor::new();
        assert_eq!(
            predictor.mark_uncacheable(&untagged_key("a"), NoCacheReason::ResponseTooLarge),
            None
        );
        predictor.mark_uncacheable(&key("a", 1000), NoCacheReason::ResponseTooLarge);
        assert!(predictor.cacheable_prediction(&untagged_key("a")));
    }

    #[test]
    fn at_most_shards_times_keys_per_shard_keys_are_remembered() {
        let predictor = SizePredictor::new();
        let capacity = SHARDS * KEYS_PER_SHARD;
        let total = capacity * 2;
        for n in 0..total {
            predictor.mark_uncacheable(&key(&format!("k{n}"), 10), NoCacheReason::ResponseTooLarge);
        }
        let remembered = (0..total)
            .filter(|n| !predictor.cacheable_prediction(&key(&format!("k{n}"), 10)))
            .count();
        assert!(remembered <= capacity, "{remembered} > {capacity}");
        // Not a handful: the table holds a large part of what it can.
        assert!(remembered > capacity / 2, "{remembered}");
        // The newest key is among them.
        assert!(!predictor.cacheable_prediction(&key(&format!("k{}", total - 1), 10)));
    }

    #[test]
    fn a_key_that_keeps_being_predicted_outlives_newer_ones() {
        // Every shard is filled several times over. `kept` is used every 64
        // keys, far fewer than the 1024 newer keys a shard holds.
        let predictor = SizePredictor::new();
        let kept = key("kept", 10);
        predictor.mark_uncacheable(&kept, NoCacheReason::ResponseTooLarge);
        for n in 0..SHARDS * KEYS_PER_SHARD * 4 {
            predictor.mark_uncacheable(&key(&format!("k{n}"), 10), NoCacheReason::ResponseTooLarge);
            if n % 64 == 0 {
                assert!(!predictor.cacheable_prediction(&kept), "dropped at {n}");
            }
        }
        assert!(!predictor.cacheable_prediction(&kept));
    }

    #[test]
    fn the_process_has_one_predictor() {
        assert!(std::ptr::eq(predictor(), predictor()));
    }

    // ------------------------------------------------------------------
    // Counter
    // ------------------------------------------------------------------

    fn skipped_count(route: &str) -> Option<f64> {
        prometheus::gather()
            .iter()
            .filter(|family| family.name() == "zentinel_cache_too_large_predicted_total")
            .flat_map(|family| family.get_metric())
            .find(|metric| {
                metric
                    .get_label()
                    .iter()
                    .any(|l| l.name() == "route" && l.value() == route)
            })
            .map(|metric| metric.get_counter().value())
    }

    #[test]
    fn skipped_requests_are_counted_by_route() {
        let route = "predicted-test-route.example";
        assert_eq!(skipped_count(route), None);
        record_skipped(route);
        record_skipped(route);
        record_skipped("predicted-test-other-route.example");
        assert_eq!(skipped_count(route), Some(2.0));
        assert_eq!(
            skipped_count("predicted-test-other-route.example"),
            Some(1.0)
        );
    }

    // ------------------------------------------------------------------
    // refusal
    // ------------------------------------------------------------------

    #[test]
    fn a_response_over_the_limit_is_refused_as_too_large() {
        assert_eq!(
            refusal(&HeaderMap::new(), false),
            NoCacheReason::ResponseTooLarge
        );
    }

    #[test]
    fn a_stored_response_the_upstream_confirmed_is_not_refused_as_too_large() {
        let mut headers = HeaderMap::new();
        let reason = NoCacheReason::Custom(TOO_LARGE_REVALIDATED);
        assert_eq!(refusal(&headers, true), reason);
        headers.insert(VARY, HeaderValue::from_static("Accept-Encoding"));
        assert_eq!(refusal(&headers, true), reason);
    }

    #[test]
    fn a_response_with_vary_is_not_refused_as_too_large() {
        let mut headers = HeaderMap::new();
        headers.insert(VARY, HeaderValue::from_static("Accept-Encoding"));
        assert_eq!(
            refusal(&headers, false),
            NoCacheReason::Custom(TOO_LARGE_VARY)
        );
    }

    // ------------------------------------------------------------------
    // whole_length
    // ------------------------------------------------------------------

    fn headers(fields: &[(&'static str, &'static str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in fields {
            map.append(
                http::HeaderName::from_static(name),
                HeaderValue::from_static(value),
            );
        }
        map
    }

    #[test]
    fn a_200_is_as_long_as_its_content_length() {
        let h = headers(&[("content-length", "2048")]);
        assert_eq!(whole_length(StatusCode::OK, &h), Some(2048));
    }

    #[test]
    fn a_200_without_a_usable_content_length_says_nothing() {
        assert_eq!(whole_length(StatusCode::OK, &HeaderMap::new()), None);
        let h = headers(&[("content-length", "+5")]);
        assert_eq!(whole_length(StatusCode::OK, &h), None);
    }

    #[test]
    fn a_206_is_as_long_as_the_complete_length_of_its_content_range() {
        // The part is 100 bytes; the whole is 2048.
        let h = headers(&[
            ("content-length", "100"),
            ("content-range", "bytes 0-99/2048"),
        ]);
        assert_eq!(whole_length(StatusCode::PARTIAL_CONTENT, &h), Some(2048));
        let h = headers(&[("content-range", "Bytes 100-199/2048")]);
        assert_eq!(whole_length(StatusCode::PARTIAL_CONTENT, &h), Some(2048));
        // The last byte is the last of the whole.
        let h = headers(&[("content-range", "bytes 1948-2047/2048")]);
        assert_eq!(whole_length(StatusCode::PARTIAL_CONTENT, &h), Some(2048));
    }

    #[test]
    fn a_206_does_not_take_the_length_of_the_part_for_the_whole() {
        let h = headers(&[("content-length", "100"), ("content-range", "bytes 0-99/*")]);
        assert_eq!(whole_length(StatusCode::PARTIAL_CONTENT, &h), None);
        let h = headers(&[("content-length", "100")]);
        assert_eq!(whole_length(StatusCode::PARTIAL_CONTENT, &h), None);
    }

    #[test]
    fn a_206_with_an_unknown_complete_length_says_nothing() {
        let h = headers(&[("content-range", "bytes 0-99/*")]);
        assert_eq!(whole_length(StatusCode::PARTIAL_CONTENT, &h), None);
    }

    #[test]
    fn a_multipart_206_says_nothing() {
        let h = headers(&[
            ("content-type", "multipart/byteranges; boundary=x"),
            ("content-length", "400"),
        ]);
        assert_eq!(whole_length(StatusCode::PARTIAL_CONTENT, &h), None);
    }

    #[test]
    fn a_malformed_content_range_says_nothing() {
        for value in [
            "",
            "bytes",
            "bytes 0-99",
            "bytes 0-99/",
            "bytes /2048",
            "bytes */2048",
            "bytes -99/2048",
            "bytes 0-/2048",
            "bytes a-b/2048",
            "bytes 0-99/20x",
            "bytes 0-99/+2048",
            "bytes 99-0/2048",
            "bytes 0-2048/2048",
            "bytes 0-99/50",
            "items 0-99/2048",
            "0-99/2048",
        ] {
            let mut h = HeaderMap::new();
            h.insert(CONTENT_RANGE, HeaderValue::from_str(value).unwrap());
            assert_eq!(
                whole_length(StatusCode::PARTIAL_CONTENT, &h),
                None,
                "{value:?}"
            );
        }
    }

    #[test]
    fn two_content_range_lines_say_nothing() {
        let h = headers(&[
            ("content-range", "bytes 0-99/2048"),
            ("content-range", "bytes 0-99/2048"),
        ]);
        assert_eq!(whole_length(StatusCode::PARTIAL_CONTENT, &h), None);
    }

    #[test]
    fn a_complete_length_too_long_for_usize_is_over_any_limit() {
        let h = headers(&[("content-range", "bytes 0-99/99999999999999999999999999")]);
        assert_eq!(
            whole_length(StatusCode::PARTIAL_CONTENT, &h),
            Some(usize::MAX)
        );
    }

    #[test]
    fn a_304_says_nothing() {
        // A 304 may carry a Content-Length; it is not the length of anything.
        let h = headers(&[("content-length", "2048")]);
        assert_eq!(whole_length(StatusCode::NOT_MODIFIED, &h), None);
        let mut h = HeaderMap::new();
        h.insert(CONTENT_LENGTH, HeaderValue::from_static("1"));
        h.insert(CONTENT_RANGE, HeaderValue::from_static("bytes 0-0/2048"));
        assert_eq!(whole_length(StatusCode::NOT_MODIFIED, &h), None);
    }

    #[test]
    fn any_other_response_is_as_long_as_its_content_length() {
        let h = headers(&[("content-length", "50")]);
        for status in [
            StatusCode::NOT_FOUND,
            StatusCode::GONE,
            StatusCode::MOVED_PERMANENTLY,
            StatusCode::PERMANENT_REDIRECT,
            StatusCode::NON_AUTHORITATIVE_INFORMATION,
            StatusCode::SERVICE_UNAVAILABLE,
        ] {
            assert_eq!(whole_length(status, &h), Some(50), "{status}");
        }
    }

    #[test]
    fn any_other_response_without_a_usable_content_length_says_nothing() {
        let h = headers(&[("content-length", "-1")]);
        for status in [StatusCode::NOT_FOUND, StatusCode::NO_CONTENT] {
            assert_eq!(whole_length(status, &HeaderMap::new()), None, "{status}");
            assert_eq!(whole_length(status, &h), None, "{status}");
        }
    }

    #[test]
    fn a_content_range_is_read_for_a_206_only() {
        let h = headers(&[("content-range", "bytes 0-99/2048")]);
        assert_eq!(whole_length(StatusCode::OK, &h), None);
    }
}
