//! Shared-cache rules for the response cache (RFC 9111).
//!
//! The response cache answers every client of a route from the same entries,
//! so a response is stored, and reused, only as far as the response itself
//! and the request it answered allow:
//!
//! - A response to a request with `Authorization` is stored only when its
//!   `Cache-Control` has `public`, `s-maxage` or `must-revalidate`
//!   (RFC 9111 section 3.5).
//! - A response with `Vary: *` is not stored. For any other `Vary`, the
//!   response is kept per value of the request headers the field names, and
//!   answers only requests with the same values (RFC 9111 section 4.1).
//! - In addition to those rules, a response with `Set-Cookie` is not stored.
//!   RFC 9111 does not require this; a response that sets a cookie belongs to
//!   the request that got it.
//!
//! The rules look at header maps only, so they are unit-testable without a
//! running proxy. [`record_not_stored`] counts the responses they refuse.
//!
//! The same counter takes the responses left out for their size, which are
//! not a shared-cache rule: [`record_too_large`] counts a response longer than
//! its route's `max-size-bytes`.

use std::borrow::Cow;
use std::sync::LazyLock;

use http::header::{HeaderMap, HeaderName, AUTHORIZATION, CACHE_CONTROL, SET_COOKIE, VARY};
use pingora_cache::key::HashBinary;
use pingora_cache::VarianceBuilder;
use prometheus::{register_int_counter_vec, IntCounterVec};
use tracing::warn;

/// `Cache-Control` directives that let a shared cache reuse a response to a
/// request with `Authorization` (RFC 9111 section 3.5).
const ALLOWS_AUTHORIZED_REUSE: [&str; 3] = ["public", "s-maxage", "must-revalidate"];

/// `Cache-Control` directives that forbid a shared cache to store a response.
const FORBIDS_STORING: [&str; 3] = ["no-store", "no-cache", "private"];

/// Whether the request had an `Authorization` header.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum RequestAuthorization {
    /// No `Authorization` header.
    #[default]
    Absent,
    /// An `Authorization` header.
    Present,
}

impl RequestAuthorization {
    /// Whether `request` has an `Authorization` header.
    #[must_use]
    pub fn of(request: &HeaderMap) -> Self {
        if request.contains_key(AUTHORIZATION) {
            Self::Present
        } else {
            Self::Absent
        }
    }

    /// `Present` if either is. Used to combine what the client sent with
    /// what the request holds later, after header changes.
    #[must_use]
    pub fn or(self, other: Self) -> Self {
        if self == Self::Present || other == Self::Present {
            Self::Present
        } else {
            Self::Absent
        }
    }
}

/// Why a response is not stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotStorable {
    /// The request had `Authorization` and the response's `Cache-Control`
    /// has none of `public`, `s-maxage` or `must-revalidate`.
    Authorization,
    /// The response has `Set-Cookie`.
    SetCookie,
    /// The response has `Vary: *`.
    VaryAny,
    /// The response has a `Vary` field that is not a list of header names.
    VaryInvalid,
}

impl NotStorable {
    /// A short, stable name: the `reason` label of the not-stored counter, the
    /// log field and the cache's no-cache reason. A fixed set of four values;
    /// the counter has a fifth, [`TOO_LARGE`], that is not a shared-cache rule.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Authorization => "authorization",
            Self::SetCookie => "set_cookie",
            Self::VaryAny => "vary_any",
            Self::VaryInvalid => "vary_invalid",
        }
    }
}

/// The `reason` label of a response that is longer than its route's
/// `max-size-bytes`.
pub const TOO_LARGE: &str = "too_large";

/// Responses refused under these rules or for their size, by route and reason.
static NOT_STORED: LazyLock<Option<IntCounterVec>> = LazyLock::new(|| {
    register_int_counter_vec!(
        "zentinel_cache_not_stored_total",
        "Responses the response cache did not store, by reason: the shared-cache rules, or a length over the route's max-size-bytes",
        &["route", "reason"]
    )
    .map_err(|e| warn!(error = %e, "Failed to register zentinel_cache_not_stored_total"))
    .ok()
});

/// Count a response that was not stored, for `route_id`.
///
/// The `reason` label takes one of five fixed values: the four of
/// [`NotStorable::as_str`], and [`TOO_LARGE`] (see [`record_too_large`]). The
/// `route` label is a configured route ID.
pub fn record_not_stored(route_id: &str, reason: NotStorable) {
    count_not_stored(route_id, reason.as_str());
}

/// Count a response that was not stored because it is longer than the
/// route's `max-size-bytes`, for `route_id`, under the reason [`TOO_LARGE`].
///
/// This is not a rule of [`check_storable`], which looks at header maps only
/// and does not know the route's limit.
pub fn record_too_large(route_id: &str) {
    count_not_stored(route_id, TOO_LARGE);
}

fn count_not_stored(route_id: &str, reason: &str) {
    if let Some(counter) = NOT_STORED.as_ref() {
        counter.with_label_values(&[route_id, reason]).inc();
    }
}

/// Decide from the response headers, and whether its request had
/// `Authorization`, whether the response may be stored in the shared cache.
///
/// This covers only the rules in the module documentation; status codes,
/// the TTL and [`cache_control_forbids_storing`] are decided elsewhere.
///
/// # Errors
///
/// Returns the first rule the response breaks, as a [`NotStorable`].
pub fn check_storable(
    authorization: RequestAuthorization,
    response: &HeaderMap,
) -> Result<(), NotStorable> {
    if authorization == RequestAuthorization::Present
        && !cache_control_has_any(response, &ALLOWS_AUTHORIZED_REUSE)
    {
        return Err(NotStorable::Authorization);
    }
    if response.contains_key(SET_COOKIE) {
        return Err(NotStorable::SetCookie);
    }
    vary_fields(response)?;
    Ok(())
}

/// Whether any `Cache-Control` line of the response has `no-store`,
/// `no-cache` or `private`, read by directive name on every line.
#[must_use]
pub fn cache_control_forbids_storing(response: &HeaderMap) -> bool {
    cache_control_has_any(response, &FORBIDS_STORING)
}

/// The variant of a stored response that `request` selects, from the request
/// header values named by the response's `Vary` field.
///
/// `None` means the response has no `Vary` field, so there is a single
/// variant. A request without a named header selects the same variant as one
/// that sends it empty, and a different one from any request that sends a
/// value.
///
/// A response whose `Vary` is not storable (see [`check_storable`]) has no
/// variants and yields `None`.
#[must_use]
pub fn variance(response: &HeaderMap, request: &HeaderMap) -> Option<HashBinary> {
    let fields = vary_fields(response).ok()?;
    if fields.is_empty() {
        return None;
    }
    let mut builder = VarianceBuilder::new();
    for name in fields {
        // All field lines of the header, as one list.
        let mut value = Vec::new();
        for (i, line) in request.get_all(&name).iter().enumerate() {
            if i > 0 {
                value.extend_from_slice(b", ");
            }
            value.extend_from_slice(line.as_bytes());
        }
        builder.add_owned_name_value(name.as_str().to_owned(), value);
    }
    builder.finalize()
}

/// The header names in the response's `Vary` field lines, lowercased.
fn vary_fields(response: &HeaderMap) -> Result<Vec<HeaderName>, NotStorable> {
    let mut names = Vec::new();
    for line in response.get_all(VARY) {
        let line = line.to_str().map_err(|_| NotStorable::VaryInvalid)?;
        for token in line.split(',').map(str::trim).filter(|t| !t.is_empty()) {
            if token == "*" {
                return Err(NotStorable::VaryAny);
            }
            names.push(
                HeaderName::from_bytes(token.as_bytes()).map_err(|_| NotStorable::VaryInvalid)?,
            );
        }
    }
    Ok(names)
}

/// Every `Cache-Control` field line of `headers` as one comma-separated list
/// (RFC 9110 section 5.3), or `None` when there is no such line.
///
/// A byte that is not UTF-8 (a byte from 0x80 to 0xFF is accepted in a field
/// value) is read as U+FFFD, so the line is not left out, and the directive
/// names on it, which are ASCII, are kept.
#[must_use]
pub fn cache_control_value(headers: &HeaderMap) -> Option<Cow<'_, str>> {
    let mut lines = headers
        .get_all(CACHE_CONTROL)
        .iter()
        .map(|line| String::from_utf8_lossy(line.as_bytes()));
    let first = lines.next()?;
    let Some(second) = lines.next() else {
        return Some(first);
    };
    let mut joined = format!("{first}, {second}");
    for line in lines {
        joined.push_str(", ");
        joined.push_str(&line);
    }
    Some(Cow::Owned(joined))
}

/// Whether any `Cache-Control` field line has one of the directives `wanted`,
/// read by name on every line, whatever bytes the line has.
fn cache_control_has_any(headers: &HeaderMap, wanted: &[&str]) -> bool {
    for line in headers.get_all(CACHE_CONTROL) {
        let line = String::from_utf8_lossy(line.as_bytes());
        for (name, _) in directives(&line) {
            if wanted.iter().any(|w| name.eq_ignore_ascii_case(w)) {
                return true;
            }
        }
    }
    false
}

/// The directives in a `Cache-Control` list, as `(name, value)`: the parts of
/// a comma-separated member before and after its first `=`, each without
/// surrounding whitespace. `value` is `None` for a member without `=` and
/// keeps any quotes (`Some("\"60\"")`). A comma inside a quoted argument
/// (`no-cache="a, b"`) does not end a member, and a quote that is never closed
/// runs to the end of the list. An empty member is `("", None)`.
pub(crate) fn directives(list: &str) -> impl Iterator<Item = (&str, Option<&str>)> {
    let mut rest = Some(list);
    std::iter::from_fn(move || {
        let current = rest?;
        let mut in_quotes = false;
        let mut escaped = false;
        let mut end = None;
        for (i, c) in current.char_indices() {
            match c {
                _ if escaped => escaped = false,
                '\\' if in_quotes => escaped = true,
                '"' => in_quotes = !in_quotes,
                ',' if !in_quotes => {
                    end = Some(i);
                    break;
                }
                _ => {}
            }
        }
        let member = match end {
            Some(i) => {
                rest = Some(&current[i + 1..]);
                &current[..i]
            }
            None => {
                rest = None;
                current
            }
        };
        Some(match member.split_once('=') {
            Some((name, value)) => (name.trim(), Some(value.trim())),
            None => (member.trim(), None),
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderValue;

    fn headers(fields: &[(&str, &str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in fields {
            map.append(
                HeaderName::from_bytes(name.as_bytes()).unwrap(),
                HeaderValue::from_str(value).unwrap(),
            );
        }
        map
    }

    /// A response with one `Cache-Control` field line per element of `lines`,
    /// each made of raw bytes, as an upstream can send them: a byte from
    /// 0x80 to 0xFF is accepted in a field value (obs-text, RFC 9110
    /// section 5.5).
    fn cache_control_lines(lines: &[&[u8]]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for line in lines {
            map.append(CACHE_CONTROL, HeaderValue::from_bytes(line).unwrap());
        }
        map
    }

    // ------------------------------------------------------------------
    // Authorization
    // ------------------------------------------------------------------

    #[test]
    fn authorization_without_cache_control_is_not_storable() {
        let result = check_storable(RequestAuthorization::Present, &headers(&[]));
        assert_eq!(result, Err(NotStorable::Authorization));
    }

    #[test]
    fn authorization_with_max_age_alone_is_not_storable() {
        let response = headers(&[("cache-control", "max-age=60")]);
        let result = check_storable(RequestAuthorization::Present, &response);
        assert_eq!(result, Err(NotStorable::Authorization));
    }

    #[test]
    fn authorization_is_storable_when_the_response_allows_it() {
        for value in [
            "public",
            "public, max-age=60",
            "max-age=60, s-maxage=30",
            "s-maxage=30",
            "must-revalidate, max-age=60",
            "Public",
            "MUST-REVALIDATE",
        ] {
            let response = headers(&[("cache-control", value)]);
            assert_eq!(
                check_storable(RequestAuthorization::Present, &response),
                Ok(()),
                "Cache-Control: {value}"
            );
        }
    }

    #[test]
    fn authorization_allowance_is_found_on_any_cache_control_line() {
        let response = headers(&[("cache-control", "max-age=60"), ("cache-control", "public")]);
        assert_eq!(
            check_storable(RequestAuthorization::Present, &response),
            Ok(())
        );
    }

    #[test]
    fn authorization_allowance_is_found_on_a_line_with_bytes_outside_visible_ascii() {
        let cases: [&[&[u8]]; 4] = [
            &[b"public, community=\"caf\xe9\""],
            &[b"community=\"caf\xe9\", s-maxage=60"],
            &[b"community=\"caf\xe9\"", b"must-revalidate"],
            &[b"max-age=60", b"public, community=\"caf\xe9\""],
        ];
        for lines in cases {
            assert_eq!(
                check_storable(RequestAuthorization::Present, &cache_control_lines(lines)),
                Ok(()),
                "{lines:?}"
            );
        }
        // Such a line is read, and it has no directive that allows it.
        let cases: [&[&[u8]]; 3] = [
            &[b"max-age=60, community=\"caf\xe9\""],
            &[b"community=\"public caf\xe9\""],
            &[b"community=\"caf\xe9\", ext=\"a, public\""],
        ];
        for lines in cases {
            assert_eq!(
                check_storable(RequestAuthorization::Present, &cache_control_lines(lines)),
                Err(NotStorable::Authorization),
                "{lines:?}"
            );
        }
    }

    #[test]
    fn authorization_allowance_is_the_whole_directive_name() {
        for value in [
            "publicly",
            "x-public",
            "s-maxage-ish",
            "extension=public",
            "ext=\"a, public\"",
            "ext=\"a\\\", public\"",
        ] {
            let response = headers(&[("cache-control", value)]);
            assert_eq!(
                check_storable(RequestAuthorization::Present, &response),
                Err(NotStorable::Authorization),
                "Cache-Control: {value}"
            );
        }
    }

    #[test]
    fn without_authorization_cache_control_is_not_consulted() {
        assert_eq!(
            check_storable(RequestAuthorization::Absent, &headers(&[])),
            Ok(())
        );
        let response = headers(&[("cache-control", "max-age=60")]);
        assert_eq!(
            check_storable(RequestAuthorization::Absent, &response),
            Ok(())
        );
    }

    // ------------------------------------------------------------------
    // Set-Cookie
    // ------------------------------------------------------------------

    #[test]
    fn set_cookie_is_not_storable() {
        let response = headers(&[("set-cookie", "sid=1.example; Path=/")]);
        assert_eq!(
            check_storable(RequestAuthorization::Absent, &response),
            Err(NotStorable::SetCookie)
        );
    }

    #[test]
    fn set_cookie_is_not_storable_even_when_public() {
        let response = headers(&[
            ("cache-control", "public, max-age=60"),
            ("set-cookie", "sid=1.example"),
        ]);
        assert_eq!(
            check_storable(RequestAuthorization::Present, &response),
            Err(NotStorable::SetCookie)
        );
    }

    #[test]
    fn cookie_on_the_request_is_not_consulted() {
        let request = headers(&[("cookie", "sid=1.example")]);
        assert_eq!(
            RequestAuthorization::of(&request),
            RequestAuthorization::Absent
        );
    }

    // ------------------------------------------------------------------
    // Request authorization
    // ------------------------------------------------------------------

    #[test]
    fn request_authorization_is_read_from_the_header() {
        let with = headers(&[("authorization", "Bearer token.example")]);
        assert_eq!(
            RequestAuthorization::of(&with),
            RequestAuthorization::Present
        );
        assert_eq!(
            RequestAuthorization::of(&headers(&[])),
            RequestAuthorization::Absent
        );
    }

    #[test]
    fn request_authorization_combines_to_present_if_either_is() {
        use RequestAuthorization::{Absent, Present};
        assert_eq!(Absent.or(Absent), Absent);
        assert_eq!(Present.or(Absent), Present);
        assert_eq!(Absent.or(Present), Present);
        assert_eq!(Present.or(Present), Present);
        assert_eq!(RequestAuthorization::default(), Absent);
    }

    // ------------------------------------------------------------------
    // Cache-Control that forbids storing
    // ------------------------------------------------------------------

    #[test]
    fn cache_control_forbids_storing_on_any_line_by_directive_name() {
        for fields in [
            vec![("cache-control", "no-store")],
            vec![("cache-control", "max-age=60, no-cache")],
            vec![("cache-control", "private=\"a, b\"")],
            vec![
                ("cache-control", "public, max-age=60"),
                ("cache-control", "private"),
            ],
            vec![("cache-control", "PRIVATE")],
        ] {
            assert!(
                cache_control_forbids_storing(&headers(&fields)),
                "{fields:?}"
            );
        }
        for fields in [
            vec![],
            vec![("cache-control", "public, max-age=60")],
            vec![
                ("cache-control", "max-age=60"),
                ("cache-control", "must-revalidate"),
            ],
            vec![("cache-control", "ext=\"no-store\"")],
        ] {
            assert!(
                !cache_control_forbids_storing(&headers(&fields)),
                "{fields:?}"
            );
        }
    }

    #[test]
    fn cache_control_forbids_storing_on_a_line_with_bytes_outside_visible_ascii() {
        let forbids: [&[&[u8]]; 6] = [
            &[b"private, community=\"caf\xe9\""],
            &[b"no-store, ext=\"\xe9\""],
            &[b"community=\"caf\xe9\", no-cache"],
            &[b"\xe9=1, private"],
            &[b"max-age=60", b"private, ext=\"\xe9\""],
            &[b"public, community=\"caf\xe9\"", b"no-store"],
        ];
        for lines in forbids {
            assert!(
                cache_control_forbids_storing(&cache_control_lines(lines)),
                "{lines:?}"
            );
        }
        let allows: [&[&[u8]]; 3] = [
            &[b"public, community=\"caf\xe9\""],
            &[b"ext=\"private\xe9\""],
            &[b"max-age=60, ext=\"no-store, \xe9\""],
        ];
        for lines in allows {
            assert!(
                !cache_control_forbids_storing(&cache_control_lines(lines)),
                "{lines:?}"
            );
        }
    }

    // ------------------------------------------------------------------
    // Cache-Control lines read as one list
    // ------------------------------------------------------------------

    #[test]
    fn cache_control_value_is_none_without_a_cache_control_line() {
        assert_eq!(cache_control_value(&headers(&[])), None);
        assert_eq!(cache_control_value(&headers(&[("vary", "accept")])), None);
    }

    #[test]
    fn cache_control_value_is_a_single_line_as_it_is() {
        let map = headers(&[("cache-control", "public, max-age=60")]);
        let value = cache_control_value(&map);
        assert_eq!(value.as_deref(), Some("public, max-age=60"));
        assert!(matches!(value, Some(Cow::Borrowed(_))));
    }

    #[test]
    fn cache_control_value_joins_the_lines_with_commas() {
        let map = headers(&[
            ("cache-control", "max-age=60"),
            ("cache-control", "public"),
            ("cache-control", "s-maxage=3600"),
        ]);
        assert_eq!(
            cache_control_value(&map).as_deref(),
            Some("max-age=60, public, s-maxage=3600")
        );
    }

    #[test]
    fn cache_control_value_reads_a_line_with_bytes_outside_visible_ascii() {
        // A byte that is not UTF-8 is read as U+FFFD; the ASCII around it,
        // which has the directive names, is kept.
        let map = cache_control_lines(&[b"max-age=60", b"ext=\"caf\xe9\"", b"public"]);
        assert_eq!(
            cache_control_value(&map).as_deref(),
            Some("max-age=60, ext=\"caf\u{fffd}\", public")
        );
        // The only line, and the first line.
        let map = cache_control_lines(&[b"private, community=\"caf\xe9\""]);
        assert_eq!(
            cache_control_value(&map).as_deref(),
            Some("private, community=\"caf\u{fffd}\"")
        );
        let map = cache_control_lines(&[b"community=\"caf\xe9\"", b"max-age=60"]);
        assert_eq!(
            cache_control_value(&map).as_deref(),
            Some("community=\"caf\u{fffd}\", max-age=60")
        );
        // UTF-8 is kept as it is, without a copy.
        let map = cache_control_lines(&["max-age=60, ext=\"caf\u{e9}\"".as_bytes()]);
        let value = cache_control_value(&map);
        assert_eq!(value.as_deref(), Some("max-age=60, ext=\"caf\u{e9}\""));
        assert!(matches!(value, Some(Cow::Borrowed(_))));
    }

    #[test]
    fn the_joined_value_has_the_words_of_every_line_anywhere_in_it() {
        // `response_cache_filter` looks for `no-store`, `no-cache` and
        // `private` in the joined value, so a later line counts as the first.
        let has_a_word = |fields: &[(&str, &str)]| {
            cache_control_value(&headers(fields))
                .is_some_and(|value| crate::cache::CacheManager::is_no_cache(&value))
        };
        for second in [
            "community=\"private\"",
            "x-private-region=eu",
            "ext=\"no-cache-hint\"",
            "ext=\"no-store\"",
        ] {
            let fields = [("cache-control", "max-age=60"), ("cache-control", second)];
            assert!(has_a_word(&fields), "{second}");
        }
        assert!(!has_a_word(&[("cache-control", "max-age=60")]));
        assert!(!has_a_word(&[
            ("cache-control", "max-age=60"),
            ("cache-control", "public, community=\"eu\""),
        ]));
        assert!(!has_a_word(&[]));
    }

    #[test]
    fn a_lifetime_on_a_later_cache_control_line_is_read() {
        let lifetime = |fields: &[(&str, &str)]| {
            let map = headers(fields);
            cache_control_value(&map)
                .and_then(|value| crate::cache::CacheManager::parse_max_age(&value))
        };
        assert_eq!(
            lifetime(&[("cache-control", "public"), ("cache-control", "max-age=60")]),
            Some(60)
        );
        assert_eq!(
            lifetime(&[
                ("cache-control", "max-age=60"),
                ("cache-control", "s-maxage=3600"),
            ]),
            Some(3600)
        );
        assert_eq!(lifetime(&[("cache-control", "public")]), None);
    }

    #[test]
    fn a_lifetime_on_a_line_with_bytes_outside_visible_ascii_is_read() {
        let lifetime = |lines: &[&[u8]]| {
            let map = cache_control_lines(lines);
            cache_control_value(&map)
                .and_then(|value| crate::cache::CacheManager::parse_max_age(&value))
        };
        assert_eq!(lifetime(&[b"max-age=60, community=\"caf\xe9\""]), Some(60));
        assert_eq!(
            lifetime(&[b"s-maxage=0, community=\"caf\xe9\"", b"max-age=60"]),
            Some(0)
        );
        assert_eq!(
            lifetime(&[b"public", b"community=\"caf\xe9\", s-maxage=30"]),
            Some(30)
        );
        // A line without a lifetime does not hide the one on the next line.
        assert_eq!(
            lifetime(&[b"community=\"caf\xe9\"", b"max-age=60"]),
            Some(60)
        );
        assert_eq!(lifetime(&[b"community=\"caf\xe9\""]), None);
    }

    // ------------------------------------------------------------------
    // Not-stored counter
    // ------------------------------------------------------------------

    /// The value of the not-stored counter for `route` and `reason`, if it has
    /// been counted.
    fn counted(route: &str, reason: &str) -> Option<f64> {
        prometheus::gather()
            .iter()
            .filter(|family| family.name() == "zentinel_cache_not_stored_total")
            .flat_map(|family| family.get_metric())
            .find(|metric| {
                let label = |name: &str| {
                    metric
                        .get_label()
                        .iter()
                        .find(|l| l.name() == name)
                        .map(|l| l.value())
                };
                label("route") == Some(route) && label("reason") == Some(reason)
            })
            .map(|metric| metric.get_counter().value())
    }

    #[test]
    fn not_stored_responses_are_counted_by_route_and_reason() {
        let route = "counter-test-route.example";
        record_not_stored(route, NotStorable::SetCookie);
        record_not_stored(route, NotStorable::SetCookie);
        record_not_stored(route, NotStorable::Authorization);

        assert_eq!(counted(route, "set_cookie"), Some(2.0));
        assert_eq!(counted(route, "authorization"), Some(1.0));
        assert_eq!(counted(route, "vary_any"), None);
        assert_eq!(counted(route, "too_large"), None);
    }

    #[test]
    fn a_response_over_the_size_limit_is_counted_as_too_large() {
        let route = "too-large-test-route.example";
        record_too_large(route);
        record_too_large(route);

        assert_eq!(counted(route, "too_large"), Some(2.0));
        assert_eq!(counted(route, "authorization"), None);
        assert_eq!(counted(route, "set_cookie"), None);
    }

    #[test]
    fn not_storable_names_are_the_fixed_label_values() {
        let names = [
            NotStorable::Authorization,
            NotStorable::SetCookie,
            NotStorable::VaryAny,
            NotStorable::VaryInvalid,
        ]
        .map(NotStorable::as_str);
        assert_eq!(
            names,
            ["authorization", "set_cookie", "vary_any", "vary_invalid"]
        );
        assert_eq!(TOO_LARGE, "too_large");
        assert!(!names.contains(&TOO_LARGE));
    }

    // ------------------------------------------------------------------
    // Vary
    // ------------------------------------------------------------------

    #[test]
    fn vary_star_is_not_storable() {
        for fields in [
            vec![("vary", "*")],
            vec![("vary", "Accept, *")],
            vec![("vary", "Accept"), ("vary", "*")],
        ] {
            assert_eq!(
                check_storable(RequestAuthorization::Absent, &headers(&fields)),
                Err(NotStorable::VaryAny),
                "{fields:?}"
            );
        }
    }

    #[test]
    fn vary_that_is_not_a_list_of_names_is_not_storable() {
        let response = headers(&[("vary", "Accept Language")]);
        assert_eq!(
            check_storable(RequestAuthorization::Absent, &response),
            Err(NotStorable::VaryInvalid)
        );

        let mut response = HeaderMap::new();
        response.insert(VARY, HeaderValue::from_bytes(b"caf\xe9").unwrap());
        assert_eq!(
            check_storable(RequestAuthorization::Absent, &response),
            Err(NotStorable::VaryInvalid)
        );
    }

    #[test]
    fn vary_with_names_is_storable() {
        for fields in [
            vec![],
            vec![("vary", "")],
            vec![("vary", "Accept-Encoding")],
            vec![("vary", "Accept, Accept-Language")],
            vec![("vary", "Accept"), ("vary", "Cookie")],
        ] {
            assert_eq!(
                check_storable(RequestAuthorization::Absent, &headers(&fields)),
                Ok(()),
                "{fields:?}"
            );
        }
    }

    #[test]
    fn variance_is_none_without_vary() {
        let request = headers(&[("accept-language", "en")]);
        assert_eq!(variance(&headers(&[]), &request), None);
        assert_eq!(variance(&headers(&[("vary", "")]), &request), None);
    }

    #[test]
    fn variance_is_none_for_a_response_that_is_not_storable() {
        let request = headers(&[("accept-language", "en")]);
        assert_eq!(variance(&headers(&[("vary", "*")]), &request), None);
        assert_eq!(variance(&headers(&[("vary", "a b")]), &request), None);
    }

    #[test]
    fn variance_follows_the_value_of_the_named_header() {
        let response = headers(&[("vary", "Accept-Language")]);
        let en = variance(&response, &headers(&[("accept-language", "en")]));
        let fr = variance(&response, &headers(&[("accept-language", "fr")]));
        let en_again = variance(&response, &headers(&[("Accept-Language", "en")]));
        assert!(en.is_some());
        assert_ne!(en, fr);
        assert_eq!(en, en_again);
    }

    #[test]
    fn variance_ignores_headers_the_response_does_not_name() {
        let response = headers(&[("vary", "Accept-Language")]);
        let a = variance(
            &response,
            &headers(&[("accept-language", "en"), ("user-agent", "a.example")]),
        );
        let b = variance(
            &response,
            &headers(&[("accept-language", "en"), ("user-agent", "b.example")]),
        );
        assert_eq!(a, b);
    }

    #[test]
    fn variance_treats_an_absent_header_like_an_empty_one() {
        let response = headers(&[("vary", "Accept-Language")]);
        let absent = variance(&response, &headers(&[]));
        let empty = variance(&response, &headers(&[("accept-language", "")]));
        let en = variance(&response, &headers(&[("accept-language", "en")]));
        assert!(absent.is_some());
        assert_eq!(absent, empty);
        assert_ne!(absent, en);
    }

    #[test]
    fn variance_does_not_depend_on_name_case_or_order() {
        let request = headers(&[("accept", "text/a"), ("accept-language", "en")]);
        let one = variance(&headers(&[("vary", "Accept, Accept-Language")]), &request);
        let other = variance(&headers(&[("vary", "accept-language,ACCEPT")]), &request);
        let lines = variance(
            &headers(&[("vary", "Accept-Language"), ("vary", "Accept")]),
            &request,
        );
        assert!(one.is_some());
        assert_eq!(one, other);
        assert_eq!(one, lines);
    }

    #[test]
    fn variance_joins_the_field_lines_of_a_request_header() {
        let response = headers(&[("vary", "Accept")]);
        let two_lines = variance(
            &response,
            &headers(&[("accept", "text/a"), ("accept", "text/b")]),
        );
        let one_line = variance(&response, &headers(&[("accept", "text/a, text/b")]));
        let first_only = variance(&response, &headers(&[("accept", "text/a")]));
        assert_eq!(two_lines, one_line);
        assert_ne!(two_lines, first_only);
    }

    #[test]
    fn variance_keeps_each_name_with_its_own_value() {
        let response = headers(&[("vary", "Accept, Accept-Language")]);
        let a = variance(&response, &headers(&[("accept", "x")]));
        let b = variance(&response, &headers(&[("accept-language", "x")]));
        assert_ne!(a, b);
    }

    // ------------------------------------------------------------------
    // Cache-Control directive names
    // ------------------------------------------------------------------

    #[test]
    fn directives_split_on_commas_outside_quotes() {
        let all: Vec<(&str, Option<&str>)> =
            directives("max-age=60 , no-cache=\"a, b\", ,Public").collect();
        assert_eq!(
            all,
            [
                ("max-age", Some("60")),
                ("no-cache", Some("\"a, b\"")),
                ("", None),
                ("Public", None),
            ]
        );
    }

    #[test]
    fn directives_split_a_member_at_its_first_equals_sign() {
        let all: Vec<(&str, Option<&str>)> = directives("a=b=c, ext = \"x=y\" , d=, e").collect();
        assert_eq!(
            all,
            [
                ("a", Some("b=c")),
                ("ext", Some("\"x=y\"")),
                ("d", Some("")),
                ("e", None),
            ]
        );
        assert_eq!(directives("").collect::<Vec<_>>(), [("", None)]);
    }

    #[test]
    fn directives_do_not_end_a_quote_at_an_escaped_quote() {
        let all: Vec<(&str, Option<&str>)> = directives("ext=\"a\\\", b\", max-age=1").collect();
        assert_eq!(all, [("ext", Some("\"a\\\", b\"")), ("max-age", Some("1"))]);
    }

    #[test]
    fn directives_run_a_quote_that_is_never_closed_to_the_end() {
        let all: Vec<(&str, Option<&str>)> = directives("max-age=1, ext=\"a, private").collect();
        assert_eq!(all, [("max-age", Some("1")), ("ext", Some("\"a, private"))]);
    }
}
