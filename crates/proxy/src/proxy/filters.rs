//! Filter dispatch for route-level filters (Headers, Compress, CORS, Timeout, Log).
//!
//! These filters are applied per-request based on the route configuration.
//! Each filter type hooks into the appropriate phase of the request lifecycle.

use std::sync::{Arc, LazyLock};

use pingora::http::ResponseHeader;
use pingora_core::protocols::http::compression::{Algorithm, ResponseCompressionCtx};
use pingora_proxy::Session;
use prometheus::{register_int_counter_vec, IntCounterVec};
use tracing::{debug, trace, warn};
use zentinel_config::{
    CompressFilter, CompressionAlgorithm, Config, CorsFilter, FailureMode, Filter, FilterPhase,
    HeaderModifications, HeadersFilter, LogFilter, PathModifier, RedirectFilter, RouteConfig,
    TimeoutFilter, UrlRewriteFilter,
};

use super::context::RequestContext;
use crate::routing::RouteMatch;

/// Requests whose route lists filters that the configuration they were served
/// under does not define, by how they were handled (`refused` or `continued`).
static UNDEFINED_ROUTE_FILTERS: LazyLock<Option<IntCounterVec>> = LazyLock::new(|| {
    register_int_counter_vec!(
        "zentinel_route_filters_undefined_total",
        "Requests whose route lists filters the active configuration does not define, by action",
        &["action"]
    )
    .ok()
});

/// How a request whose route lists undefined filters was handled: the
/// `action` label of `zentinel_route_filters_undefined_total`.
#[derive(Debug, Clone, Copy)]
enum UndefinedFiltersAction {
    Refused,
    Continued,
}

impl UndefinedFiltersAction {
    fn label(self) -> &'static str {
        match self {
            Self::Refused => "refused",
            Self::Continued => "continued",
        }
    }

    fn count(self) {
        if let Some(counter) = UNDEFINED_ROUTE_FILTERS.as_ref() {
            counter.with_label_values(&[self.label()]).inc();
        }
    }
}

/// The result of checking a route's filter ids against a configuration
/// snapshot (see [`check_route_filters`]).
#[derive(Debug, PartialEq, Eq)]
pub(super) enum RouteFilterCheck<'a> {
    /// Every filter id the route lists is defined in the snapshot.
    Resolved,
    /// Some are not, and the route's `failure-mode` is `closed`.
    Refuse { undefined: Vec<&'a str> },
    /// Some are not, and the route's `failure-mode` is `open`.
    ContinueWithout { undefined: Vec<&'a str> },
}

/// Check the filter ids `route` lists against `config`, the configuration
/// snapshot the request is served under.
///
/// The route comes from the route matcher and the snapshot from the config
/// manager, and a reload replaces them one after the other: the configuration
/// is stored first, the matcher swapped once the new routes' agents and
/// components are ready. A request that arrives in between holds a route that
/// lists filters the snapshot may no longer define, which the lookups below
/// can only skip. Configuration validation rejects such a pair, so outside
/// that interval every id resolves.
///
/// One map lookup per listed id, and no allocation unless an id is undefined.
pub(super) fn check_route_filters<'a>(
    route: &'a RouteConfig,
    config: &Config,
) -> RouteFilterCheck<'a> {
    let undefined: Vec<&str> = route
        .filters
        .iter()
        .map(String::as_str)
        .filter(|id| !config.filters.contains_key(*id))
        .collect();
    if undefined.is_empty() {
        return RouteFilterCheck::Resolved;
    }
    match route.policies.failure_mode {
        FailureMode::Closed => RouteFilterCheck::Refuse { undefined },
        FailureMode::Open => RouteFilterCheck::ContinueWithout { undefined },
    }
}

/// Decide the route of a request: record it in `ctx`, bind `config` as the
/// snapshot every later lookup of the request's filters reads, and apply the
/// route's `failure-mode` if the route lists a filter the snapshot does not
/// define.
///
/// Called where a route is matched, with the configuration taken right after
/// the route matcher was read. Replaces a snapshot taken earlier in the
/// request, which may be older than the route. An id the snapshot does not
/// define is skipped by the lookups of the filters below, so for `open` the
/// request continues with the filters that are defined.
///
/// # Errors
///
/// Returns a 503 error when a filter is undefined and the route's
/// `failure-mode` is `closed`: the request cannot be handled as configured.
pub(super) fn decide_route(
    ctx: &mut RequestContext,
    route: &RouteMatch,
    config: Arc<Config>,
) -> pingora::Result<()> {
    ctx.route_id = Some(route.route_id.to_string());
    ctx.route_config = Some(Arc::clone(&route.config));
    let check = check_route_filters(&route.config, &config);
    ctx.config = Some(config);

    match check {
        RouteFilterCheck::Resolved => Ok(()),
        RouteFilterCheck::Refuse { undefined } => {
            warn!(
                correlation_id = %ctx.trace_id,
                route_id = %route.route_id,
                undefined_filters = %undefined.join(", "),
                failure_mode = "closed",
                "Route lists filters the active configuration does not define, refusing the request"
            );
            UndefinedFiltersAction::Refused.count();
            Err(pingora::Error::explain(
                pingora::ErrorType::HTTPStatus(503),
                "Route lists filters the active configuration does not define",
            ))
        }
        RouteFilterCheck::ContinueWithout { undefined } => {
            warn!(
                correlation_id = %ctx.trace_id,
                route_id = %route.route_id,
                undefined_filters = %undefined.join(", "),
                failure_mode = "open",
                "Route lists filters the active configuration does not define, continuing without them"
            );
            UndefinedFiltersAction::Continued.count();
            Ok(())
        }
    }
}

/// Apply request-phase filters (CORS preflight, Timeout, Log, Headers).
///
/// Returns `Ok(true)` if a response was already sent (e.g. CORS preflight),
/// meaning the request should not continue to upstream.
pub async fn apply_request_filters(
    session: &mut Session,
    ctx: &mut RequestContext,
    config: &Config,
) -> pingora::Result<bool> {
    let route_config = match ctx.route_config.as_ref() {
        Some(rc) => Arc::clone(rc),
        None => return Ok(false),
    };

    for filter_id in &route_config.filters {
        let filter_config = match config.filters.get(filter_id) {
            Some(fc) => fc,
            None => continue,
        };

        match &filter_config.filter {
            Filter::Redirect(redirect) if apply_redirect(session, ctx, redirect).await? => {
                return Ok(true); // Redirect sent, short-circuit
            }
            Filter::UrlRewrite(rewrite) => {
                apply_url_rewrite(session, ctx, rewrite);
            }
            Filter::Cors(cors) if apply_cors_preflight(session, ctx, cors).await? => {
                return Ok(true); // Preflight handled, short-circuit
            }
            Filter::Timeout(timeout) => {
                apply_timeout_override(ctx, timeout);
            }
            Filter::Log(log) if log.log_request => {
                emit_request_log(ctx, log);
            }
            _ => {} // Other filter types handled in other phases
        }
    }

    Ok(false)
}

/// Apply request-phase header modifications to the upstream request.
pub fn apply_request_headers_filters(
    upstream_request: &mut pingora::http::RequestHeader,
    ctx: &RequestContext,
    config: &Config,
) {
    let route_config = match ctx.route_config.as_ref() {
        Some(rc) => rc,
        None => return,
    };

    for filter_id in &route_config.filters {
        let filter_config = match config.filters.get(filter_id) {
            Some(fc) => fc,
            None => continue,
        };

        if let Filter::Headers(h) = &filter_config.filter {
            if matches!(h.phase, FilterPhase::Request | FilterPhase::Both) {
                apply_headers_to_request(upstream_request, h, &ctx.trace_id);
            }
        }
    }
}

/// Apply response-phase filters (Headers, CORS, Log).
///
/// The compress filter is not applied here: by the time this runs, Pingora's
/// compression module has already decided on the response header. It is set
/// up by [`prepare_compression`] and [`finalize_compression`] instead.
pub fn apply_response_filters(
    upstream_response: &mut ResponseHeader,
    ctx: &mut RequestContext,
    config: &Config,
) {
    let route_config = match ctx.route_config.as_ref() {
        Some(rc) => Arc::clone(rc),
        None => return,
    };

    for filter_id in &route_config.filters {
        let filter_config = match config.filters.get(filter_id) {
            Some(fc) => fc,
            None => continue,
        };

        match &filter_config.filter {
            Filter::Headers(h) => {
                if matches!(h.phase, FilterPhase::Response | FilterPhase::Both) {
                    apply_headers_to_response(upstream_response, h, &ctx.trace_id);
                }
            }
            Filter::Cors(cors) => {
                apply_cors_response_headers(upstream_response, ctx, cors);
            }
            Filter::Log(log) if log.log_response => {
                emit_response_log(ctx, log, upstream_response.status.as_u16());
            }
            _ => {}
        }
    }
}

/// Apply a route's `policies.response-headers` to a response: renames first,
/// then set, add and remove.
pub fn apply_response_header_policy(resp: &mut ResponseHeader, mods: &HeaderModifications) {
    for (old_name, new_name) in &mods.rename {
        if let Some(value) = resp.headers.get(old_name).and_then(|v| v.to_str().ok()) {
            let owned = value.to_string();
            resp.insert_header(new_name.clone(), &owned).ok();
            resp.remove_header(old_name);
        }
    }
    for (name, value) in &mods.set {
        resp.insert_header(name.clone(), value.as_str()).ok();
    }
    for (name, value) in &mods.add {
        resp.append_header(name.clone(), value.as_str()).ok();
    }
    for name in &mods.remove {
        resp.remove_header(name);
    }
}

// =============================================================================
// Headers Filter
// =============================================================================

fn apply_headers_to_request(
    req: &mut pingora::http::RequestHeader,
    filter: &HeadersFilter,
    trace_id: &str,
) {
    // Rename runs before set/add/remove
    for (old_name, new_name) in &filter.rename {
        if let Some(value) = req.headers.get(old_name).and_then(|v| v.to_str().ok()) {
            let owned = value.to_string();
            req.insert_header(new_name.clone(), &owned).ok();
            req.remove_header(old_name);
        }
    }
    for (name, value) in &filter.set {
        req.insert_header(name.clone(), value.as_str()).ok();
    }
    for (name, value) in &filter.add {
        req.append_header(name.clone(), value.as_str()).ok();
    }
    for name in &filter.remove {
        req.remove_header(name);
    }

    trace!(
        correlation_id = %trace_id,
        rename_count = filter.rename.len(),
        set_count = filter.set.len(),
        add_count = filter.add.len(),
        remove_count = filter.remove.len(),
        "Applied headers filter to request"
    );
}

fn apply_headers_to_response(resp: &mut ResponseHeader, filter: &HeadersFilter, trace_id: &str) {
    // Rename runs before set/add/remove
    for (old_name, new_name) in &filter.rename {
        if let Some(value) = resp.headers.get(old_name).and_then(|v| v.to_str().ok()) {
            let owned = value.to_string();
            resp.insert_header(new_name.clone(), &owned).ok();
            resp.remove_header(old_name);
        }
    }
    for (name, value) in &filter.set {
        resp.insert_header(name.clone(), value.as_str()).ok();
    }
    for (name, value) in &filter.add {
        resp.append_header(name.clone(), value.as_str()).ok();
    }
    for name in &filter.remove {
        resp.remove_header(name);
    }

    trace!(
        correlation_id = %trace_id,
        rename_count = filter.rename.len(),
        set_count = filter.set.len(),
        add_count = filter.add.len(),
        remove_count = filter.remove.len(),
        "Applied headers filter to response"
    );
}

// =============================================================================
// Redirect Filter
// =============================================================================

/// What a redirect's `Location` keeps from the request it answers.
#[derive(Debug, Clone, Copy)]
struct RedirectOrigin<'a> {
    /// `http` or `https`: the scheme the client used, as `forwarded.rs`
    /// resolved it (the connection's, or what a trusted proxy sent), never a
    /// header the client could set to say otherwise. A request in origin-form
    /// has no scheme of its own.
    scheme: &'a str,
    /// Whether the peer is in the listener's `trusted-proxies`: a load
    /// balancer or CDN, which the client reached on a port of its own, not the
    /// listener's.
    trusted_peer: bool,
    /// `host[:port]` the request is addressed to: the URI's authority (the
    /// HTTP/2 `:authority`), else the `Host` header.
    authority: Option<&'a str>,
    /// Port of the listener address that accepted the connection.
    listener_port: Option<u16>,
}

/// A request authority as a `Location` can use it.
#[derive(Debug, PartialEq, Eq)]
struct RequestAuthority {
    /// The host; an IPv6 literal keeps its brackets.
    host: String,
    port: Option<u16>,
}

/// The host and port of `authority` (`[userinfo@]host[:port]`), or `None`
/// when it cannot go into a `Location`.
///
/// `None` for what `http::uri::Authority` refuses, for an empty host, and for
/// a port that is not 1 to 5 ASCII digits making a number from 1 to 65535
/// (`host:`, `host:abc`, `host:+80`, `host:0`, `host:99999`). Userinfo is
/// dropped.
fn parse_authority(authority: &str) -> Option<RequestAuthority> {
    let parsed = authority.parse::<http::uri::Authority>().ok()?;
    let host = parsed.host();
    if host.is_empty() {
        return None;
    }
    let text = parsed.as_str();
    let host_and_port = text.rsplit_once('@').map_or(text, |(_, rest)| rest);
    let port = match host_and_port.strip_prefix(host)? {
        "" => None,
        rest => {
            let digits = rest.strip_prefix(':')?;
            if !(1..=5).contains(&digits.len()) || !digits.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            match digits.parse::<u16>() {
                Ok(port) if port != 0 => Some(port),
                _ => return None,
            }
        }
    };
    Some(RequestAuthority {
        host: host.to_string(),
        port,
    })
}

/// The well-known port of `scheme`, for the two schemes a redirect can name.
fn well_known_port(scheme: &str) -> Option<u16> {
    if scheme.eq_ignore_ascii_case("http") {
        Some(80)
    } else if scheme.eq_ignore_ascii_case("https") {
        Some(443)
    } else {
        None
    }
}

/// Build the `Location` of `redirect` for a request from `origin`; `path` is
/// the request path after the filter's path modifier.
///
/// The filter's own `scheme`, `hostname` and `port` win. Otherwise:
///
/// * scheme: the one the client used (`RedirectOrigin::scheme`);
/// * hostname: the request authority's host (an IPv6 literal keeps its
///   brackets, userinfo and port are dropped), else `localhost`, which is also
///   what an authority that does not parse gets (see [`parse_authority`]);
/// * port, as Gateway API's `RequestRedirect` has it: with a `scheme` set,
///   that scheme's well-known port; without one, the listener's port. With
///   `authority-port` on, the port of the request authority replaces the
///   listener's, and none there means the scheme's default. A scheme without a
///   well-known port, such as `ws`, takes the listener's or authority's port
///   too. The port is left out when it is the scheme's well-known one.
///   The listener's port is not used for a request from a trusted proxy,
///   whether or not it changes the scheme (an LB on 80 or 443 forwarding to
///   the listener on 8080 or 8443): the client did not reach the listener on
///   it, so the port is then the scheme's default.
///
/// The request's query string is not part of the `Location`.
fn redirect_location(origin: RedirectOrigin<'_>, path: &str, redirect: &RedirectFilter) -> String {
    let scheme = redirect.scheme.as_deref().unwrap_or(origin.scheme);

    let authority = origin.authority.and_then(parse_authority);
    let host = redirect
        .hostname
        .as_deref()
        .or_else(|| authority.as_ref().map(|a| a.host.as_str()))
        .unwrap_or("localhost");

    let listener_port = if origin.trusted_peer {
        None
    } else {
        origin.listener_port
    };
    let unset_port = if redirect.authority_port {
        authority.as_ref().and_then(|a| a.port)
    } else {
        listener_port
    };
    let port = redirect.port.or_else(|| match redirect.scheme {
        Some(_) => well_known_port(scheme).or(unset_port),
        None => unset_port,
    });
    let port_suffix = match port {
        Some(port) if Some(port) != well_known_port(scheme) => format!(":{port}"),
        _ => String::new(),
    };

    format!("{scheme}://{host}{port_suffix}{path}")
}

/// Apply a redirect filter by sending a redirect response. Returns true (short-circuit).
async fn apply_redirect(
    session: &mut Session,
    ctx: &RequestContext,
    redirect: &RedirectFilter,
) -> pingora::Result<bool> {
    let req = session.req_header();

    let orig_path = req.uri.path();
    let path = match &redirect.path {
        Some(PathModifier::ReplaceFullPath { value }) => value.to_string(),
        Some(PathModifier::ReplacePrefixMatch { value }) => {
            replace_matched_prefix(orig_path, ctx, value)
        }
        None => orig_path.to_string(),
    };

    let authority = super::forwarded::request_host(req);
    let connection_scheme = if session.digest().is_some_and(|d| d.ssl_digest.is_some()) {
        "https"
    } else {
        "http"
    };
    let origin = RedirectOrigin {
        // `early_request_filter` resolved it; the connection's own is the
        // answer for a peer that has no IP address.
        scheme: ctx.scheme.unwrap_or(connection_scheme),
        trusted_peer: ctx.trusted_peer,
        authority: authority.as_deref(),
        listener_port: session
            .downstream_session
            .server_addr()
            .and_then(|addr| addr.as_inet())
            .map(|addr| addr.port()),
    };
    let location = redirect_location(origin, &path, redirect);

    debug!(
        correlation_id = %ctx.trace_id,
        status = redirect.status_code,
        location = %location,
        "Applying redirect filter"
    );

    let mut header = ResponseHeader::build(redirect.status_code, None)?;
    header.insert_header("Location", &location)?;
    header.insert_header("Content-Length", "0")?;

    session
        .write_response_header(Box::new(header), true)
        .await?;
    Ok(true)
}

// =============================================================================
// URL Rewrite Filter
// =============================================================================

/// Apply a URL rewrite filter by modifying the request URI and/or Host header.
fn apply_url_rewrite(session: &mut Session, ctx: &RequestContext, rewrite: &UrlRewriteFilter) {
    // Rewrite hostname (Host header)
    if let Some(ref hostname) = rewrite.hostname {
        session
            .req_header_mut()
            .insert_header("Host", hostname.as_str())
            .ok();
    }

    // Rewrite path
    if let Some(ref path_mod) = rewrite.path {
        let orig_path = session.req_header().uri.path().to_string();
        let new_path = match path_mod {
            PathModifier::ReplaceFullPath { value } => value.clone(),
            PathModifier::ReplacePrefixMatch { value } => {
                replace_matched_prefix(&orig_path, ctx, value)
            }
        };
        // Rebuild the URI with the new path, preserving query string
        let query = session.req_header().uri.query();
        let new_uri = if let Some(q) = query {
            format!("{new_path}?{q}")
        } else {
            new_path
        };
        if let Ok(uri) = new_uri.parse::<http::Uri>() {
            session.req_header_mut().set_uri(uri);
        }
    }

    trace!(
        correlation_id = %ctx.trace_id,
        hostname = ?rewrite.hostname,
        path = ?rewrite.path,
        "Applied URL rewrite filter"
    );
}

/// Replace the matched path prefix, preserving the suffix.
///
/// Finds the longest `PathPrefix` from the route's match conditions, strips it
/// from the request path, and prepends the replacement value.
///
/// Example: prefix="/foo", request="/foo/bar", replacement="/baz" → "/baz/bar"
fn replace_matched_prefix(request_path: &str, ctx: &RequestContext, replacement: &str) -> String {
    // Find the matched prefix from the route's match conditions
    let matched_prefix = ctx
        .route_config
        .as_ref()
        .map(|rc| {
            rc.matches
                .iter()
                .filter_map(|m| match m {
                    zentinel_config::MatchCondition::PathPrefix(p) => Some(p.as_str()),
                    _ => None,
                })
                // Use the longest prefix that actually matches the request path
                .filter(|p| request_path.starts_with(p) || *p == "/")
                .max_by_key(|p| p.len())
                .unwrap_or("/")
        })
        .unwrap_or("/");

    // Strip the prefix and join with replacement
    let suffix = if matched_prefix == "/" {
        request_path
    } else {
        request_path
            .strip_prefix(matched_prefix)
            .unwrap_or(request_path)
    };

    // Normalize: avoid double slashes or missing slash
    let replacement = replacement.trim_end_matches('/');
    if suffix.is_empty() || suffix == "/" {
        if replacement.is_empty() {
            "/".to_string()
        } else {
            format!("{replacement}/")
        }
    } else if suffix.starts_with('/') {
        format!("{replacement}{suffix}")
    } else {
        format!("{replacement}/{suffix}")
    }
}

// =============================================================================
// CORS Filter
// =============================================================================

/// Handle CORS preflight (OPTIONS) requests. Returns true if handled.
async fn apply_cors_preflight(
    session: &mut Session,
    ctx: &mut RequestContext,
    cors: &CorsFilter,
) -> pingora::Result<bool> {
    let origin = match session
        .req_header()
        .headers
        .get("origin")
        .and_then(|v| v.to_str().ok())
    {
        Some(o) => o.to_string(),
        None => return Ok(false), // No Origin header, not a CORS request
    };

    // Validate origin
    if !is_origin_allowed(&origin, &cors.allowed_origins) {
        return Ok(false); // Origin not allowed, continue normal processing
    }

    ctx.cors_origin = Some(origin.clone());

    // Check if this is a preflight OPTIONS request
    let is_preflight = session.req_header().method == http::Method::OPTIONS
        && session
            .req_header()
            .headers
            .get("access-control-request-method")
            .is_some();

    if !is_preflight {
        return Ok(false); // Not a preflight, CORS response headers applied later
    }

    debug!(
        correlation_id = %ctx.trace_id,
        origin = %origin,
        "Handling CORS preflight request"
    );

    // Build preflight response
    let mut header = ResponseHeader::build(204, None)?;
    header.insert_header("Access-Control-Allow-Origin", &origin)?;
    header.insert_header(
        "Access-Control-Allow-Methods",
        cors.allowed_methods.join(", "),
    )?;

    if !cors.allowed_headers.is_empty() {
        header.insert_header(
            "Access-Control-Allow-Headers",
            cors.allowed_headers.join(", "),
        )?;
    } else if let Some(requested) = session
        .req_header()
        .headers
        .get("access-control-request-headers")
        .and_then(|v| v.to_str().ok())
    {
        // Mirror the requested headers
        header.insert_header("Access-Control-Allow-Headers", requested)?;
    }

    if cors.allow_credentials {
        header.insert_header("Access-Control-Allow-Credentials", "true")?;
    }

    header.insert_header("Access-Control-Max-Age", cors.max_age_secs.to_string())?;
    header.insert_header("Content-Length", "0")?;

    session
        .write_response_header(Box::new(header), true)
        .await?;
    Ok(true) // Preflight handled, short-circuit
}

/// Add CORS headers to a normal (non-preflight) response.
fn apply_cors_response_headers(resp: &mut ResponseHeader, ctx: &RequestContext, cors: &CorsFilter) {
    let origin = match &ctx.cors_origin {
        Some(o) => o.clone(),
        None => return, // No CORS origin matched
    };

    resp.insert_header("Access-Control-Allow-Origin", &origin)
        .ok();

    if cors.allow_credentials {
        resp.insert_header("Access-Control-Allow-Credentials", "true")
            .ok();
    }

    if !cors.exposed_headers.is_empty() {
        resp.insert_header(
            "Access-Control-Expose-Headers",
            cors.exposed_headers.join(", "),
        )
        .ok();
    }

    // Vary header to indicate origin-dependent responses
    resp.append_header("Vary", "Origin").ok();

    trace!(
        correlation_id = %ctx.trace_id,
        origin = %origin,
        "Applied CORS response headers"
    );
}

fn is_origin_allowed(origin: &str, allowed: &[String]) -> bool {
    allowed.iter().any(|a| a == "*" || a == origin)
}

// =============================================================================
// Compress Filter
// =============================================================================

/// The route's compress filter, if it has one (the first, if several).
fn route_compress_filter<'a>(
    ctx: &RequestContext,
    config: &'a Config,
) -> Option<&'a CompressFilter> {
    let route_config = ctx.route_config.as_ref()?;
    route_config.filters.iter().find_map(|filter_id| {
        match config.filters.get(filter_id).map(|fc| &fc.filter) {
            Some(Filter::Compress(compress)) => Some(compress),
            _ => None,
        }
    })
}

/// Pick the content coding for a response: the first of the filter's
/// `algorithms` (in configured order) that the proxy can produce and the
/// client accepts.
///
/// A coding is accepted when the client lists it, or `*`, with a q-value above
/// zero (RFC 9110 section 12.5.3). Without an `Accept-Encoding` header nothing
/// is chosen: the response is sent as it is.
pub(crate) fn negotiate_compression(
    accept_encoding: Option<&str>,
    configured: &[CompressionAlgorithm],
) -> Option<CompressionAlgorithm> {
    let accept_encoding = accept_encoding?;

    let mut accepted: Vec<(String, f32)> = Vec::new();
    for item in accept_encoding.split(',') {
        let mut parts = item.split(';');
        let coding = parts.next().unwrap_or("").trim().to_ascii_lowercase();
        if coding.is_empty() {
            continue;
        }
        let mut q = 1.0f32;
        for param in parts {
            if let Some((name, value)) = param.split_once('=') {
                if name.trim().eq_ignore_ascii_case("q") {
                    // An unparseable weight excludes the coding rather than
                    // guessing that the client wanted it.
                    q = value.trim().parse().unwrap_or(0.0);
                }
            }
        }
        accepted.push((coding, q));
    }

    let weight = |coding: &str| {
        accepted
            .iter()
            .find(|(c, _)| c == coding)
            .or_else(|| accepted.iter().find(|(c, _)| c == "*"))
            .map(|(_, q)| *q)
    };

    configured
        .iter()
        .copied()
        .filter(|algorithm| pingora_algorithm(*algorithm).is_some())
        .find(|algorithm| weight(algorithm.content_coding()).is_some_and(|q| q > 0.0))
}

/// The Pingora compression module's name for an algorithm it can produce.
fn pingora_algorithm(algorithm: CompressionAlgorithm) -> Option<Algorithm> {
    match algorithm {
        CompressionAlgorithm::Gzip => Some(Algorithm::Gzip),
        CompressionAlgorithm::Zstd => Some(Algorithm::Zstd),
        // Pingora's Brotli encoder only flushes at the end of the body and
        // never finishes the stream, so decoders reject what it produces.
        // Skipped until that is fixed; config checking warns about it.
        CompressionAlgorithm::Brotli => None,
        // Rejected at config load.
        CompressionAlgorithm::Deflate => None,
    }
}

/// Configure Pingora's compression module for this request's compress filter.
///
/// Runs in `upstream_request_filter`, just before Pingora feeds the upstream
/// request into its compression module. Left alone, that module compresses
/// with whichever of gzip, Brotli and zstd the client lists first, whatever
/// the filter's `algorithms` say. So the negotiated algorithm is the only one
/// given a compression level, and it is fed to the module ahead of the
/// client's own list; the module compresses with the first entry. The client's
/// list follows, so a response the upstream already encoded in a coding the
/// client accepts is still passed through untouched.
pub(crate) fn prepare_compression(
    session: &mut Session,
    ctx: &mut RequestContext,
    config: &Config,
) {
    ctx.compress_algorithm = None;

    let Some(compress) = route_compress_filter(ctx, config) else {
        return;
    };
    // On a retry the module may already have seen a response header; it
    // panics if it is reconfigured after that.
    if !session.upstream_compression.is_header_phase() {
        return;
    }

    let accept_encoding = session
        .req_header()
        .headers
        .get(http::header::ACCEPT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let chosen = negotiate_compression(accept_encoding.as_deref(), &compress.algorithms);

    let configured = match chosen {
        Some(c) => configure_compression(&mut session.upstream_compression, c, compress.level),
        None => {
            session.upstream_compression.adjust_level(0);
            false
        }
    };
    let Some(chosen) = chosen.filter(|_| configured) else {
        trace!(
            correlation_id = %ctx.trace_id,
            accept_encoding = ?accept_encoding,
            "Compress filter: client accepts none of the configured algorithms"
        );
        return;
    };
    ctx.compress_algorithm = Some(chosen);

    trace!(
        correlation_id = %ctx.trace_id,
        algorithm = chosen.content_coding(),
        level = compress.level,
        "Compress filter: algorithm negotiated"
    );
}

/// Make `chosen` the only algorithm the compression module will produce, and
/// put it first in the module's accepted list. Returns whether compression is
/// set up; the module is left switched off otherwise.
///
/// The module must still be in its header phase.
fn configure_compression(
    module: &mut ResponseCompressionCtx,
    chosen: CompressionAlgorithm,
    level: u8,
) -> bool {
    module.adjust_level(0);
    let Some(algorithm) = pingora_algorithm(chosen) else {
        return false;
    };
    let mut preferred = match pingora::http::RequestHeader::build("GET", b"/", None) {
        Ok(req) => req,
        Err(_) => return false,
    };
    if preferred
        .insert_header(http::header::ACCEPT_ENCODING, chosen.content_coding())
        .is_err()
    {
        return false;
    }
    module.adjust_algorithm_level(algorithm, u32::from(level));
    module.request_filter(&preferred);
    true
}

/// Apply the compress filter's `content-types` and `min-size` to the upstream
/// response, before Pingora's compression module sees it.
///
/// Runs in `upstream_response_filter`. A response the filter does not cover
/// switches the module off for this request.
pub(crate) fn finalize_compression(
    session: &mut Session,
    resp: &ResponseHeader,
    ctx: &mut RequestContext,
    config: &Config,
) {
    if ctx.compress_algorithm.is_none() || resp.status.is_informational() {
        return;
    }
    if !session.upstream_compression.is_header_phase() {
        return;
    }
    let eligible = route_compress_filter(ctx, config)
        .is_some_and(|compress| compress_eligible(resp, compress));
    ctx.compress_enabled = eligible;
    if !eligible {
        session.upstream_compression.adjust_level(0);
    }
}

/// Whether the compress filter covers this response: a listed content type,
/// at least `min-size` bytes when the length is known, and not already encoded.
fn compress_eligible(resp: &ResponseHeader, compress: &CompressFilter) -> bool {
    let content_type = resp
        .headers
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");

    // Match on the MIME type prefix (ignore charset/params)
    let is_compressible = compress
        .content_types
        .iter()
        .any(|ct| content_type.starts_with(ct.as_str()));
    if !is_compressible {
        return false;
    }

    if let Some(cl) = resp
        .headers
        .get("content-length")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<usize>().ok())
    {
        if cl < compress.min_size {
            return false;
        }
    }

    resp.headers.get("content-encoding").is_none()
}

// =============================================================================
// Timeout Filter
// =============================================================================

fn apply_timeout_override(ctx: &mut RequestContext, timeout: &TimeoutFilter) {
    if let Some(connect) = timeout.connect_timeout_secs {
        ctx.filter_connect_timeout_secs = Some(connect);
    }
    if let Some(upstream) = timeout.upstream_timeout_secs {
        ctx.filter_upstream_timeout_secs = Some(upstream);
    }

    trace!(
        correlation_id = %ctx.trace_id,
        connect_timeout_secs = ?timeout.connect_timeout_secs,
        upstream_timeout_secs = ?timeout.upstream_timeout_secs,
        "Applied timeout filter overrides"
    );
}

// =============================================================================
// Log Filter
// =============================================================================

fn emit_request_log(ctx: &RequestContext, log: &LogFilter) {
    match log.level.as_str() {
        "trace" => trace!(
            correlation_id = %ctx.trace_id,
            method = %ctx.method,
            path = %ctx.path,
            client_ip = %ctx.client_ip,
            host = ?ctx.host,
            user_agent = ?ctx.user_agent,
            filter = "log",
            "Log filter: incoming request"
        ),
        "debug" => debug!(
            correlation_id = %ctx.trace_id,
            method = %ctx.method,
            path = %ctx.path,
            client_ip = %ctx.client_ip,
            host = ?ctx.host,
            user_agent = ?ctx.user_agent,
            filter = "log",
            "Log filter: incoming request"
        ),
        _ => tracing::info!(
            correlation_id = %ctx.trace_id,
            method = %ctx.method,
            path = %ctx.path,
            client_ip = %ctx.client_ip,
            host = ?ctx.host,
            user_agent = ?ctx.user_agent,
            filter = "log",
            "Log filter: incoming request"
        ),
    }
}

fn emit_response_log(ctx: &RequestContext, log: &LogFilter, status: u16) {
    let duration_ms = ctx.elapsed().as_millis();

    match log.level.as_str() {
        "trace" => trace!(
            correlation_id = %ctx.trace_id,
            status = status,
            duration_ms = duration_ms,
            response_bytes = ctx.response_bytes,
            upstream = ?ctx.upstream,
            filter = "log",
            "Log filter: response"
        ),
        "debug" => debug!(
            correlation_id = %ctx.trace_id,
            status = status,
            duration_ms = duration_ms,
            response_bytes = ctx.response_bytes,
            upstream = ?ctx.upstream,
            filter = "log",
            "Log filter: response"
        ),
        _ => tracing::info!(
            correlation_id = %ctx.trace_id,
            status = status,
            duration_ms = duration_ms,
            response_bytes = ctx.response_bytes,
            upstream = ?ctx.upstream,
            filter = "log",
            "Log filter: response"
        ),
    }
}

// =============================================================================
// Tests
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    use pingora::http::RequestHeader as PingoraRequestHeader;
    use zentinel_config::{
        filters::FilterConfig, CompressFilter, CorsFilter, FilterPhase, HeadersFilter, LogFilter,
        TimeoutFilter,
    };

    // =========================================================================
    // Test helpers
    // =========================================================================

    /// Build a minimal Config + RouteConfig with a single filter for testing.
    fn test_config_with_filter(
        filter_id: &str,
        filter: Filter,
    ) -> (Arc<Config>, Arc<zentinel_config::RouteConfig>) {
        let mut config = Config::default_for_testing();
        config
            .filters
            .insert(filter_id.to_string(), FilterConfig::new(filter_id, filter));
        config.routes[0].filters = vec![filter_id.to_string()];
        let route = Arc::new(config.routes[0].clone());
        (Arc::new(config), route)
    }

    fn new_ctx_with_route(route: &Arc<zentinel_config::RouteConfig>) -> RequestContext {
        let mut ctx = RequestContext::new();
        ctx.trace_id = "test-trace-id".to_string();
        ctx.method = "GET".to_string();
        ctx.path = "/test".to_string();
        ctx.client_ip = "127.0.0.1".to_string();
        ctx.route_config = Some(Arc::clone(route));
        ctx
    }

    // =========================================================================
    // Headers filter tests
    // =========================================================================

    #[test]
    fn headers_filter_sets_request_headers() {
        let mut set = HashMap::new();
        set.insert("X-Custom".to_string(), "value".to_string());
        let mut add = HashMap::new();
        add.insert("X-Added".to_string(), "added-value".to_string());

        let headers_filter = HeadersFilter {
            phase: FilterPhase::Request,
            set,
            add,
            remove: vec!["X-Remove-Me".to_string()],
            ..Default::default()
        };

        let (config, route) = test_config_with_filter("hdr", Filter::Headers(headers_filter));
        let ctx = new_ctx_with_route(&route);

        let mut req = PingoraRequestHeader::build("GET", b"/test", None).unwrap();
        req.insert_header("X-Remove-Me", "should-be-gone").unwrap();

        apply_request_headers_filters(&mut req, &ctx, &config);

        assert_eq!(
            req.headers.get("X-Custom").map(|v| v.to_str().unwrap()),
            Some("value")
        );
        assert_eq!(
            req.headers.get("X-Added").map(|v| v.to_str().unwrap()),
            Some("added-value")
        );
        assert!(req.headers.get("X-Remove-Me").is_none());
    }

    #[test]
    fn headers_filter_sets_response_headers() {
        let mut set = HashMap::new();
        set.insert("X-Resp".to_string(), "resp-val".to_string());

        let headers_filter = HeadersFilter {
            phase: FilterPhase::Response,
            set,
            add: HashMap::new(),
            remove: vec!["Server".to_string()],
            ..Default::default()
        };

        let (config, route) = test_config_with_filter("hdr", Filter::Headers(headers_filter));
        let mut ctx = new_ctx_with_route(&route);

        let mut resp = ResponseHeader::build(200, None).unwrap();
        resp.insert_header("Server", "hidden").unwrap();

        apply_response_filters(&mut resp, &mut ctx, &config);

        assert_eq!(
            resp.headers.get("X-Resp").map(|v| v.to_str().unwrap()),
            Some("resp-val")
        );
        assert!(resp.headers.get("Server").is_none());
    }

    #[test]
    fn headers_filter_both_phase_applies_to_both() {
        let mut set = HashMap::new();
        set.insert("X-Both".to_string(), "present".to_string());

        let headers_filter = HeadersFilter {
            phase: FilterPhase::Both,
            set,
            add: HashMap::new(),
            remove: vec![],
            ..Default::default()
        };

        let (config, route) = test_config_with_filter("hdr", Filter::Headers(headers_filter));
        let mut ctx = new_ctx_with_route(&route);

        // Request phase
        let mut req = PingoraRequestHeader::build("GET", b"/test", None).unwrap();
        apply_request_headers_filters(&mut req, &ctx, &config);
        assert_eq!(
            req.headers.get("X-Both").map(|v| v.to_str().unwrap()),
            Some("present")
        );

        // Response phase
        let mut resp = ResponseHeader::build(200, None).unwrap();
        apply_response_filters(&mut resp, &mut ctx, &config);
        assert_eq!(
            resp.headers.get("X-Both").map(|v| v.to_str().unwrap()),
            Some("present")
        );
    }

    // =========================================================================
    // CORS filter tests
    // =========================================================================

    #[test]
    fn cors_response_headers_added_for_allowed_origin() {
        let cors = CorsFilter {
            allowed_origins: vec!["https://example.com".to_string()],
            allowed_methods: vec!["GET".to_string(), "POST".to_string()],
            allowed_headers: vec![],
            exposed_headers: vec![],
            allow_credentials: false,
            max_age_secs: 3600,
        };

        let (config, route) = test_config_with_filter("cors", Filter::Cors(cors));
        let mut ctx = new_ctx_with_route(&route);
        ctx.cors_origin = Some("https://example.com".to_string());

        let mut resp = ResponseHeader::build(200, None).unwrap();
        apply_response_filters(&mut resp, &mut ctx, &config);

        assert_eq!(
            resp.headers
                .get("Access-Control-Allow-Origin")
                .map(|v| v.to_str().unwrap()),
            Some("https://example.com")
        );
        assert_eq!(
            resp.headers.get("Vary").map(|v| v.to_str().unwrap()),
            Some("Origin")
        );
    }

    #[test]
    fn cors_credentials_header_when_enabled() {
        let cors = CorsFilter {
            allowed_origins: vec!["*".to_string()],
            allowed_methods: vec!["GET".to_string()],
            allowed_headers: vec![],
            exposed_headers: vec![],
            allow_credentials: true,
            max_age_secs: 3600,
        };

        let (config, route) = test_config_with_filter("cors", Filter::Cors(cors));
        let mut ctx = new_ctx_with_route(&route);
        ctx.cors_origin = Some("https://app.test".to_string());

        let mut resp = ResponseHeader::build(200, None).unwrap();
        apply_response_filters(&mut resp, &mut ctx, &config);

        assert_eq!(
            resp.headers
                .get("Access-Control-Allow-Credentials")
                .map(|v| v.to_str().unwrap()),
            Some("true")
        );
    }

    #[test]
    fn cors_exposed_headers_set() {
        let cors = CorsFilter {
            allowed_origins: vec!["*".to_string()],
            allowed_methods: vec!["GET".to_string()],
            allowed_headers: vec![],
            exposed_headers: vec!["X-Request-Id".to_string(), "X-Trace-Id".to_string()],
            allow_credentials: false,
            max_age_secs: 3600,
        };

        let (config, route) = test_config_with_filter("cors", Filter::Cors(cors));
        let mut ctx = new_ctx_with_route(&route);
        ctx.cors_origin = Some("https://app.test".to_string());

        let mut resp = ResponseHeader::build(200, None).unwrap();
        apply_response_filters(&mut resp, &mut ctx, &config);

        assert_eq!(
            resp.headers
                .get("Access-Control-Expose-Headers")
                .map(|v| v.to_str().unwrap()),
            Some("X-Request-Id, X-Trace-Id")
        );
    }

    #[test]
    fn cors_no_headers_when_no_origin_matched() {
        let cors = CorsFilter {
            allowed_origins: vec!["https://example.com".to_string()],
            allowed_methods: vec!["GET".to_string()],
            allowed_headers: vec![],
            exposed_headers: vec![],
            allow_credentials: false,
            max_age_secs: 3600,
        };

        let (config, route) = test_config_with_filter("cors", Filter::Cors(cors));
        let mut ctx = new_ctx_with_route(&route);
        // cors_origin is None — origin did not match

        let mut resp = ResponseHeader::build(200, None).unwrap();
        apply_response_filters(&mut resp, &mut ctx, &config);

        assert!(resp.headers.get("Access-Control-Allow-Origin").is_none());
    }

    #[test]
    fn cors_origin_validation_wildcard() {
        assert!(is_origin_allowed(
            "https://anything.test",
            &["*".to_string()]
        ));
    }

    #[test]
    fn cors_origin_validation_exact_match() {
        let allowed = vec!["https://example.com".to_string()];
        assert!(is_origin_allowed("https://example.com", &allowed));
        assert!(!is_origin_allowed("https://other.com", &allowed));
    }

    #[test]
    fn cors_origin_validation_empty_list() {
        assert!(!is_origin_allowed("https://example.com", &[]));
    }

    // =========================================================================
    // Compress filter tests
    // =========================================================================

    fn compress_filter(content_types: &[&str]) -> CompressFilter {
        CompressFilter {
            algorithms: vec![CompressionAlgorithm::Gzip],
            min_size: 1024,
            content_types: content_types.iter().map(|s| s.to_string()).collect(),
            level: 6,
        }
    }

    #[test]
    fn compress_eligible_for_compressible_content() {
        let mut resp = ResponseHeader::build(200, None).unwrap();
        resp.insert_header("Content-Type", "text/html; charset=utf-8")
            .unwrap();
        resp.insert_header("Content-Length", "5000").unwrap();

        assert!(
            compress_eligible(&resp, &compress_filter(&["text/"])),
            "Should compress text/html > 1024 bytes"
        );
    }

    #[test]
    fn compress_skips_small_responses() {
        let mut resp = ResponseHeader::build(200, None).unwrap();
        resp.insert_header("Content-Type", "text/html").unwrap();
        resp.insert_header("Content-Length", "100").unwrap();

        assert!(
            !compress_eligible(&resp, &compress_filter(&["text/"])),
            "Should skip compression for responses smaller than min_size"
        );
    }

    #[test]
    fn compress_skips_non_compressible_types() {
        let mut resp = ResponseHeader::build(200, None).unwrap();
        resp.insert_header("Content-Type", "image/png").unwrap();
        resp.insert_header("Content-Length", "50000").unwrap();

        assert!(
            !compress_eligible(&resp, &compress_filter(&["text/", "application/json"])),
            "Should skip compression for non-compressible content types"
        );
    }

    #[test]
    fn compress_skips_already_encoded() {
        let mut resp = ResponseHeader::build(200, None).unwrap();
        resp.insert_header("Content-Type", "text/html").unwrap();
        resp.insert_header("Content-Length", "5000").unwrap();
        resp.insert_header("Content-Encoding", "gzip").unwrap();

        assert!(
            !compress_eligible(&resp, &compress_filter(&["text/"])),
            "Should skip compression for already-encoded responses"
        );
    }

    use CompressionAlgorithm::{Brotli, Gzip, Zstd};

    #[test]
    fn negotiation_only_uses_configured_algorithms() {
        // #591: a gzip-only filter against a client that prefers br.
        assert_eq!(negotiate_compression(Some("br, gzip"), &[Gzip]), Some(Gzip));
        assert_eq!(
            negotiate_compression(Some("br;q=1.0, gzip;q=0.5"), &[Gzip]),
            Some(Gzip)
        );
        // A client that accepts only br gets nothing from a gzip-only filter.
        assert_eq!(negotiate_compression(Some("br, zstd"), &[Gzip]), None);
    }

    #[test]
    fn negotiation_follows_configured_order() {
        assert_eq!(
            negotiate_compression(Some("gzip, br, zstd"), &[Zstd, Gzip]),
            Some(Zstd)
        );
        assert_eq!(
            negotiate_compression(Some("zstd, gzip"), &[Gzip, Zstd]),
            Some(Gzip)
        );
        assert_eq!(
            negotiate_compression(Some("gzip"), &[Zstd, Gzip]),
            Some(Gzip)
        );
    }

    #[test]
    fn negotiation_skips_brotli() {
        // Pingora's Brotli encoder does not finish its stream, so br is never
        // chosen; the next configured coding the client accepts is.
        assert_eq!(
            negotiate_compression(Some("gzip, br"), &[Brotli, Gzip]),
            Some(Gzip)
        );
        assert_eq!(negotiate_compression(Some("br"), &[Brotli, Gzip]), None);
    }

    #[test]
    fn negotiation_respects_q_values_and_wildcard() {
        // q=0 refuses a coding (RFC 9110 section 12.5.3).
        assert_eq!(
            negotiate_compression(Some("zstd;q=0, gzip"), &[Zstd, Gzip]),
            Some(Gzip)
        );
        assert_eq!(negotiate_compression(Some("gzip;q=0"), &[Gzip]), None);
        // `*` covers codings not listed, but not ones refused explicitly.
        assert_eq!(negotiate_compression(Some("*"), &[Zstd, Gzip]), Some(Zstd));
        assert_eq!(
            negotiate_compression(Some("zstd;q=0, *"), &[Zstd, Gzip]),
            Some(Gzip)
        );
        assert_eq!(negotiate_compression(Some("*;q=0"), &[Gzip]), None);
        // Case-insensitive coding names, odd whitespace.
        assert_eq!(
            negotiate_compression(Some(" GZIP ; Q=0.8 "), &[Gzip]),
            Some(Gzip)
        );
    }

    #[test]
    fn negotiation_without_accept_encoding_compresses_nothing() {
        assert_eq!(negotiate_compression(None, &[Gzip, Brotli]), None);
        assert_eq!(negotiate_compression(Some(""), &[Gzip, Brotli]), None);
        assert_eq!(
            negotiate_compression(Some("identity"), &[Gzip, Brotli]),
            None
        );
    }

    /// Drive Pingora's compression module the way the proxy does for one
    /// request, and return the response's `Content-Encoding`.
    fn encoding_produced(
        configured: &[CompressionAlgorithm],
        accept_encoding: &str,
        upstream_encoding: Option<&str>,
    ) -> Option<String> {
        // As Pingora creates it for every session: switched off.
        let mut module = ResponseCompressionCtx::new(0, false, false);

        // upstream_request_filter: prepare_compression.
        if let Some(chosen) = negotiate_compression(Some(accept_encoding), configured) {
            assert!(configure_compression(&mut module, chosen, 6));
        }

        // Pingora then feeds the upstream request (carrying the client's
        // Accept-Encoding) into the module.
        let mut req = pingora::http::RequestHeader::build("GET", b"/", None).unwrap();
        req.insert_header("Accept-Encoding", accept_encoding)
            .unwrap();
        module.request_filter(&req);

        let mut resp = ResponseHeader::build(200, None).unwrap();
        resp.insert_header("Content-Type", "text/html").unwrap();
        resp.insert_header("Content-Length", "5000").unwrap();
        if let Some(ce) = upstream_encoding {
            resp.insert_header("Content-Encoding", ce).unwrap();
        }
        module.response_header_filter(&mut resp, false);
        resp.headers
            .get("content-encoding")
            .map(|v| v.to_str().unwrap().to_string())
    }

    #[test]
    fn module_produces_only_configured_algorithm() {
        // #591: gzip only, client prefers br. Before the fix the module
        // compressed with br, the client's first choice.
        assert_eq!(
            encoding_produced(&[Gzip], "br, gzip", None).as_deref(),
            Some("gzip")
        );
        assert_eq!(
            encoding_produced(&[Gzip], "zstd, br, gzip", None).as_deref(),
            Some("gzip")
        );
        // Client accepts none of the configured ones: sent uncompressed.
        assert_eq!(encoding_produced(&[Gzip], "br", None), None);
    }

    #[test]
    fn module_follows_configured_order() {
        assert_eq!(
            encoding_produced(&[Zstd, Gzip], "gzip, zstd", None).as_deref(),
            Some("zstd")
        );
        assert_eq!(
            encoding_produced(&[Gzip, Zstd], "zstd, gzip", None).as_deref(),
            Some("gzip")
        );
        // br listed first is skipped, not produced.
        assert_eq!(
            encoding_produced(&[Brotli, Gzip], "br, gzip", None).as_deref(),
            Some("gzip")
        );
    }

    #[test]
    fn module_default_algorithms() {
        // The default is gzip.
        let default = CompressFilter::default().algorithms;
        assert_eq!(default, vec![Gzip]);
        assert_eq!(
            encoding_produced(&default, "br, zstd, deflate, gzip", None).as_deref(),
            Some("gzip")
        );
        assert_eq!(encoding_produced(&default, "br", None), None);
        assert_eq!(encoding_produced(&default, "zstd", None), None);
    }

    #[test]
    fn module_passes_through_upstream_encoding_the_client_accepts() {
        // The filter decides what the proxy produces; it does not transcode a
        // response the upstream already encoded in a coding the client takes.
        assert_eq!(
            encoding_produced(&[Gzip], "br, gzip", Some("br")).as_deref(),
            Some("br")
        );
    }

    // =========================================================================
    // Timeout filter tests
    // =========================================================================

    #[test]
    fn timeout_filter_sets_connect_override() {
        let timeout = TimeoutFilter {
            request_timeout_secs: None,
            upstream_timeout_secs: None,
            connect_timeout_secs: Some(5),
        };

        let mut ctx = RequestContext::new();
        ctx.trace_id = "test".to_string();
        apply_timeout_override(&mut ctx, &timeout);

        assert_eq!(ctx.filter_connect_timeout_secs, Some(5));
        assert_eq!(ctx.filter_upstream_timeout_secs, None);
    }

    #[test]
    fn timeout_filter_sets_upstream_override() {
        let timeout = TimeoutFilter {
            request_timeout_secs: None,
            upstream_timeout_secs: Some(30),
            connect_timeout_secs: None,
        };

        let mut ctx = RequestContext::new();
        ctx.trace_id = "test".to_string();
        apply_timeout_override(&mut ctx, &timeout);

        assert_eq!(ctx.filter_upstream_timeout_secs, Some(30));
        assert_eq!(ctx.filter_connect_timeout_secs, None);
    }

    #[test]
    fn timeout_filter_sets_both_overrides() {
        let timeout = TimeoutFilter {
            request_timeout_secs: Some(60),
            upstream_timeout_secs: Some(30),
            connect_timeout_secs: Some(5),
        };

        let mut ctx = RequestContext::new();
        ctx.trace_id = "test".to_string();
        apply_timeout_override(&mut ctx, &timeout);

        assert_eq!(ctx.filter_connect_timeout_secs, Some(5));
        assert_eq!(ctx.filter_upstream_timeout_secs, Some(30));
    }

    // =========================================================================
    // Log filter tests (smoke tests — verify no panics)
    // =========================================================================

    #[test]
    fn log_filter_emits_at_request_phase() {
        let log = LogFilter {
            log_request: true,
            log_response: false,
            log_body: false,
            max_body_log_size: 1024,
            fields: vec![],
            level: "info".to_string(),
        };

        let mut ctx = RequestContext::new();
        ctx.trace_id = "log-test".to_string();
        ctx.method = "POST".to_string();
        ctx.path = "/api/data".to_string();
        ctx.client_ip = "10.0.0.1".to_string();
        ctx.host = Some("example.com".to_string());
        ctx.user_agent = Some("test-agent/1.0".to_string());

        // Should not panic
        emit_request_log(&ctx, &log);
    }

    #[test]
    fn log_filter_emits_at_response_phase() {
        let log = LogFilter {
            log_request: false,
            log_response: true,
            log_body: false,
            max_body_log_size: 1024,
            fields: vec![],
            level: "debug".to_string(),
        };

        let mut ctx = RequestContext::new();
        ctx.trace_id = "log-test".to_string();
        ctx.response_bytes = 4096;
        ctx.upstream = Some("backend".to_string());

        // Should not panic
        emit_response_log(&ctx, &log, 200);
    }

    #[test]
    fn log_filter_trace_level() {
        let log = LogFilter {
            log_request: true,
            log_response: true,
            log_body: false,
            max_body_log_size: 1024,
            fields: vec![],
            level: "trace".to_string(),
        };

        let mut ctx = RequestContext::new();
        ctx.trace_id = "trace-test".to_string();
        ctx.method = "GET".to_string();
        ctx.path = "/".to_string();
        ctx.client_ip = "::1".to_string();

        // Both should not panic
        emit_request_log(&ctx, &log);
        emit_response_log(&ctx, &log, 404);
    }

    // =========================================================================
    // ReplacePrefixMatch tests
    // =========================================================================

    fn ctx_with_prefix(prefix: &str) -> RequestContext {
        use zentinel_common::types::Priority;
        use zentinel_config::{MatchCondition, RouteConfig, RoutePolicies, ServiceType};

        let route = RouteConfig {
            id: "test".to_string(),
            priority: Priority::NORMAL,
            matches: vec![MatchCondition::PathPrefix(prefix.to_string())],
            upstream: None,
            service_type: ServiceType::Web,
            policies: RoutePolicies::default(),
            filters: vec![],
            builtin_handler: None,
            purge_scope: None,
            waf_enabled: false,
            retry_policy: None,
            static_files: None,
            api_schema: None,
            inference: None,
            mcp: None,
            a2a: None,
            error_pages: None,
            websocket: false,
            websocket_inspection: false,
            websocket_max_frame_size: zentinel_config::DEFAULT_WEBSOCKET_MAX_FRAME_SIZE,
            shadow: None,
            fallback: None,
        };

        let mut ctx = RequestContext::new();
        ctx.trace_id = "test".to_string();
        ctx.route_config = Some(Arc::new(route));
        ctx
    }

    #[test]
    fn replace_prefix_basic() {
        let ctx = ctx_with_prefix("/foo");
        assert_eq!(replace_matched_prefix("/foo/bar", &ctx, "/baz"), "/baz/bar");
    }

    #[test]
    fn replace_prefix_exact_match() {
        let ctx = ctx_with_prefix("/foo");
        assert_eq!(replace_matched_prefix("/foo", &ctx, "/baz"), "/baz/");
    }

    #[test]
    fn replace_prefix_root() {
        let ctx = ctx_with_prefix("/");
        assert_eq!(
            replace_matched_prefix("/anything", &ctx, "/new"),
            "/new/anything"
        );
    }

    #[test]
    fn replace_prefix_empty_replacement() {
        let ctx = ctx_with_prefix("/old");
        assert_eq!(replace_matched_prefix("/old/path", &ctx, ""), "/path");
    }

    #[test]
    fn replace_prefix_trailing_slash() {
        let ctx = ctx_with_prefix("/api");
        assert_eq!(
            replace_matched_prefix("/api/v1/users", &ctx, "/v2"),
            "/v2/v1/users"
        );
    }

    // =========================================================================
    // A route's filters against the configuration snapshot
    // =========================================================================

    /// A route as the route matcher knew it before a reload: it lists
    /// `listed`, and its `failure-mode` is `mode`.
    fn route_listing(listed: &[&str], mode: zentinel_config::FailureMode) -> RouteConfig {
        let mut route = Config::default_for_testing().routes[0].clone();
        route.filters = listed.iter().map(|id| id.to_string()).collect();
        route.policies.failure_mode = mode;
        route
    }

    /// The match the route matcher returns for `route`.
    fn matched(route: RouteConfig) -> RouteMatch {
        RouteMatch {
            route_id: zentinel_common::RouteId::new("matched"),
            config: Arc::new(route),
            scope: zentinel_common::ids::Scope::Global,
        }
    }

    /// A configuration, as a reload stored it, that defines each of
    /// `defined` as a response-phase headers filter setting `X-Defined`.
    fn config_defining(defined: &[&str]) -> Arc<Config> {
        let mut config = Config::default_for_testing();
        for id in defined {
            let filter = HeadersFilter {
                phase: FilterPhase::Response,
                rename: HashMap::new(),
                set: HashMap::from([("X-Defined".to_string(), id.to_string())]),
                add: HashMap::new(),
                remove: vec![],
            };
            config.filters.insert(
                id.to_string(),
                FilterConfig::new(*id, Filter::Headers(filter)),
            );
        }
        Arc::new(config)
    }

    /// Requests counted so far by `zentinel_route_filters_undefined_total`
    /// for `action`.
    fn undefined_route_filters_count(action: UndefinedFiltersAction) -> u64 {
        UNDEFINED_ROUTE_FILTERS.as_ref().map_or(0, |counter| {
            counter.with_label_values(&[action.label()]).get()
        })
    }

    #[test]
    fn route_filters_all_defined_resolve() {
        let route = route_listing(&["a", "b"], zentinel_config::FailureMode::Closed);
        let config = config_defining(&["a", "b", "unused"]);

        assert_eq!(
            check_route_filters(&route, &config),
            RouteFilterCheck::Resolved
        );
    }

    #[test]
    fn route_without_filters_resolves() {
        let route = route_listing(&[], zentinel_config::FailureMode::Closed);
        let config = config_defining(&[]);

        assert_eq!(
            check_route_filters(&route, &config),
            RouteFilterCheck::Resolved
        );
    }

    #[test]
    fn route_filter_missing_from_newer_snapshot_is_refused_when_closed() {
        // The route matcher still serves the route as it was; the snapshot
        // is the configuration a reload has since stored, which no longer
        // defines the filter the route lists.
        let route = route_listing(&["renamed-away"], zentinel_config::FailureMode::Closed);
        let config = config_defining(&["renamed-to"]);

        assert_eq!(
            check_route_filters(&route, &config),
            RouteFilterCheck::Refuse {
                undefined: vec!["renamed-away"]
            }
        );
    }

    #[test]
    fn route_filter_missing_from_newer_snapshot_continues_when_open() {
        let route = route_listing(&["renamed-away"], zentinel_config::FailureMode::Open);
        let config = config_defining(&["renamed-to"]);

        assert_eq!(
            check_route_filters(&route, &config),
            RouteFilterCheck::ContinueWithout {
                undefined: vec!["renamed-away"]
            }
        );
    }

    #[test]
    fn route_filter_check_names_every_undefined_id_in_route_order() {
        let route = route_listing(
            &["gone-1", "kept", "gone-2"],
            zentinel_config::FailureMode::Closed,
        );
        let config = config_defining(&["kept"]);

        assert_eq!(
            check_route_filters(&route, &config),
            RouteFilterCheck::Refuse {
                undefined: vec!["gone-1", "gone-2"]
            }
        );
    }

    #[test]
    fn deciding_a_route_refuses_with_503_when_closed_and_a_filter_is_undefined() {
        let route = matched(route_listing(
            &["renamed-away"],
            zentinel_config::FailureMode::Closed,
        ));
        let newer = config_defining(&["renamed-to"]);
        let mut ctx = RequestContext::new();
        let refused_before = undefined_route_filters_count(UndefinedFiltersAction::Refused);

        let err = decide_route(&mut ctx, &route, Arc::clone(&newer))
            .expect_err("a route with an undefined filter is not served when closed");

        assert!(
            matches!(err.etype(), pingora::ErrorType::HTTPStatus(503)),
            "expected a 503, got {:?}",
            err.etype()
        );
        assert!(undefined_route_filters_count(UndefinedFiltersAction::Refused) > refused_before);
    }

    #[test]
    fn deciding_a_route_continues_when_open_and_a_filter_is_undefined() {
        let route = matched(route_listing(
            &["renamed-away"],
            zentinel_config::FailureMode::Open,
        ));
        let newer = config_defining(&["renamed-to"]);
        let mut ctx = RequestContext::new();
        let continued_before = undefined_route_filters_count(UndefinedFiltersAction::Continued);

        decide_route(&mut ctx, &route, Arc::clone(&newer))
            .expect("a route with an undefined filter is served when open");

        assert!(
            undefined_route_filters_count(UndefinedFiltersAction::Continued) > continued_before
        );
    }

    #[test]
    fn deciding_a_route_records_it_with_the_snapshot_it_was_checked_against() {
        let route = matched(route_listing(&["a"], zentinel_config::FailureMode::Closed));
        let current = config_defining(&["a"]);
        let mut ctx = RequestContext::new();
        // A snapshot taken earlier in the request, before the route was
        // matched, which does not define the route's filter.
        ctx.config = Some(config_defining(&[]));

        decide_route(&mut ctx, &route, Arc::clone(&current)).expect("filters are defined");

        assert_eq!(ctx.route_id.as_deref(), Some("matched"));
        assert!(Arc::ptr_eq(
            ctx.route_config.as_ref().expect("the route is recorded"),
            &route.config
        ));
        assert!(Arc::ptr_eq(
            ctx.config.as_ref().expect("a snapshot is bound"),
            &current
        ));
    }

    #[test]
    fn deciding_a_refused_route_still_records_it_and_the_snapshot() {
        // The error response and the access log read both.
        let route = matched(route_listing(
            &["renamed-away"],
            zentinel_config::FailureMode::Closed,
        ));
        let newer = config_defining(&["renamed-to"]);
        let mut ctx = RequestContext::new();

        decide_route(&mut ctx, &route, Arc::clone(&newer)).expect_err("refused");

        assert_eq!(ctx.route_id.as_deref(), Some("matched"));
        assert!(ctx.route_config.is_some());
        assert!(Arc::ptr_eq(
            ctx.config.as_ref().expect("a snapshot is bound"),
            &newer
        ));
    }

    #[test]
    fn open_route_applies_the_filters_that_are_defined() {
        let route = matched(route_listing(
            &["renamed-away", "kept"],
            zentinel_config::FailureMode::Open,
        ));
        let newer = config_defining(&["kept"]);
        let mut ctx = RequestContext::new();
        decide_route(&mut ctx, &route, Arc::clone(&newer)).expect("open continues");

        let mut resp = ResponseHeader::build(200, None).unwrap();
        apply_response_filters(&mut resp, &mut ctx, &newer);

        assert_eq!(
            resp.headers.get("X-Defined").map(|v| v.to_str().unwrap()),
            Some("kept")
        );
    }

    // =========================================================================
    // Redirect Location tests
    // =========================================================================

    mod redirect_location {
        use super::*;

        /// A request from a peer that is not a trusted proxy.
        fn origin<'a>(
            scheme: &'a str,
            authority: Option<&'a str>,
            listener_port: u16,
        ) -> RedirectOrigin<'a> {
            RedirectOrigin {
                scheme,
                trusted_peer: false,
                authority,
                listener_port: Some(listener_port),
            }
        }

        /// A filter that sets no part of the `Location`: all of it comes from
        /// the request.
        fn keep() -> RedirectFilter {
            RedirectFilter {
                hostname: None,
                status_code: 301,
                scheme: None,
                port: None,
                authority_port: false,
                path: None,
            }
        }

        /// Sets one part of a filter, so a case reads
        /// `keep().with_scheme("https")`.
        trait WithPart: Sized {
            fn with_hostname(self, hostname: &str) -> Self;
            fn with_scheme(self, scheme: &str) -> Self;
            fn with_port(self, port: u16) -> Self;
            fn with_authority_port(self) -> Self;
        }

        impl WithPart for RedirectFilter {
            fn with_hostname(mut self, hostname: &str) -> Self {
                self.hostname = Some(hostname.to_string());
                self
            }

            fn with_scheme(mut self, scheme: &str) -> Self {
                self.scheme = Some(scheme.to_string());
                self
            }

            fn with_port(mut self, port: u16) -> Self {
                self.port = Some(port);
                self
            }

            fn with_authority_port(mut self) -> Self {
                self.authority_port = true;
                self
            }
        }

        #[test]
        fn listener_port_is_kept_unless_it_is_the_default_of_the_scheme() {
            // The scheme is the one the client used.
            let cases = [
                ("http", 8080, "http://example.com:8080/old"),
                ("http", 80, "http://example.com/old"),
                ("http", 443, "http://example.com:443/old"),
                ("https", 8443, "https://example.com:8443/old"),
                ("https", 443, "https://example.com/old"),
                ("https", 80, "https://example.com:80/old"),
            ];
            for (scheme, port, expected) in cases {
                let got =
                    redirect_location(origin(scheme, Some("example.com"), port), "/old", &keep());
                assert_eq!(got, expected, "scheme={scheme} listener port={port}");
            }
        }

        /// The client wrote another port than the one the proxy listens on
        /// (NAT, a published container port), or none: by default the
        /// listener's decides, and what the client wrote does not reach the
        /// `Location`.
        #[test]
        fn the_authority_port_is_not_used_by_default() {
            let with_port = redirect_location(
                origin("https", Some("example.com:9999"), 8443),
                "/old",
                &keep(),
            );
            let without_port =
                redirect_location(origin("https", Some("example.com"), 8443), "/old", &keep());

            assert_eq!(with_port, "https://example.com:8443/old");
            assert_eq!(without_port, "https://example.com:8443/old");
        }

        #[test]
        fn authority_port_on_uses_the_authority_port_unless_it_is_the_default() {
            let cases = [
                ("http", "example.com:8080", "http://example.com:8080/old"),
                ("http", "example.com:80", "http://example.com/old"),
                ("http", "example.com:443", "http://example.com:443/old"),
                ("https", "example.com:8443", "https://example.com:8443/old"),
                ("https", "example.com:443", "https://example.com/old"),
                ("https", "example.com:80", "https://example.com:80/old"),
                // The listener is on 8443; the client wrote no port.
                ("https", "example.com", "https://example.com/old"),
                ("http", "[2001:db8::1]", "http://[2001:db8::1]/old"),
            ];
            for (scheme, authority, expected) in cases {
                let got = redirect_location(
                    origin(scheme, Some(authority), 8443),
                    "/old",
                    &keep().with_authority_port(),
                );
                assert_eq!(got, expected, "scheme={scheme} authority={authority}");
            }
        }

        /// What `authority-port` leaves to the filter's own settings.
        #[test]
        fn authority_port_does_not_override_a_port_or_a_scheme_with_a_well_known_port() {
            let at = origin("http", Some("example.com:9999"), 8080);

            let port = redirect_location(at, "/old", &keep().with_authority_port().with_port(9443));
            let scheme = redirect_location(
                at,
                "/old",
                &keep().with_authority_port().with_scheme("https"),
            );

            assert_eq!(port, "http://example.com:9443/old");
            assert_eq!(scheme, "https://example.com/old");
        }

        #[test]
        fn ipv6_literal_host_keeps_its_brackets() {
            let with_port =
                redirect_location(origin("https", Some("[::1]:8443"), 8443), "/old", &keep());
            let without_port =
                redirect_location(origin("https", Some("[2001:db8::1]"), 443), "/old", &keep());
            let plain =
                redirect_location(origin("http", Some("[::1]:8080"), 8080), "/old", &keep());

            assert_eq!(with_port, "https://[::1]:8443/old");
            assert_eq!(without_port, "https://[2001:db8::1]/old");
            assert_eq!(plain, "http://[::1]:8080/old");
        }

        #[test]
        fn userinfo_in_the_authority_is_dropped() {
            let got = redirect_location(
                origin("http", Some("user:secret@example.com:8080"), 8080),
                "/old",
                &keep(),
            );

            assert_eq!(got, "http://example.com:8080/old");
        }

        /// No authority, or one that is not a host and an optional port: the
        /// host is `localhost`, and there is no authority port to take.
        #[test]
        fn a_missing_or_unreadable_authority_gives_localhost() {
            let unreadable = [
                "",
                "not a host",
                "a/b",
                "a:1:2",
                // An empty host.
                ":8080",
                // A port that is not 1 to 5 digits making 1 to 65535.
                "example.com:",
                "example.com:abc",
                "example.com:+80",
                "example.com:0",
                "example.com:99999",
                "example.com:000080",
                "[::1]:",
                "[::1]:99999",
            ];
            for authority in [None].into_iter().chain(unreadable.into_iter().map(Some)) {
                let by_default =
                    redirect_location(origin("http", authority, 8080), "/old", &keep());
                let opted_in = redirect_location(
                    origin("http", authority, 8080),
                    "/old",
                    &keep().with_authority_port(),
                );

                assert_eq!(
                    by_default, "http://localhost:8080/old",
                    "authority {authority:?}"
                );
                assert_eq!(opted_in, "http://localhost/old", "authority {authority:?}");
            }
        }

        #[test]
        fn ports_from_1_to_65535_in_up_to_5_digits_are_read() {
            for (authority, port) in [
                ("example.com:1", 1),
                ("example.com:8080", 8080),
                ("example.com:00080", 80),
                ("example.com:65535", 65535),
            ] {
                assert_eq!(
                    parse_authority(authority),
                    Some(RequestAuthority {
                        host: "example.com".to_string(),
                        port: Some(port),
                    }),
                    "{authority}"
                );
            }
            assert_eq!(
                parse_authority("[::1]"),
                Some(RequestAuthority {
                    host: "[::1]".to_string(),
                    port: None,
                })
            );
        }

        #[test]
        fn scheme_override_wins_over_the_connection_and_takes_its_well_known_port() {
            // A plain request on 8080 redirected to https.
            let upgrade = redirect_location(
                origin("http", Some("example.com:8080"), 8080),
                "/old",
                &keep().with_scheme("https"),
            );
            // A TLS request on 8443 redirected to http.
            let downgrade = redirect_location(
                origin("https", Some("example.com:8443"), 8443),
                "/old",
                &keep().with_scheme("http"),
            );

            assert_eq!(upgrade, "https://example.com/old");
            assert_eq!(downgrade, "http://example.com/old");
        }

        #[test]
        fn scheme_without_a_well_known_port_takes_the_listener_port_or_the_authority_port() {
            let at = origin("http", Some("example.com:9999"), 8080);

            let by_default = redirect_location(at, "/old", &keep().with_scheme("ws"));
            let opted_in =
                redirect_location(at, "/old", &keep().with_scheme("ws").with_authority_port());

            assert_eq!(by_default, "ws://example.com:8080/old");
            assert_eq!(opted_in, "ws://example.com:9999/old");
        }

        /// The scheme is written as the filter has it, but its well-known port
        /// is found whatever the case.
        #[test]
        fn an_uppercase_scheme_has_its_well_known_port_left_out() {
            let cases = [
                (
                    keep().with_scheme("HTTPS").with_port(443),
                    "HTTPS://example.com/old",
                ),
                (keep().with_scheme("HTTPS"), "HTTPS://example.com/old"),
                (
                    keep().with_scheme("Http").with_port(80),
                    "Http://example.com/old",
                ),
                (
                    keep().with_scheme("Http").with_port(443),
                    "Http://example.com:443/old",
                ),
            ];
            for (filter, expected) in cases {
                let got = redirect_location(
                    origin("http", Some("example.com:8080"), 8080),
                    "/old",
                    &filter,
                );
                assert_eq!(got, expected, "{filter:?}");
            }
        }

        #[test]
        fn explicit_port_wins_and_is_left_out_only_when_it_is_the_default() {
            let cases = [
                (keep().with_port(9443), "http://example.com:9443/old"),
                (
                    keep().with_scheme("https").with_port(8443),
                    "https://example.com:8443/old",
                ),
                (
                    keep().with_scheme("https").with_port(443),
                    "https://example.com/old",
                ),
                (
                    keep().with_scheme("http").with_port(80),
                    "http://example.com/old",
                ),
                (
                    keep().with_scheme("http").with_port(443),
                    "http://example.com:443/old",
                ),
            ];
            for (filter, expected) in cases {
                let got = redirect_location(
                    origin("http", Some("example.com:9999"), 8080),
                    "/old",
                    &filter,
                );
                assert_eq!(got, expected, "{filter:?}");
            }
        }

        #[test]
        fn explicit_hostname_does_not_change_the_port() {
            let kept = redirect_location(
                origin("https", Some("example.com:9999"), 8443),
                "/old",
                &keep().with_hostname("login.example"),
            );
            let upgraded = redirect_location(
                origin("http", Some("example.com:9999"), 8080),
                "/old",
                &keep().with_hostname("login.example").with_scheme("https"),
            );

            assert_eq!(kept, "https://login.example:8443/old");
            assert_eq!(upgraded, "https://login.example/old");
        }

        #[test]
        fn explicit_hostname_needs_no_request_authority() {
            let got = redirect_location(
                origin("https", None, 443),
                "/old",
                &keep().with_hostname("login.example"),
            );

            assert_eq!(got, "https://login.example/old");
        }

        /// A request from a trusted proxy (a load balancer on 80 or 443) to a
        /// listener on another port: the listener's port is not the one the
        /// client used, whether or not the proxy changed the scheme, so the
        /// `Location` has the scheme's default.
        #[test]
        fn a_request_from_a_trusted_proxy_gets_no_listener_port() {
            let trusted = |scheme, authority, listener_port| RedirectOrigin {
                trusted_peer: true,
                ..origin(scheme, authority, listener_port)
            };
            let cases = [
                // Plain on 80 to the listener on 8080; TLS on 443 re-encrypted
                // to the listener on 8443.
                (
                    trusted("http", Some("example.com"), 8080),
                    "http://example.com/old",
                ),
                (
                    trusted("https", Some("example.com"), 8443),
                    "https://example.com/old",
                ),
                // TLS ended at the proxy: the client's scheme is not the
                // listener's connection's.
                (
                    trusted("https", Some("example.com"), 8080),
                    "https://example.com/old",
                ),
                (
                    trusted("http", Some("example.com"), 8443),
                    "http://example.com/old",
                ),
                // What the client wrote does not get in either.
                (
                    trusted("https", Some("example.com:8080"), 8080),
                    "https://example.com/old",
                ),
            ];
            for (origin, expected) in cases {
                assert_eq!(redirect_location(origin, "/old", &keep()), expected);
            }
        }

        /// The same requests from a peer that is not trusted get the
        /// listener's port.
        #[test]
        fn a_request_from_a_peer_that_is_not_trusted_gets_the_listener_port() {
            let got =
                redirect_location(origin("https", Some("example.com"), 8443), "/old", &keep());

            assert_eq!(got, "https://example.com:8443/old");
        }

        /// What the filter sets, or the opt-in, still gives a port to a
        /// request from a trusted proxy.
        #[test]
        fn a_trusted_proxy_gets_the_port_the_filter_or_the_opt_in_gives() {
            let at = RedirectOrigin {
                trusted_peer: true,
                ..origin("https", Some("example.com:8443"), 8080)
            };

            let port = redirect_location(at, "/old", &keep().with_port(9443));
            let opted_in = redirect_location(at, "/old", &keep().with_authority_port());
            let scheme = redirect_location(at, "/old", &keep().with_scheme("http"));
            let ws = redirect_location(at, "/old", &keep().with_scheme("ws"));

            assert_eq!(port, "https://example.com:9443/old");
            assert_eq!(opted_in, "https://example.com:8443/old");
            assert_eq!(scheme, "http://example.com/old");
            assert_eq!(ws, "ws://example.com/old");
        }

        #[test]
        fn without_a_listener_address_there_is_no_port_unless_the_authority_gives_one() {
            let no_listener = RedirectOrigin {
                scheme: "http",
                trusted_peer: false,
                authority: Some("example.com:9999"),
                listener_port: None,
            };

            let by_default = redirect_location(no_listener, "/old", &keep());
            let opted_in = redirect_location(no_listener, "/old", &keep().with_authority_port());

            assert_eq!(by_default, "http://example.com/old");
            assert_eq!(opted_in, "http://example.com:9999/old");
        }

        #[test]
        fn the_path_is_used_as_given() {
            let got = redirect_location(
                origin("http", Some("example.com"), 80),
                "/new/page",
                &keep(),
            );

            assert_eq!(got, "http://example.com/new/page");
        }
    }
}
