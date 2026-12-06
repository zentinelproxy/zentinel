//! Filter KDL parsing.

use anyhow::Result;
use std::collections::HashMap;
use tracing::{trace, warn};

use crate::filters::*;
use crate::routes::FailureMode;
use crate::FilterConfig;

use super::helpers::{
    get_arg_string, get_bool_entry, get_bool_entry_or, get_first_arg_string, get_int_entry,
    get_int_entry_or_as, get_status_entry, get_string_entry, get_u16_entry, get_u32_entry,
    get_u64_entry, get_unique, get_unique_child, get_usize_entry, int_setting,
    reject_repeated_header_names, string_args,
};

/// Parse top-level filter definitions block
///
/// # Errors
///
/// Fails when two filters in the block share an ID; the later one used to
/// replace the earlier without a word.
pub fn parse_filter_definitions(node: &kdl::KdlNode) -> Result<HashMap<String, FilterConfig>> {
    trace!("Parsing filter definitions block");
    let mut filters = HashMap::new();

    if let Some(children) = node.children() {
        for child in children.nodes() {
            if child.name().value() == "filter" {
                let id = get_first_arg_string(child).ok_or_else(|| {
                    anyhow::anyhow!(
                        "Filter requires an ID argument, e.g., filter \"my-rate-limit\" {{ ... }}"
                    )
                })?;

                trace!(filter_id = %id, "Parsing filter definition");

                let filter = parse_single_filter_definition(child)?;
                if filters.contains_key(&id) {
                    return Err(anyhow::anyhow!(
                        "Duplicate filter ID '{}' found. Each filter ID must be unique.",
                        id
                    ));
                }
                filters.insert(id.clone(), FilterConfig::new(id, filter));
            }
        }
    }

    trace!(
        filter_count = filters.len(),
        "Finished parsing filter definitions"
    );
    Ok(filters)
}

/// Parse a single filter definition
pub fn parse_single_filter_definition(node: &kdl::KdlNode) -> Result<Filter> {
    let filter_type = get_string_entry(node, "type")?.ok_or_else(|| {
        anyhow::anyhow!(
            "Filter definition requires a 'type' field. Valid types: rate-limit, agent, headers, compress, cors, timeout, log, geo"
        )
    })?;

    trace!(filter_type = %filter_type, "Parsing filter of type");

    match filter_type.as_str() {
        "rate-limit" => parse_rate_limit_filter(node),
        "agent" => parse_agent_filter(node),
        "headers" => parse_headers_filter(node),
        "compress" => parse_compress_filter(node),
        "cors" => Ok(Filter::Cors(CorsFilter::default())),
        "timeout" => parse_timeout_filter(node),
        "log" => parse_log_filter(node),
        "geo" => parse_geo_filter(node),
        "redirect" => parse_redirect_filter(node),
        "url-rewrite" => parse_url_rewrite_filter(node),
        other => Err(anyhow::anyhow!(
            "Unknown filter type: '{}'. Valid types: rate-limit, agent, headers, compress, cors, timeout, log, geo, redirect, url-rewrite",
            other
        )),
    }
}

/// Every setting a `filter` with `type "rate-limit"` reads.
///
/// Includes the backend settings, which `parse_rate_limit_backend` reads from
/// the same node rather than from a nested block. Both spellings of the two
/// aliased settings are listed, because both are accepted.
pub(crate) const RECOGNIZED_RATE_LIMIT_FILTER_KEYS: &[&str] = &[
    "type",
    "max-rps",
    "burst",
    "key",
    "on-limit",
    "status-code",
    "message",
    "max-delay-ms",
    "max-keys",
    // Backend selection and its settings.
    "backend",
    "redis-url",
    "redis-prefix",
    "redis-pool-size",
    "redis-timeout-ms",
    "redis-fallback",
    "redis-fallback-local",
    "memcached-url",
    "memcached-prefix",
    "memcached-pool-size",
    "memcached-timeout-ms",
    "memcached-ttl",
    "memcached-ttl-secs",
    "memcached-fallback",
    "memcached-fallback-local",
];

fn parse_rate_limit_filter(node: &kdl::KdlNode) -> Result<Filter> {
    let max_rps = get_u32_entry(node, "max-rps")?.unwrap_or(100);
    let burst = get_u32_entry(node, "burst")?.unwrap_or(10);
    let status_code = get_status_entry(node, "status-code")?.unwrap_or(429);

    let key = get_string_entry(node, "key")?
        .map(|s| match s.as_str() {
            "client-ip" => RateLimitKey::ClientIp,
            "path" => RateLimitKey::Path,
            "route" => RateLimitKey::Route,
            "client-ip-and-path" => RateLimitKey::ClientIpAndPath,
            "mcp-tool" => RateLimitKey::McpTool,
            "client-ip-and-mcp-tool" => RateLimitKey::ClientIpAndMcpTool,
            "a2a-method" => RateLimitKey::A2aMethod,
            "client-ip-and-a2a-method" => RateLimitKey::ClientIpAndA2aMethod,
            header if header.starts_with("header:") => {
                RateLimitKey::Header(header.trim_start_matches("header:").to_string())
            }
            _ => RateLimitKey::ClientIp,
        })
        .unwrap_or(RateLimitKey::ClientIp);

    let on_limit = get_string_entry(node, "on-limit")?
        .map(|s| match s.as_str() {
            "reject" => RateLimitAction::Reject,
            "delay" => RateLimitAction::Delay,
            "log-only" => RateLimitAction::LogOnly,
            _ => RateLimitAction::Reject,
        })
        .unwrap_or(RateLimitAction::Reject);

    // Parse backend configuration
    let backend = parse_rate_limit_backend(node)?;

    Ok(Filter::RateLimit(RateLimitFilter {
        max_rps,
        burst,
        key,
        on_limit,
        status_code,
        limit_message: get_string_entry(node, "message")?,
        backend,
        max_delay_ms: get_u64_entry(node, "max-delay-ms")?.unwrap_or(5000),
        max_keys: get_usize_entry(node, "max-keys")?
            .unwrap_or_else(crate::filters::default_max_keys),
    }))
}

/// Parse rate limit backend configuration
fn parse_rate_limit_backend(node: &kdl::KdlNode) -> Result<RateLimitBackend> {
    let backend_type = get_string_entry(node, "backend")?.unwrap_or_else(|| "local".to_string());

    match backend_type.as_str() {
        "local" => Ok(RateLimitBackend::Local),
        "redis" => {
            // Look for redis configuration node
            let redis_url = get_string_entry(node, "redis-url")?
                .unwrap_or_else(|| "redis://127.0.0.1:6379".to_string());
            let key_prefix = get_string_entry(node, "redis-prefix")?
                .unwrap_or_else(|| "zentinel:ratelimit:".to_string());
            let pool_size = get_u32_entry(node, "redis-pool-size")?.unwrap_or(10);
            let timeout_ms = get_u64_entry(node, "redis-timeout-ms")?.unwrap_or(50);
            // Every config writes `redis-fallback-local`; this read only
            // `redis-fallback`. It looked correct because the default is also
            // true, so the discarded setting matched intent by coincidence —
            // until someone wrote `#false`, which was silently ignored.
            let fallback_local =
                get_bool_entry_or(node, "redis-fallback-local", "redis-fallback")?.unwrap_or(true);

            Ok(RateLimitBackend::Redis(RedisBackendConfig {
                url: redis_url,
                key_prefix,
                pool_size,
                timeout_ms,
                fallback_local,
            }))
        }
        "memcached" | "memcache" => {
            // Look for memcached configuration
            let memcached_url = get_string_entry(node, "memcached-url")?
                .unwrap_or_else(|| "memcache://127.0.0.1:11211".to_string());
            let key_prefix = get_string_entry(node, "memcached-prefix")?
                .unwrap_or_else(|| "zentinel:ratelimit:".to_string());
            let pool_size = get_u32_entry(node, "memcached-pool-size")?.unwrap_or(10);
            let timeout_ms = get_u64_entry(node, "memcached-timeout-ms")?.unwrap_or(50);
            // Same mismatch as the Redis branch above, plus the TTL: configs
            // write `memcached-ttl-secs`, this read `memcached-ttl`, and the
            // default of 2 matched what the examples asked for.
            let fallback_local =
                get_bool_entry_or(node, "memcached-fallback-local", "memcached-fallback")?
                    .unwrap_or(true);
            let ttl_secs =
                get_int_entry_or_as(node, "memcached-ttl-secs", "memcached-ttl")?.unwrap_or(2);

            Ok(RateLimitBackend::Memcached(MemcachedBackendConfig {
                url: memcached_url,
                key_prefix,
                pool_size,
                timeout_ms,
                fallback_local,
                ttl_secs,
            }))
        }
        other => Err(anyhow::anyhow!(
            "Unknown rate limit backend: '{}'. Valid backends: local, redis, memcached",
            other
        )),
    }
}

/// Read an agent filter's `failure-mode`, and whether its value was ignored.
///
/// Only `open` and `closed` are failure modes here. Anything else — including
/// `fail-open`, which the agent block accepts — has always been read as unset,
/// which hands the decision to the route's `policies { failure-mode }` and,
/// when that is unset too, to closed. Honouring such a value now could turn a
/// setup that has been failing closed into one that fails open, so the
/// fallback stays; the value is logged at load and reported by `zentinel lint`
/// through `validate::unknown_keys`.
///
/// # Errors
///
/// A [`DuplicateNode`](super::helpers::DuplicateNode) when `failure-mode` is
/// written more than once.
pub(crate) fn resolve_agent_filter_failure_mode(
    node: &kdl::KdlNode,
    filter_id: &str,
) -> Result<(Option<FailureMode>, Option<String>)> {
    Ok(match get_string_entry(node, "failure-mode")?.as_deref() {
        None => (None, None),
        Some("open") => (Some(FailureMode::Open), None),
        Some("closed") => (Some(FailureMode::Closed), None),
        Some(other) => (
            None,
            Some(format!(
                "'failure-mode \"{}\"' on filter '{}' is not a failure mode (open, closed) and \
                 is being ignored; the route's policies failure-mode applies instead, and that \
                 defaults to closed.",
                other, filter_id
            )),
        ),
    })
}

/// Read an agent filter's `timeout-ms`, and whether its value was ignored.
///
/// The filter's timeout applies to the request-headers call, the same call
/// its `failure-mode` decides, and can only shorten the agent's own
/// `timeout-ms`: that value is also the agent connection pool's request
/// timeout, so a longer wait would be cut off underneath anyway. A value
/// that is not a positive number of milliseconds used to be read as a
/// timeout too (zero failed every call, a negative one wrapped to years);
/// it is now ignored and reported.
///
/// # Errors
///
/// A [`DuplicateNode`](super::helpers::DuplicateNode) when `timeout-ms` is
/// written more than once, and an
/// [`IntegerOutOfRange`](super::helpers::IntegerOutOfRange) for a positive
/// value that a `u64` cannot hold.
pub(crate) fn resolve_agent_filter_timeout(
    node: &kdl::KdlNode,
    filter_id: &str,
) -> Result<(Option<u64>, Option<String>)> {
    let Some(timeout_node) = get_unique_child(node, "timeout-ms")? else {
        return Ok((None, None));
    };
    let Some(entry) = timeout_node.entries().first() else {
        return Ok((None, None));
    };
    Ok(match entry.value().as_integer() {
        Some(v) if v > 0 => (Some(int_setting(timeout_node, "timeout-ms", v)?), None),
        _ => (
            None,
            Some(format!(
                "'timeout-ms {}' on filter '{}' is not a positive number of milliseconds and is \
                 being ignored; the agent's own timeout-ms applies.",
                entry.value(),
                filter_id
            )),
        ),
    })
}

/// Read an agent filter's `inspect-body`, and whether its value was ignored.
///
/// `inspect-body #false` keeps request bodies from the filter's agent on the
/// routes using the filter. `#true` cannot make an agent receive bodies its
/// `events` do not ask for; that case is reported by `zentinel lint`, which
/// knows the agent. A value that is not a boolean used to be read as `false`
/// and nothing read it either way, so it is ignored and reported.
///
/// # Errors
///
/// A [`DuplicateNode`](super::helpers::DuplicateNode) when `inspect-body` is
/// written more than once.
pub(crate) fn resolve_agent_filter_inspect_body(
    node: &kdl::KdlNode,
    filter_id: &str,
) -> Result<(Option<bool>, Option<String>)> {
    let Some(entry) = get_unique_child(node, "inspect-body")?.and_then(|n| n.entries().first())
    else {
        return Ok((None, None));
    };
    Ok(match entry.value().as_bool() {
        Some(v) => (Some(v), None),
        None => (
            None,
            Some(format!(
                "'inspect-body {}' on filter '{}' is not #true or #false and is being ignored; \
                 the agent's own events decide whether it receives request bodies.",
                entry.value(),
                filter_id
            )),
        ),
    })
}

/// Read an agent filter's `max-body-bytes`, and whether its value was ignored.
///
/// The value narrows the agent's own `max-request-body-bytes` for the routes
/// using the filter: a larger request body is handled as for the agent's own
/// limit (skipped when the agent fails open, refused with 413 when it fails
/// closed). It cannot widen the agent's limit; `zentinel lint` reports a
/// larger value. A value that is not a positive number of bytes is ignored
/// and reported: `inspect-body #false` is the way to send no body at all.
///
/// # Errors
///
/// A [`DuplicateNode`](super::helpers::DuplicateNode) when `max-body-bytes` is
/// written more than once, and an
/// [`IntegerOutOfRange`](super::helpers::IntegerOutOfRange) for a positive
/// value that a `usize` cannot hold.
pub(crate) fn resolve_agent_filter_max_body_bytes(
    node: &kdl::KdlNode,
    filter_id: &str,
) -> Result<(Option<usize>, Option<String>)> {
    let Some(limit_node) = get_unique_child(node, "max-body-bytes")? else {
        return Ok((None, None));
    };
    let Some(entry) = limit_node.entries().first() else {
        return Ok((None, None));
    };
    Ok(match entry.value().as_integer() {
        Some(v) if v > 0 => (Some(int_setting(limit_node, "max-body-bytes", v)?), None),
        _ => (
            None,
            Some(format!(
                "'max-body-bytes {}' on filter '{}' is not a positive number of bytes and is \
                 being ignored; the agent's own max-request-body-bytes applies. Use \
                 'inspect-body #false' to send the agent no request body.",
                entry.value(),
                filter_id
            )),
        ),
    })
}

/// Whether an agent filter's `phase` is set, which nothing reads.
///
/// Which events an agent receives is decided by its own `events` list, and
/// every agent filter on a route calls its agent for each of those events.
/// Honouring `phase` would take events away from agents that asked for them:
/// `phase "response"` on a security agent would stop it seeing request
/// headers, so it would stop blocking requests without any other sign. The
/// value is kept in the model and reported instead.
///
/// # Errors
///
/// A [`DuplicateNode`](super::helpers::DuplicateNode) when `phase` is written
/// more than once.
pub(crate) fn agent_filter_phase_problem(
    node: &kdl::KdlNode,
    filter_id: &str,
) -> Result<Option<String>> {
    let Some(value) = get_unique_child(node, "phase")?
        .and_then(|n| n.entries().first())
        .map(|e| e.value())
    else {
        return Ok(None);
    };
    let phase = match value.as_string() {
        Some(s) => format!("\"{s}\""),
        None => value.to_string(),
    };
    Ok(Some(format!(
        "'phase {}' on filter '{}' is being ignored: the events an agent receives are set by \
         the agent block's 'events' (request-headers, request-body, response-headers, \
         response-body, ...), not by the filter.",
        phase, filter_id
    )))
}

fn parse_agent_filter(node: &kdl::KdlNode) -> Result<Filter> {
    let agent = get_string_entry(node, "agent")?.ok_or_else(|| {
        anyhow::anyhow!("Agent filter requires an 'agent' field referencing an agent definition")
    })?;

    let filter_id = get_first_arg_string(node).unwrap_or_default();
    let (timeout_ms, problem) = resolve_agent_filter_timeout(node, &filter_id)?;
    if let Some(problem) = problem {
        warn!("{}", problem);
    }
    if let Some(problem) = agent_filter_phase_problem(node, &filter_id)? {
        warn!("{}", problem);
    }
    let (failure_mode, problem) = resolve_agent_filter_failure_mode(node, &filter_id)?;
    if let Some(problem) = problem {
        warn!("{}", problem);
    }
    let (inspect_body, problem) = resolve_agent_filter_inspect_body(node, &filter_id)?;
    if let Some(problem) = problem {
        warn!("{}", problem);
    }
    let (max_body_bytes, problem) = resolve_agent_filter_max_body_bytes(node, &filter_id)?;
    if let Some(problem) = problem {
        warn!("{}", problem);
    }

    let phase = get_string_entry(node, "phase")?.and_then(|s| match s.as_str() {
        "request" => Some(FilterPhase::Request),
        "response" => Some(FilterPhase::Response),
        "both" => Some(FilterPhase::Both),
        _ => None,
    });

    Ok(Filter::Agent(AgentFilter {
        agent,
        phase,
        timeout_ms,
        failure_mode,
        inspect_body,
        max_body_bytes,
    }))
}

fn parse_headers_filter(node: &kdl::KdlNode) -> Result<Filter> {
    let mut rename = HashMap::new();
    let mut set = HashMap::new();
    let mut add = HashMap::new();
    let mut remove = Vec::new();

    if let Some(node_children) = node.children() {
        if let Some(rename_node) = get_unique(node_children, "rename")? {
            if let Some(rename_children) = rename_node.children() {
                reject_repeated_header_names(rename_children)?;
                for entry_node in rename_children.nodes() {
                    let old_name = entry_node.name().value().to_string();
                    if let Some(new_name) = get_arg_string(entry_node)? {
                        rename.insert(old_name, new_name);
                    }
                }
            }
        }
        if let Some(set_node) = get_unique(node_children, "set")? {
            if let Some(set_children) = set_node.children() {
                reject_repeated_header_names(set_children)?;
                for entry_node in set_children.nodes() {
                    let name = entry_node.name().value().to_string();
                    if let Some(value) = get_arg_string(entry_node)? {
                        set.insert(name, value);
                    }
                }
            }
        }
        if let Some(add_node) = get_unique(node_children, "add")? {
            if let Some(add_children) = add_node.children() {
                reject_repeated_header_names(add_children)?;
                for entry_node in add_children.nodes() {
                    let name = entry_node.name().value().to_string();
                    if let Some(value) = get_arg_string(entry_node)? {
                        add.insert(name, value);
                    }
                }
            }
        }
        if let Some(remove_node) = get_unique(node_children, "remove")? {
            remove.extend(string_args(remove_node)?);
        }
    }

    let phase = get_string_entry(node, "phase")?
        .and_then(|s| match s.as_str() {
            "request" => Some(FilterPhase::Request),
            "response" => Some(FilterPhase::Response),
            "both" => Some(FilterPhase::Both),
            _ => None,
        })
        .unwrap_or(FilterPhase::Request);

    Ok(Filter::Headers(HeadersFilter {
        phase,
        rename,
        set,
        add,
        remove,
    }))
}

/// Settings a `compress` filter reads; anything else is reported by `lint`.
pub(crate) const RECOGNIZED_COMPRESS_FILTER_KEYS: &[&str] =
    &["type", "algorithms", "min-size", "level", "content-types"];

/// Every string argument of the child `name`, each also split on commas.
///
/// Both `algorithms "gzip" "br"` (the documented form) and the older
/// `algorithms "gzip,br"` are accepted. Only the first argument used to be
/// read, so the documented form silently dropped all but one entry.
fn get_string_list(node: &kdl::KdlNode, name: &str) -> Result<Option<Vec<String>>> {
    let Some(child) = get_unique_child(node, name)? else {
        return Ok(None);
    };
    Ok(Some(
        string_args(child)?
            .iter()
            .flat_map(|s| s.split(','))
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect(),
    ))
}

fn parse_compression_algorithm(name: &str) -> Result<CompressionAlgorithm> {
    match name.to_ascii_lowercase().as_str() {
        "gzip" => Ok(CompressionAlgorithm::Gzip),
        "br" | "brotli" => Ok(CompressionAlgorithm::Brotli),
        "zstd" => Ok(CompressionAlgorithm::Zstd),
        // Rejected by `CompressFilter::validate` with an explanation.
        "deflate" => Ok(CompressionAlgorithm::Deflate),
        other => Err(anyhow::anyhow!(
            "compress filter: unknown algorithm '{}'. Valid algorithms: gzip, br (or brotli), zstd",
            other
        )),
    }
}

fn parse_compress_filter(node: &kdl::KdlNode) -> Result<Filter> {
    let algorithms = match get_string_list(node, "algorithms")? {
        None => vec![CompressionAlgorithm::Gzip],
        Some(names) => {
            let mut algorithms = Vec::new();
            for name in names {
                let algorithm = parse_compression_algorithm(&name)?;
                if !algorithms.contains(&algorithm) {
                    algorithms.push(algorithm);
                }
            }
            algorithms
        }
    };

    let min_size = get_usize_entry(node, "min-size")?.unwrap_or(1024);

    let content_types = get_string_list(node, "content-types")?.unwrap_or_else(|| {
        vec![
            "text/html".into(),
            "text/css".into(),
            "application/json".into(),
            "application/javascript".into(),
        ]
    });

    let level = match get_int_entry(node, "level")? {
        None => 6,
        // Out-of-range values are kept out of range so that validation
        // reports them instead of a wrapped `u8`.
        Some(v) => u8::try_from(v).unwrap_or(u8::MAX),
    };

    Ok(Filter::Compress(CompressFilter {
        algorithms,
        min_size,
        content_types,
        level,
    }))
}

fn parse_timeout_filter(node: &kdl::KdlNode) -> Result<Filter> {
    Ok(Filter::Timeout(TimeoutFilter {
        request_timeout_secs: get_u64_entry(node, "request-timeout-secs")?,
        upstream_timeout_secs: get_u64_entry(node, "upstream-timeout-secs")?,
        connect_timeout_secs: get_u64_entry(node, "connect-timeout-secs")?,
    }))
}

fn parse_log_filter(node: &kdl::KdlNode) -> Result<Filter> {
    Ok(Filter::Log(LogFilter {
        log_request: get_bool_entry(node, "log-request")?.unwrap_or(true),
        log_response: get_bool_entry(node, "log-response")?.unwrap_or(true),
        log_body: get_bool_entry(node, "log-body")?.unwrap_or(false),
        max_body_log_size: get_usize_entry(node, "max-body-log-size")?.unwrap_or(4096),
        fields: vec![],
        level: get_string_entry(node, "level")?.unwrap_or_else(|| "info".to_string()),
    }))
}

fn parse_geo_filter(node: &kdl::KdlNode) -> Result<Filter> {
    // Names the filter in every refusal below, so that one of several geo
    // filters can be found.
    let id = get_first_arg_string(node).unwrap_or_default();
    let refuse = |message: String| anyhow::anyhow!("Filter '{id}': geo filter: {message}");

    let database_path = get_string_entry(node, "database-path")?.ok_or_else(|| {
        anyhow::anyhow!("Geo filter requires 'database-path' pointing to a GeoIP database file")
    })?;

    // Taken from the file extension if not specified
    let database_type = match get_string_entry(node, "database-type")?.as_deref() {
        Some("maxmind") => Some(GeoDatabaseType::MaxMind),
        Some("ip2location") => Some(GeoDatabaseType::Ip2Location),
        Some(other) => {
            return Err(refuse(format!(
                "unknown database-type '{other}'. Valid values: maxmind, ip2location"
            )))
        }
        // `GeoFilter::validate` refuses a path that says nothing either.
        None => GeoDatabaseType::from_path(&database_path),
    };

    let action = match get_string_entry(node, "action")?.as_deref() {
        None => GeoFilterAction::default(),
        Some("block") => GeoFilterAction::Block,
        Some("allow") => GeoFilterAction::Allow,
        Some("log-only") => GeoFilterAction::LogOnly,
        Some(other) => {
            return Err(refuse(format!(
                "unknown action '{other}'. Valid actions: block, allow, log-only"
            )))
        }
    };

    // ISO 3166-1 alpha-2 codes: every argument, each also split on commas.
    // The codes themselves are checked by `GeoFilter::validate`.
    let countries = get_string_list(node, "countries")?
        .unwrap_or_default()
        .iter()
        .map(|c| c.to_ascii_uppercase())
        .collect();

    let on_failure = match get_string_entry(node, "on-failure")?.as_deref() {
        None => GeoFailureMode::default(),
        Some("open") => GeoFailureMode::Open,
        Some("closed") => GeoFailureMode::Closed,
        Some(other) => {
            return Err(refuse(format!(
                "unknown on-failure '{other}'. Valid values: open, closed"
            )))
        }
    };

    let status_code = get_status_entry(node, "status-code")?.unwrap_or(403);

    let block_message = get_string_entry(node, "block-message")?;

    let cache_ttl_secs = get_u64_entry(node, "cache-ttl-secs")?.unwrap_or(3600);

    let add_country_header = get_bool_entry(node, "add-country-header")?.unwrap_or(true);

    let geo = GeoFilter {
        database_path,
        database_type,
        action,
        countries,
        on_failure,
        status_code,
        block_message,
        cache_ttl_secs,
        add_country_header,
    };
    geo.validate()
        .map_err(|message| anyhow::anyhow!("Filter '{id}': {message}"))?;
    Ok(Filter::Geo(geo))
}

fn parse_redirect_filter(node: &kdl::KdlNode) -> Result<Filter> {
    let status_code = get_status_entry(node, "status-code")?.unwrap_or(302);
    let hostname = get_string_entry(node, "hostname")?;
    let scheme = get_string_entry(node, "scheme")?;
    let port = get_u16_entry(node, "port")?;
    let authority_port = get_bool_entry(node, "authority-port")?.unwrap_or(false);
    let path = parse_path_modifier(node)?;

    Ok(Filter::Redirect(RedirectFilter {
        hostname,
        status_code,
        scheme,
        port,
        authority_port,
        path,
    }))
}

fn parse_url_rewrite_filter(node: &kdl::KdlNode) -> Result<Filter> {
    let hostname = get_string_entry(node, "hostname")?;
    let path = parse_path_modifier(node)?;

    Ok(Filter::UrlRewrite(UrlRewriteFilter { hostname, path }))
}

fn parse_path_modifier(node: &kdl::KdlNode) -> Result<Option<PathModifier>> {
    if let Some(full) = get_string_entry(node, "replace-full-path")? {
        Ok(Some(PathModifier::ReplaceFullPath { value: full }))
    } else {
        Ok(get_string_entry(node, "replace-prefix-match")?
            .map(|prefix| PathModifier::ReplacePrefixMatch { value: prefix }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The distributed backends read `redis-fallback` / `memcached-fallback` /
    /// `memcached-ttl`, while every config writes the longer names. Because the
    /// defaults matched what the examples asked for, the mismatch was invisible
    /// until someone set a value that differed.
    mod backend_key_names {
        use super::*;

        fn backend(body: &str) -> RateLimitBackend {
            let kdl =
                format!("filter \"rl\" {{\n  type \"rate-limit\"\n  max-rps 100\n{body}\n}}\n");
            let doc: kdl::KdlDocument = kdl.parse().expect("kdl parses");
            match parse_single_filter_definition(doc.nodes().first().expect("filter node"))
                .expect("parses")
            {
                Filter::RateLimit(f) => f.backend,
                other => panic!("expected a rate limit filter, got {other:?}"),
            }
        }

        fn redis(extra: &str) -> RedisBackendConfig {
            match backend(&format!(
                "  backend \"redis\"\n  redis-url \"redis://localhost:6379\"\n  {extra}"
            )) {
                RateLimitBackend::Redis(c) => c,
                other => panic!("expected redis backend, got {other:?}"),
            }
        }

        fn memcached(extra: &str) -> MemcachedBackendConfig {
            match backend(&format!(
                "  backend \"memcached\"\n  memcached-url \"memcache://localhost:11211\"\n  {extra}"
            )) {
                RateLimitBackend::Memcached(c) => c,
                other => panic!("expected memcached backend, got {other:?}"),
            }
        }

        /// The name every config uses. `#false` is the value that mattered:
        /// with it discarded, a Redis outage silently fell back to local
        /// counting, so each instance limited independently.
        #[test]
        fn redis_fallback_local_is_read() {
            assert!(!redis("redis-fallback-local #false").fallback_local);
            assert!(redis("redis-fallback-local #true").fallback_local);
        }

        #[test]
        fn redis_fallback_alias_still_works() {
            assert!(!redis("redis-fallback #false").fallback_local);
        }

        #[test]
        fn redis_fallback_defaults_to_true() {
            assert!(redis("redis-prefix \"x:\"").fallback_local);
        }

        #[test]
        fn memcached_fallback_local_is_read() {
            assert!(!memcached("memcached-fallback-local #false").fallback_local);
        }

        #[test]
        fn memcached_fallback_alias_still_works() {
            assert!(!memcached("memcached-fallback #false").fallback_local);
        }

        #[test]
        fn memcached_ttl_secs_is_read() {
            assert_eq!(memcached("memcached-ttl-secs 99").ttl_secs, 99);
        }

        #[test]
        fn memcached_ttl_alias_still_works() {
            assert_eq!(memcached("memcached-ttl 99").ttl_secs, 99);
        }

        #[test]
        fn the_documented_name_wins_when_both_are_present() {
            assert!(!redis("redis-fallback-local #false\n  redis-fallback #true").fallback_local);
            assert_eq!(
                memcached("memcached-ttl-secs 99\n  memcached-ttl 5").ttl_secs,
                99
            );
        }
    }

    fn parse_filter(kdl: &str) -> Filter {
        let doc: kdl::KdlDocument = kdl.parse().expect("kdl parses");
        let node = doc.nodes().first().expect("one node");
        parse_single_filter_definition(node).expect("filter parses")
    }

    /// An unrecognised failure mode keeps meaning "unset", which defers to
    /// the route and then to closed; honouring `fail-open` would turn a setup
    /// that has been failing closed into one that fails open (#529).
    #[test]
    fn an_unknown_agent_filter_failure_mode_stays_unset() {
        for (value, expected) in [
            ("open", Some(FailureMode::Open)),
            ("closed", Some(FailureMode::Closed)),
            ("fail-open", None),
        ] {
            let filter = parse_filter(&format!(
                "filter \"f\" {{\n type \"agent\"\n agent \"a\"\n failure-mode \"{value}\"\n}}"
            ));
            let Filter::Agent(agent) = filter else {
                panic!("expected an agent filter");
            };
            assert_eq!(agent.failure_mode, expected, "{value}");
        }
    }

    #[test]
    fn rate_limit_filter_parses_max_keys() {
        let filter = parse_filter(
            r#"filter "rl" {
    type "rate-limit"
    max-rps 50
    max-keys 5000
}"#,
        );
        match filter {
            Filter::RateLimit(rl) => {
                assert_eq!(rl.max_rps, 50);
                assert_eq!(rl.max_keys, 5000);
            }
            other => panic!("expected rate-limit filter, got {other:?}"),
        }
    }

    /// The A2A keys sit beside the MCP ones: both resolve from the body.
    #[test]
    fn rate_limit_filter_reads_the_body_keys() {
        for (written, expected) in [
            ("mcp-tool", RateLimitKey::McpTool),
            ("client-ip-and-mcp-tool", RateLimitKey::ClientIpAndMcpTool),
            ("a2a-method", RateLimitKey::A2aMethod),
            (
                "client-ip-and-a2a-method",
                RateLimitKey::ClientIpAndA2aMethod,
            ),
        ] {
            let filter = parse_filter(&format!(
                "filter \"rl\" {{\n    type \"rate-limit\"\n    max-rps 5\n    key \"{written}\"\n}}"
            ));
            match filter {
                Filter::RateLimit(rl) => assert_eq!(rl.key, expected, "{written}"),
                other => panic!("expected rate-limit filter, got {other:?}"),
            }
        }
    }

    #[test]
    fn rate_limit_filter_defaults_max_keys() {
        let filter = parse_filter(
            r#"filter "rl" {
    type "rate-limit"
    max-rps 50
}"#,
        );
        match filter {
            Filter::RateLimit(rl) => {
                assert_eq!(rl.max_keys, crate::filters::default_max_keys());
            }
            other => panic!("expected rate-limit filter, got {other:?}"),
        }
    }

    /// #591: the compress filter's settings are read back as written.
    mod compress {
        use super::*;

        fn compress(body: &str) -> Result<CompressFilter> {
            let kdl = format!("filter \"c\" {{\n  type \"compress\"\n{body}\n}}\n");
            let doc: kdl::KdlDocument = kdl.parse().expect("kdl parses");
            match parse_single_filter_definition(doc.nodes().first().expect("filter node"))? {
                Filter::Compress(c) => Ok(c),
                other => panic!("expected a compress filter, got {other:?}"),
            }
        }

        fn config_with(body: &str) -> crate::Config {
            let kdl = format!(
                r#"
                schema-version "1.0"
                system {{ worker-threads 0 }}
                listeners {{ listener "http" {{ address "127.0.0.1:8080" }} }}
                filters {{
                    filter "c" {{
                        type "compress"
                        {body}
                    }}
                }}
                routes {{
                    route "r" {{
                        matches {{ path-prefix "/" }}
                        upstream "backend"
                        filters "c"
                    }}
                }}
                upstreams {{ upstream "backend" {{ target "127.0.0.1:3000" }} }}
                "#
            );
            crate::Config::from_kdl(&kdl).expect("config parses")
        }

        use CompressionAlgorithm::{Brotli, Gzip, Zstd};

        #[test]
        fn documented_multi_argument_form_keeps_every_algorithm() {
            // Only the first argument used to be read: this came back as [Brotli].
            let c = compress(r#"algorithms "brotli" "gzip" "zstd""#).unwrap();
            assert_eq!(c.algorithms, vec![Brotli, Gzip, Zstd]);
        }

        #[test]
        fn comma_separated_form_still_works() {
            let c = compress(r#"algorithms "zstd,br""#).unwrap();
            assert_eq!(c.algorithms, vec![Zstd, Brotli]);
        }

        #[test]
        fn default_is_gzip() {
            let c = compress("").unwrap();
            assert_eq!(c.algorithms, vec![Gzip]);
            assert_eq!(c.algorithms, CompressFilter::default().algorithms);
            assert_eq!(c.level, 6);
            assert_eq!(c.min_size, 1024);
        }

        #[test]
        fn unknown_algorithm_is_an_error() {
            // Used to be dropped silently.
            let err = compress(r#"algorithms "gzip" "lzma""#).unwrap_err();
            assert!(err.to_string().contains("lzma"), "{err}");
        }

        #[test]
        fn content_types_and_level_are_read() {
            // content-types used to be replaced by a fixed list.
            let c = compress(
                r#"content-types "text/plain" "application/xml"
                   level 3
                   min-size 10"#,
            )
            .unwrap();
            assert_eq!(c.content_types, vec!["text/plain", "application/xml"]);
            assert_eq!(c.level, 3);
            assert_eq!(c.min_size, 10);
        }

        #[test]
        fn deflate_is_rejected_at_load() {
            let config = config_with(r#"algorithms "gzip" "deflate""#);
            let err = config.validate().expect_err("deflate must not load");
            assert!(err.to_string().contains("deflate"), "{err}");
        }

        #[test]
        fn out_of_range_level_is_rejected_at_load() {
            for level in ["0", "10", "300"] {
                let config = config_with(&format!("level {level}"));
                assert!(config.validate().is_err(), "level {level} must not load");
            }
        }

        #[test]
        fn supported_algorithms_load() {
            let config = config_with(r#"algorithms "zstd" "br" "gzip""#);
            config.validate().expect("supported algorithms load");
        }
    }

    /// The geo filter's settings are read back as written, and a setting that
    /// cannot be read as written is refused instead of replaced by a default.
    mod geo {
        use super::*;

        const DATABASE: &str = r#"database-path "/etc/zentinel/GeoLite2-Country.mmdb""#;

        fn geo_with(database: &str, body: &str) -> Result<GeoFilter> {
            let kdl = format!("filter \"g\" {{\n  type \"geo\"\n  {database}\n{body}\n}}\n");
            let doc: kdl::KdlDocument = kdl.parse().expect("kdl parses");
            match parse_single_filter_definition(doc.nodes().first().expect("filter node"))? {
                Filter::Geo(g) => Ok(g),
                other => panic!("expected a geo filter, got {other:?}"),
            }
        }

        fn geo(body: &str) -> Result<GeoFilter> {
            geo_with(DATABASE, body)
        }

        fn countries(body: &str) -> Vec<String> {
            geo(body).expect("geo filter parses").countries
        }

        fn refusal(body: &str) -> String {
            refusal_with(DATABASE, body)
        }

        fn refusal_with(database: &str, body: &str) -> String {
            geo_with(database, body)
                .expect_err("geo filter must not load")
                .to_string()
        }

        #[test]
        fn every_argument_of_countries_is_read() {
            // Only the first argument used to be read: this came back as ["RU"].
            assert_eq!(countries(r#"countries "RU" "CN" "KP""#), ["RU", "CN", "KP"]);
        }

        #[test]
        fn comma_separated_countries_still_work() {
            assert_eq!(countries(r#"countries "RU,CN""#), ["RU", "CN"]);
            assert_eq!(countries(r#"countries "RU, CN , KP""#), ["RU", "CN", "KP"]);
        }

        #[test]
        fn arguments_and_commas_can_be_mixed() {
            assert_eq!(countries(r#"countries "RU,CN" "KP""#), ["RU", "CN", "KP"]);
        }

        #[test]
        fn country_codes_are_upper_cased() {
            assert_eq!(countries(r#"countries "ru" "Cn,kp""#), ["RU", "CN", "KP"]);
        }

        #[test]
        fn a_country_code_that_is_not_two_ascii_letters_is_refused() {
            for code in ["RUS", "R", "R1", "1A", "R-", "R U", "\u{c9}\u{c9}"] {
                let message = refusal(&format!("countries \"US\" \"{code}\""));
                assert!(
                    message.contains(&format!("'{}'", code.to_ascii_uppercase())),
                    "{code}: {message}"
                );
                assert!(message.contains("Filter 'g'"), "{code}: {message}");
            }
        }

        #[test]
        fn empty_parts_of_a_country_list_are_left_out() {
            assert_eq!(countries(r#"countries "RU,,CN""#), ["RU", "CN"]);
            assert_eq!(
                countries(r#"countries "RU," ",CN" "" "KP""#),
                ["RU", "CN", "KP"]
            );
        }

        #[test]
        fn a_country_argument_of_another_type_is_refused() {
            let message = refusal(r#"countries "US" 1"#);
            assert!(message.contains("'countries'"), "{message}");
            assert!(message.contains("found an integer"), "{message}");
        }

        #[test]
        fn the_database_type_is_taken_from_the_extension_in_any_case() {
            for (path, expected) in [
                ("/db/Country.mmdb", GeoDatabaseType::MaxMind),
                ("/db/Country.MMDB", GeoDatabaseType::MaxMind),
                ("/db/country.bin", GeoDatabaseType::Ip2Location),
                ("/db/COUNTRY.BIN", GeoDatabaseType::Ip2Location),
                ("/db/country.Bin", GeoDatabaseType::Ip2Location),
            ] {
                let g = geo_with(&format!("database-path \"{path}\""), "").unwrap();
                assert_eq!(g.database_type, Some(expected), "{path}");
            }
        }

        #[test]
        fn a_database_whose_type_cannot_be_told_is_refused() {
            // Used to be left unset, and then opened as IP2Location.
            for path in ["/db/country", "/db/country.dat", "/db/country.mmdb.gz"] {
                let message = refusal_with(&format!("database-path \"{path}\""), "");
                assert!(message.contains(&format!("'{path}'")), "{path}: {message}");
                assert!(message.contains("'database-type'"), "{path}: {message}");
                assert!(message.contains("Filter 'g'"), "{path}: {message}");
            }
        }

        #[test]
        fn database_type_names_a_database_whose_extension_says_nothing() {
            let g = geo_with(
                r#"database-path "/db/country.dat""#,
                r#"database-type "maxmind""#,
            )
            .unwrap();
            assert_eq!(g.database_type, Some(GeoDatabaseType::MaxMind));
        }

        #[test]
        fn unknown_on_failure_is_refused() {
            // Used to read as "open".
            let message = refusal(r#"on-failure "close""#);
            assert!(message.contains("'close'"), "{message}");
            assert!(message.contains("open, closed"), "{message}");
            assert!(message.contains("Filter 'g'"), "{message}");
        }

        #[test]
        fn unknown_action_is_refused() {
            // Used to read as "block".
            let message = refusal(r#"action "deny""#);
            assert!(message.contains("'deny'"), "{message}");
            assert!(message.contains("block, allow, log-only"), "{message}");
            assert!(message.contains("Filter 'g'"), "{message}");
        }

        #[test]
        fn unknown_database_type_is_refused() {
            // Used to be replaced by a guess from the file extension.
            let message = refusal(r#"database-type "geoip2""#);
            assert!(message.contains("'geoip2'"), "{message}");
            assert!(message.contains("maxmind, ip2location"), "{message}");
            assert!(message.contains("Filter 'g'"), "{message}");
        }

        #[test]
        fn known_values_are_read() {
            let g = geo(r#"action "allow"
                   countries "US" "CA"
                   on-failure "closed"
                   database-type "ip2location""#)
            .unwrap();
            assert_eq!(g.action, GeoFilterAction::Allow);
            assert_eq!(g.on_failure, GeoFailureMode::Closed);
            assert_eq!(g.database_type, Some(GeoDatabaseType::Ip2Location));
            for (value, expected) in [
                ("block", GeoFilterAction::Block),
                ("allow", GeoFilterAction::Allow),
                ("log-only", GeoFilterAction::LogOnly),
            ] {
                let g = geo(&format!("action \"{value}\"\ncountries \"US\"")).unwrap();
                assert_eq!(g.action, expected, "{value}");
            }
        }

        #[test]
        fn allow_without_countries_is_refused() {
            // Used to allow every request.
            for body in [
                r#"action "allow""#,
                "action \"allow\"\ncountries",
                "action \"allow\"\ncountries \"\" \",\"",
            ] {
                let message = refusal(body);
                assert!(message.contains("'countries'"), "{body}: {message}");
                assert!(message.contains("Filter 'g'"), "{body}: {message}");
            }
        }

        #[test]
        fn an_empty_list_is_fine_when_it_does_not_decide_anything() {
            assert!(geo(r#"action "block""#).is_ok());
            assert!(geo(r#"action "log-only""#).is_ok());
            assert!(geo("").is_ok());
        }

        #[test]
        fn an_empty_database_path_is_refused() {
            let kdl = "filter \"g\" {\n  type \"geo\"\n  database-path \"\"\n}\n";
            let doc: kdl::KdlDocument = kdl.parse().expect("kdl parses");
            let err = parse_single_filter_definition(doc.nodes().first().expect("filter node"))
                .expect_err("an empty database-path must not load");
            assert!(err.to_string().contains("database-path"), "{err}");
        }

        /// The refusal reaches a caller that loads a whole document.
        #[test]
        fn the_document_does_not_load() {
            for body in [
                r#"action "deny""#,
                r#"on-failure "close""#,
                r#"countries "RUS""#,
                r#"action "allow""#,
            ] {
                let kdl = format!(
                    r#"
                    schema-version "1.0"
                    system {{ worker-threads 0 }}
                    listeners {{ listener "http" {{ address "127.0.0.1:8080" }} }}
                    filters {{
                        filter "g" {{
                            type "geo"
                            {DATABASE}
                            {body}
                        }}
                    }}
                    routes {{
                        route "r" {{
                            matches {{ path-prefix "/" }}
                            upstream "backend"
                            filters "g"
                        }}
                    }}
                    upstreams {{ upstream "backend" {{ target "127.0.0.1:3000" }} }}
                    "#
                );
                let err = crate::Config::from_kdl(&kdl).expect_err(body);
                let text = format!("{err:#}");
                assert!(text.contains("Filter 'g'"), "{body}: {text}");
            }
        }

        /// A filter inside a namespace or a service is parsed by the same
        /// function, so it is refused the same way; `Config::validate` does
        /// not look at it.
        #[test]
        fn a_geo_filter_inside_a_namespace_or_service_is_refused() {
            let filters = format!(
                r#"filters {{
                    filter "g" {{
                        type "geo"
                        {DATABASE}
                        countries "US" "RUS"
                    }}
                }}"#
            );
            for (scope, block) in [
                ("namespace", filters.clone()),
                ("service", format!(r#"service "svc" {{ {filters} }}"#)),
            ] {
                let kdl = format!(
                    r#"
                    schema-version "1.0"
                    system {{ worker-threads 0 }}
                    namespace "ns" {{
                        {block}
                    }}
                    "#
                );
                let err = crate::Config::from_kdl(&kdl).expect_err(scope);
                let text = format!("{err:#}");
                assert!(text.contains("Filter 'g'"), "{scope}: {text}");
                assert!(text.contains("'RUS'"), "{scope}: {text}");
            }
        }
    }
}

#[cfg(test)]
mod redirect_filter_tests {
    use super::*;

    fn parse(body: &str) -> Result<RedirectFilter> {
        let kdl = format!("filter \"r\" {{\n  type \"redirect\"\n  {body}\n}}\n");
        let doc: kdl::KdlDocument = kdl.parse().expect("kdl parses");
        match parse_single_filter_definition(doc.nodes().first().expect("filter node"))? {
            Filter::Redirect(redirect) => Ok(redirect),
            other => panic!("expected a redirect filter, got {other:?}"),
        }
    }

    #[test]
    fn authority_port_is_off_unless_written() {
        assert!(!parse("status-code 301").unwrap().authority_port);
        assert!(!parse("authority-port #false").unwrap().authority_port);
        assert!(parse("authority-port #true").unwrap().authority_port);
    }

    #[test]
    fn authority_port_must_be_a_boolean() {
        let err = parse("authority-port \"yes\"").expect_err("a string is not a boolean");
        assert!(format!("{err:#}").contains("authority-port"), "{err:#}");
    }

    #[test]
    fn authority_port_has_no_effect_with_a_port_or_a_scheme_that_has_one() {
        for body in [
            "authority-port #true\n  port 8443",
            "authority-port #true\n  scheme \"https\"",
            "authority-port #true\n  scheme \"HTTP\"",
        ] {
            let redirect = parse(body).unwrap();
            let err = redirect.validate().expect_err(body);
            assert!(err.contains("authority-port"), "{body}: {err}");
            // It says how to fix it.
            assert!(err.contains("remove"), "{body}: {err}");
        }
    }

    /// Other formats read the same key as KDL does.
    #[test]
    fn authority_port_is_read_from_json_under_its_kebab_name() {
        let on: RedirectFilter = serde_json::from_str(r#"{"authority-port": true}"#).unwrap();
        let off: RedirectFilter = serde_json::from_str("{}").unwrap();

        assert!(on.authority_port);
        assert!(!off.authority_port);
    }

    #[test]
    fn authority_port_is_valid_alone_and_with_a_scheme_without_a_well_known_port() {
        for body in [
            "authority-port #true",
            "authority-port #true\n  scheme \"ws\"",
            "authority-port #true\n  hostname \"login.example\"",
            "port 8443\n  scheme \"https\"",
        ] {
            parse(body).unwrap().validate().expect(body);
        }
    }

    #[test]
    fn config_validation_names_the_filter() {
        let mut config = crate::Config::default_for_testing();
        let redirect = parse("authority-port #true\n  port 8443").unwrap();
        config.filters.insert(
            "to-login".to_string(),
            crate::FilterConfig::new("to-login", Filter::Redirect(redirect)),
        );

        let err = config.validate().expect_err("a contradictory redirect");

        let text = err.to_string();
        assert!(text.contains("Filter 'to-login'"), "{text}");
        assert!(text.contains("authority-port"), "{text}");
    }
}
