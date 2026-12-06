//! KDL configuration parsing.
//!
//! This module contains all functions for parsing KDL configuration files
//! into Zentinel configuration structures. It is organized into submodules:
//!
//! - `helpers`: Common parsing utility functions
//! - `circuitbreaker_helper`: Helper functions to parse circuit-breaker stanzas with fail-to-default
//! - `server`: Server and listener parsing
//! - `routes`: Route and static file parsing
//! - `upstreams`: Upstream target parsing
//! - `filters`: Filter definition parsing
//! - `namespace`: Namespace and service parsing

mod circuitbreaker_helper;
#[cfg(test)]
mod duplicate_nodes_tests;
pub(crate) mod error_pages;
pub(crate) mod filters;
mod helpers;
#[cfg(test)]
mod int_range_tests;
pub(crate) mod namespace;
mod retrypolicy_helper;
pub(crate) mod routes;
pub(crate) mod server;
pub(crate) mod unapplied;
#[cfg(test)]
mod unapplied_tests;
pub(crate) mod upstreams;
#[cfg(test)]
mod wrong_type_tests;

use tracing::{debug, trace, warn};

// Re-export commonly used items
use helpers::{
    get_arg_string, get_float_entry, get_u32_entry, get_u8_entry, get_unique, get_unique_child,
    get_usize_entry, node_bool, node_int_as, property_string, string_args,
};
pub use helpers::{
    get_bool_entry, get_first_arg_string, get_int_entry, get_string_entry, offset_to_line_col,
};

pub use filters::parse_filter_definitions;
pub use routes::parse_routes;
pub use server::{parse_listeners, parse_server_config};
pub use upstreams::parse_upstreams;

use anyhow::Result;
use std::collections::HashMap;

use zentinel_common::limits::Limits;

pub use crate::kdl::circuitbreaker_helper::parse_circuit_breaker_faildefault;
use crate::observability::ObservabilityConfig;
use crate::routes::RouteConfig;
use crate::waf::WafConfig;
use crate::{AgentConfig, Config, CURRENT_SCHEMA_VERSION};

// ============================================================================
// Top-Level Document Parser
// ============================================================================

/// Convert a parsed KDL document to Config
///
/// # Errors
///
/// A [`DuplicateNode`](helpers::DuplicateNode) when a block that is read once
/// is written twice, a [`WrongValueType`](helpers::WrongValueType) when a
/// setting has a value of a type it does not take, an
/// [`IntegerOutOfRange`](helpers::IntegerOutOfRange) when an integer is outside
/// the range of the type the setting is stored in, each with where in the
/// document it is, and any error the parsers raise for a block or value they
/// cannot use.
pub fn parse_kdl_document(doc: kdl::KdlDocument) -> Result<Config> {
    parse_document(&doc).map_err(|error| helpers::locate_error(error, &doc))
}

fn parse_document(doc: &kdl::KdlDocument) -> Result<Config> {
    trace!(node_count = doc.nodes().len(), "Parsing KDL document");

    let mut schema_version = None;
    let mut server = None;
    let mut listeners = Vec::new();
    let mut routes = Vec::new();
    let mut upstreams = HashMap::new();
    let mut filters = HashMap::new();
    let mut agents = Vec::new();
    let mut waf = None;
    let mut namespaces = Vec::new();
    let mut limits = None;
    let mut observability = None;
    let mut rate_limits = None;
    let mut cache = None;
    let mut inference_cache = None;

    for node in doc.nodes() {
        let node_name = node.name().value();
        trace!(node = node_name, "Processing top-level node");

        match node_name {
            "schema-version" | "version" => {
                schema_version = get_arg_string(node)?;
                trace!(version = ?schema_version, "Parsed schema version");
            }
            // Accept both "system" (preferred) and "server" (deprecated)
            "system" => {
                if server.is_some() {
                    warn!(
                        "Duplicate 'system' block found. Singleton blocks use last-wins semantics; \
                         the previous 'system' block will be overridden."
                    );
                }
                server = Some(parse_server_config(node)?);
                trace!("Parsed system configuration");
            }
            "server" => {
                warn!(
                    "The 'server' block is deprecated. Please use 'system' instead. \
                     This will be removed in a future version."
                );
                if server.is_some() {
                    warn!(
                        "Duplicate 'server'/'system' block found. Singleton blocks use last-wins semantics; \
                         the previous block will be overridden."
                    );
                }
                server = Some(parse_server_config(node)?);
                trace!("Parsed server configuration (deprecated)");
            }
            "listeners" => {
                let new_listeners = parse_listeners(node)?;
                for listener in new_listeners {
                    if listeners
                        .iter()
                        .any(|l: &crate::server::ListenerConfig| l.id == listener.id)
                    {
                        return Err(anyhow::anyhow!(
                            "Duplicate listener ID '{}' found. Each listener ID must be unique across all config files.",
                            listener.id
                        ));
                    }
                    listeners.push(listener);
                }
                trace!(count = listeners.len(), "Parsed listeners");
            }
            "routes" => {
                let new_routes = parse_routes(node)?;
                for route in new_routes {
                    if routes.iter().any(|r: &RouteConfig| r.id == route.id) {
                        return Err(anyhow::anyhow!(
                            "Duplicate route ID '{}' found. Each route ID must be unique across all config files.",
                            route.id
                        ));
                    }
                    routes.push(route);
                }
                trace!(count = routes.len(), "Parsed routes");
            }
            "upstreams" => {
                let new_upstreams = parse_upstreams(node)?;
                for (id, upstream) in new_upstreams {
                    if upstreams.contains_key(&id) {
                        return Err(anyhow::anyhow!(
                            "Duplicate upstream ID '{}' found. Each upstream ID must be unique across all config files.",
                            id
                        ));
                    }
                    upstreams.insert(id, upstream);
                }
                trace!(count = upstreams.len(), "Parsed upstreams");
            }
            "filters" => {
                let new_filters = parse_filter_definitions(node)?;
                for (id, filter) in new_filters {
                    if filters.contains_key(&id) {
                        return Err(anyhow::anyhow!(
                            "Duplicate filter ID '{}' found. Each filter ID must be unique across all config files.",
                            id
                        ));
                    }
                    filters.insert(id, filter);
                }
                trace!(count = filters.len(), "Parsed filters");
            }
            "agents" => {
                let new_agents = parse_agents(node)?;
                for agent in new_agents {
                    if agents.iter().any(|a: &AgentConfig| a.id == agent.id) {
                        return Err(anyhow::anyhow!(
                            "Duplicate agent ID '{}' found. Each agent ID must be unique across all config files.",
                            agent.id
                        ));
                    }
                    agents.push(agent);
                }
                trace!(count = agents.len(), "Parsed agents");
            }
            "waf" => {
                if waf.is_some() {
                    warn!(
                        "Duplicate 'waf' block found. Singleton blocks use last-wins semantics; \
                         the previous 'waf' block will be overridden."
                    );
                }
                waf = Some(parse_waf_config(node)?);
                trace!("Parsed WAF configuration");
            }
            "namespace" => {
                let ns = namespace::parse_namespace(node)?;
                trace!(namespace = %ns.id, "Parsed namespace");
                namespaces.push(ns);
            }
            "limits" => {
                warn_if_repeated(limits.is_some(), "limits");
                limits = Some(parse_limits_config(node)?);
                trace!("Parsed limits configuration");
            }
            "observability" => {
                warn_if_repeated(observability.is_some(), "observability");
                observability = Some(parse_observability_config(node)?);
                trace!("Parsed observability configuration");
            }
            "rate-limits" => {
                warn_if_repeated(rate_limits.is_some(), "rate-limits");
                rate_limits = Some(parse_rate_limits_config(node)?);
                trace!("Parsed rate-limits configuration");
            }
            "cache" => {
                warn_if_repeated(cache.is_some(), "cache");
                cache = Some(parse_cache_config(node)?);
                trace!("Parsed cache configuration");
            }
            "inference-cache" => {
                warn_if_repeated(inference_cache.is_some(), "inference-cache");
                inference_cache = Some(parse_inference_cache_config(node)?);
                trace!("Parsed inference-cache configuration");
            }
            "include" => {
                return Err(anyhow::anyhow!(
                    "The 'include' directive is not supported when parsing raw KDL strings.\n\
                     Use Config::from_file() to load configuration with include support."
                ));
            }
            other => {
                const VALID_BLOCKS: &[&str] = &[
                    "schema-version",
                    "system",
                    "listeners",
                    "routes",
                    "upstreams",
                    "filters",
                    "agents",
                    "waf",
                    "namespace",
                    "limits",
                    "observability",
                    "rate-limits",
                    "cache",
                    "inference-cache",
                    "include",
                ];
                let suggestion = helpers::did_you_mean(other, VALID_BLOCKS)
                    .map(|s| format!(" Did you mean '{}'?", s))
                    .unwrap_or_default();
                return Err(anyhow::anyhow!(
                    "Unknown top-level configuration block: '{}'.{}\n\
                     Valid blocks are: {}",
                    other,
                    suggestion,
                    VALID_BLOCKS.join(", ")
                ));
            }
        }
    }

    // Validate required sections
    let server = server.ok_or_else(|| {
        anyhow::anyhow!(
            "Missing required 'system' configuration block\n\
             Example:\n\
             system {{\n\
                 worker-threads 4\n\
                 max-connections 10000\n\
             }}"
        )
    })?;

    if listeners.is_empty() {
        return Err(anyhow::anyhow!(
            "Missing required 'listeners' configuration block\n\
             Example:\n\
             listeners {{\n\
                 listener \"http\" {{\n\
                     address \"0.0.0.0:8080\"\n\
                     protocol \"http\"\n\
                 }}\n\
             }}"
        ));
    }

    debug!(
        listeners = listeners.len(),
        routes = routes.len(),
        upstreams = upstreams.len(),
        filters = filters.len(),
        agents = agents.len(),
        namespaces = namespaces.len(),
        has_waf = waf.is_some(),
        "KDL document parsed successfully"
    );

    Ok(Config {
        scope_index: Default::default(),
        schema_version: schema_version.unwrap_or_else(|| CURRENT_SCHEMA_VERSION.to_string()),
        server,
        listeners,
        routes,
        upstreams,
        filters,
        agents,
        waf,
        namespaces,
        limits: limits.unwrap_or_default(),
        observability: observability.unwrap_or_default(),
        rate_limits: rate_limits.unwrap_or_default(),
        cache,
        inference_cache,
        default_upstream: None,
    })
}

/// Warn that a top-level singleton block is written again.
///
/// A later block replaces an earlier one, which is how a file in a directory or
/// an environment override changes what another file set. `system` and `waf`
/// say so where they are read.
fn warn_if_repeated(already_read: bool, block: &str) {
    if already_read {
        warn!(
            "Duplicate '{block}' block found. Singleton blocks use last-wins semantics; \
             the previous '{block}' block will be overridden."
        );
    }
}

// ============================================================================
// Agent Parsing
// ============================================================================

use crate::agents::{AgentEvent, AgentTlsConfig, AgentTransport, AgentType, BodyStreamingMode};
use crate::routes::FailureMode;
use std::path::PathBuf;

/// Parse agents configuration block
///
/// Example KDL syntax:
/// ```kdl
/// agents {
///     agent "waf-agent" type="waf" {
///         unix-socket path="/var/run/waf.sock"
///         timeout-ms 200
///         events "request_headers" "request_body"
///         failure-mode "fail_open"
///     }
///     agent "auth-agent" type="auth" {
///         grpc address="http://localhost:50051"
///         timeout-ms 100
///         events "request_headers"
///     }
/// }
/// ```
/// Every child node `parse_single_agent` reads.
///
/// `config` holds arbitrary agent-specific settings forwarded verbatim, so it
/// is a valid key here but is not itself a closed block.
pub(crate) const RECOGNIZED_AGENT_KEYS: &[&str] = &[
    // Accepted as a child node as well as the documented `type=` property.
    "type",
    "unix-socket",
    "grpc",
    "http",
    "timeout-ms",
    "connect-timeout-ms",
    "failure-mode",
    "events",
    "circuit-breaker",
    "max-request-body-bytes",
    "max-response-body-bytes",
    "request-body-mode",
    "response-body-mode",
    "chunk-timeout-ms",
    "body-agent-time-ms",
    "config",
    "max-concurrent-calls",
    "connections",
    // Deprecated: parsed, warned about, and otherwise ignored.
    "protocol-version",
];

/// The most connections an agent block's `connections` may ask for.
pub(crate) const MAX_AGENT_CONNECTIONS: usize = 64;

/// An agent block's `timeout-ms` when it sets none. The lint compares agent
/// filter timeouts against it, so it lives in one place.
pub(crate) const DEFAULT_AGENT_TIMEOUT_MS: u64 = 1000;

/// Parse an agent block's `failure-mode`.
///
/// Shared by the single-file and multi-file parsers. An unknown value is a
/// load error rather than a default: the multi-file parser used to read
/// anything but "closed" as open, so a typo there turned a security agent
/// fail-open without a word.
pub(crate) fn parse_agent_failure_mode(mode: &str) -> Result<FailureMode> {
    match mode {
        "fail_open" | "fail-open" | "open" => Ok(FailureMode::Open),
        "fail_closed" | "fail-closed" | "closed" => Ok(FailureMode::Closed),
        other => Err(anyhow::anyhow!(
            "Unknown failure mode: '{}'. Use 'open' or 'closed'",
            other
        )),
    }
}

/// Settings accepted inside an agent's `tls` block.
pub(crate) const RECOGNIZED_AGENT_TLS_KEYS: &[&str] =
    &["ca-cert", "client-cert", "client-key", "tls-insecure"];

/// Every setting the top-level `rate-limits` block reads.
pub(crate) const RECOGNIZED_RATE_LIMITS_KEYS: &[&str] =
    &["default-rps", "default-burst", "key", "global"];

/// Settings accepted inside `rate-limits > global`.
pub(crate) const RECOGNIZED_GLOBAL_LIMIT_KEYS: &[&str] = &["max-rps", "burst", "key"];

pub fn parse_agents(node: &kdl::KdlNode) -> Result<Vec<AgentConfig>> {
    let mut agents = Vec::new();

    let children = match node.children() {
        Some(doc) => doc,
        None => return Ok(agents),
    };

    for child in children.nodes() {
        if child.name().value() == "agent" {
            agents.push(parse_single_agent(child)?);
        }
    }

    Ok(agents)
}

/// Convert a KDL config node to JSON value
///
/// Conversion rules:
/// - `key value` -> `{"key": value}`
/// - `key value1 value2` -> `{"key": [value1, value2]}`
/// - `key { ... }` -> `{"key": {...}}` (recursive)
/// - Named entries (`key=value`) become object properties
fn kdl_to_json(node: &kdl::KdlNode) -> Result<serde_json::Value> {
    let mut obj = serde_json::Map::new();

    // Process children nodes
    if let Some(children) = node.children() {
        // Each name becomes one key of the object, and a second would replace
        // the first.
        helpers::reject_repeated_names(children)?;
        for child in children.nodes() {
            let name = child.name().value().to_string();

            // Collect arguments (unnamed entries)
            let mut args: Vec<serde_json::Value> = Vec::new();
            for entry in child.entries().iter().filter(|e| e.name().is_none()) {
                args.extend(kdl_value_to_json(child, &name, entry.value())?);
            }

            // Collect named entries as properties
            let mut child_obj = serde_json::Map::new();
            for entry in child.entries().iter().filter(|e| e.name().is_some()) {
                if let Some(entry_name) = entry.name() {
                    if let Some(value) =
                        kdl_value_to_json(child, entry_name.value(), entry.value())?
                    {
                        child_obj.insert(entry_name.value().to_string(), value);
                    }
                }
            }

            // If node has children, recurse
            if child.children().is_some() {
                let nested = kdl_to_json(child)?;
                // Merge nested object with any named entries
                if let serde_json::Value::Object(nested_map) = nested {
                    for (k, v) in nested_map {
                        child_obj.insert(k, v);
                    }
                }
            }

            // Determine final value for this node
            let value = if !child_obj.is_empty() {
                // Has properties or nested children
                serde_json::Value::Object(child_obj)
            } else if args.len() == 1 {
                // Single argument - safe to unwrap since we checked len == 1
                args.into_iter()
                    .next()
                    .expect("args has exactly one element")
            } else if !args.is_empty() {
                // Multiple arguments -> array
                serde_json::Value::Array(args)
            } else {
                // No value - use true (like a flag)
                serde_json::Value::Bool(true)
            };

            obj.insert(name, value);
        }
    }

    Ok(serde_json::Value::Object(obj))
}

/// Convert a single KDL value, written as `name` on `node`, to JSON
///
/// An integer is a JSON number when it is from `i64::MIN` to `u64::MAX`, which
/// is what `serde_json` holds; a value outside that range used to be cut down to
/// its low 64 bits.
///
/// # Errors
///
/// [`IntegerOutOfRange`](helpers::IntegerOutOfRange) for an integer outside that
/// range.
fn kdl_value_to_json(
    node: &kdl::KdlNode,
    name: &str,
    value: &kdl::KdlValue,
) -> Result<Option<serde_json::Value>> {
    Ok(if let Some(s) = value.as_string() {
        Some(serde_json::Value::String(s.to_string()))
    } else if let Some(n) = value.as_integer() {
        let number = match (i64::try_from(n), u64::try_from(n)) {
            (Ok(signed), _) => serde_json::Number::from(signed),
            (_, Ok(unsigned)) => serde_json::Number::from(unsigned),
            _ => {
                return Err(helpers::out_of_range(
                    node,
                    name,
                    n,
                    i128::from(i64::MIN),
                    i128::from(u64::MAX),
                ))
            }
        };
        Some(serde_json::Value::Number(number))
    } else if let Some(f) = value.as_float() {
        serde_json::Number::from_f64(f).map(serde_json::Value::Number)
    } else if let Some(b) = value.as_bool() {
        Some(serde_json::Value::Bool(b))
    } else if value.is_null() {
        Some(serde_json::Value::Null)
    } else {
        None
    })
}

/// Parse a single agent configuration
fn parse_single_agent(node: &kdl::KdlNode) -> Result<AgentConfig> {
    // Get agent ID from first argument
    let id = get_first_arg_string(node)
        .ok_or_else(|| anyhow::anyhow!("Agent requires an ID as first argument"))?;

    // Get agent type, accepting either the property form
    // (`agent "waf" type="waf"`) or a `type` child node. The property form is
    // what the documentation shows; the child form is what four shipped configs
    // used, where it silently produced `Custom(<id>)` instead of the declared
    // type. Both are accepted here for the same reason `unix-socket` accepts a
    // child `path` or a bare argument.
    let declared_type = match property_string(node, "type")? {
        Some(t) => Some(t),
        None => get_string_entry(node, "type")?,
    };
    let agent_type = match declared_type {
        Some(t) => match t.as_str() {
            "waf" => AgentType::Waf,
            "auth" => AgentType::Auth,
            "rate_limit" | "rate-limit" => AgentType::RateLimit,
            other => AgentType::Custom(other.to_string()),
        },
        None => AgentType::Custom(id.clone()),
    };

    // Parse transport from children
    let children = node
        .children()
        .ok_or_else(|| anyhow::anyhow!("Agent '{}' requires configuration block", id))?;

    let mut transport = None;
    let mut timeout_ms = DEFAULT_AGENT_TIMEOUT_MS;
    let mut connect_timeout_ms = None;
    let mut failure_mode = FailureMode::Open;
    let mut events = Vec::new();
    let mut circuit_breaker = None;
    let mut max_request_body_bytes = None;
    let mut max_response_body_bytes = None;
    let mut request_body_mode = BodyStreamingMode::Buffer;
    let mut response_body_mode = BodyStreamingMode::Buffer;
    let mut chunk_timeout_ms = 5000u64;
    let mut body_agent_time_ms: Option<u64> = None;
    let mut config: Option<serde_json::Value> = None;
    let mut max_concurrent_calls = 100usize; // Per-agent concurrency limit
    let mut connections: Option<usize> = None;

    // Each setting holds one value, and a repeat would keep the last; only
    // `events` adds up when repeated.
    // `protocol-version` is read for its deprecation warning only.
    helpers::reject_repeated(children, |name| {
        name != "events" && name != "protocol-version" && RECOGNIZED_AGENT_KEYS.contains(&name)
    })?;
    for child in children.nodes() {
        match child.name().value() {
            "unix-socket" => {
                let path = get_string_entry(child, "path")?
                    .or_else(|| get_first_arg_string(child))
                    .ok_or_else(|| {
                        anyhow::anyhow!("unix-socket requires 'path' attribute or argument")
                    })?;
                transport = Some(AgentTransport::UnixSocket {
                    path: PathBuf::from(path),
                });
            }
            "grpc" => {
                let address = get_string_entry(child, "address")?
                    .or_else(|| get_first_arg_string(child))
                    .ok_or_else(|| {
                        anyhow::anyhow!("grpc requires 'address' attribute or argument")
                    })?;
                let tls = parse_agent_tls(child)?;
                transport = Some(AgentTransport::Grpc { address, tls });
            }
            "http" => {
                let url = get_string_entry(child, "url")?
                    .or_else(|| get_first_arg_string(child))
                    .ok_or_else(|| anyhow::anyhow!("http requires 'url' attribute or argument"))?;
                let tls = parse_agent_tls(child)?;
                transport = Some(AgentTransport::Http { url, tls });
            }
            "timeout-ms" => {
                if let Some(v) = node_int_as(child)? {
                    timeout_ms = v;
                }
            }
            "connect-timeout-ms" => {
                if let Some(v) = node_int_as(child)? {
                    connect_timeout_ms = Some(v);
                }
            }
            "failure-mode" => {
                if let Some(mode) = get_arg_string(child)? {
                    failure_mode = parse_agent_failure_mode(&mode)?;
                }
            }
            "events" => {
                // Parse events from arguments
                for event_str in string_args(child)? {
                    let event = match event_str.as_str() {
                        "request_headers" | "request-headers" => AgentEvent::RequestHeaders,
                        "request_body" | "request-body" => AgentEvent::RequestBody,
                        "response_headers" | "response-headers" => AgentEvent::ResponseHeaders,
                        "response_body" | "response-body" => AgentEvent::ResponseBody,
                        "log" | "request_complete" | "request-complete" => AgentEvent::Log,
                        "websocket_frame" | "websocket-frame" | "web_socket_frame"
                        | "web-socket-frame" => AgentEvent::WebSocketFrame,
                        "guardrail" => AgentEvent::Guardrail,
                        other => return Err(anyhow::anyhow!("Unknown agent event: '{}'", other)),
                    };
                    events.push(event);
                }
            }
            "circuit-breaker" => {
                circuit_breaker = Some(parse_circuit_breaker_faildefault(child)?);
            }
            "max-request-body-bytes" => {
                if let Some(v) = node_int_as(child)? {
                    max_request_body_bytes = Some(v);
                }
            }
            "max-response-body-bytes" => {
                if let Some(v) = node_int_as(child)? {
                    max_response_body_bytes = Some(v);
                }
            }
            "request-body-mode" => {
                if let Some(mode) = get_arg_string(child)? {
                    request_body_mode = parse_body_streaming_mode(&mode, &id)?;
                }
            }
            "response-body-mode" => {
                if let Some(mode) = get_arg_string(child)? {
                    response_body_mode = parse_body_streaming_mode(&mode, &id)?;
                    if response_body_mode == BodyStreamingMode::InspectFirst {
                        return Err(anyhow::anyhow!(
                            "Agent '{}': 'inspect-first' is a request-body-mode only; a \
                             response body comes from the upstream. Valid response modes: \
                             buffer, stream, hybrid, hybrid:<bytes>",
                            id
                        ));
                    }
                }
            }
            "chunk-timeout-ms" => {
                if let Some(v) = node_int_as(child)? {
                    chunk_timeout_ms = v;
                }
            }
            "body-agent-time-ms" => {
                if let Some(v) = node_int_as(child)? {
                    body_agent_time_ms = Some(v);
                }
            }
            "config" => {
                config = Some(kdl_to_json(child)?);
            }
            "max-concurrent-calls" => {
                if let Some(v) = node_int_as(child)? {
                    max_concurrent_calls = v;
                }
            }
            "connections" => {
                if let Some(v) = node_int_as::<usize>(child)? {
                    if !(1..=MAX_AGENT_CONNECTIONS).contains(&v) {
                        anyhow::bail!(
                            "Agent '{}': 'connections' must be from 1 to {}, got {}",
                            id,
                            MAX_AGENT_CONNECTIONS,
                            v
                        );
                    }
                    connections = Some(v);
                }
            }
            "protocol-version" => {
                warn!(
                    agent_id = %id,
                    "The 'protocol-version' field is deprecated and ignored. All agents use v2 protocol."
                );
            }
            _ => {}
        }
    }

    let transport = transport.ok_or_else(|| {
        anyhow::anyhow!(
            "Agent '{}' requires a transport (unix-socket, grpc, or http)",
            id
        )
    })?;

    // Default events if none specified
    if events.is_empty() {
        events.push(AgentEvent::RequestHeaders);
    }

    Ok(AgentConfig {
        id,
        agent_type,
        transport,
        events,
        pool: connections.map(|connections_per_agent| crate::agents::AgentPoolConfig {
            connections_per_agent,
            ..Default::default()
        }),
        timeout_ms,
        connect_timeout_ms,
        failure_mode,
        circuit_breaker,
        max_request_body_bytes,
        max_response_body_bytes,
        request_body_mode,
        response_body_mode,
        chunk_timeout_ms,
        body_agent_time_ms,
        config,
        max_concurrent_calls,
    })
}

/// Parse body streaming mode from string
fn parse_body_streaming_mode(mode: &str, agent_id: &str) -> Result<BodyStreamingMode> {
    match mode {
        "buffer" => Ok(BodyStreamingMode::Buffer),
        "stream" => Ok(BodyStreamingMode::Stream),
        "inspect-first" => Ok(BodyStreamingMode::InspectFirst),
        _ if mode.starts_with("hybrid:") => {
            // Parse "hybrid:1024" format - safe to unwrap since we checked starts_with
            let threshold_str = mode.strip_prefix("hybrid:")
                .expect("mode starts with 'hybrid:' prefix");
            let threshold: usize = threshold_str.parse().map_err(|_| {
                anyhow::anyhow!(
                    "Agent '{}': invalid hybrid threshold '{}', expected number",
                    agent_id,
                    threshold_str
                )
            })?;
            Ok(BodyStreamingMode::Hybrid {
                buffer_threshold: threshold,
            })
        }
        "hybrid" => {
            // Default hybrid threshold: 64KB
            Ok(BodyStreamingMode::Hybrid {
                buffer_threshold: 65536,
            })
        }
        other => Err(anyhow::anyhow!(
            "Agent '{}': unknown body streaming mode '{}'. Valid modes: buffer, stream, hybrid, hybrid:<bytes>, inspect-first",
            agent_id,
            other
        )),
    }
}

/// Merge TLS-related children from a transport or nested `tls { }` block.
///
/// # Errors
///
/// A [`DuplicateNode`](helpers::DuplicateNode) when a TLS setting, or `tls`
/// itself, is written more than once in one block; the last one would win.
fn collect_agent_tls(
    nodes: &kdl::KdlDocument,
    has_tls: &mut bool,
    insecure_skip_verify: &mut bool,
    ca_cert: &mut Option<PathBuf>,
    client_cert: &mut Option<PathBuf>,
    client_key: &mut Option<PathBuf>,
) -> Result<()> {
    helpers::reject_repeated(nodes, |name| {
        name == "tls" || RECOGNIZED_AGENT_TLS_KEYS.contains(&name)
    })?;
    for child in nodes.nodes() {
        match child.name().value() {
            "tls" => {
                *has_tls = true;
                if let Some(doc) = child.children() {
                    collect_agent_tls(
                        doc,
                        has_tls,
                        insecure_skip_verify,
                        ca_cert,
                        client_cert,
                        client_key,
                    )?;
                }
            }
            "tls-insecure" => {
                *has_tls = true;
                // A bare `tls-insecure` means #true. An argument has to be a
                // boolean: `tls-insecure "false"` used to read as #true.
                *insecure_skip_verify = if child.entries().is_empty() {
                    true
                } else {
                    node_bool(child)?.unwrap_or(true)
                };
            }
            "ca-cert" => {
                *has_tls = true;
                if let Some(path) = get_arg_string(child)? {
                    *ca_cert = Some(PathBuf::from(path));
                }
            }
            "client-cert" => {
                *has_tls = true;
                if let Some(path) = get_arg_string(child)? {
                    *client_cert = Some(PathBuf::from(path));
                }
            }
            "client-key" => {
                *has_tls = true;
                if let Some(path) = get_arg_string(child)? {
                    *client_key = Some(PathBuf::from(path));
                }
            }
            _ => {}
        }
    }
    Ok(())
}

/// Parse TLS configuration for agent transport
fn parse_agent_tls(node: &kdl::KdlNode) -> Result<Option<AgentTlsConfig>> {
    let children = match node.children() {
        Some(doc) => doc,
        None => return Ok(None),
    };

    let mut has_tls = false;
    let mut insecure_skip_verify = false;
    let mut ca_cert = None;
    let mut client_cert = None;
    let mut client_key = None;

    collect_agent_tls(
        children,
        &mut has_tls,
        &mut insecure_skip_verify,
        &mut ca_cert,
        &mut client_cert,
        &mut client_key,
    )?;

    if has_tls {
        Ok(Some(AgentTlsConfig {
            insecure_skip_verify,
            ca_cert,
            client_cert,
            client_key,
        }))
    } else {
        Ok(None)
    }
}

// ============================================================================
// WAF Parsing
// ============================================================================

/// Parse WAF configuration block
///
/// KDL format:
/// ```kdl
/// waf {
///     engine "coraza"           // "mod_security", "coraza", or custom("name")
///     mode "prevention"         // "off", "detection", "prevention"
///     audit-log true
///
///     ruleset {
///         crs-version "3.3.4"
///         custom-rules-dir "/etc/zentinel/waf/rules"
///         paranoia-level 1          // 1-4
///         anomaly-threshold 5
///
///         exclusion {
///             rule-ids "920350" "920370"
///             scope "global"        // "global", path="/api/*", host="example.com"
///         }
///     }
///
///     body-inspection {
///         inspect-request-body true
///         max-inspection-bytes 1048576
///         content-types "application/json" "application/xml"
///         decompress true
///         max-decompression-ratio 100.0
///         inspect-untyped-bodies true
///     }
/// }
/// ```
pub fn parse_waf_config(node: &kdl::KdlNode) -> Result<WafConfig> {
    use crate::waf::{BodyInspectionPolicy, WafEngine, WafMode, WafRuleset};

    // Parse engine type
    let engine = if let Some(engine_str) = get_string_entry(node, "engine")? {
        match engine_str.to_lowercase().as_str() {
            "mod_security" | "modsecurity" => WafEngine::ModSecurity,
            "coraza" => WafEngine::Coraza,
            custom => WafEngine::Custom(custom.to_string()),
        }
    } else {
        // Default to Coraza if not specified
        WafEngine::Coraza
    };

    // Parse mode
    let mode = if let Some(mode_str) = get_string_entry(node, "mode")? {
        match mode_str.to_lowercase().as_str() {
            "off" => WafMode::Off,
            "detection" | "detect" => WafMode::Detection,
            "prevention" | "prevent" | "block" => WafMode::Prevention,
            other => {
                return Err(anyhow::anyhow!(
                    "Invalid WAF mode '{}'. Valid options: off, detection, prevention",
                    other
                ));
            }
        }
    } else {
        WafMode::Prevention
    };

    // Parse audit logging
    let audit_log = get_bool_entry(node, "audit-log")?.unwrap_or(true);

    // Parse ruleset
    let ruleset = if let Some(children) = node.children() {
        if let Some(ruleset_node) = get_unique(children, "ruleset")? {
            parse_waf_ruleset(ruleset_node)?
        } else {
            // Default ruleset if none specified
            WafRuleset {
                crs_version: "3.3.4".to_string(),
                custom_rules_dir: None,
                paranoia_level: 1,
                anomaly_threshold: 5,
                exclusions: vec![],
            }
        }
    } else {
        // Default ruleset if no children
        WafRuleset {
            crs_version: "3.3.4".to_string(),
            custom_rules_dir: None,
            paranoia_level: 1,
            anomaly_threshold: 5,
            exclusions: vec![],
        }
    };

    // Parse body inspection
    let body_inspection = if let Some(children) = node.children() {
        if let Some(body_node) = get_unique(children, "body-inspection")? {
            parse_body_inspection_policy(body_node)?
        } else {
            BodyInspectionPolicy::default()
        }
    } else {
        BodyInspectionPolicy::default()
    };

    Ok(WafConfig {
        engine,
        ruleset,
        mode,
        audit_log,
        body_inspection,
    })
}

/// Parse WAF ruleset configuration
fn parse_waf_ruleset(node: &kdl::KdlNode) -> Result<crate::waf::WafRuleset> {
    use crate::waf::WafRuleset;
    use std::path::PathBuf;

    let crs_version = get_string_entry(node, "crs-version")?.unwrap_or_else(|| "3.3.4".to_string());

    let custom_rules_dir = get_string_entry(node, "custom-rules-dir")?.map(PathBuf::from);

    let paranoia_level = get_u8_entry(node, "paranoia-level")?.unwrap_or(1);

    // Validate paranoia level (1-4)
    if !(1..=4).contains(&paranoia_level) {
        return Err(anyhow::anyhow!(
            "WAF paranoia level must be between 1 and 4, got {}",
            paranoia_level
        ));
    }

    let anomaly_threshold = get_u32_entry(node, "anomaly-threshold")?.unwrap_or(5);

    // Parse exclusions.
    //
    // This only looked for `exclusion` nodes directly under `ruleset`, but
    // every config groups them in an `exclusions { }` block — including
    // config/zentinel.kdl, whose three exclusions were all discarded. Rules an
    // operator excluded because they false-positive on their application kept
    // firing, with the exclusion visible in the file and no indication why it
    // did nothing. Both shapes are accepted.
    let mut exclusions = Vec::new();
    if let Some(children) = node.children() {
        for child in children.nodes() {
            match child.name().value() {
                "exclusion" => exclusions.push(parse_rule_exclusion(child)?),
                "exclusions" => {
                    if let Some(grandchildren) = child.children() {
                        for entry in grandchildren.nodes() {
                            if entry.name().value() == "exclusion" {
                                exclusions.push(parse_rule_exclusion(entry)?);
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }

    Ok(WafRuleset {
        crs_version,
        custom_rules_dir,
        paranoia_level,
        anomaly_threshold,
        exclusions,
    })
}

/// Parse a rule exclusion
fn parse_rule_exclusion(node: &kdl::KdlNode) -> Result<crate::waf::RuleExclusion> {
    use crate::waf::{ExclusionScope, RuleExclusion};

    // Parse rule IDs - can be arguments or a child node
    let mut rule_ids = Vec::new();

    // Try getting from "rule-ids" child node first
    if let Some(children) = node.children() {
        if let Some(ids_node) = get_unique(children, "rule-ids")? {
            rule_ids.extend(string_args(ids_node)?);
        }
    }

    // Also try getting from entries on the exclusion node itself
    // The positional arguments of the exclusion node are rule IDs too.
    rule_ids.extend(string_args(node)?);

    // Parse scope.
    //
    // Two spellings are accepted: `scope "path=/x"` and the two-argument form
    // `scope "path" "/x"`, which is what config/zentinel.kdl uses and the more
    // natural KDL of the two. Only the first was implemented, which nobody
    // noticed while exclusions were being discarded wholesale.
    let scope_argument = match get_unique_child(node, "scope")? {
        Some(n) => helpers::string_arg_at(n, 1)?,
        None => None,
    };

    let scope = if let Some(scope_str) = get_string_entry(node, "scope")? {
        match (scope_str.to_lowercase().as_str(), scope_argument) {
            ("global", _) => ExclusionScope::Global,
            ("path", Some(pattern)) => ExclusionScope::Path(pattern),
            ("host", Some(hostname)) => ExclusionScope::Host(hostname),
            (path, None) if path.starts_with("path=") => {
                ExclusionScope::Path(path.trim_start_matches("path=").to_string())
            }
            (host, None) if host.starts_with("host=") => {
                ExclusionScope::Host(host.trim_start_matches("host=").to_string())
            }
            ("path", None) | ("host", None) => {
                return Err(anyhow::anyhow!(
                    "Exclusion scope '{}' needs a value, e.g. scope \"{}\" \"<value>\"",
                    scope_str,
                    scope_str
                ));
            }
            (other, _) => {
                return Err(anyhow::anyhow!(
                    "Invalid exclusion scope '{}'. Valid options: global, path=<pattern>, \
                     host=<hostname>, or the two-argument form scope \"path\" \"<pattern>\"",
                    other
                ));
            }
        }
    } else {
        ExclusionScope::Global
    };

    if rule_ids.is_empty() {
        return Err(anyhow::anyhow!(
            "WAF rule exclusion requires at least one rule ID"
        ));
    }

    Ok(RuleExclusion { rule_ids, scope })
}

/// Parse body inspection policy
fn parse_body_inspection_policy(node: &kdl::KdlNode) -> Result<crate::waf::BodyInspectionPolicy> {
    use crate::waf::BodyInspectionPolicy;

    for problem in unapplied::body_inspection_settings(node) {
        warn!("{}", problem);
    }

    let inspect_request_body = get_bool_entry(node, "inspect-request-body")?.unwrap_or(true);
    let inspect_response_body = get_bool_entry(node, "inspect-response-body")?.unwrap_or(false);
    let max_inspection_bytes = get_usize_entry(node, "max-inspection-bytes")?
        .unwrap_or(crate::waf::DEFAULT_MAX_INSPECTION_BYTES);
    let decompress = get_bool_entry(node, "decompress")?.unwrap_or(crate::waf::DEFAULT_DECOMPRESS);
    // A ratio, so a fractional value is a number too: the shipped config
    // writes `max-decompression-ratio 100.0`, which was never read.
    let max_decompression_ratio = get_float_entry(node, "max-decompression-ratio")?
        .map(|v| v as f32)
        .unwrap_or(100.0);
    let inspect_untyped_bodies = get_bool_entry(node, "inspect-untyped-bodies")?
        .unwrap_or(crate::waf::DEFAULT_INSPECT_UNTYPED_BODIES);

    // Parse content types
    let mut content_types = Vec::new();
    if let Some(children) = node.children() {
        if let Some(ct_node) = get_unique(children, "content-types")? {
            content_types.extend(string_args(ct_node)?);
        }
    }

    // If no content types specified, use defaults
    if content_types.is_empty() {
        content_types = vec![
            "application/x-www-form-urlencoded".to_string(),
            "multipart/form-data".to_string(),
            "application/json".to_string(),
            "application/xml".to_string(),
            "text/xml".to_string(),
        ];
    }

    Ok(BodyInspectionPolicy {
        inspect_request_body,
        inspect_response_body,
        max_inspection_bytes,
        content_types,
        decompress,
        max_decompression_ratio,
        inspect_untyped_bodies,
    })
}

// ============================================================================
// Limits Parsing
// ============================================================================

/// Every key `parse_limits_config` reads.
///
/// Kept beside the parser for the same reason as the system and listener key
/// lists: the unknown-key lint reads it. It matters more here than most, since
/// a directory config's `limits` block is read by a different parser with
/// different names (`max-body-size-bytes`, `max-header-size-bytes`, ...), and
/// those names written in a single-file config were silently ignored (#517).
pub(crate) const RECOGNIZED_LIMITS_KEYS: &[&str] = &[
    "max-header-size",
    "max-header-count",
    "max-body-size",
    "max-connections-per-client",
    "max-total-connections",
    "max-in-flight-requests",
];

/// The connection and in-flight limits of a `limits` block.
///
/// Each is unlimited unless written, and `0` is read as unlimited too: these
/// keys were parsed and never applied before #542, so a `0` loaded and limited
/// nothing, and enforcing it now would refuse every connection or request.
/// [`unapplied_limits_settings`] reports the `0`.
const CONCURRENCY_LIMIT_KEYS: &[&str] = &[
    "max-connections-per-client",
    "max-total-connections",
    "max-in-flight-requests",
];

/// A concurrency limit's value: `None` (unlimited) when absent or `0`.
fn concurrency_limit(node: &kdl::KdlNode, key: &str) -> Result<Option<usize>> {
    Ok(get_usize_entry(node, key)?.filter(|v| *v != 0))
}

/// Settings in a `limits` block that are read but not applied.
///
/// Shared by the parser, which logs each one at load, and by `zentinel lint` /
/// `zentinel test`, which report them; both therefore say the same thing.
///
/// The same for a top-level, namespace or service block: a service's limits
/// apply to its routes like a namespace's since #548, when service routes
/// started being served.
///
/// # Errors
///
/// A [`DuplicateNode`](helpers::DuplicateNode) when one of the limits is
/// written more than once.
pub(crate) fn unapplied_limits_settings(node: &kdl::KdlNode) -> Result<Vec<String>> {
    let mut problems = Vec::new();
    for key in CONCURRENCY_LIMIT_KEYS {
        if get_int_entry(node, key)? == Some(0) {
            problems.push(format!(
                "'{key} 0' is being ignored: 0 would refuse everything, so it is read as \
                 no limit. Remove the line for no limit, or set a positive number."
            ));
        }
    }
    Ok(problems)
}

/// Parse the top-level `limits` block.
pub fn parse_limits_config(node: &kdl::KdlNode) -> Result<Limits> {
    for problem in unapplied_limits_settings(node)? {
        warn!("{}", problem);
    }
    parse_limits_onto(node, Limits::default())
}

/// Parse a namespace's or service's `limits` block. `kind` is `"namespace"`
/// or `"service"`, `id` its id.
///
/// Starts from no bound at all rather than from the defaults. A scope's
/// limits only ever tighten the enclosing ones (the proxy applies the
/// smallest), so a key the block does not write has to leave the enclosing
/// value in force: starting from the defaults, a namespace that wrote only
/// `max-body-size` would also have put its routes back on the default 8 KiB
/// `max-header-size` under a global block that raised it.
pub fn parse_scope_limits_config(node: &kdl::KdlNode, kind: &str, id: &str) -> Result<Limits> {
    for problem in unapplied_limits_settings(node)? {
        warn!("{kind} '{id}': {problem}");
    }
    let unbounded = Limits {
        max_header_size_bytes: usize::MAX,
        max_header_count: usize::MAX,
        max_body_size_bytes: usize::MAX,
        ..Limits::default()
    };
    parse_limits_onto(node, unbounded)
}

/// Apply the keys a `limits` block writes on top of `limits`.
fn parse_limits_onto(node: &kdl::KdlNode, mut limits: Limits) -> Result<Limits> {
    if let Some(v) = get_usize_entry(node, "max-header-size")? {
        limits.max_header_size_bytes = v;
    }
    if let Some(v) = get_usize_entry(node, "max-header-count")? {
        limits.max_header_count = v;
    }
    if let Some(v) = get_usize_entry(node, "max-body-size")? {
        limits.max_body_size_bytes = v;
        // The body buffer cannot exceed the body it buffers, and validation
        // rejects a config where it does. A single-file config has no key for
        // the buffer, so with its 1 MiB default any `max-body-size` below
        // 1 MiB failed validation with an error about a setting the operator
        // could not change. Nothing reads the buffer size at request time.
        limits.max_body_buffer_bytes = limits.max_body_buffer_bytes.min(limits.max_body_size_bytes);
    }
    limits.max_connections_per_client = concurrency_limit(node, "max-connections-per-client")?;
    limits.max_total_connections = concurrency_limit(node, "max-total-connections")?;
    limits.max_in_flight_requests = concurrency_limit(node, "max-in-flight-requests")?;

    Ok(limits)
}

// ============================================================================
// Cache Storage Parsing
// ============================================================================

use crate::routes::{CacheBackend, CacheStorageConfig};

/// Parse cache configuration block
///
/// KDL format:
/// ```kdl
/// cache {
///     enabled true
///     backend "memory"          // "memory", "disk", or "hybrid"
///     max-size 104857600        // 100MB in bytes (alias: max-size-bytes)
///     eviction-limit 104857600  // When to start evicting
///     lock-timeout 10           // Seconds (alias: lock-timeout-secs)
///     disk-path "/var/cache/zentinel"  // For disk backend
///     disk-shards 16            // Parallelism for disk cache
/// }
/// ```
pub fn parse_cache_config(node: &kdl::KdlNode) -> Result<CacheStorageConfig> {
    let mut config = CacheStorageConfig::default();

    for problem in cache_alias_problems(node)? {
        warn!("{}", problem);
    }

    // Parse enabled flag
    if let Some(v) = get_bool_entry(node, "enabled")? {
        config.enabled = v;
    }

    // Parse backend type
    if let Some(backend) = get_string_entry(node, "backend")? {
        config.backend = match backend.to_lowercase().as_str() {
            "memory" => CacheBackend::Memory,
            "disk" => CacheBackend::Disk,
            "hybrid" => CacheBackend::Hybrid,
            other => {
                return Err(anyhow::anyhow!(
                    "Invalid cache backend '{}'. Valid options: memory, disk, hybrid",
                    other
                ));
            }
        };
    }

    // Parse size limits. `max-size-bytes` is the spelling the field and much
    // of the documentation use; it was ignored until #553.
    if let Some(v) = cache_entry_with_alias(node, CACHE_KEY_ALIASES[0])? {
        config.max_size_bytes = v;
    }
    if let Some(v) = get_usize_entry(node, "eviction-limit")? {
        config.eviction_limit_bytes = Some(v);
    }

    // Parse lock timeout, in seconds under either spelling.
    if let Some(v) = cache_entry_with_alias(node, CACHE_KEY_ALIASES[1])? {
        config.lock_timeout_secs = v;
    }

    // Parse disk options
    if let Some(path) = get_string_entry(node, "disk-path")? {
        config.disk_path = Some(std::path::PathBuf::from(path));
    }
    if let Some(v) = get_u32_entry(node, "disk-shards")? {
        config.disk_shards = v;
    }
    if let Some(v) = get_usize_entry(node, "disk-max-size")? {
        config.disk_max_size_bytes = Some(v);
    }

    // Parse status-header flag (Cache-Status response header, RFC 9211)
    if let Some(v) = get_bool_entry(node, "status-header")? {
        config.status_header = v;
    }

    // Parse custom status-header-name (RFC 9211 cache identifier, defaults to "zentinel")
    if let Some(name) = get_string_entry(node, "status-header-name")? {
        config.status_header_name = name.to_string();
    }

    // Validate disk backend has a path
    if matches!(config.backend, CacheBackend::Disk | CacheBackend::Hybrid)
        && config.disk_path.is_none()
    {
        return Err(anyhow::anyhow!(
            "Disk cache backend requires 'disk-path' to be specified"
        ));
    }

    Ok(config)
}

/// Every setting the top-level `inference-cache` block takes.
pub(crate) const RECOGNIZED_INFERENCE_CACHE_KEYS: &[&str] = &["max-size-bytes"];

/// Parse the top-level `inference-cache` block: the store of the inference
/// routes' `response-cache` (#941).
///
/// ```kdl
/// inference-cache { max-size-bytes 67108864 }  // default 64 MiB
/// ```
pub fn parse_inference_cache_config(
    node: &kdl::KdlNode,
) -> Result<crate::routes::InferenceCacheConfig> {
    if node.entries().iter().next().is_some() {
        return Err(anyhow::anyhow!(
            "inference-cache takes a block of settings: inference-cache {{ max-size-bytes <n> }}"
        ));
    }
    for child in node.children().into_iter().flat_map(|c| c.nodes()) {
        let setting = child.name().value();
        if !RECOGNIZED_INFERENCE_CACHE_KEYS.contains(&setting) {
            return Err(anyhow::anyhow!(
                "Unknown setting '{setting}' in inference-cache. Valid settings: {}",
                RECOGNIZED_INFERENCE_CACHE_KEYS.join(", ")
            ));
        }
    }
    let mut config = crate::routes::InferenceCacheConfig::default();
    if let Some(v) = get_usize_entry(node, "max-size-bytes")? {
        config.max_size_bytes = v;
    }
    Ok(config)
}

/// The top-level `cache` block's settings that have a second spelling, as
/// `(name, alias)`. The aliases are the names of the `CacheStorageConfig`
/// fields, which documentation and examples wrote and the parser ignored
/// until #553. Units are the same under both names: bytes and seconds.
pub(crate) const CACHE_KEY_ALIASES: [(&str, &str); 2] = [
    ("max-size", "max-size-bytes"),
    ("lock-timeout", "lock-timeout-secs"),
];

/// A top-level `cache` setting read under its name, else under its alias.
///
/// The original name wins when both are written, which is what configs
/// carrying both have been running on.
fn cache_entry_with_alias<T: helpers::IntSetting>(
    node: &kdl::KdlNode,
    (name, alias): (&str, &str),
) -> Result<Option<T>> {
    helpers::get_int_entry_or_as(node, name, alias)
}

/// Settings of a top-level `cache` block written under both spellings, of
/// which the alias is ignored.
///
/// # Errors
///
/// A [`DuplicateNode`](helpers::DuplicateNode) when one of the settings is
/// written more than once.
pub(crate) fn cache_alias_problems(node: &kdl::KdlNode) -> Result<Vec<String>> {
    let mut problems = Vec::new();
    for &(name, alias) in CACHE_KEY_ALIASES.iter() {
        let Some(used) = get_int_entry(node, name)? else {
            continue;
        };
        let Some(ignored) = get_unique_child(node, alias)?
            .and_then(|n| n.entries().first())
            .map(|e| e.value())
        else {
            continue;
        };
        problems.push(format!(
            "'{alias} {ignored}' in the top-level 'cache' block is being ignored: \
             '{name} {used}' sets the same value and takes precedence. Keep one of the two."
        ));
    }
    Ok(problems)
}

// ============================================================================
// Rate Limits Parsing
// ============================================================================

use crate::filters::{GlobalLimitConfig, GlobalRateLimitConfig, RateLimitKey};

/// Parse rate-limits configuration block
///
/// KDL format:
/// ```kdl
/// rate-limits {
///     default-rps 100
///     default-burst 20
///     key "client-ip"
///
///     global {
///         max-rps 10000
///         burst 1000
///         key "client-ip"
///     }
/// }
/// ```
pub fn parse_rate_limits_config(node: &kdl::KdlNode) -> Result<GlobalRateLimitConfig> {
    let mut config = GlobalRateLimitConfig::default();

    // Parse direct properties
    if let Some(v) = get_u32_entry(node, "default-rps")? {
        config.default_rps = Some(v);
    }
    if let Some(v) = get_u32_entry(node, "default-burst")? {
        config.default_burst = Some(v);
    }
    if let Some(key) = get_string_entry(node, "key")? {
        config.key = parse_rate_limit_key(&key)?;
    }

    // Parse global block
    if let Some(global) = get_unique_child(node, "global")? {
        config.global = Some(parse_global_limit_config(global)?);
    }

    Ok(config)
}

/// Parse a global limit configuration block
fn parse_global_limit_config(node: &kdl::KdlNode) -> Result<GlobalLimitConfig> {
    let max_rps = get_u32_entry(node, "max-rps")?
        .ok_or_else(|| anyhow::anyhow!("global rate limit requires 'max-rps'"))?;

    let burst = get_u32_entry(node, "burst")?.unwrap_or(10);

    let key = if let Some(key_str) = get_string_entry(node, "key")? {
        parse_rate_limit_key(&key_str)?
    } else {
        RateLimitKey::ClientIp
    };

    Ok(GlobalLimitConfig {
        max_rps,
        burst,
        key,
    })
}

/// Parse a rate limit key string into the enum
fn parse_rate_limit_key(key: &str) -> Result<RateLimitKey> {
    match key.to_lowercase().as_str() {
        "client-ip" | "client_ip" | "ip" => Ok(RateLimitKey::ClientIp),
        "path" => Ok(RateLimitKey::Path),
        "route" => Ok(RateLimitKey::Route),
        "client-ip-and-path" | "client_ip_and_path" => Ok(RateLimitKey::ClientIpAndPath),
        s if s.starts_with("header:") => {
            let header_name = s.strip_prefix("header:").unwrap_or("");
            Ok(RateLimitKey::Header(header_name.to_string()))
        }
        other => Err(anyhow::anyhow!(
            "Unknown rate limit key: '{}'. Valid values: client-ip, path, route, client-ip-and-path, header:<name>",
            other
        )),
    }
}

// ============================================================================
// Observability Parsing
// ============================================================================

/// Parse observability configuration block
///
/// KDL format:
/// ```kdl
/// observability {
///     logging {
///         level "info"
///         format "json"
///         access-log {
///             enabled true
///             file "/var/log/zentinel/access.log"
///             format "json"
///         }
///         error-log {
///             enabled true
///             file "/var/log/zentinel/error.log"
///             level "warn"
///         }
///         audit-log {
///             enabled true
///             file "/var/log/zentinel/audit.log"
///             log-blocked true
///             log-agent-decisions true
///             log-waf-events true
///             log-mcp-calls true
///         }
///     }
/// }
/// ```
/// Blocks `parse_observability_config` reads. It has no settings of its own.
pub(crate) const RECOGNIZED_OBSERVABILITY_KEYS: &[&str] = &["logging", "metrics", "tracing"];

/// Settings and blocks `parse_logging_config` reads.
pub(crate) const RECOGNIZED_LOGGING_KEYS: &[&str] = &[
    "level",
    "format",
    "timestamps",
    "access-log",
    "error-log",
    "audit-log",
];

/// Settings `parse_access_log_config` reads.
pub(crate) const RECOGNIZED_ACCESS_LOG_KEYS: &[&str] = &[
    "enabled",
    "file",
    "format",
    "buffer-size",
    "include-trace-id",
    "fields",
];

/// Settings `parse_access_log_fields` reads: one for each field of
/// `AccessLogFields`, spelled in kebab-case.
pub(crate) const RECOGNIZED_ACCESS_LOG_FIELD_KEYS: &[&str] = &[
    "timestamp",
    "trace-id",
    "method",
    "path",
    "query",
    "status",
    "latency-ms",
    "body-bytes-sent",
    "upstream-addr",
    "connection-reused",
    "rate-limit-hit",
    "geo-country",
    "user-agent",
    "referer",
    "client-ip",
];

/// Settings `parse_error_log_config` reads.
///
/// Note this takes `level` where the access log takes `format`: the two log
/// blocks look alike and accept different settings.
pub(crate) const RECOGNIZED_ERROR_LOG_KEYS: &[&str] = &["enabled", "file", "level", "buffer-size"];

/// Settings `parse_audit_log_config` reads.
pub(crate) const RECOGNIZED_AUDIT_LOG_KEYS: &[&str] = &[
    "enabled",
    "file",
    "buffer-size",
    "log-blocked",
    "log-agent-decisions",
    "log-waf-events",
    "log-mcp-calls",
];

/// Settings `parse_metrics_config` reads.
pub(crate) const RECOGNIZED_METRICS_KEYS: &[&str] =
    &["enabled", "address", "path", "high-cardinality"];

/// Settings and blocks `parse_tracing_config` reads.
pub(crate) const RECOGNIZED_TRACING_KEYS: &[&str] =
    &["enabled", "backend", "sampling-rate", "service-name"];

/// Settings a tracing `backend` block reads.
///
/// The backend kind is the node's own argument (`backend "otlp" { ... }`) and
/// all three kinds -- otlp, jaeger, zipkin -- take the same single setting, so
/// one list covers them.
pub(crate) const RECOGNIZED_TRACING_BACKEND_KEYS: &[&str] = &["endpoint"];

pub fn parse_observability_config(node: &kdl::KdlNode) -> Result<ObservabilityConfig> {
    let mut config = ObservabilityConfig::default();

    if let Some(children) = node.children() {
        helpers::reject_repeated(children, |name| {
            matches!(name, "logging" | "metrics" | "tracing")
        })?;
        for child in children.nodes() {
            let name = child.name().value();
            match name {
                "logging" => {
                    config.logging = parse_logging_config(child)?;
                }
                "metrics" => {
                    config.metrics = parse_metrics_config(child)?;
                }
                "tracing" => {
                    config.tracing = Some(parse_tracing_config(child)?);
                }
                _ => {
                    trace!(name = %name, "Unknown observability config block, ignoring");
                }
            }
        }
    }

    Ok(config)
}

/// Parse logging configuration block
fn parse_logging_config(node: &kdl::KdlNode) -> Result<crate::observability::LoggingConfig> {
    use crate::observability::LoggingConfig;

    let mut config = LoggingConfig::default();

    for problem in unapplied::logging_settings(node) {
        warn!("{}", problem);
    }

    // Parse direct properties
    if let Some(level) = get_string_entry(node, "level")? {
        config.level = level;
    }
    if let Some(format) = get_string_entry(node, "format")? {
        config.format = format;
    }
    if let Some(timestamps) = get_bool_entry(node, "timestamps")? {
        config.timestamps = timestamps;
    }

    // Parse child blocks
    if let Some(children) = node.children() {
        helpers::reject_repeated(children, |name| {
            matches!(name, "access-log" | "error-log" | "audit-log")
        })?;
        for child in children.nodes() {
            let name = child.name().value();
            match name {
                "access-log" => {
                    config.access_log = Some(parse_access_log_config(child)?);
                }
                "error-log" => {
                    config.error_log = Some(parse_error_log_config(child)?);
                }
                "audit-log" => {
                    config.audit_log = Some(parse_audit_log_config(child)?);
                }
                _ => {
                    trace!(name = %name, "Unknown logging config block, ignoring");
                }
            }
        }
    }

    Ok(config)
}

/// Parse access log configuration
fn parse_access_log_config(node: &kdl::KdlNode) -> Result<crate::observability::AccessLogConfig> {
    use crate::observability::AccessLogConfig;
    use std::path::PathBuf;

    let mut config = AccessLogConfig::default();

    if let Some(enabled) = get_bool_entry(node, "enabled")? {
        config.enabled = enabled;
    }
    if let Some(file) = get_string_entry(node, "file")? {
        config.file = PathBuf::from(file);
    }
    if let Some(format) = get_string_entry(node, "format")? {
        config.format = format;
    }
    // `include-trace-id` is the older, single setting for the `trace-id` field
    // that `fields` (below) sets with the others; it was previously read by
    // nothing at all.
    let include_trace_id = get_bool_entry(node, "include-trace-id")?;
    if let Some(include_trace_id) = include_trace_id {
        config.include_trace_id = include_trace_id;
        config.fields.trace_id = include_trace_id;
    }
    if let Some(buffer_size) = get_usize_entry(node, "buffer-size")? {
        config.buffer_size = buffer_size;
    }
    if let Some(fields) = get_unique_child(node, "fields")? {
        parse_access_log_fields(fields, include_trace_id, &mut config.fields)?;
        config.include_trace_id = config.fields.trace_id;
    }

    Ok(config)
}

/// Read an `access-log` block's `fields` block onto `fields`.
///
/// Each key is one field of the access log entry and takes `#true` or
/// `#false` as its argument; a key that is not written keeps its value. A key
/// that is not a field is left to the unknown-key check, which reports it.
///
/// What is not understood is an error rather than a fallback: `query "no"`
/// would otherwise leave the query string in the log under a config that reads
/// as if it were off. That covers a `fields` that is not a block
/// (`fields #false`), a value that is not a boolean, a value given as a
/// property (`query x=#false`), a key written twice (a
/// [`DuplicateNode`](helpers::DuplicateNode)), and a `trace-id` that disagrees
/// with an `include-trace-id` written beside `fields`, since both set the same
/// field.
fn parse_access_log_fields(
    node: &kdl::KdlNode,
    include_trace_id: Option<bool>,
    fields: &mut crate::observability::AccessLogFields,
) -> Result<()> {
    fn setting(on: bool) -> &'static str {
        if on {
            "#true"
        } else {
            "#false"
        }
    }

    if !node.entries().is_empty() {
        anyhow::bail!(
            "access-log: 'fields' takes a block of settings, as in 'fields {{ query #false }}'"
        );
    }
    let Some(children) = node.children() else {
        return Ok(());
    };
    // Each key sets one field, and a repeat would keep the last.
    helpers::reject_repeated_names(children)?;
    for child in children.nodes() {
        let key = child.name().value();
        let field = match key {
            "timestamp" => &mut fields.timestamp,
            "trace-id" => &mut fields.trace_id,
            "method" => &mut fields.method,
            "path" => &mut fields.path,
            "query" => &mut fields.query,
            "status" => &mut fields.status,
            "latency-ms" => &mut fields.latency_ms,
            "body-bytes-sent" => &mut fields.body_bytes_sent,
            "upstream-addr" => &mut fields.upstream_addr,
            "connection-reused" => &mut fields.connection_reused,
            "rate-limit-hit" => &mut fields.rate_limit_hit,
            "geo-country" => &mut fields.geo_country,
            "user-agent" => &mut fields.user_agent,
            "referer" => &mut fields.referer,
            "client-ip" => &mut fields.client_ip,
            _ => continue,
        };
        // The argument only: `query x=#false` has no argument.
        let value = child
            .entries()
            .iter()
            .find(|entry| entry.name().is_none())
            .and_then(|entry| entry.value().as_bool())
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "access-log fields: '{key}' must be #true or #false, as in '{key} #false'"
                )
            })?;
        if key == "trace-id" {
            if let Some(include) = include_trace_id.filter(|include| *include != value) {
                anyhow::bail!(
                    "access-log: 'include-trace-id {}' and 'fields {{ trace-id {} }}' set the \
                     same field to different values; write one of them",
                    setting(include),
                    setting(value)
                );
            }
        }
        *field = value;
    }
    Ok(())
}

/// Parse error log configuration
fn parse_error_log_config(node: &kdl::KdlNode) -> Result<crate::observability::ErrorLogConfig> {
    use crate::observability::ErrorLogConfig;
    use std::path::PathBuf;

    let mut config = ErrorLogConfig::default();

    if let Some(enabled) = get_bool_entry(node, "enabled")? {
        config.enabled = enabled;
    }
    if let Some(file) = get_string_entry(node, "file")? {
        config.file = PathBuf::from(file);
    }
    if let Some(level) = get_string_entry(node, "level")? {
        config.level = level;
    }
    if let Some(buffer_size) = get_usize_entry(node, "buffer-size")? {
        config.buffer_size = buffer_size;
    }

    Ok(config)
}

/// Parse audit log configuration
fn parse_audit_log_config(node: &kdl::KdlNode) -> Result<crate::observability::AuditLogConfig> {
    use crate::observability::AuditLogConfig;
    use std::path::PathBuf;

    let mut config = AuditLogConfig::default();

    if let Some(enabled) = get_bool_entry(node, "enabled")? {
        config.enabled = enabled;
    }
    if let Some(file) = get_string_entry(node, "file")? {
        config.file = PathBuf::from(file);
    }
    if let Some(buffer_size) = get_usize_entry(node, "buffer-size")? {
        config.buffer_size = buffer_size;
    }
    if let Some(log_blocked) = get_bool_entry(node, "log-blocked")? {
        config.log_blocked = log_blocked;
    }
    if let Some(log_agent) = get_bool_entry(node, "log-agent-decisions")? {
        config.log_agent_decisions = log_agent;
    }
    if let Some(log_waf) = get_bool_entry(node, "log-waf-events")? {
        config.log_waf_events = log_waf;
    }
    if let Some(log_mcp) = get_bool_entry(node, "log-mcp-calls")? {
        config.log_mcp_calls = log_mcp;
    }

    Ok(config)
}

/// Parse metrics configuration block
fn parse_metrics_config(node: &kdl::KdlNode) -> Result<crate::observability::MetricsConfig> {
    use crate::observability::MetricsConfig;

    let mut config = MetricsConfig::default();

    if let Some(enabled) = get_bool_entry(node, "enabled")? {
        config.enabled = enabled;
    }
    if let Some(address) = get_string_entry(node, "address")? {
        config.address = address;
    }
    if let Some(path) = get_string_entry(node, "path")? {
        config.path = path;
    }
    if let Some(high_cardinality) = get_bool_entry(node, "high-cardinality")? {
        config.high_cardinality = high_cardinality;
    }

    Ok(config)
}

/// Parse tracing configuration block
///
/// KDL format:
/// ```kdl
/// tracing {
///     backend "otlp" {
///         endpoint "http://localhost:4317"
///     }
///     sampling-rate 0.1
///     service-name "zentinel"
/// }
/// ```
fn parse_tracing_config(node: &kdl::KdlNode) -> Result<crate::observability::TracingConfig> {
    use crate::observability::TracingConfig;

    let backend = parse_tracing_backend(node)?;

    let enabled = get_bool_entry(node, "enabled")?.unwrap_or(true);
    let sampling_rate = get_float_entry(node, "sampling-rate")?.unwrap_or(0.01);
    let service_name =
        get_string_entry(node, "service-name")?.unwrap_or_else(|| "zentinel".to_string());

    Ok(TracingConfig {
        enabled,
        backend,
        sampling_rate,
        service_name,
    })
}

/// Parse tracing backend configuration
///
/// Supports:
/// - `backend "otlp" { endpoint "..." }`
/// - `backend "jaeger" { endpoint "..." }`
/// - `backend "zipkin" { endpoint "..." }`
fn parse_tracing_backend(node: &kdl::KdlNode) -> Result<crate::observability::TracingBackend> {
    use crate::observability::TracingBackend;

    // Look for a "backend" child node
    let backend_node = get_unique_child(node, "backend")?
        .ok_or_else(|| anyhow::anyhow!("tracing config requires 'backend' block"))?;

    // Get the backend type from the first argument
    let backend_type = backend_node
        .entries()
        .first()
        .and_then(|e| e.value().as_string())
        .ok_or_else(|| anyhow::anyhow!("backend requires a type (otlp, jaeger, or zipkin)"))?;

    // Get the endpoint from the backend block's children
    let endpoint = get_string_entry(backend_node, "endpoint")?
        .ok_or_else(|| anyhow::anyhow!("backend requires 'endpoint' configuration"))?;

    match backend_type.to_lowercase().as_str() {
        "otlp" => Ok(TracingBackend::Otlp { endpoint }),
        "jaeger" => Ok(TracingBackend::Jaeger { endpoint }),
        "zipkin" => Ok(TracingBackend::Zipkin { endpoint }),
        other => Err(anyhow::anyhow!(
            "Unknown tracing backend '{}'. Supported: otlp, jaeger, zipkin",
            other
        )),
    }
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    fn config_with_limits(limits: &str) -> anyhow::Result<crate::Config> {
        crate::Config::from_kdl(&format!(
            r#"
            system {{
                worker-threads 1
            }}
            listeners {{
                listener "l" {{
                    address "127.0.0.1:8080"
                }}
            }}
            routes {{
                route "r" {{
                    matches {{
                        path "/"
                    }}
                    service-type "builtin"
                    builtin-handler "health"
                }}
            }}
            limits {{
                {limits}
            }}
            "#
        ))
    }

    /// #517: a single-file config has no key for the body buffer, so its
    /// 1 MiB default made every `max-body-size` below 1 MiB fail validation
    /// ("max_body_buffer_bytes cannot exceed max_body_size_bytes").
    #[test]
    fn a_body_limit_below_the_default_buffer_size_validates() {
        let config = config_with_limits("max-body-size 1024").unwrap();
        assert_eq!(config.limits.max_body_size_bytes, 1024);
        assert_eq!(config.limits.max_body_buffer_bytes, 1024);
        config
            .validate()
            .expect("a 1 KiB body limit is a valid config");
    }

    #[test]
    fn a_large_body_limit_keeps_the_default_buffer() {
        let config = config_with_limits("max-body-size 52428800").unwrap();
        assert_eq!(config.limits.max_body_size_bytes, 52428800);
        assert_eq!(
            config.limits.max_body_buffer_bytes,
            zentinel_common::Limits::default().max_body_buffer_bytes
        );
    }

    /// Tracing used to be switched on by the presence of the block alone, so
    /// `enabled #false` was read by nothing and tracing started regardless.
    #[test]
    fn tracing_enabled_is_read() {
        fn tracing_of(body: &str) -> crate::observability::TracingConfig {
            let kdl = format!(
                r#"
                schema-version "1.0"
                system {{
                    worker-threads 1
                }}
                listeners {{
                    listener "l" {{
                        address "127.0.0.1:8080"
                    }}
                }}
                routes {{
                    route "r" {{
                        matches {{
                            path "/"
                        }}
                        service-type "builtin"
                        builtin-handler "health"
                    }}
                }}
                observability {{
                    tracing {{
                        {body}
                        backend "otlp" {{
                            endpoint "http://localhost:4317"
                        }}
                    }}
                }}
                "#
            );
            crate::Config::from_kdl(&kdl)
                .expect("config parses")
                .observability
                .tracing
                .expect("tracing block present")
        }

        assert!(tracing_of("").enabled, "absent means enabled, as before");
        assert!(tracing_of("enabled #true").enabled);
        assert!(
            !tracing_of("enabled #false").enabled,
            "enabled #false must actually disable tracing"
        );
    }

    /// `include-trace-id` is the older, single setting for the `trace-id`
    /// field that `fields` sets with the others.
    #[test]
    fn access_log_include_trace_id_is_read() {
        fn access_log_of(body: &str) -> crate::observability::AccessLogConfig {
            let kdl = format!(
                r#"
                schema-version "1.0"
                system {{
                    worker-threads 1
                }}
                listeners {{
                    listener "l" {{
                        address "127.0.0.1:8080"
                    }}
                }}
                routes {{
                    route "r" {{
                        matches {{
                            path "/"
                        }}
                        service-type "builtin"
                        builtin-handler "health"
                    }}
                }}
                observability {{
                    logging {{
                        access-log {{
                            enabled #true
                            {body}
                        }}
                    }}
                }}
                "#
            );
            crate::Config::from_kdl(&kdl)
                .expect("config parses")
                .observability
                .logging
                .access_log
                .expect("access-log block present")
        }

        let on = access_log_of(r#"include-trace-id #true"#);
        assert!(on.include_trace_id);
        assert!(on.fields.trace_id, "the field the writer actually consults");

        let off = access_log_of(r#"include-trace-id #false"#);
        assert!(!off.include_trace_id);
        assert!(!off.fields.trace_id);
    }

    /// The config with `body` as the contents of its `access-log` block.
    fn access_log_result(body: &str) -> anyhow::Result<crate::observability::AccessLogConfig> {
        let kdl = format!(
            r#"
            schema-version "1.0"
            system {{
                worker-threads 1
            }}
            listeners {{
                listener "l" {{
                    address "127.0.0.1:8080"
                }}
            }}
            routes {{
                route "r" {{
                    matches {{
                        path "/"
                    }}
                    service-type "builtin"
                    builtin-handler "health"
                }}
            }}
            observability {{
                logging {{
                    access-log {{
                        enabled #true
                        {body}
                    }}
                }}
            }}
            "#
        );
        crate::Config::from_kdl(&kdl).map(|config| {
            config
                .observability
                .logging
                .access_log
                .expect("access-log block present")
        })
    }

    /// The access log fields as `{field: bool}`, for comparing whole lists.
    fn access_log_fields_json(
        fields: &crate::observability::AccessLogFields,
    ) -> serde_json::Map<String, serde_json::Value> {
        match serde_json::to_value(fields).expect("fields serialize") {
            serde_json::Value::Object(map) => map,
            other => panic!("fields serialized to {other}"),
        }
    }

    #[test]
    fn access_log_fields_block_turns_fields_off() {
        let config = access_log_result("fields {\n query #false\n latency-ms #false\n }")
            .expect("config parses");

        assert!(!config.fields.query);
        assert!(!config.fields.latency_ms);
        // A key that is not written keeps its default.
        assert!(config.fields.path && config.fields.client_ip && config.fields.trace_id);
    }

    #[test]
    fn access_log_without_a_fields_block_keeps_every_field_on() {
        let config = access_log_result("format \"json\"").expect("config parses");
        let defaults = crate::observability::AccessLogFields::default();

        assert_eq!(
            access_log_fields_json(&config.fields),
            access_log_fields_json(&defaults)
        );
        assert!(config.fields.query);
    }

    /// Every key the `fields` block lists reads exactly one field, and every
    /// field has a key: the key list, the parser and the struct stay together.
    #[test]
    fn each_access_log_field_key_reads_its_own_field() {
        let defaults = access_log_fields_json(&crate::observability::AccessLogFields::default());
        assert_eq!(
            RECOGNIZED_ACCESS_LOG_FIELD_KEYS.len(),
            defaults.len(),
            "a field has no key, or a key reads no field"
        );

        for key in RECOGNIZED_ACCESS_LOG_FIELD_KEYS {
            let config = access_log_result(&format!("fields {{ {key} #false }}"))
                .unwrap_or_else(|e| panic!("{key}: {e:#}"));
            let fields = access_log_fields_json(&config.fields);
            let off: Vec<&String> = fields
                .iter()
                .filter(|(_, value)| **value == serde_json::Value::Bool(false))
                .map(|(name, _)| name)
                .collect();
            assert_eq!(off, [&key.replace('-', "_")], "{key} turned off {off:?}");
        }
    }

    #[test]
    fn access_log_field_that_is_not_a_boolean_is_an_error() {
        for body in [
            r#"fields { query "no" }"#,
            r#"fields { query 0 }"#,
            r#"fields { query }"#,
            // The value is the argument; a property is not read in its place.
            r#"fields { query x=#false }"#,
        ] {
            let error = access_log_result(body).expect_err(body);
            assert!(
                format!("{error:#}").contains("'query' must be #true or #false"),
                "{body}: {error:#}"
            );
        }
    }

    #[test]
    fn access_log_fields_that_is_not_a_block_is_an_error() {
        for body in [
            "fields #false",
            r#"fields "query""#,
            "fields query=#false",
            r#"fields "query" { query #false }"#,
        ] {
            let error = access_log_result(body).expect_err(body);
            assert!(
                format!("{error:#}").contains("'fields' takes a block of settings"),
                "{body}: {error:#}"
            );
        }
    }

    #[test]
    fn an_empty_access_log_fields_block_changes_nothing() {
        let config = access_log_result("fields {}").expect("config parses");
        let defaults = crate::observability::AccessLogFields::default();

        assert_eq!(
            access_log_fields_json(&config.fields),
            access_log_fields_json(&defaults)
        );
    }

    #[test]
    fn include_trace_id_and_a_trace_id_field_may_not_disagree() {
        for body in [
            "include-trace-id #false\nfields { trace-id #true }",
            "include-trace-id #true\nfields { trace-id #false }",
        ] {
            let error = access_log_result(body).expect_err(body);
            assert!(
                format!("{error:#}").contains("set the same field to different values"),
                "{body}: {error:#}"
            );
        }
    }

    #[test]
    fn include_trace_id_and_a_trace_id_field_may_agree() {
        for on in [true, false] {
            let body = format!("include-trace-id #{on}\nfields {{ trace-id #{on} }}");
            let config = access_log_result(&body).expect(&body);
            assert_eq!(config.fields.trace_id, on, "{body}");
            assert_eq!(config.include_trace_id, on, "{body}");
        }

        // Either one alone sets the field, and `include_trace_id` follows it.
        let config = access_log_result("fields { trace-id #false }").expect("config parses");
        assert!(!config.fields.trace_id);
        assert!(!config.include_trace_id);
    }

    /// `type` is documented as a property but four shipped configs wrote it as
    /// a child node, where it silently produced `Custom(<id>)` instead of the
    /// declared type. Both forms are accepted.
    #[test]
    fn agent_type_is_read_from_a_property_or_a_child_node() {
        fn agent_type_of(agents_block: &str) -> crate::agents::AgentType {
            let kdl = format!(
                r#"
                schema-version "1.0"
                system {{
                    worker-threads 1
                }}
                listeners {{
                    listener "l" {{
                        address "127.0.0.1:8080"
                    }}
                }}
                routes {{
                    route "r" {{
                        matches {{
                            path "/"
                        }}
                        service-type "builtin"
                        builtin-handler "health"
                    }}
                }}
                {agents_block}
                "#
            );
            crate::Config::from_kdl(&kdl)
                .expect("config parses")
                .agents
                .remove(0)
                .agent_type
        }

        let property = agent_type_of(
            r#"agents {
                   agent "a1" type="waf" {
                       unix-socket "/tmp/a.sock"
                   }
               }"#,
        );
        let child = agent_type_of(
            r#"agents {
                   agent "a1" {
                       type "waf"
                       unix-socket "/tmp/a.sock"
                   }
               }"#,
        );

        assert!(
            matches!(property, crate::agents::AgentType::Waf),
            "property form: got {property:?}"
        );
        assert!(
            matches!(child, crate::agents::AgentType::Waf),
            "child form was Custom(<id>) before this fix; got {child:?}"
        );
    }

    use super::*;
    use zentinel_common::CircuitBreakerConfig;

    /// Exclusions were looked for as direct children of `ruleset`, while every
    /// config groups them in an `exclusions { }` block — so none were ever
    /// parsed, and rules an operator had excluded kept firing.
    mod waf_rule_exclusions {
        use super::*;

        fn ruleset_of(body: &str) -> crate::waf::WafRuleset {
            let kdl = format!("ruleset {{\n{body}\n}}\n");
            let doc: kdl::KdlDocument = kdl.parse().expect("kdl parses");
            parse_waf_ruleset(doc.nodes().first().expect("ruleset node"))
                .expect("ruleset should parse")
        }

        #[test]
        fn exclusions_inside_a_wrapper_block_are_parsed() {
            let ruleset = ruleset_of(
                "  exclusions {\n    exclusion {\n      rule-ids \"920350\" \"920420\"\n      scope \"global\"\n    }\n  }",
            );
            assert_eq!(ruleset.exclusions.len(), 1);
            assert_eq!(ruleset.exclusions[0].rule_ids, ["920350", "920420"]);
        }

        /// The pre-existing shape kept working.
        #[test]
        fn exclusions_directly_under_ruleset_are_still_parsed() {
            let ruleset =
                ruleset_of("  exclusion {\n    rule-ids \"941100\"\n    scope \"global\"\n  }");
            assert_eq!(ruleset.exclusions.len(), 1);
        }

        #[test]
        fn both_shapes_can_be_mixed() {
            let ruleset = ruleset_of(
                "  exclusion {\n    rule-ids \"1\"\n  }\n  exclusions {\n    exclusion {\n      rule-ids \"2\"\n    }\n  }",
            );
            assert_eq!(ruleset.exclusions.len(), 2);
        }

        #[test]
        fn the_two_argument_scope_form_is_accepted() {
            let ruleset = ruleset_of(
                "  exclusions {\n    exclusion {\n      rule-ids \"941100\"\n      scope \"path\" \"/api/v1/upload\"\n    }\n  }",
            );
            assert!(matches!(
                &ruleset.exclusions[0].scope,
                crate::waf::ExclusionScope::Path(p) if p == "/api/v1/upload"
            ));
        }

        #[test]
        fn the_equals_scope_form_is_accepted() {
            let ruleset = ruleset_of(
                "  exclusions {\n    exclusion {\n      rule-ids \"941100\"\n      scope \"path=/api/v1/upload\"\n    }\n  }",
            );
            assert!(matches!(
                &ruleset.exclusions[0].scope,
                crate::waf::ExclusionScope::Path(p) if p == "/api/v1/upload"
            ));
        }

        #[test]
        fn a_host_scope_is_accepted_in_both_forms() {
            for body in [
                "  exclusions {\n    exclusion {\n      rule-ids \"1\"\n      scope \"host\" \"api.example.com\"\n    }\n  }",
                "  exclusions {\n    exclusion {\n      rule-ids \"1\"\n      scope \"host=api.example.com\"\n    }\n  }",
            ] {
                let ruleset = ruleset_of(body);
                assert!(matches!(
                    &ruleset.exclusions[0].scope,
                    crate::waf::ExclusionScope::Host(h) if h == "api.example.com"
                ));
            }
        }

        /// A scope that names a kind but gives no value is a mistake worth
        /// reporting, not one to resolve silently to global.
        #[test]
        fn a_scope_kind_without_a_value_is_rejected() {
            let kdl = "ruleset {\n  exclusions {\n    exclusion {\n      rule-ids \"1\"\n      scope \"path\"\n    }\n  }\n}\n";
            let doc: kdl::KdlDocument = kdl.parse().unwrap();
            let err = parse_waf_ruleset(doc.nodes().first().unwrap())
                .expect_err("a valueless path scope should be rejected");
            assert!(err.to_string().contains("needs a value"));
        }

        /// Pins the regression to the shipped config, whose three exclusions
        /// across two entries were all being discarded.
        #[test]
        fn shipped_config_exclusions_take_effect() {
            let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../config/zentinel.kdl");
            let text = std::fs::read_to_string(path).expect("shipped config readable");
            let config = crate::Config::from_kdl(&text).expect("shipped config parses");

            let waf = config.waf.as_ref().expect("shipped config defines waf");
            assert_eq!(
                waf.ruleset.exclusions.len(),
                2,
                "both exclusions in the shipped config should be parsed"
            );

            let ids: Vec<&str> = waf
                .ruleset
                .exclusions
                .iter()
                .flat_map(|e| e.rule_ids.iter().map(String::as_str))
                .collect();
            assert!(ids.contains(&"920350"));
            assert!(ids.contains(&"941100"));

            assert!(
                waf.ruleset
                    .exclusions
                    .iter()
                    .any(|e| matches!(&e.scope, crate::waf::ExclusionScope::Path(p) if p == "/api/v1/upload")),
                "the path-scoped exclusion should keep its path"
            );
        }
    }

    use crate::filters::RateLimitKey;

    #[test]
    fn test_parse_tracing_config() {
        let kdl = r#"
            tracing {
                backend "otlp" {
                    endpoint "http://localhost:4317"
                }
                sampling-rate 0.5
                service-name "my-service"
            }
        "#;
        let doc: kdl::KdlDocument = kdl.parse().unwrap();
        let node = doc.nodes().first().unwrap();

        let config = parse_tracing_config(node).unwrap();
        assert_eq!(config.sampling_rate, 0.5);
        assert_eq!(config.service_name, "my-service");
        match config.backend {
            crate::observability::TracingBackend::Otlp { endpoint } => {
                assert_eq!(endpoint, "http://localhost:4317");
            }
            _ => panic!("Expected OTLP backend"),
        }
    }

    #[test]
    fn test_parse_tracing_config_defaults() {
        let kdl = r#"
            tracing {
                backend "jaeger" {
                    endpoint "http://jaeger:14268/api/traces"
                }
            }
        "#;
        let doc: kdl::KdlDocument = kdl.parse().unwrap();
        let node = doc.nodes().first().unwrap();

        let config = parse_tracing_config(node).unwrap();
        assert_eq!(config.sampling_rate, 0.01); // default
        assert_eq!(config.service_name, "zentinel"); // default
    }

    /// #542: the connection and in-flight limits are unlimited unless
    /// written, and a written `0` stays unlimited, as it was while nothing
    /// applied them.
    #[test]
    fn concurrency_limits_are_unlimited_unless_written_and_zero_is_unlimited() {
        let parse = |kdl: &str| {
            let doc: kdl::KdlDocument = kdl.parse().unwrap();
            parse_limits_config(doc.nodes().first().unwrap()).unwrap()
        };

        let unset = parse("limits { max-body-size 1024 }");
        assert_eq!(unset.max_connections_per_client, None);
        assert_eq!(unset.max_total_connections, None);
        assert_eq!(unset.max_in_flight_requests, None);

        let set = parse(
            "limits {\n max-connections-per-client 7\n max-total-connections 70\n \
             max-in-flight-requests 700\n}",
        );
        assert_eq!(set.max_connections_per_client, Some(7));
        assert_eq!(set.max_total_connections, Some(70));
        assert_eq!(set.max_in_flight_requests, Some(700));

        let zero = parse("limits {\n max-in-flight-requests 0\n max-total-connections 0\n}");
        assert_eq!(zero.max_in_flight_requests, None);
        assert_eq!(zero.max_total_connections, None);
    }

    /// #542: a namespace's `limits` holds only what it writes, so applying
    /// "the smallest of global and namespace" cannot pull in a default the
    /// namespace never set.
    #[test]
    fn scope_limits_leave_unwritten_keys_unbounded() {
        let config = crate::Config::from_kdl(
            r#"
            schema-version "1.0"
            system { worker-threads 1 }
            listeners { listener "l" { address "127.0.0.1:8080"; namespace "ns"; } }
            limits { max-header-size 65536 }
            namespace "ns" {
                limits { max-body-size 1000 }
            }
            "#,
        )
        .unwrap();
        let ns = config.namespaces[0].limits.as_ref().unwrap();
        assert_eq!(ns.max_body_size_bytes, 1000);
        assert_eq!(ns.max_header_size_bytes, usize::MAX);
        assert_eq!(ns.max_header_count, usize::MAX);
        assert_eq!(ns.max_in_flight_requests, None);
        assert_eq!(config.limits.max_header_size_bytes, 65536);
    }

    #[test]
    fn test_parse_rate_limits_config_empty() {
        let kdl = r#"rate-limits {}"#;
        let doc: kdl::KdlDocument = kdl.parse().unwrap();
        let node = doc.nodes().first().unwrap();

        let config = parse_rate_limits_config(node).unwrap();
        assert!(config.default_rps.is_none());
        assert!(config.default_burst.is_none());
        assert_eq!(config.key, RateLimitKey::ClientIp);
        assert!(config.global.is_none());
    }

    #[test]
    fn test_parse_rate_limits_config_with_defaults() {
        let kdl = r#"
            rate-limits {
                default-rps 100
                default-burst 20
                key "path"
            }
        "#;
        let doc: kdl::KdlDocument = kdl.parse().unwrap();
        let node = doc.nodes().first().unwrap();

        let config = parse_rate_limits_config(node).unwrap();
        assert_eq!(config.default_rps, Some(100));
        assert_eq!(config.default_burst, Some(20));
        assert_eq!(config.key, RateLimitKey::Path);
        assert!(config.global.is_none());
    }

    #[test]
    fn test_parse_rate_limits_config_with_global() {
        let kdl = r#"
            rate-limits {
                default-rps 50
                global {
                    max-rps 10000
                    burst 1000
                    key "client-ip"
                }
            }
        "#;
        let doc: kdl::KdlDocument = kdl.parse().unwrap();
        let node = doc.nodes().first().unwrap();

        let config = parse_rate_limits_config(node).unwrap();
        assert_eq!(config.default_rps, Some(50));
        assert!(config.global.is_some());

        let global = config.global.unwrap();
        assert_eq!(global.max_rps, 10000);
        assert_eq!(global.burst, 1000);
        assert_eq!(global.key, RateLimitKey::ClientIp);
    }

    #[test]
    fn test_parse_rate_limit_key_variations() {
        assert_eq!(
            parse_rate_limit_key("client-ip").unwrap(),
            RateLimitKey::ClientIp
        );
        assert_eq!(parse_rate_limit_key("ip").unwrap(), RateLimitKey::ClientIp);
        assert_eq!(parse_rate_limit_key("path").unwrap(), RateLimitKey::Path);
        assert_eq!(parse_rate_limit_key("route").unwrap(), RateLimitKey::Route);
        assert_eq!(
            parse_rate_limit_key("client-ip-and-path").unwrap(),
            RateLimitKey::ClientIpAndPath
        );
    }

    #[test]
    fn test_parse_rate_limit_key_header() {
        let key = parse_rate_limit_key("header:X-Custom-Key").unwrap();
        match key {
            // Header name is lowercased during parsing
            RateLimitKey::Header(name) => assert_eq!(name, "x-custom-key"),
            _ => panic!("Expected Header variant"),
        }
    }

    #[test]
    fn test_parse_rate_limit_key_invalid() {
        let result = parse_rate_limit_key("invalid-key-type");
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_full_config_with_rate_limits() {
        let kdl = r#"
            server {
                worker-threads 4
            }

            listeners {
                listener "http" {
                    address "0.0.0.0:8080"
                    protocol "http"
                }
            }

            rate-limits {
                default-rps 100
                default-burst 20
                global {
                    max-rps 5000
                    burst 500
                    key "client-ip"
                }
            }

            routes {
                route "default" {
                    match {
                        path-prefix "/"
                    }
                    builtin "status"
                }
            }
        "#;

        let config = Config::from_kdl(kdl).unwrap();

        assert_eq!(config.rate_limits.default_rps, Some(100));
        assert_eq!(config.rate_limits.default_burst, Some(20));
        assert!(config.rate_limits.global.is_some());

        let global = config.rate_limits.global.as_ref().unwrap();
        assert_eq!(global.max_rps, 5000);
        assert_eq!(global.burst, 500);
    }

    #[test]
    fn test_parse_rate_limit_filter_with_max_delay() {
        let kdl = r#"
            server {
                worker-threads 4
            }

            listeners {
                listener "http" {
                    address "0.0.0.0:8080"
                    protocol "http"
                }
            }

            filters {
                filter "api-limiter" {
                    type "rate-limit"
                    max-rps 50
                    burst 10
                    key "client-ip"
                    on-limit "delay"
                    max-delay-ms 3000
                }
            }

            routes {
                route "default" {
                    match {
                        path-prefix "/"
                    }
                    builtin "status"
                }
            }
        "#;

        let config = Config::from_kdl(kdl).unwrap();

        let filter = config.filters.get("api-limiter").unwrap();
        match &filter.filter {
            crate::Filter::RateLimit(rl) => {
                assert_eq!(rl.max_rps, 50);
                assert_eq!(rl.burst, 10);
                assert_eq!(rl.on_limit, crate::RateLimitAction::Delay);
                assert_eq!(rl.max_delay_ms, 3000);
            }
            _ => panic!("Expected RateLimit filter"),
        }
    }

    #[test]
    fn test_parse_geo_filter_block_mode() {
        let kdl = r#"
            server {
                worker-threads 4
            }

            listeners {
                listener "http" {
                    address "0.0.0.0:8080"
                    protocol "http"
                }
            }

            filters {
                filter "block-countries" {
                    type "geo"
                    database-path "/etc/zentinel/GeoLite2-Country.mmdb"
                    action "block"
                    countries "RU,CN,KP,IR"
                    on-failure "closed"
                    status-code 403
                    block-message "Access denied from your region"
                    cache-ttl-secs 7200
                }
            }

            routes {
                route "default" {
                    match {
                        path-prefix "/"
                    }
                    builtin "status"
                }
            }
        "#;

        let config = Config::from_kdl(kdl).unwrap();

        let filter = config.filters.get("block-countries").unwrap();
        match &filter.filter {
            crate::Filter::Geo(geo) => {
                assert_eq!(geo.database_path, "/etc/zentinel/GeoLite2-Country.mmdb");
                assert_eq!(geo.database_type, Some(crate::GeoDatabaseType::MaxMind));
                assert_eq!(geo.action, crate::GeoFilterAction::Block);
                assert_eq!(geo.countries, vec!["RU", "CN", "KP", "IR"]);
                assert_eq!(geo.on_failure, crate::GeoFailureMode::Closed);
                assert_eq!(geo.status_code, 403);
                assert_eq!(
                    geo.block_message,
                    Some("Access denied from your region".to_string())
                );
                assert_eq!(geo.cache_ttl_secs, 7200);
                // add_country_header defaults to true
                assert!(geo.add_country_header);
            }
            _ => panic!("Expected Geo filter"),
        }
    }

    #[test]
    fn test_parse_geo_filter_allow_mode() {
        let kdl = r#"
            server {
                worker-threads 4
            }

            listeners {
                listener "http" {
                    address "0.0.0.0:8080"
                    protocol "http"
                }
            }

            filters {
                filter "us-only" {
                    type "geo"
                    database-path "/etc/zentinel/GeoLite2-Country.mmdb"
                    action "allow"
                    countries "US,CA"
                    on-failure "open"
                    status-code 451
                }
            }

            routes {
                route "default" {
                    match {
                        path-prefix "/"
                    }
                    builtin "status"
                }
            }
        "#;

        let config = Config::from_kdl(kdl).unwrap();

        let filter = config.filters.get("us-only").unwrap();
        match &filter.filter {
            crate::Filter::Geo(geo) => {
                assert_eq!(geo.action, crate::GeoFilterAction::Allow);
                assert_eq!(geo.countries, vec!["US", "CA"]);
                assert_eq!(geo.on_failure, crate::GeoFailureMode::Open);
                assert_eq!(geo.status_code, 451);
            }
            _ => panic!("Expected Geo filter"),
        }
    }

    #[test]
    fn test_parse_geo_filter_log_only_mode() {
        let kdl = r#"
            server {
                worker-threads 4
            }

            listeners {
                listener "http" {
                    address "0.0.0.0:8080"
                    protocol "http"
                }
            }

            filters {
                filter "geo-tagging" {
                    type "geo"
                    database-path "/etc/zentinel/IP2LOCATION-LITE-DB1.BIN"
                    database-type "ip2location"
                    action "log-only"
                }
            }

            routes {
                route "default" {
                    match {
                        path-prefix "/"
                    }
                    builtin "status"
                }
            }
        "#;

        let config = Config::from_kdl(kdl).unwrap();

        let filter = config.filters.get("geo-tagging").unwrap();
        match &filter.filter {
            crate::Filter::Geo(geo) => {
                assert_eq!(geo.database_path, "/etc/zentinel/IP2LOCATION-LITE-DB1.BIN");
                assert_eq!(geo.database_type, Some(crate::GeoDatabaseType::Ip2Location));
                assert_eq!(geo.action, crate::GeoFilterAction::LogOnly);
                assert!(geo.countries.is_empty());
            }
            _ => panic!("Expected Geo filter"),
        }
    }

    #[test]
    fn test_parse_geo_filter_auto_detect_database_type() {
        // MaxMind .mmdb extension
        let kdl = r#"
            server {
                worker-threads 4
            }

            listeners {
                listener "http" {
                    address "0.0.0.0:8080"
                    protocol "http"
                }
            }

            filters {
                filter "geo-mmdb" {
                    type "geo"
                    database-path "/path/to/db.mmdb"
                    action "log-only"
                }
                filter "geo-bin" {
                    type "geo"
                    database-path "/path/to/db.bin"
                    action "log-only"
                }
            }

            routes {
                route "default" {
                    match {
                        path-prefix "/"
                    }
                    builtin "status"
                }
            }
        "#;

        let config = Config::from_kdl(kdl).unwrap();

        // .mmdb should be detected as MaxMind
        let filter = config.filters.get("geo-mmdb").unwrap();
        match &filter.filter {
            crate::Filter::Geo(geo) => {
                assert_eq!(geo.database_type, Some(crate::GeoDatabaseType::MaxMind));
            }
            _ => panic!("Expected Geo filter"),
        }

        // .bin should be detected as IP2Location
        let filter = config.filters.get("geo-bin").unwrap();
        match &filter.filter {
            crate::Filter::Geo(geo) => {
                assert_eq!(geo.database_type, Some(crate::GeoDatabaseType::Ip2Location));
            }
            _ => panic!("Expected Geo filter"),
        }
    }

    // =========================================================================
    // Cache Configuration Tests
    // =========================================================================

    #[test]
    fn test_parse_cache_config_defaults() {
        let kdl = r#"cache {}"#;
        let doc: kdl::KdlDocument = kdl.parse().unwrap();
        let node = doc.nodes().first().unwrap();

        let config = parse_cache_config(node).unwrap();
        assert!(config.enabled);
        assert_eq!(config.backend, CacheBackend::Memory);
        assert_eq!(config.max_size_bytes, 100 * 1024 * 1024); // 100MB default
        assert!(config.eviction_limit_bytes.is_none());
        assert_eq!(config.lock_timeout_secs, 10);
        assert!(config.disk_path.is_none());
        assert_eq!(config.disk_shards, 16);
    }

    #[test]
    fn test_parse_cache_config_memory_backend() {
        let kdl = r#"
            cache {
                enabled #true
                backend "memory"
                max-size 209715200
                eviction-limit 104857600
                lock-timeout 5
            }
        "#;
        let doc: kdl::KdlDocument = kdl.parse().unwrap();
        let node = doc.nodes().first().unwrap();

        let config = parse_cache_config(node).unwrap();
        assert!(config.enabled);
        assert_eq!(config.backend, CacheBackend::Memory);
        assert_eq!(config.max_size_bytes, 209715200); // 200MB
        assert_eq!(config.eviction_limit_bytes, Some(104857600)); // 100MB
        assert_eq!(config.lock_timeout_secs, 5);
    }

    #[test]
    fn test_parse_cache_config_disk_backend() {
        let kdl = r#"
            cache {
                enabled #true
                backend "disk"
                max-size 1073741824
                disk-path "/var/cache/zentinel"
                disk-shards 32
            }
        "#;
        let doc: kdl::KdlDocument = kdl.parse().unwrap();
        let node = doc.nodes().first().unwrap();

        let config = parse_cache_config(node).unwrap();
        assert!(config.enabled);
        assert_eq!(config.backend, CacheBackend::Disk);
        assert_eq!(config.max_size_bytes, 1073741824); // 1GB
        assert_eq!(
            config.disk_path,
            Some(std::path::PathBuf::from("/var/cache/zentinel"))
        );
        assert_eq!(config.disk_shards, 32);
    }

    #[test]
    fn test_parse_cache_config_hybrid_backend() {
        let kdl = r#"
            cache {
                backend "hybrid"
                disk-path "/var/cache/zentinel"
            }
        "#;
        let doc: kdl::KdlDocument = kdl.parse().unwrap();
        let node = doc.nodes().first().unwrap();

        let config = parse_cache_config(node).unwrap();
        assert_eq!(config.backend, CacheBackend::Hybrid);
    }

    #[test]
    fn test_parse_cache_config_disabled() {
        let kdl = r#"
            cache {
                enabled #false
            }
        "#;
        let doc: kdl::KdlDocument = kdl.parse().unwrap();
        let node = doc.nodes().first().unwrap();

        let config = parse_cache_config(node).unwrap();
        assert!(!config.enabled);
    }

    #[test]
    fn test_parse_cache_config_invalid_backend() {
        let kdl = r#"
            cache {
                backend "invalid"
            }
        "#;
        let doc: kdl::KdlDocument = kdl.parse().unwrap();
        let node = doc.nodes().first().unwrap();

        let result = parse_cache_config(node);
        assert!(result.is_err());
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("Invalid cache backend"));
    }

    #[test]
    fn test_parse_cache_config_disk_without_path() {
        let kdl = r#"
            cache {
                backend "disk"
            }
        "#;
        let doc: kdl::KdlDocument = kdl.parse().unwrap();
        let node = doc.nodes().first().unwrap();

        let result = parse_cache_config(node);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("disk-path"));
    }

    #[test]
    fn test_parse_cache_config_custom_status_header_name() {
        let kdl = r#"
            cache {
                status-header #true
                status-header-name "my-cdn"
            }
        "#;
        let doc: kdl::KdlDocument = kdl.parse().unwrap();
        let node = doc.nodes().first().unwrap();

        let config = parse_cache_config(node).unwrap();
        assert!(config.status_header);
        assert_eq!(config.status_header_name, "my-cdn");
    }

    #[test]
    fn test_parse_cache_config_default_status_header_name() {
        let kdl = r#"
            cache {
                status-header #true
            }
        "#;
        let doc: kdl::KdlDocument = kdl.parse().unwrap();
        let node = doc.nodes().first().unwrap();

        let config = parse_cache_config(node).unwrap();
        assert!(config.status_header);
        assert_eq!(config.status_header_name, "zentinel");
    }

    /// #553: the documented spellings set the same values, in the same
    /// units, as the original names; with both written, the original wins.
    #[test]
    fn cache_storage_aliases_are_read() {
        let parse = |body: &str| {
            let doc: kdl::KdlDocument = format!("cache {{\n{body}\n}}").parse().unwrap();
            parse_cache_config(doc.nodes().first().unwrap()).unwrap()
        };
        let defaults = CacheStorageConfig::default();

        let config = parse("max-size-bytes 2048\nlock-timeout-secs 3");
        assert_eq!(config.max_size_bytes, 2048);
        assert_eq!(config.lock_timeout_secs, 3);
        assert_ne!(defaults.max_size_bytes, 2048);
        assert_ne!(defaults.lock_timeout_secs, 3);

        let config =
            parse("max-size 1024\nmax-size-bytes 2048\nlock-timeout 5\nlock-timeout-secs 3");
        assert_eq!(config.max_size_bytes, 1024);
        assert_eq!(config.lock_timeout_secs, 5);
    }

    /// #553: an agent filter's body settings reach the model; `inspect-body`
    /// left out stays unset, which leaves the agent's events to decide.
    #[test]
    fn agent_filter_body_settings_are_read() {
        let parse = |body: &str| {
            let doc: kdl::KdlDocument =
                format!("filter \"f\" {{\n type \"agent\"\n agent \"waf\"\n{body}\n}}")
                    .parse()
                    .unwrap();
            match crate::kdl::filters::parse_single_filter_definition(doc.nodes().first().unwrap())
                .unwrap()
            {
                crate::Filter::Agent(agent) => agent,
                other => panic!("not an agent filter: {other:?}"),
            }
        };
        let filter = parse("");
        assert_eq!(filter.inspect_body, None);
        assert!(filter.sends_request_body());
        assert_eq!(filter.max_body_bytes, None);

        let filter = parse("inspect-body #false\nmax-body-bytes 512");
        assert_eq!(filter.inspect_body, Some(false));
        assert!(!filter.sends_request_body());
        assert_eq!(filter.max_body_bytes, Some(512));

        // Not a usable limit: ignored (reported by lint).
        assert_eq!(parse("max-body-bytes 0").max_body_bytes, None);
        assert_eq!(parse("max-body-bytes -5").max_body_bytes, None);
    }

    #[test]
    fn test_parse_full_config_with_cache() {
        let kdl = r#"
            server {
                worker-threads 4
            }

            listeners {
                listener "http" {
                    address "0.0.0.0:8080"
                    protocol "http"
                }
            }

            cache {
                enabled #true
                backend "memory"
                max-size 209715200
                lock-timeout 15
            }

            routes {
                route "default" {
                    match {
                        path-prefix "/"
                    }
                    builtin "status"
                }
            }
        "#;

        let config = Config::from_kdl(kdl).unwrap();

        assert!(config.cache.is_some());
        let cache = config.cache.unwrap();
        assert!(cache.enabled);
        assert_eq!(cache.backend, CacheBackend::Memory);
        assert_eq!(cache.max_size_bytes, 209715200);
        assert_eq!(cache.lock_timeout_secs, 15);
    }

    #[test]
    fn test_parse_agent_connections() {
        let kdl = |extra: &str| {
            format!(
                r#"
            system {{
                worker-threads 4
            }}
            listeners {{
                listener "http" {{
                    address "0.0.0.0:8080"
                    protocol "http"
                }}
            }}
            agents {{
                agent "waf" type="custom" {{
                    unix-socket path="/tmp/waf.sock"
                    {extra}
                }}
            }}
            routes {{
                route "default" {{
                    match {{
                        path-prefix "/"
                    }}
                    builtin "status"
                }}
            }}
        "#
            )
        };

        // Not set: the pool's defaults.
        let config = Config::from_kdl(&kdl("")).unwrap();
        assert!(config.agents[0].pool.is_none());

        let config = Config::from_kdl(&kdl("connections 16")).unwrap();
        let pool = config.agents[0].pool.as_ref().expect("pool set");
        assert_eq!(pool.connections_per_agent, 16);
        // Only the connection count changes.
        let defaults = crate::agents::AgentPoolConfig::default();
        assert_eq!(
            pool.max_concurrent_per_connection,
            defaults.max_concurrent_per_connection
        );
        assert_eq!(pool.connect_timeout_ms, defaults.connect_timeout_ms);

        for bad in ["connections 0", "connections 65"] {
            let err = Config::from_kdl(&kdl(bad)).unwrap_err().to_string();
            assert!(
                err.contains("'connections' must be from 1 to 64"),
                "{bad}: {err}"
            );
        }
    }

    #[test]
    fn test_parse_agent_max_concurrent_calls() {
        let kdl = r#"
            server {
                worker-threads 4
            }

            listeners {
                listener "http" {
                    address "0.0.0.0:8080"
                    protocol "http"
                }
            }

            agents {
                agent "waf" type="custom" {
                    unix-socket path="/tmp/waf.sock"
                    events "request_headers" "request_body"
                    max-concurrent-calls 50
                }
                agent "auth" type="auth" {
                    unix-socket path="/tmp/auth.sock"
                    events "request_headers"
                }
            }

            routes {
                route "default" {
                    match {
                        path-prefix "/"
                    }
                    builtin "status"
                }
            }
        "#;

        let config = Config::from_kdl(kdl).unwrap();

        assert_eq!(config.agents.len(), 2);

        // Verify custom max-concurrent-calls
        let waf_agent = config.agents.iter().find(|a| a.id == "waf").unwrap();
        assert_eq!(waf_agent.max_concurrent_calls, 50);

        // Verify default max-concurrent-calls (100)
        let auth_agent = config.agents.iter().find(|a| a.id == "auth").unwrap();
        assert_eq!(auth_agent.max_concurrent_calls, 100);
    }

    #[test]
    fn test_parse_api_schema_with_file() {
        let kdl = r#"
            server {
                worker-threads 4
            }

            listeners {
                listener "http" {
                    address "0.0.0.0:8080"
                    protocol "http"
                }
            }

            upstreams {
                upstream "api-backend" {
                    target "127.0.0.1:3001" weight=1
                    load-balancing "round_robin"
                }
            }

            routes {
                route "api-route" {
                    matches {
                        path-prefix "/api"
                    }
                    upstream "api-backend"

                    api-schema {
                        schema-file "/etc/zentinel/schemas/api-v1.yaml"
                        validate-requests #true
                        validate-responses #false
                        strict-mode #true
                    }
                }
            }
        "#;

        let config = Config::from_kdl(kdl).unwrap();

        assert_eq!(config.routes.len(), 1);
        let route = &config.routes[0];
        assert_eq!(route.id, "api-route");
        assert_eq!(route.service_type, crate::routes::ServiceType::Api);

        let api_schema = route.api_schema.as_ref().unwrap();
        assert_eq!(
            api_schema.schema_file.as_ref().unwrap().to_str().unwrap(),
            "/etc/zentinel/schemas/api-v1.yaml"
        );
        assert!(api_schema.validate_requests);
        assert!(!api_schema.validate_responses);
        assert!(api_schema.strict_mode);
    }

    #[test]
    fn test_parse_api_schema_with_inline_schema() {
        let kdl = r#"
            server {
                worker-threads 4
            }

            listeners {
                listener "http" {
                    address "0.0.0.0:8080"
                    protocol "http"
                }
            }

            upstreams {
                upstream "api-backend" {
                    target "127.0.0.1:3001" weight=1
                    load-balancing "round_robin"
                }
            }

            routes {
                route "user-registration" {
                    matches {
                        path "/api/register"
                    }
                    upstream "api-backend"

                    api-schema {
                        validate-requests #true
                        request-schema {
                            type "object"
                            properties {
                                email {
                                    type "string"
                                    format "email"
                                }
                                password {
                                    type "string"
                                    minLength 8
                                }
                            }
                            required "email" "password"
                        }
                    }
                }
            }
        "#;

        let config = Config::from_kdl(kdl).unwrap();

        assert_eq!(config.routes.len(), 1);
        let route = &config.routes[0];
        assert_eq!(route.id, "user-registration");
        assert_eq!(route.service_type, crate::routes::ServiceType::Api);

        let api_schema = route.api_schema.as_ref().unwrap();
        assert!(api_schema.validate_requests);
        assert!(api_schema.request_schema.is_some());

        let schema = api_schema.request_schema.as_ref().unwrap();
        assert_eq!(schema["type"], "object");
        assert!(schema["properties"].is_object());
        assert_eq!(schema["properties"]["email"]["type"], "string");
        assert_eq!(schema["properties"]["email"]["format"], "email");
        assert_eq!(schema["properties"]["password"]["minLength"], 8);

        // Verify required array
        let required = schema["required"].as_array().unwrap();
        assert_eq!(required.len(), 2);
        assert!(required.contains(&serde_json::Value::String("email".to_string())));
        assert!(required.contains(&serde_json::Value::String("password".to_string())));
    }

    #[test]
    fn test_parse_api_schema_with_inline_openapi() {
        let kdl = r#"
            server {
                worker-threads 4
            }

            listeners {
                listener "http" {
                    address "0.0.0.0:8080"
                    protocol "http"
                }
            }

            upstreams {
                upstream "api-backend" {
                    target "127.0.0.1:3001" weight=1
                    load-balancing "round_robin"
                }
            }

            routes {
                route "api-with-inline-spec" {
                    matches {
                        path-prefix "/api"
                    }
                    upstream "api-backend"

                    api-schema {
                        validate-requests #true
                        schema-content "openapi: 3.0.0\ninfo:\n  title: Test API\n  version: 1.0.0\npaths:\n  /users:\n    post:\n      requestBody:\n        content:\n          application/json:\n            schema:\n              type: object\n              required: [email]\n              properties:\n                email:\n                  type: string\n                  format: email"
                    }
                }
            }
        "#;

        let config = Config::from_kdl(kdl).unwrap();

        assert_eq!(config.routes.len(), 1);
        let route = &config.routes[0];
        assert_eq!(route.id, "api-with-inline-spec");
        assert_eq!(route.service_type, crate::routes::ServiceType::Api);

        let api_schema = route.api_schema.as_ref().unwrap();
        assert!(api_schema.schema_file.is_none());
        assert!(api_schema.schema_content.is_some());
        assert!(api_schema.validate_requests);

        let content = api_schema.schema_content.as_ref().unwrap();
        assert!(content.starts_with("openapi: 3.0.0"));
        assert!(content.contains("title: Test API"));
        assert!(content.contains("email"));
    }

    #[test]
    fn test_api_schema_file_and_content_mutually_exclusive() {
        let kdl = r#"
            server {
                worker-threads 4
            }

            listeners {
                listener "http" {
                    address "0.0.0.0:8080"
                    protocol "http"
                }
            }

            upstreams {
                upstream "api-backend" {
                    target "127.0.0.1:3001" weight=1
                    load-balancing "round_robin"
                }
            }

            routes {
                route "invalid-api-route" {
                    matches {
                        path-prefix "/api"
                    }
                    upstream "api-backend"

                    api-schema {
                        schema-file "/etc/zentinel/api.yaml"
                        schema-content "openapi: 3.0.0"
                        validate-requests #true
                    }
                }
            }
        "#;

        let result = Config::from_kdl(kdl);
        assert!(result.is_err());
        let error_msg = result.unwrap_err().to_string();
        eprintln!("Error message: {}", error_msg);
        assert!(error_msg.contains("mutually exclusive") || error_msg.contains("Upstream"));
    }

    #[test]
    fn test_parse_fallback_config() {
        let kdl = r#"
            server {
                worker-threads 4
            }

            listeners {
                listener "http" {
                    address "0.0.0.0:8080"
                    protocol "http"
                }
            }

            upstreams {
                upstream "openai-primary" {
                    target "api.openai.com:443" weight=1
                    load-balancing "round_robin"
                }
                upstream "anthropic-fallback" {
                    target "api.anthropic.com:443" weight=1
                    load-balancing "round_robin"
                }
                upstream "local-gpu" {
                    target "localhost:8000" weight=1
                    load-balancing "round_robin"
                }
            }

            routes {
                route "inference-api" {
                    matches {
                        path-prefix "/v1/chat/completions"
                    }
                    upstream "openai-primary"
                    service-type "inference"

                    inference {
                        provider "openai"
                    }

                    fallback {
                        max-attempts 2

                        triggers {
                            on-health-failure #true
                            on-budget-exhausted #true
                            on-latency-threshold-ms 5000
                            on-error-codes 429 500 502 503 504
                            on-connection-error #true
                        }

                        fallback-upstream "anthropic-fallback" {
                            provider "anthropic"
                            skip-if-unhealthy #true

                            model-mapping {
                                "gpt-4" "claude-3-opus"
                                "gpt-4o" "claude-3-5-sonnet"
                                "gpt-3.5-turbo" "claude-3-haiku"
                            }
                        }

                        fallback-upstream "local-gpu" {
                            provider "generic"
                            skip-if-unhealthy #true

                            model-mapping {
                                "gpt-4*" "llama-3-70b"
                                "gpt-3.5*" "llama-3-8b"
                            }
                        }
                    }
                }
            }
        "#;

        let config = Config::from_kdl(kdl).expect("Failed to parse KDL with fallback");

        // Find the inference route
        let route = config
            .routes
            .iter()
            .find(|r| r.id == "inference-api")
            .expect("Route not found");

        assert!(route.fallback.is_some());
        let fallback = route.fallback.as_ref().unwrap();

        // Check max_attempts
        assert_eq!(fallback.max_attempts, 2);

        // Check triggers
        assert!(fallback.triggers.on_health_failure);
        assert!(fallback.triggers.on_budget_exhausted);
        assert_eq!(fallback.triggers.on_latency_threshold_ms, Some(5000));
        assert_eq!(
            fallback.triggers.on_error_codes,
            vec![429, 500, 502, 503, 504]
        );
        assert!(fallback.triggers.on_connection_error);

        // Check fallback upstreams
        assert_eq!(fallback.upstreams.len(), 2);

        let anthropic = &fallback.upstreams[0];
        assert_eq!(anthropic.upstream, "anthropic-fallback");
        assert!(matches!(
            anthropic.provider,
            Some(crate::InferenceProvider::Anthropic)
        ));
        assert!(anthropic.skip_if_unhealthy);
        assert_eq!(
            anthropic.model_mapping.get("gpt-4"),
            Some(&"claude-3-opus".to_string())
        );
        assert_eq!(
            anthropic.model_mapping.get("gpt-4o"),
            Some(&"claude-3-5-sonnet".to_string())
        );
        assert_eq!(
            anthropic.model_mapping.get("gpt-3.5-turbo"),
            Some(&"claude-3-haiku".to_string())
        );

        let local = &fallback.upstreams[1];
        assert_eq!(local.upstream, "local-gpu");
        assert!(matches!(
            local.provider,
            Some(crate::InferenceProvider::Generic)
        ));
        assert!(local.skip_if_unhealthy);
        assert_eq!(
            local.model_mapping.get("gpt-4*"),
            Some(&"llama-3-70b".to_string())
        );
        assert_eq!(
            local.model_mapping.get("gpt-3.5*"),
            Some(&"llama-3-8b".to_string())
        );
    }

    #[test]
    fn test_parse_fallback_config_minimal() {
        // Test minimal fallback configuration with defaults
        let kdl = r#"
            server {
                worker-threads 4
            }

            listeners {
                listener "http" {
                    address "0.0.0.0:8080"
                    protocol "http"
                }
            }

            upstreams {
                upstream "primary" {
                    target "127.0.0.1:8001" weight=1
                }
                upstream "fallback" {
                    target "127.0.0.1:8002" weight=1
                }
            }

            routes {
                route "api" {
                    matches {
                        path-prefix "/api"
                    }
                    upstream "primary"

                    fallback {
                        fallback-upstream "fallback" {
                            // Using defaults
                        }
                    }
                }
            }
        "#;

        let config = Config::from_kdl(kdl).expect("Failed to parse minimal fallback KDL");

        let route = config
            .routes
            .iter()
            .find(|r| r.id == "api")
            .expect("Route not found");

        assert!(route.fallback.is_some());
        let fallback = route.fallback.as_ref().unwrap();

        // Check defaults
        assert_eq!(fallback.max_attempts, 3); // default
        assert!(fallback.triggers.on_health_failure); // default true
        assert!(!fallback.triggers.on_budget_exhausted); // default false
        assert!(fallback.triggers.on_connection_error); // default true
        assert!(fallback.triggers.on_error_codes.is_empty()); // default empty

        // Check fallback upstream
        assert_eq!(fallback.upstreams.len(), 1);
        let fb_upstream = &fallback.upstreams[0];
        assert_eq!(fb_upstream.upstream, "fallback");
        assert!(!fb_upstream.skip_if_unhealthy); // default false
        assert!(fb_upstream.provider.is_none()); // the route's provider
        assert!(fb_upstream.model_mapping.is_empty()); // default empty
    }

    #[test]
    fn test_parse_model_routing_config() {
        // Test model-based routing configuration
        let kdl = r#"
            server {
                worker-threads 4
            }

            listeners {
                listener "http" {
                    address "0.0.0.0:8080"
                    protocol "http"
                }
            }

            upstreams {
                upstream "openai-gpt4" {
                    target "api.openai.com:443"
                }
                upstream "openai-primary" {
                    target "api.openai.com:443"
                }
                upstream "anthropic-backend" {
                    target "api.anthropic.com:443"
                }
                upstream "local-gpu" {
                    target "localhost:8000"
                }
            }

            routes {
                route "inference-api" {
                    matches {
                        path-prefix "/v1/chat/completions"
                    }
                    upstream "openai-primary"

                    inference {
                        provider "openai"

                        model-routing {
                            default-upstream "openai-primary"

                            model "gpt-4" upstream="openai-gpt4" provider="openai"
                            model "gpt-4*" upstream="openai-primary" provider="openai"
                            model "claude-*" upstream="anthropic-backend" provider="anthropic"
                            model "llama-*" upstream="local-gpu" provider="generic"
                        }
                    }
                }
            }
        "#;

        let config = Config::from_kdl(kdl).expect("Failed to parse model routing KDL");

        let route = config
            .routes
            .iter()
            .find(|r| r.id == "inference-api")
            .expect("Route not found");

        // Check inference config exists
        let inference = route
            .inference
            .as_ref()
            .expect("Inference config not found");
        assert_eq!(inference.provider, crate::InferenceProvider::OpenAi);

        // Check model routing config
        let model_routing = inference
            .model_routing
            .as_ref()
            .expect("Model routing config not found");

        assert_eq!(
            model_routing.default_upstream,
            Some("openai-primary".to_string())
        );
        assert_eq!(model_routing.mappings.len(), 4);

        // Check first mapping (gpt-4 exact)
        let mapping = &model_routing.mappings[0];
        assert_eq!(mapping.model_pattern, "gpt-4");
        assert_eq!(mapping.upstream, "openai-gpt4");
        assert_eq!(mapping.provider, Some(crate::InferenceProvider::OpenAi));

        // Check glob pattern mapping (claude-*)
        let claude_mapping = model_routing
            .mappings
            .iter()
            .find(|m| m.model_pattern == "claude-*")
            .expect("Claude mapping not found");
        assert_eq!(claude_mapping.upstream, "anthropic-backend");
        assert_eq!(
            claude_mapping.provider,
            Some(crate::InferenceProvider::Anthropic)
        );

        // Check local GPU mapping
        let local_mapping = model_routing
            .mappings
            .iter()
            .find(|m| m.model_pattern == "llama-*")
            .expect("Local mapping not found");
        assert_eq!(local_mapping.upstream, "local-gpu");
        assert_eq!(
            local_mapping.provider,
            Some(crate::InferenceProvider::Generic)
        );
    }

    #[test]
    fn test_parse_model_routing_minimal() {
        // Test minimal model routing without provider override
        let kdl = r#"
            server {
                worker-threads 4
            }

            listeners {
                listener "http" {
                    address "0.0.0.0:8080"
                    protocol "http"
                }
            }

            upstreams {
                upstream "default-backend" {
                    target "localhost:8000"
                }
                upstream "fast-backend" {
                    target "localhost:8001"
                }
            }

            routes {
                route "inference" {
                    matches {
                        path-prefix "/inference"
                    }
                    upstream "default-backend"

                    inference {
                        model-routing {
                            model "fast-model" upstream="fast-backend"
                        }
                    }
                }
            }
        "#;

        let config = Config::from_kdl(kdl).expect("Failed to parse minimal model routing KDL");

        let route = config
            .routes
            .iter()
            .find(|r| r.id == "inference")
            .expect("Route not found");

        let inference = route
            .inference
            .as_ref()
            .expect("Inference config not found");
        let model_routing = inference
            .model_routing
            .as_ref()
            .expect("Model routing config not found");

        // No default upstream specified
        assert!(model_routing.default_upstream.is_none());

        // Single mapping without provider
        assert_eq!(model_routing.mappings.len(), 1);
        let mapping = &model_routing.mappings[0];
        assert_eq!(mapping.model_pattern, "fast-model");
        assert_eq!(mapping.upstream, "fast-backend");
        assert!(mapping.provider.is_none()); // No provider override
    }

    #[test]
    fn test_parse_waf_config_basic() {
        let kdl = r#"
        waf {
            engine "coraza"
            mode "prevention"
            audit-log #true
        }
        "#;

        let doc: kdl::KdlDocument = kdl.parse().unwrap();
        let waf_node = doc.get("waf").unwrap();
        let waf = parse_waf_config(waf_node).unwrap();

        assert!(matches!(waf.engine, crate::waf::WafEngine::Coraza));
        assert!(matches!(waf.mode, crate::waf::WafMode::Prevention));
        assert!(waf.audit_log);
    }

    #[test]
    fn test_parse_waf_config_with_ruleset() {
        let kdl = r#"
        waf {
            engine "mod_security"
            mode "detection"

            ruleset {
                crs-version "3.3.4"
                custom-rules-dir "/etc/zentinel/waf/rules"
                paranoia-level 2
                anomaly-threshold 10
            }
        }
        "#;

        let doc: kdl::KdlDocument = kdl.parse().unwrap();
        let waf_node = doc.get("waf").unwrap();
        let waf = parse_waf_config(waf_node).unwrap();

        assert!(matches!(waf.engine, crate::waf::WafEngine::ModSecurity));
        assert!(matches!(waf.mode, crate::waf::WafMode::Detection));
        assert_eq!(waf.ruleset.crs_version, "3.3.4");
        assert_eq!(
            waf.ruleset.custom_rules_dir,
            Some(std::path::PathBuf::from("/etc/zentinel/waf/rules"))
        );
        assert_eq!(waf.ruleset.paranoia_level, 2);
        assert_eq!(waf.ruleset.anomaly_threshold, 10);
    }

    #[test]
    fn test_parse_waf_config_with_body_inspection() {
        let kdl = r#"
        waf {
            engine "coraza"
            mode "prevention"

            body-inspection {
                inspect-request-body #true
                inspect-response-body #true
                max-inspection-bytes 2097152
                decompress #true
                max-decompression-ratio 50
            }
        }
        "#;

        let doc: kdl::KdlDocument = kdl.parse().unwrap();
        let waf_node = doc.get("waf").unwrap();
        let waf = parse_waf_config(waf_node).unwrap();

        assert!(waf.body_inspection.inspect_request_body);
        assert!(waf.body_inspection.inspect_response_body);
        assert_eq!(waf.body_inspection.max_inspection_bytes, 2097152);
        assert!(waf.body_inspection.decompress);
        assert_eq!(waf.body_inspection.max_decompression_ratio, 50.0);
    }

    #[test]
    fn decompress_is_on_when_body_inspection_does_not_set_it() {
        let kdl = r#"
        waf {
            engine "coraza"
            mode "off"

            body-inspection {
                inspect-request-body #true
            }
        }
        "#;

        let doc: kdl::KdlDocument = kdl.parse().unwrap();
        let waf = parse_waf_config(doc.get("waf").unwrap()).unwrap();

        assert!(waf.body_inspection.decompress);
    }

    #[test]
    fn decompress_is_on_when_there_is_no_body_inspection_block() {
        let kdl = r#"
        waf {
            engine "coraza"
            mode "off"
        }
        "#;

        let doc: kdl::KdlDocument = kdl.parse().unwrap();
        let waf = parse_waf_config(doc.get("waf").unwrap()).unwrap();

        assert!(waf.body_inspection.decompress);
    }

    #[test]
    fn decompress_can_be_turned_off() {
        let kdl = r#"
        waf {
            engine "coraza"
            mode "off"

            body-inspection {
                decompress #false
            }
        }
        "#;

        let doc: kdl::KdlDocument = kdl.parse().unwrap();
        let waf = parse_waf_config(doc.get("waf").unwrap()).unwrap();

        assert!(!waf.body_inspection.decompress);
    }

    #[test]
    fn untyped_bodies_are_inspected_when_body_inspection_does_not_set_it() {
        for kdl in [
            r#"
            waf {
                engine "coraza"
                mode "off"
                body-inspection {
                    inspect-request-body #true
                }
            }
            "#,
            r#"
            waf {
                engine "coraza"
                mode "off"
            }
            "#,
        ] {
            let doc: kdl::KdlDocument = kdl.parse().unwrap();
            let waf = parse_waf_config(doc.get("waf").unwrap()).unwrap();

            assert!(waf.body_inspection.inspect_untyped_bodies);
        }
    }

    #[test]
    fn untyped_bodies_can_be_left_to_the_list() {
        let kdl = r#"
        waf {
            engine "coraza"
            mode "off"

            body-inspection {
                inspect-untyped-bodies #false
            }
        }
        "#;

        let doc: kdl::KdlDocument = kdl.parse().unwrap();
        let waf = parse_waf_config(doc.get("waf").unwrap()).unwrap();

        assert!(!waf.body_inspection.inspect_untyped_bodies);
    }

    #[test]
    fn test_parse_waf_config_invalid_paranoia_level() {
        let kdl = r#"
        waf {
            engine "coraza"
            ruleset {
                paranoia-level 5
            }
        }
        "#;

        let doc: kdl::KdlDocument = kdl.parse().unwrap();
        let waf_node = doc.get("waf").unwrap();
        let result = parse_waf_config(waf_node);

        assert!(result.is_err());
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("paranoia level must be between 1 and 4"));
    }

    #[test]
    fn test_parse_waf_config_invalid_mode() {
        let kdl = r#"
        waf {
            engine "coraza"
            mode "invalid"
        }
        "#;

        let doc: kdl::KdlDocument = kdl.parse().unwrap();
        let waf_node = doc.get("waf").unwrap();
        let result = parse_waf_config(waf_node);

        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("Invalid WAF mode"));
    }

    #[test]
    fn test_parse_waf_config_custom_engine() {
        let kdl = r#"
        waf {
            engine "my-custom-waf"
            mode "prevention"
        }
        "#;

        let doc: kdl::KdlDocument = kdl.parse().unwrap();
        let waf_node = doc.get("waf").unwrap();
        let waf = parse_waf_config(waf_node).unwrap();

        assert!(
            matches!(waf.engine, crate::waf::WafEngine::Custom(ref name) if name == "my-custom-waf")
        );
    }

    #[test]
    fn test_parse_waf_config_defaults() {
        // Minimal WAF config using all defaults
        let kdl = r#"
        waf {
        }
        "#;

        let doc: kdl::KdlDocument = kdl.parse().unwrap();
        let waf_node = doc.get("waf").unwrap();
        let waf = parse_waf_config(waf_node).unwrap();

        // Check defaults
        assert!(matches!(waf.engine, crate::waf::WafEngine::Coraza));
        assert!(matches!(waf.mode, crate::waf::WafMode::Prevention));
        assert!(waf.audit_log);
        assert_eq!(waf.ruleset.paranoia_level, 1);
        assert_eq!(waf.ruleset.anomaly_threshold, 5);
    }

    #[test]
    fn test_parse_single_agent_config() {
        let kdl = r#"
        agent "waf-agent" type="waf" {
            unix-socket path="/var/run/waf.sock"
            timeout-ms 200
            events "request_headers" "request_body"
            failure-mode "fail_open"
        }
        "#;
        let doc: kdl::KdlDocument = kdl.parse().unwrap();
        let agent_node = doc.get("agent").unwrap();

        let agent = parse_single_agent(agent_node).unwrap();

        let _target_sock_path = PathBuf::from("/var/run/waf.sock");

        assert!(matches!(agent.agent_type, AgentType::Waf));
        assert!(matches!(
            agent.transport,
            AgentTransport::UnixSocket {
                path: _target_sock_path
            }
        ));
        assert_eq!(
            agent.events,
            [AgentEvent::RequestHeaders, AgentEvent::RequestBody]
        );
        assert_eq!(agent.failure_mode, FailureMode::Open);
        assert!(agent.circuit_breaker.is_none());
    }

    //Check if we get None when no CB stanza is specified
    #[test]
    fn test_parse_single_agent_config_default() {
        let kdl = r#"
        agent "waf-agent" type="waf" {
            unix-socket path="/var/run/waf.sock"
        }
        "#;
        let doc: kdl::KdlDocument = kdl.parse().unwrap();
        let agent_node = doc.get("agent").unwrap();

        let agent = parse_single_agent(agent_node).unwrap();

        let _target_sock_path = PathBuf::from("/var/run/waf.sock");

        assert!(matches!(agent.agent_type, AgentType::Waf));
        assert!(matches!(
            agent.transport,
            AgentTransport::UnixSocket {
                path: _target_sock_path
            }
        ));
        assert_eq!(agent.events, [AgentEvent::RequestHeaders]);
        assert_eq!(agent.failure_mode, FailureMode::Open);
        assert!(agent.circuit_breaker.is_none());
    }

    #[test]
    fn test_parse_single_agent_config_missing_transport() {
        let kdl = r#"
        agent "waf-agent" type="waf" {
        }
        "#;
        let doc: kdl::KdlDocument = kdl.parse().unwrap();
        let agent_node = doc.get("agent").unwrap();

        let agent = parse_single_agent(agent_node);
        let err_msg = agent.unwrap_err();

        assert_eq!(
            format!("{}", err_msg),
            "Agent 'waf-agent' requires a transport (unix-socket, grpc, or http)"
        );
    }

    ///Check if we have a CBconfig when one is specified
    #[test]
    fn test_parse_single_agent_config_circuit_breaker() {
        let kdl = r#"
        agent "waf-agent" type="waf" {
            unix-socket path="/var/run/waf.sock"
            circuit-breaker {
            }
        }
        "#;
        let doc: kdl::KdlDocument = kdl.parse().unwrap();
        let agent_node = doc.get("agent").unwrap();

        let agent = parse_single_agent(agent_node).unwrap();
        let cbconfig = agent.circuit_breaker.unwrap();

        let cb_default = CircuitBreakerConfig::default();

        assert_eq!(cbconfig.failure_threshold, cb_default.failure_threshold);
        assert_eq!(cbconfig.success_threshold, cb_default.success_threshold);
        assert_eq!(cbconfig.timeout_seconds, cb_default.timeout_seconds);
        assert_eq!(
            cbconfig.half_open_max_requests,
            cb_default.half_open_max_requests
        );
    }
}

#[cfg(test)]
mod logging_timestamps_tests {
    use crate::Config;

    fn logging_config(timestamps: &str) -> crate::observability::LoggingConfig {
        let kdl = format!(
            r#"
schema-version "1.0"
system {{ worker-threads 1 }}
observability {{
    logging {{
        level "info"
        timestamps {timestamps}
    }}
}}
listeners {{ listener "l" {{ address "127.0.0.1:8080" }} }}
routes {{
    route "r" {{
        matches {{ path "/" }}
        service-type "builtin"
        builtin-handler "health"
    }}
}}
"#
        );
        Config::from_kdl(&kdl)
            .expect("config parses")
            .observability
            .logging
    }

    /// The regression: `timestamps` had a struct field and a documented KDL key,
    /// but `parse_logging_config` never read it, so `#false` parsed to `true`
    /// and the setting could not be turned off however it was written.
    #[test]
    fn timestamps_false_is_read_from_kdl() {
        assert!(
            !logging_config("#false").timestamps,
            "timestamps #false must reach the struct"
        );
    }

    #[test]
    fn timestamps_true_is_read_from_kdl() {
        assert!(logging_config("#true").timestamps);
    }

    /// Omitting it keeps the previous behaviour rather than silently disabling
    /// timestamps for every existing configuration.
    #[test]
    fn timestamps_defaults_to_enabled() {
        let kdl = r#"
schema-version "1.0"
system { worker-threads 1 }
observability { logging { level "info" } }
listeners { listener "l" { address "127.0.0.1:8080" } }
routes {
    route "r" {
        matches { path "/" }
        service-type "builtin"
        builtin-handler "health"
    }
}
"#;
        assert!(
            Config::from_kdl(kdl)
                .expect("parses")
                .observability
                .logging
                .timestamps
        );
    }

    /// #574: a logging block without `error-log` used to open
    /// /var/log/zentinel/error.log anyway, and a failure there took the
    /// configured access and audit logs down with it. File logs are opt-in.
    #[test]
    fn error_log_is_off_unless_configured() {
        assert!(logging_config("#true").error_log.is_none());
        assert!(crate::observability::LoggingConfig::default()
            .error_log
            .is_none());
    }

    /// Writing the block, even empty, still gets the documented defaults.
    #[test]
    fn empty_error_log_block_uses_defaults() {
        let kdl = r#"
schema-version "1.0"
system { worker-threads 1 }
observability { logging { error-log { } } }
listeners { listener "l" { address "127.0.0.1:8080" } }
routes {
    route "r" {
        matches { path "/" }
        service-type "builtin"
        builtin-handler "health"
    }
}
"#;
        let error_log = Config::from_kdl(kdl)
            .expect("parses")
            .observability
            .logging
            .error_log
            .expect("error-log block is kept");
        assert!(error_log.enabled);
        assert_eq!(
            error_log.file,
            std::path::PathBuf::from("/var/log/zentinel/error.log")
        );
    }
}

#[cfg(test)]
mod inspect_first_tests {
    use crate::BodyStreamingMode;

    fn agent(modes: &str) -> anyhow::Result<crate::Config> {
        crate::Config::from_kdl(&format!(
            r#"
            system {{ worker-threads 1 }}
            listeners {{ listener "l" {{ address "127.0.0.1:8080" }} }}
            upstreams {{ upstream "u" {{ target "127.0.0.1:9000" }} }}
            routes {{ route "r" {{ matches {{ path-prefix "/" }}
                                 upstream "u" }} }}
            agents {{
                agent "a" type="custom" {{
                    unix-socket "/tmp/a.sock"
                    {modes}
                }}
            }}
            "#
        ))
    }

    /// #608: read back from the parsed configuration, not just accepted.
    #[test]
    fn inspect_first_is_a_request_body_mode() {
        let config = agent(r#"request-body-mode "inspect-first""#).expect("parses");
        assert_eq!(
            config.agents[0].request_body_mode,
            BodyStreamingMode::InspectFirst
        );
        assert_eq!(
            config.agents[0].response_body_mode,
            BodyStreamingMode::Buffer
        );
    }

    #[test]
    fn inspect_first_is_not_a_response_body_mode() {
        let err = agent(r#"response-body-mode "inspect-first""#)
            .expect_err("a response body comes from the upstream");
        assert!(
            format!("{err:#}").contains("request-body-mode only"),
            "{err:#}"
        );
    }
}

#[cfg(test)]
mod agent_tls_tests {
    use super::*;

    fn parse_agent_transport(kdl: &str) -> AgentTransport {
        let doc: kdl::KdlDocument = kdl.parse().unwrap();
        parse_single_agent(doc.get("agent").unwrap())
            .unwrap()
            .transport
    }

    #[test]
    fn test_agent_grpc_tls_options_directly_under_transport() {
        let transport = parse_agent_transport(
            r#"agent "a" type="waf" {
                grpc "https://waf.internal:50051" {
                    ca-cert "/etc/ca.crt"
                    client-cert "/etc/client.crt"
                    client-key "/etc/client.key"
                }
            }"#,
        );
        let AgentTransport::Grpc { tls: Some(tls), .. } = transport else {
            panic!("expected grpc transport with tls");
        };
        assert_eq!(tls.ca_cert, Some(PathBuf::from("/etc/ca.crt")));
        assert_eq!(tls.client_cert, Some(PathBuf::from("/etc/client.crt")));
        assert_eq!(tls.client_key, Some(PathBuf::from("/etc/client.key")));
        assert!(!tls.insecure_skip_verify);
    }

    #[test]
    fn test_agent_grpc_tls_block_is_read() {
        // The options inside a `tls { }` block used to be dropped: the block set
        // "TLS is on" and nothing in it was read.
        let transport = parse_agent_transport(
            r#"agent "a" type="waf" {
                grpc "https://waf.internal:50051" {
                    tls {
                        ca-cert "/etc/ca.crt"
                        client-cert "/etc/client.crt"
                        client-key "/etc/client.key"
                    }
                }
            }"#,
        );
        let AgentTransport::Grpc { tls: Some(tls), .. } = transport else {
            panic!("expected grpc transport with tls");
        };
        assert_eq!(tls.ca_cert, Some(PathBuf::from("/etc/ca.crt")));
        assert_eq!(tls.client_cert, Some(PathBuf::from("/etc/client.crt")));
        assert_eq!(tls.client_key, Some(PathBuf::from("/etc/client.key")));
    }

    #[test]
    fn test_agent_tls_insecure_honours_its_value() {
        let insecure = |body: &str| {
            let kdl = format!(r#"agent "a" type="waf" {{ grpc "https://h:1" {{ {body} }} }}"#);
            match parse_agent_transport(&kdl) {
                AgentTransport::Grpc { tls: Some(t), .. } => t.insecure_skip_verify,
                _ => panic!("expected grpc transport with tls"),
            }
        };
        assert!(insecure("tls-insecure"));
        assert!(insecure("tls-insecure #true"));
        assert!(!insecure("tls-insecure #false"));
        assert!(insecure("tls { tls-insecure }"));
    }

    #[test]
    fn test_agent_tls_check_rejects_what_cannot_be_applied() {
        let tls = |body: &str| {
            let kdl = format!(r#"agent "a" type="waf" {{ grpc "https://h:1" {{ {body} }} }}"#);
            match parse_agent_transport(&kdl) {
                AgentTransport::Grpc { tls: Some(t), .. } => t,
                _ => panic!("expected grpc transport with tls"),
            }
        };

        // plaintext address with TLS options
        let err = tls(r#"ca-cert "/x""#)
            .check("http://h:1", false)
            .unwrap_err();
        assert!(err.contains("not https://"), "{err}");

        // verification cannot be skipped
        let err = tls("tls-insecure").check("https://h:1", false).unwrap_err();
        assert!(err.contains("not supported"), "{err}");

        // half an identity
        let err = tls(r#"client-cert "/x""#)
            .check("https://h:1", false)
            .unwrap_err();
        assert!(err.contains("together"), "{err}");

        // missing file
        let err = tls(r#"ca-cert "/nonexistent/ca.crt""#)
            .check("https://h:1", true)
            .unwrap_err();
        assert!(err.contains("not a readable file"), "{err}");

        // fine
        tls(r#"ca-cert "/nonexistent/ca.crt""#)
            .check("https://h:1", false)
            .unwrap();
    }

    #[test]
    fn test_config_validate_rejects_tls_on_plaintext_agent() {
        let kdl = r#"
            system { worker-threads 1 }
            listeners { listener "http" { address "127.0.0.1:8080"; protocol "http" } }
            agents {
                agent "waf" type="waf" {
                    grpc "http://127.0.0.1:50051" { ca-cert "/etc/ca.crt" }
                }
            }
        "#;
        let err = match crate::Config::from_kdl(kdl) {
            Ok(config) => config.validate().unwrap_err().to_string(),
            Err(e) => e.to_string(),
        };
        assert!(
            err.contains("Agent 'waf'") && err.contains("not https://"),
            "{err}"
        );
    }
}
