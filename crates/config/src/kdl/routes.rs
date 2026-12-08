//! Route KDL parsing.

use anyhow::Result;
use std::collections::HashMap;
use std::path::PathBuf;
use tracing::{trace, warn};

use zentinel_common::budget::{
    BudgetPeriod, CostAttributionConfig, InferenceLimitKey, MissingKeyAction, ModelPricing,
    TokenBudgetConfig,
};

use crate::agentic::{
    A2aConfig, McpAudit, McpAuthorization, McpClientAuth, McpClientCredentials, McpConfig,
    McpCredentials, McpUpstream, UninspectableBody, UnknownMethods,
};
use crate::filters::RateLimitKey;
use crate::{kdl::retrypolicy_helper::parse_retry_policy, routes::*};
use zentinel_common::types::ByteSize;

use super::helpers::{
    get_arg_string, get_bool_entry, get_first_arg_string, get_float_entry, get_int_entry,
    get_status_entry, get_string_entry, get_u32_entry, get_u64_entry, get_unique, get_unique_child,
    get_usize_entry, int_setting, node_args, node_value, number_of, property_string,
    reject_repeated, reject_repeated_header_names, reject_repeated_names, status_args,
    string_arg_at, string_args, string_args_of_children, EXPECT_NUMBER,
};

/// Recognized child node names inside a `route` block.
/// Any child node not in this set will produce a warning during parsing.
pub(crate) const RECOGNIZED_ROUTE_CHILDREN: &[&str] = &[
    "matches",
    "priority",
    "upstream",
    "static-files",
    "api-schema",
    "inference",
    "filters",
    "builtin-handler",
    "purge-scope",
    "cache",
    "shadow",
    "waf-enabled",
    "websocket",
    "websocket-inspection",
    "websocket-max-frame-size",
    "fallback",
    "policies",
    "service-type",
    "retry-policy",
    "mcp",
    "a2a",
    "error-pages",
];

/// Parse routes configuration block
pub fn parse_routes(node: &kdl::KdlNode) -> Result<Vec<RouteConfig>> {
    trace!("Parsing routes configuration block");
    let mut routes = Vec::new();

    if let Some(children) = node.children() {
        for child in children.nodes() {
            if child.name().value() == "route" {
                let id = get_first_arg_string(child).ok_or_else(|| {
                    anyhow::anyhow!("Route requires an ID argument, e.g., route \"api\" {{ ... }}")
                })?;

                trace!(route_id = %id, "Parsing route");

                for problem in super::unapplied::route_settings(child, &id) {
                    warn!("{}", problem);
                }

                // Parse matches
                let matches = parse_match_conditions(child)?;

                // Parse priority
                let (priority, problem) = resolve_priority(child, &id)?;
                if let Some(problem) = problem {
                    warn!("{}", problem);
                }

                // Parse upstream
                let upstream = parse_upstream_ref(child)?;

                // Parse static-files
                let static_files = parse_static_file_config_opt(child)?;

                // Parse api-schema
                let api_schema = parse_api_schema_config_opt(child)?;

                // Parse inference config
                let inference = parse_inference_config_opt(child)?;

                // Parse filters
                let filters = parse_route_filter_refs(child)?;

                let retry_policy = get_unique_child(child, "retry-policy")?
                    .map(parse_retry_policy)
                    .transpose()?;

                // Parse builtin-handler
                let (builtin_handler, problem) = resolve_builtin_handler(child, &id)?;
                if let Some(problem) = problem {
                    warn!("{}", problem);
                }

                let purge_scope = parse_purge_scope(child, &id)?;

                // Parse cache configuration
                let cache_config = parse_cache_config_opt(child)?;

                // Parse shadow (traffic mirroring) configuration
                let shadow = parse_shadow_config_opt(child)?;

                // Determine service type
                let (service_type, problem) = resolve_service_type(child, &id)?;
                if let Some(problem) = problem {
                    warn!("{}", problem);
                }

                trace!(
                    route_id = %id,
                    service_type = ?service_type,
                    match_count = matches.len(),
                    filter_count = filters.len(),
                    has_upstream = upstream.is_some(),
                    "Parsed route"
                );

                let (error_pages, problems) =
                    super::error_pages::resolve_error_pages(child, &id, &service_type)?;
                for problem in problems {
                    warn!("{}", problem);
                }

                // Parse policies block (request-headers, response-headers, etc.)
                let (request_headers, response_headers) = parse_route_header_policies(child)?;

                // Warn about unrecognized child nodes
                if let Some(route_children) = child.children() {
                    for child_node in route_children.nodes() {
                        let name = child_node.name().value();
                        if !RECOGNIZED_ROUTE_CHILDREN.contains(&name) {
                            warn!(
                                route_id = %id,
                                directive = %name,
                                "Unrecognized directive in route block (will be ignored). \
                                 Agents must be configured in a top-level \"agents\" block \
                                 and referenced via filters."
                            );
                        }
                    }
                }

                // Every field is spelled out. This used to end in
                // `..RoutePolicies::default()`, which quietly left six of the
                // nine fields at their defaults no matter what the config
                // said — `failure-mode "open"` ran fail-closed, per-route
                // timeouts and rate limits never applied. Adding a field to
                // RoutePolicies should break this line, not slip through it.
                let settings = parse_route_policy_settings(child)?;
                let policies = RoutePolicies {
                    request_headers,
                    response_headers,
                    cache: cache_config,
                    timeout_secs: settings.timeout_secs,
                    max_body_size: settings.max_body_size,
                    rate_limit: settings.rate_limit,
                    failure_mode: settings.failure_mode,
                };

                let websocket_max_frame_size = parse_websocket_max_frame_size(child, &id)?;

                routes.push(RouteConfig {
                    id,
                    priority,
                    matches,
                    upstream,
                    service_type,
                    policies,
                    filters,
                    builtin_handler,
                    purge_scope,
                    waf_enabled: get_bool_entry(child, "waf-enabled")?.unwrap_or(false),
                    retry_policy,
                    static_files,
                    api_schema,
                    inference,
                    mcp: parse_optional_block(child, "mcp", parse_mcp_config)?,
                    a2a: parse_optional_block(child, "a2a", parse_a2a_config)?,
                    error_pages,
                    websocket: get_bool_entry(child, "websocket")?.unwrap_or(false),
                    websocket_inspection: get_bool_entry(child, "websocket-inspection")?
                        .unwrap_or(false),
                    websocket_max_frame_size,
                    shadow,
                    fallback: parse_fallback_config_opt(child)?,
                });
            }
        }
    }

    trace!(route_count = routes.len(), "Finished parsing routes");
    Ok(routes)
}

/// Match condition node names recognized inside a `matches` block, paired
/// with a usage example for error messages.
const VALID_MATCH_CONDITIONS: &[(&str, &str)] = &[
    ("path", "path \"/api/v1/users\""),
    ("path-prefix", "path-prefix \"/api\""),
    ("path-regex", "path-regex \"^/api/v[0-9]+/\""),
    ("host", "host \"example.com\" (or \"*.example.com\")"),
    (
        "header",
        "header \"x-version\" (or header \"x-version\" \"2\")",
    ),
    ("method", "method \"GET\" (or method \"GET\" \"POST\")"),
    (
        "query-param",
        "query-param \"debug\" (or query-param \"debug\" \"true\")",
    ),
];

/// Whether `name` is a condition a `matches` block accepts.
pub(crate) fn is_match_condition(name: &str) -> bool {
    VALID_MATCH_CONDITIONS.iter().any(|(n, _)| *n == name)
}

/// How many leading arguments of a match condition are its own values, before
/// anything after them can only be a mistake.
///
/// `header` and `query-param` take a name and an optional value, so their
/// second argument may legitimately be any string, including one spelled like
/// a condition (`header "x-kind" "path"`). `method` takes a list, but no HTTP
/// method is spelled like a condition, so only its first argument is exempt.
/// The lint uses this to find run-together lines such as
/// `path-prefix "/api" host "a.com"`, where `host` is read as a second argument
/// and dropped.
pub(crate) fn match_condition_own_args(name: &str) -> usize {
    match name {
        "header" | "query-param" => 2,
        _ => 1,
    }
}

/// Build the error for a match condition whose first argument is missing or
/// not a string (e.g. `path-prefix` with no value, or `method 42`).
fn match_condition_value_error(route_id: &str, match_node: &kdl::KdlNode) -> anyhow::Error {
    let name = match_node.name().value();
    let example = VALID_MATCH_CONDITIONS
        .iter()
        .find(|(n, _)| *n == name)
        .map(|(_, ex)| *ex)
        .unwrap_or("path-prefix \"/api\"");
    match match_node.entries().first() {
        Some(entry) => anyhow::anyhow!(
            "Route '{}': match condition '{}' has a non-string value {}.\n\
             Expected a quoted string, e.g., {}",
            route_id,
            name,
            entry.value(),
            example
        ),
        None => anyhow::anyhow!(
            "Route '{}': match condition '{}' is missing its value.\n\
             Expected a quoted string, e.g., {}",
            route_id,
            name,
            example
        ),
    }
}

fn parse_match_conditions(node: &kdl::KdlNode) -> Result<Vec<MatchCondition>> {
    let mut matches = Vec::new();
    // Route ID for error context; parse_routes has already required it.
    let route_id = get_first_arg_string(node).unwrap_or_else(|| "<unnamed>".to_string());

    if let Some(route_children) = node.children() {
        if let Some(matches_node) = get_unique(route_children, "matches")? {
            if let Some(match_children) = matches_node.children() {
                for match_node in match_children.nodes() {
                    let name = match_node.name().value();
                    match name {
                        "path-prefix" => {
                            let prefix = get_first_arg_string(match_node).ok_or_else(|| {
                                match_condition_value_error(&route_id, match_node)
                            })?;
                            matches.push(MatchCondition::PathPrefix(prefix));
                        }
                        "path" => {
                            let path = get_first_arg_string(match_node).ok_or_else(|| {
                                match_condition_value_error(&route_id, match_node)
                            })?;
                            matches.push(MatchCondition::Path(path));
                        }
                        "path-regex" => {
                            let regex = get_first_arg_string(match_node).ok_or_else(|| {
                                match_condition_value_error(&route_id, match_node)
                            })?;
                            matches.push(MatchCondition::PathRegex(regex));
                        }
                        "host" => {
                            let host = get_first_arg_string(match_node).ok_or_else(|| {
                                match_condition_value_error(&route_id, match_node)
                            })?;
                            matches.push(MatchCondition::Host(host));
                        }
                        "header" => {
                            let entries: Vec<_> = match_node.entries().iter().collect();
                            let name = entries
                                .first()
                                .and_then(|e| e.value().as_string())
                                .ok_or_else(|| {
                                    match_condition_value_error(&route_id, match_node)
                                })?;
                            let value = string_arg_at(match_node, 1)?;
                            matches.push(MatchCondition::Header {
                                name: name.to_string(),
                                value,
                            });
                        }
                        "method" => {
                            // `method "GET" "POST"` means either. Only the first
                            // argument used to be read, so the route silently
                            // stopped matching POST; every argument is now kept,
                            // and the matchers already accept any of a list.
                            get_first_arg_string(match_node).ok_or_else(|| {
                                match_condition_value_error(&route_id, match_node)
                            })?;
                            let methods = string_args(match_node)?;
                            matches.push(MatchCondition::Method(methods));
                        }
                        "query-param" => {
                            let entries: Vec<_> = match_node.entries().iter().collect();
                            let name = entries
                                .first()
                                .and_then(|e| e.value().as_string())
                                .ok_or_else(|| {
                                    match_condition_value_error(&route_id, match_node)
                                })?;
                            let value = string_arg_at(match_node, 1)?;
                            matches.push(MatchCondition::QueryParam {
                                name: name.to_string(),
                                value,
                            });
                        }
                        other => {
                            // A silently dropped match condition would make the
                            // route match MORE requests than intended, so a typo
                            // here must be a hard error, not a warning.
                            let valid_names: Vec<&str> =
                                VALID_MATCH_CONDITIONS.iter().map(|(n, _)| *n).collect();
                            let suggestion = super::helpers::did_you_mean(other, &valid_names)
                                .map(|s| format!(" Did you mean '{}'?", s))
                                .unwrap_or_default();
                            return Err(anyhow::anyhow!(
                                "Route '{}': unknown match condition '{}'.{}\n\
                                 Valid match conditions are: {}",
                                route_id,
                                other,
                                suggestion,
                                valid_names.join(", ")
                            ));
                        }
                    }
                }
            }
        }
    }

    Ok(matches)
}

/// Work out a route's priority, and whether its `priority` value was ignored.
///
/// Accepts an integer (`priority 100`) or a named alias, case-insensitively:
/// `"low"`, `"normal"`, `"high"`, `"critical"`. No value means normal.
///
/// Anything that is neither an integer nor one of the aliases — `"urgent"`,
/// `1.5` — falls back to normal. That is kept, because configs carrying such a
/// value have been loading and must keep doing so, but the value comes back as
/// a problem for `zentinel lint` (through `validate::unknown_keys`) instead of
/// vanishing: a route meant to win over its neighbours silently did not.
///
/// # Errors
///
/// A [`DuplicateNode`](super::helpers::DuplicateNode) when `priority` is
/// written more than once.
pub(crate) fn resolve_priority(
    node: &kdl::KdlNode,
    route_id: &str,
) -> Result<(zentinel_common::types::Priority, Option<String>)> {
    use zentinel_common::types::Priority;

    let Some(priority_node) = get_unique_child(node, "priority")? else {
        return Ok((Priority::NORMAL, None));
    };
    let Some(value) = priority_node.entries().first().map(|e| e.value()) else {
        return Ok((Priority::NORMAL, None));
    };

    // Integer form: `priority 100`
    if let Some(n) = value.as_integer() {
        return Ok((Priority(int_setting(priority_node, "priority", n)?), None));
    }

    // Named string alias: `priority "high"`
    let alias = value.as_string().map(str::to_ascii_lowercase);
    // Quoted, as it would be written; KDL's own display drops the quotes.
    let written = match value.as_string() {
        Some(s) => format!("\"{s}\""),
        None => value.to_string(),
    };
    Ok(match alias.as_deref() {
        Some("critical") => (Priority::CRITICAL, None),
        Some("high") => (Priority::HIGH, None),
        Some("low") => (Priority::LOW, None),
        Some("normal") => (Priority::NORMAL, None),
        _ => (
            Priority::NORMAL,
            Some(format!(
                "'priority {}' on route '{}' is not a priority (low, normal, high, critical, \
                 or an integer) and is being ignored; the route has normal priority.",
                written, route_id
            )),
        ),
    })
}

fn parse_upstream_ref(node: &kdl::KdlNode) -> Result<Option<String>> {
    get_string_entry(node, "upstream")
}

/// Every name `parse_builtin_handler` accepts, for messages and suggestions.
const BUILTIN_HANDLER_NAMES: &[&str] = &[
    "status",
    "health",
    "metrics",
    "not-found",
    "config",
    "upstreams",
    "cache-purge",
    "cache-stats",
];

/// Work out a route's builtin handler, and whether its `builtin-handler` value
/// was ignored.
///
/// A name that is not a handler leaves the route without one, so it is served
/// as a plain web route — usually with no upstream, so every request fails.
/// Loading such a config keeps working, as it always has; the problem goes to
/// `zentinel lint` through `validate::unknown_keys`.
///
/// # Errors
///
/// A [`DuplicateNode`](super::helpers::DuplicateNode) when `builtin-handler` is
/// written more than once.
pub(crate) fn resolve_builtin_handler(
    node: &kdl::KdlNode,
    route_id: &str,
) -> Result<(Option<BuiltinHandler>, Option<String>)> {
    let Some(name) = get_string_entry(node, "builtin-handler")? else {
        return Ok((None, None));
    };
    if let Some(handler) = parse_builtin_handler(&name) {
        return Ok((Some(handler), None));
    }
    let suggestion = super::helpers::did_you_mean(&name, BUILTIN_HANDLER_NAMES)
        .map(|s| format!(" Did you mean '{}'?", s))
        .unwrap_or_default();
    Ok((
        None,
        Some(format!(
            "'builtin-handler \"{}\"' on route '{}' is not a builtin handler ({}) and is \
             being ignored.{}",
            name,
            route_id,
            BUILTIN_HANDLER_NAMES.join(", "),
            suggestion
        )),
    ))
}

fn parse_builtin_handler(name: &str) -> Option<BuiltinHandler> {
    match name {
        "status" => Some(BuiltinHandler::Status),
        "health" => Some(BuiltinHandler::Health),
        "metrics" => Some(BuiltinHandler::Metrics),
        "not-found" | "not_found" => Some(BuiltinHandler::NotFound),
        "config" => Some(BuiltinHandler::Config),
        "upstreams" => Some(BuiltinHandler::Upstreams),
        "cache-purge" | "cache_purge" => Some(BuiltinHandler::CachePurge),
        "cache-stats" | "cache_stats" => Some(BuiltinHandler::CacheStats),
        _ => None,
    }
}

/// Parse a route's `purge-scope`: `"namespace"` or `"all"`.
///
/// Whether the route is a `cache-purge` route is checked in validation, so
/// that a JSON or TOML configuration is checked the same way.
///
/// # Errors
///
/// Returns an error when the node is written more than once, or is not followed
/// by exactly one of the two values. It is not a list of namespaces, so
/// `purge-scope "all" "shop"` is refused instead of read as `"all"`.
fn parse_purge_scope(route: &kdl::KdlNode, route_id: &str) -> Result<Option<PurgeScope>> {
    let Some(node) = get_unique_child(route, "purge-scope")? else {
        return Ok(None);
    };
    let values = string_args(node)?;
    match values.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["namespace"] => Ok(Some(PurgeScope::Namespace)),
        ["all"] => Ok(Some(PurgeScope::All)),
        _ => Err(anyhow::anyhow!(
            "Route '{route_id}': purge-scope takes one value, \"namespace\" (the default: the \
             namespace or service the route is in) or \"all\" (every namespace and the top \
             level), not '{}'",
            node.to_string().trim()
        )),
    }
}

/// Work out a route's service type, and whether its `service-type` was ignored.
///
/// The type is implied by the route's blocks: `static-files`, a recognised
/// `builtin-handler`, `api-schema` or `inference`, and `web` otherwise. For a
/// long time that was all, and `service-type` was accepted and never read: a
/// route documented as `service-type "api"` served HTML error pages.
///
/// An explicit value now applies where the blocks allow it. `api` needs no
/// block, since it only changes how the route responds. A value that is not a
/// type, or that the blocks contradict, keeps the implied type and comes back
/// as a problem: logged at load, and reported by `zentinel lint` through
/// `validate::unknown_keys`. It is not an error, because configs that carried
/// such a value have been loading fine and must keep doing so.
///
/// # Errors
///
/// A [`DuplicateNode`](super::helpers::DuplicateNode) when `service-type` or
/// `builtin-handler` is written more than once.
pub(crate) fn resolve_service_type(
    node: &kdl::KdlNode,
    route_id: &str,
) -> Result<(ServiceType, Option<String>)> {
    // Only whether the block is there; a block written twice is refused where
    // its own parser reads it.
    let has = |name: &str| {
        node.children()
            .is_some_and(|c| c.nodes().iter().any(|n| n.name().value() == name))
    };
    let implied = if has("static-files") {
        ServiceType::Static
    } else if get_string_entry(node, "builtin-handler")?
        .and_then(|s| parse_builtin_handler(&s))
        .is_some()
    {
        ServiceType::Builtin
    } else if has("api-schema") {
        ServiceType::Api
    } else if has("inference") {
        ServiceType::Inference
    } else {
        ServiceType::Web
    };

    let Some(value) = get_string_entry(node, "service-type")? else {
        return Ok((implied, None));
    };

    let explicit = match value.as_str() {
        "web" => ServiceType::Web,
        "api" => ServiceType::Api,
        "static" => ServiceType::Static,
        "builtin" => ServiceType::Builtin,
        "inference" => ServiceType::Inference,
        _ => {
            return Ok((
                implied,
                Some(format!(
                    "'service-type \"{}\"' on route '{}' is not a service type (web, api, \
                     static, builtin, inference) and is being ignored.",
                    value, route_id
                )),
            ))
        }
    };

    if explicit == implied || (explicit == ServiceType::Api && implied == ServiceType::Web) {
        return Ok((explicit, None));
    }

    let requirement = match explicit {
        ServiceType::Static => "needs a static-files block",
        ServiceType::Builtin => "needs a builtin-handler",
        ServiceType::Inference => "needs an inference block",
        ServiceType::Web | ServiceType::Api => {
            "cannot apply to a route with static-files, a builtin-handler or inference"
        }
    };
    let problem = format!(
        "'service-type \"{}\"' on route '{}' {}; the route is served as '{}' and the \
         setting is being ignored.",
        value,
        route_id,
        requirement,
        format!("{:?}", implied).to_lowercase()
    );
    Ok((implied, Some(problem)))
}

fn parse_static_file_config_opt(node: &kdl::KdlNode) -> Result<Option<StaticFileConfig>> {
    if let Some(route_children) = node.children() {
        if let Some(static_node) = get_unique(route_children, "static-files")? {
            return Ok(Some(parse_static_file_config(static_node)?));
        }
    }
    Ok(None)
}

fn parse_route_filter_refs(node: &kdl::KdlNode) -> Result<Vec<String>> {
    let mut filter_ids = Vec::new();

    if let Some(route_children) = node.children() {
        if let Some(filters_node) = get_unique(route_children, "filters")? {
            filter_ids.extend(string_args(filters_node)?);
        }
    }

    Ok(filter_ids)
}

/// Parse route-level header policies from the `policies` block.
///
/// Example KDL:
/// ```kdl
/// policies {
///     request-headers {
///         rename {
///             X-Old-Name "X-New-Name"
///         }
///         set {
///             X-Custom "value"
///         }
///         add {
///             X-Extra "extra"
///         }
///         remove "X-Internal"
///     }
///     response-headers {
///         set {
///             X-Powered-By "Zentinel"
///         }
///     }
/// }
/// ```
/// The settings a `policies` block can carry beyond header rewriting and
/// caching, which are parsed separately.
struct RoutePolicySettings {
    timeout_secs: Option<u64>,
    max_body_size: Option<ByteSize>,
    rate_limit: Option<RateLimitPolicy>,
    failure_mode: FailureMode,
}

/// Parse the `policies` block of a route.
///
/// Absent `policies`, or a `policies` block that sets none of these, yields
/// defaults — notably `failure_mode: Closed`, which is the safe direction: a
/// route only becomes fail-open when its config asks for it in as many words.
/// Parse an optional named child block through a parser function.
fn parse_optional_block<T>(
    node: &kdl::KdlNode,
    name: &str,
    parse: impl Fn(&kdl::KdlNode) -> Result<T>,
) -> Result<Option<T>> {
    get_unique_child(node, name)?.map(parse).transpose()
}

/// Parse the `upstreams` block inside `mcp`.
///
/// ```kdl
/// upstreams {
///     upstream "docs" prefix="docs"
///     upstream "warehouse" prefix="warehouse" path="/mcp" {
///         credentials { bearer-env "WAREHOUSE_MCP_TOKEN" }
///     }
/// }
/// ```
fn parse_mcp_upstreams(node: &kdl::KdlNode) -> Result<Vec<McpUpstream>> {
    let mut out: Vec<McpUpstream> = Vec::new();

    let Some(children) = node.children() else {
        return Ok(out);
    };

    for child in children.nodes() {
        if child.name().value() != "upstream" {
            return Err(anyhow::anyhow!(
                "Unknown node '{}' in mcp upstreams block. Expected 'upstream'",
                child.name().value()
            ));
        }

        let upstream = get_first_arg_string(child).ok_or_else(|| {
            anyhow::anyhow!("mcp upstream needs a name: upstream \"docs\" prefix=\"docs\"")
        })?;

        // Required, never derived from the upstream name. A tool's name is what
        // a model reasons about; deriving it would rename every tool when an
        // upstream is renamed.
        let prefix = property_string(child, "prefix")?.ok_or_else(|| {
            anyhow::anyhow!(
                "mcp upstream '{upstream}' needs a prefix: upstream \"{upstream}\" prefix=\"...\""
            )
        })?;

        if prefix.contains('.') {
            return Err(anyhow::anyhow!(
                "mcp upstream '{upstream}' prefix '{prefix}' contains '.', which separates a \
                 prefix from a tool name and would make routing ambiguous"
            ));
        }
        if prefix.is_empty() {
            return Err(anyhow::anyhow!(
                "mcp upstream '{upstream}' has an empty prefix"
            ));
        }
        if let Some(clash) = out.iter().find(|u| u.prefix == prefix) {
            return Err(anyhow::anyhow!(
                "mcp upstreams '{}' and '{upstream}' share the prefix '{prefix}'; every tool \
                 from one would be indistinguishable from the other's",
                clash.upstream
            ));
        }

        let mut credentials = None;
        if let Some(settings) = child.children() {
            reject_repeated(settings, |name| name == "credentials")?;
            for setting in settings.nodes() {
                match setting.name().value() {
                    "credentials" => credentials = Some(parse_mcp_credentials(setting)?),
                    other => {
                        return Err(anyhow::anyhow!(
                            "Unknown setting '{other}' in mcp upstream '{upstream}'. Valid \
                             settings: credentials"
                        ))
                    }
                }
            }
        }

        out.push(McpUpstream {
            path: property_string(child, "path")?.unwrap_or_else(|| "/".to_string()),
            upstream,
            prefix,
            credentials,
        });
    }

    Ok(out)
}

/// Parse a route's `mcp` block.
///
/// ```kdl
/// mcp {
///     require-validated-version #true   // omit to also accept 2025-03-26..2025-11-25
///     filter-tool-list #true
///     on-uninspectable-body "deny"
///     methods {
///         allow "tools/call" "tools/list"
///         deny "resources/read"
///     }
///     tools {
///         allow "get_weather" "search_docs"
///         deny "execute_sql"
///     }
///     audit {
///         arguments "hash"   // "none" (default), "size" or "hash"
///     }
///     credentials {
///         bearer-file "/run/secrets/mcp-token"   // or bearer-env "VAR"
///     }
/// }
/// ```
fn parse_mcp_config(node: &kdl::KdlNode) -> Result<McpConfig> {
    let mut config = McpConfig {
        // Left unset unless written: unset accepts the published revisions,
        // `#true` only 2026-07-28 and later, `#false` anything.
        require_validated_version: get_bool_entry(node, "require-validated-version")?,
        ..McpConfig::default()
    };

    if let Some(value) = get_bool_entry(node, "validate-param-headers")? {
        config.validate_param_headers = value;
    }

    if let Some(value) = get_bool_entry(node, "filter-tool-list")? {
        config.filter_tool_list = value;
    }

    config.session_key = get_string_entry(node, "session-key")?;

    config.on_uninspectable_body = match get_string_entry(node, "on-uninspectable-body")?.as_deref()
    {
        None => UninspectableBody::default(),
        Some("deny") => UninspectableBody::Deny,
        Some("allow") => UninspectableBody::Allow,
        Some(other) => {
            return Err(anyhow::anyhow!(
                "Unknown on-uninspectable-body '{other}'. Valid values: deny, allow"
            ))
        }
    };

    if let Some(children) = node.children() {
        reject_repeated(children, |name| {
            matches!(
                name,
                "methods" | "tools" | "upstreams" | "authorization" | "audit" | "credentials"
            )
        })?;
        for child in children.nodes() {
            match child.name().value() {
                "methods" => {
                    let (allow, deny) = parse_allow_deny(child)?;
                    config.allowed_methods = allow;
                    config.denied_methods = deny;
                }
                "tools" => {
                    let (allow, deny) = parse_allow_deny(child)?;
                    config.allowed_tools = allow;
                    config.denied_tools = deny;
                }
                "upstreams" => {
                    config.upstreams = parse_mcp_upstreams(child)?;
                }
                "authorization" => {
                    config.authorization = Some(parse_mcp_authorization(child)?);
                }
                "audit" => {
                    config.audit = parse_mcp_audit(child)?;
                }
                "grant" => {
                    config.grants.push(parse_mcp_grant(child)?);
                }
                "credentials" => {
                    config.credentials = Some(parse_mcp_credentials(child)?);
                }
                // Scalars already read above; anything else is a mistake worth
                // naming, since a silently ignored key in a security policy is
                // how a policy stops applying without anyone noticing.
                "require-validated-version"
                | "validate-param-headers"
                | "filter-tool-list"
                | "session-key"
                | "on-uninspectable-body" => {}
                other => {
                    return Err(anyhow::anyhow!(
                        "Unknown setting '{other}' in mcp block. Valid settings: \
                         require-validated-version, validate-param-headers, filter-tool-list, \
                         session-key, on-uninspectable-body, methods, tools, upstreams, \
                         authorization, audit, grant, credentials"
                    ))
                }
            }
        }
    }

    // After the loop: a grant may be written before the `authorization` it
    // depends on.
    config.validate_grants().map_err(|e| anyhow::anyhow!(e))?;
    config
        .validate_credentials()
        .map_err(|e| anyhow::anyhow!(e))?;

    Ok(config)
}

/// Settings an `mcp { credentials { } }` block takes.
const MCP_CREDENTIALS_KEYS: &[&str] = &["bearer-env", "bearer-file", "client-credentials"];

/// Settings a `credentials { client-credentials { } }` block takes.
const MCP_CLIENT_CREDENTIALS_KEYS: &[&str] = &[
    "token-endpoint",
    "client-id",
    "client-secret-env",
    "client-secret-file",
    "scope",
    "resource",
    "client-auth",
];

/// Parse a `credentials` block, of a route's `mcp` block or of one of its
/// `upstreams` entries.
///
/// ```kdl
/// credentials { bearer-env "GITHUB_MCP_TOKEN" }
/// credentials { bearer-file "/run/secrets/mcp-token" }
/// credentials {
///     client-credentials {
///         token-endpoint "https://auth.example.com/oauth/token"
///         client-id "zentinel-gw"
///         client-secret-env "GW_CLIENT_SECRET"   // or client-secret-file
///         scope "mcp:call"                       // optional, repeatable
///         resource "https://github-mcp.internal/mcp" // optional
///         client-auth "basic"                    // or "post"
///     }
/// }
/// ```
///
/// Only where the secret is read from is parsed here; the proxy reads it.
/// The checks on the values are [`McpCredentials::validate`], shared with
/// JSON and TOML configurations.
fn parse_mcp_credentials(node: &kdl::KdlNode) -> Result<McpCredentials> {
    if node.entries().iter().next().is_some() {
        return Err(anyhow::anyhow!(
            "mcp credentials take a block of settings, not values on the same line: \
             credentials {{ bearer-env \"VAR\" }}"
        ));
    }
    let mut client_credentials = None;
    if let Some(children) = node.children() {
        reject_repeated(children, |name| name == "client-credentials")?;
        for child in children.nodes() {
            let name = child.name().value();
            if !MCP_CREDENTIALS_KEYS.contains(&name) {
                return Err(anyhow::anyhow!(
                    "Unknown setting '{name}' in mcp credentials block. Valid settings: {}",
                    MCP_CREDENTIALS_KEYS.join(", ")
                ));
            }
            if name == "client-credentials" {
                client_credentials = Some(parse_mcp_client_credentials(child)?);
            }
        }
    }
    let credentials = McpCredentials {
        bearer_env: get_string_entry(node, "bearer-env")?,
        bearer_file: get_string_entry(node, "bearer-file")?.map(PathBuf::from),
        client_credentials,
    };
    credentials.validate().map_err(|e| anyhow::anyhow!(e))?;
    Ok(credentials)
}

/// Parse the `client-credentials` block of a `credentials` block.
fn parse_mcp_client_credentials(node: &kdl::KdlNode) -> Result<McpClientCredentials> {
    if node.entries().iter().next().is_some() {
        return Err(anyhow::anyhow!(
            "mcp credentials client-credentials takes a block of settings: \
             client-credentials {{ token-endpoint \"https://...\" ... }}"
        ));
    }
    if let Some(children) = node.children() {
        for child in children.nodes() {
            let name = child.name().value();
            if !MCP_CLIENT_CREDENTIALS_KEYS.contains(&name) {
                return Err(anyhow::anyhow!(
                    "Unknown setting '{name}' in mcp credentials client-credentials block. \
                     Valid settings: {}",
                    MCP_CLIENT_CREDENTIALS_KEYS.join(", ")
                ));
            }
        }
    }
    let client_auth = match get_string_entry(node, "client-auth")?.as_deref() {
        None | Some("basic") => McpClientAuth::Basic,
        Some("post") => McpClientAuth::Post,
        Some(other) => {
            return Err(anyhow::anyhow!(
                "Unknown client-auth '{other}' in mcp credentials client-credentials. Valid \
                 values: basic, post"
            ))
        }
    };
    Ok(McpClientCredentials {
        token_endpoint: get_string_entry(node, "token-endpoint")?.unwrap_or_default(),
        client_id: get_string_entry(node, "client-id")?.unwrap_or_default(),
        client_secret_env: get_string_entry(node, "client-secret-env")?,
        client_secret_file: get_string_entry(node, "client-secret-file")?.map(PathBuf::from),
        scopes: string_args_of_children(node, "scope")?,
        resource: get_string_entry(node, "resource")?,
        client_auth,
    })
}

/// Settings an `mcp { audit { } }` block takes.
const MCP_AUDIT_KEYS: &[&str] = &["arguments"];

/// Parse the `audit` block of a route's `mcp` block.
///
/// ```kdl
/// audit {
///     arguments "hash"   // "none" (default), "size" or "hash"
/// }
/// ```
///
/// The value is checked by the same `FromStr` a JSON or TOML configuration's
/// is deserialized against, so every format accepts the same values.
fn parse_mcp_audit(node: &kdl::KdlNode) -> Result<McpAudit> {
    if node.entries().iter().next().is_some() {
        return Err(anyhow::anyhow!(
            "mcp audit takes a block of settings, not values on the same line"
        ));
    }
    if let Some(children) = node.children() {
        for child in children.nodes() {
            let name = child.name().value();
            if !MCP_AUDIT_KEYS.contains(&name) {
                return Err(anyhow::anyhow!(
                    "Unknown setting '{name}' in mcp audit block. Valid settings: {}",
                    MCP_AUDIT_KEYS.join(", ")
                ));
            }
        }
    }
    let mut audit = McpAudit::default();
    if let Some(value) = get_string_entry(node, "arguments")? {
        audit.arguments = value.parse().map_err(|e: String| anyhow::anyhow!(e))?;
    }
    Ok(audit)
}

/// Parse one `grant` of a route's `mcp` block.
///
/// ```kdl
/// grant scope="mcp:call" {
///     methods { allow "tools/call" "tools/list" }
///     tools { allow "search" "fetch"; deny "deploy" }
/// }
/// grant client="https://app.example.com/client.json" { tools { deny "deploy" } }
/// grant subject="ops-bot" { tools { allow "deploy" } }
/// ```
///
/// The checks on the values are [`McpConfig::validate_grants`], shared with
/// JSON and TOML configurations.
fn parse_mcp_grant(node: &kdl::KdlNode) -> Result<crate::agentic::McpGrant> {
    let mut grant = crate::agentic::McpGrant::default();
    for entry in node.entries() {
        let value = || {
            entry
                .value()
                .as_string()
                .map(str::to_string)
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "mcp grant {}= takes a string",
                        entry.name().map_or("", |n| n.value())
                    )
                })
        };
        let slot = match entry.name().map(|n| n.value()) {
            Some("scope") => &mut grant.scope,
            Some("client") => &mut grant.client,
            Some("subject") => &mut grant.subject,
            Some(other) => {
                return Err(anyhow::anyhow!(
                    "Unknown mcp grant property '{other}'. A grant matches by one of scope=, \
                     client= or subject="
                ))
            }
            None => {
                return Err(anyhow::anyhow!(
                    "mcp grant takes its match as a property: grant scope=\"mcp:call\" {{ ... }}"
                ))
            }
        };
        if slot.is_some() {
            return Err(anyhow::anyhow!(
                "each mcp grant matches by exactly one of scope=, client= or subject="
            ));
        }
        *slot = Some(value()?);
    }
    if let Some(children) = node.children() {
        reject_repeated(children, |name| matches!(name, "methods" | "tools"))?;
        for child in children.nodes() {
            match child.name().value() {
                "methods" => {
                    (grant.allowed_methods, grant.denied_methods) = parse_allow_deny(child)?;
                }
                "tools" => {
                    (grant.allowed_tools, grant.denied_tools) = parse_allow_deny(child)?;
                }
                other => {
                    return Err(anyhow::anyhow!(
                        "Unknown setting '{other}' in mcp grant {}. Valid settings: methods, tools",
                        grant.selector()
                    ))
                }
            }
        }
    }
    Ok(grant)
}

/// Settings an `mcp { authorization { } }` block takes.
const MCP_AUTHORIZATION_KEYS: &[&str] = &[
    "resource",
    "authorization-server",
    "issuer",
    "jwks-uri",
    "algorithms",
    "leeway-secs",
    "scopes-supported",
    "challenge-scope",
    "require-at-jwt-typ",
];

/// Parse the `authorization` block of a route's `mcp` block.
///
/// ```kdl
/// authorization {
///     resource "https://gw.example.com/mcp"
///     authorization-server "https://auth.example.com"
///     issuer "https://auth.example.com"            // default: the only server
///     jwks-uri "https://auth.example.com/jwks.json"
///     algorithms "RS256" "ES256" "EdDSA"           // default: all supported
///     leeway-secs 60
///     scopes-supported "mcp:read" "mcp:call"
///     challenge-scope "mcp:read"
///     require-at-jwt-typ #true                     // RFC 9068 `typ`
/// }
/// ```
///
/// Reads the block and fills the defaults; the checks on the values are
/// [`McpAuthorization::validate`], shared with JSON and TOML configurations.
fn parse_mcp_authorization(node: &kdl::KdlNode) -> Result<McpAuthorization> {
    use crate::agentic::{
        DEFAULT_AUTH_LEEWAY_SECS, MAX_AUTH_LEEWAY_SECS, SUPPORTED_JWT_ALGORITHMS,
    };

    if let Some(children) = node.children() {
        reject_repeated(children, |name| {
            name != "authorization-server" && name != "scopes-supported" && name != "algorithms"
        })?;
        for child in children.nodes() {
            let name = child.name().value();
            if !MCP_AUTHORIZATION_KEYS.contains(&name) {
                return Err(anyhow::anyhow!(
                    "Unknown setting '{name}' in mcp authorization block. Valid settings: {}",
                    MCP_AUTHORIZATION_KEYS.join(", ")
                ));
            }
        }
    }
    if node.entries().iter().next().is_some() {
        return Err(anyhow::anyhow!(
            "mcp authorization takes a block of settings, not values on the same line"
        ));
    }

    let resource = get_string_entry(node, "resource")?.ok_or_else(|| {
        anyhow::anyhow!(
            "mcp authorization needs a resource: the URL clients use to reach this route, \
             e.g. resource \"https://gw.example.com/mcp\""
        )
    })?;

    let authorization_servers = string_args_of_children(node, "authorization-server")?;
    if authorization_servers.is_empty() {
        return Err(anyhow::anyhow!(
            "mcp authorization needs at least one authorization-server"
        ));
    }

    let issuer = match get_string_entry(node, "issuer")? {
        Some(issuer) => issuer,
        None if authorization_servers.len() == 1 => authorization_servers[0].clone(),
        None => {
            return Err(anyhow::anyhow!(
                "mcp authorization lists {} authorization servers and so needs an issuer: \
                 the 'iss' every token must carry",
                authorization_servers.len()
            ))
        }
    };

    let jwks_uri = get_string_entry(node, "jwks-uri")?.ok_or_else(|| {
        anyhow::anyhow!(
            "mcp authorization needs a jwks-uri: where the issuer publishes its signing keys"
        )
    })?;

    let written = string_args_of_children(node, "algorithms")?;
    let algorithms = if written.is_empty() && get_unique_child(node, "algorithms")?.is_none() {
        SUPPORTED_JWT_ALGORITHMS
            .iter()
            .map(|a| a.to_string())
            .collect()
    } else {
        let mut algorithms: Vec<String> = Vec::new();
        for alg in written {
            if !algorithms.contains(&alg) {
                algorithms.push(alg);
            }
        }
        algorithms
    };

    let leeway_secs = match get_int_entry(node, "leeway-secs")? {
        None => DEFAULT_AUTH_LEEWAY_SECS,
        Some(value) => {
            let leeway = get_unique_child(node, "leeway-secs")?.unwrap_or(node);
            super::helpers::int_setting_in(
                leeway,
                "leeway-secs",
                value,
                0,
                i128::from(MAX_AUTH_LEEWAY_SECS),
            )?
        }
    };

    let auth = McpAuthorization {
        resource,
        authorization_servers,
        issuer,
        jwks_uri,
        algorithms,
        leeway_secs,
        scopes_supported: string_args_of_children(node, "scopes-supported")?,
        challenge_scope: get_string_entry(node, "challenge-scope")?,
        require_at_jwt_typ: get_bool_entry(node, "require-at-jwt-typ")?.unwrap_or(true),
    };
    auth.validate().map_err(|e| anyhow::anyhow!(e))?;
    Ok(auth)
}

/// Parse a route's `a2a` block.
///
/// ```kdl
/// a2a {
///     unknown-methods "allow"
///     on-uninspectable-body "deny"
///     filter-agent-card #true
///     agent-card-url "https://agents.example.com/a2a"
///     methods {
///         allow "GetTask" "ListTasks"
///         deny "CancelTask"
///     }
/// }
/// ```
///
/// `deny-uninspectable-body #true|#false`, the earlier spelling of
/// `on-uninspectable-body`, is still read; writing both is an error.
fn parse_a2a_config(node: &kdl::KdlNode) -> Result<A2aConfig> {
    let mut config = A2aConfig::default();

    let on_uninspectable = get_string_entry(node, "on-uninspectable-body")?;
    let deny_uninspectable = get_bool_entry(node, "deny-uninspectable-body")?;
    config.on_uninspectable_body = match (on_uninspectable.as_deref(), deny_uninspectable) {
        (Some(_), Some(_)) => {
            return Err(anyhow::anyhow!(
                "a2a block sets both on-uninspectable-body and deny-uninspectable-body; \
                 keep on-uninspectable-body"
            ))
        }
        (None, None) => UninspectableBody::default(),
        (None, Some(true)) => UninspectableBody::Deny,
        (None, Some(false)) => UninspectableBody::Allow,
        (Some("deny"), None) => UninspectableBody::Deny,
        (Some("allow"), None) => UninspectableBody::Allow,
        (Some(other), None) => {
            return Err(anyhow::anyhow!(
                "Unknown on-uninspectable-body '{other}'. Valid values: deny, allow"
            ))
        }
    };

    config.unknown_methods = match get_string_entry(node, "unknown-methods")?.as_deref() {
        None => UnknownMethods::default(),
        Some("allow") => UnknownMethods::Allow,
        Some("deny") => UnknownMethods::Deny,
        Some(other) => {
            return Err(anyhow::anyhow!(
                "Unknown unknown-methods '{other}'. Valid values: allow, deny"
            ))
        }
    };

    if let Some(value) = get_bool_entry(node, "filter-agent-card")? {
        config.filter_agent_card = value;
    }

    if let Some(url) = get_string_entry(node, "agent-card-url")? {
        // The card is read by clients to learn where to send requests, so a
        // value that is not an absolute http(s) URL would break every client
        // that trusts it. Better refused at load than discovered in traffic.
        let lower = url.to_ascii_lowercase();
        if !(lower.starts_with("https://") || lower.starts_with("http://"))
            || url.len() <= "https://".len()
        {
            return Err(anyhow::anyhow!(
                "a2a agent-card-url '{url}' is not an absolute http:// or https:// URL"
            ));
        }
        config.agent_card_url = Some(url);
    }

    if let Some(children) = node.children() {
        reject_repeated(children, |name| name == "methods")?;
        for child in children.nodes() {
            match child.name().value() {
                "methods" => {
                    let (allow, deny) = parse_allow_deny(child)?;
                    config.allowed_methods = allow;
                    config.denied_methods = deny;
                }
                "unknown-methods"
                | "on-uninspectable-body"
                | "deny-uninspectable-body"
                | "filter-agent-card"
                | "agent-card-url" => {}
                other => {
                    return Err(anyhow::anyhow!(
                        "Unknown setting '{other}' in a2a block. Valid settings: \
                         unknown-methods, on-uninspectable-body, filter-agent-card, \
                         agent-card-url, methods"
                    ))
                }
            }
        }
    }

    Ok(config)
}

/// Read `allow` and `deny` lists from a block.
///
/// Both take any number of string arguments. An `allow` with no entries is an
/// error rather than an empty allowlist: an empty allowlist means "unrestricted"
/// everywhere else in this config, so writing `allow` and getting the opposite
/// of a restriction is precisely the surprise worth refusing.
fn parse_allow_deny(node: &kdl::KdlNode) -> Result<(Vec<String>, Vec<String>)> {
    let mut allow = Vec::new();
    let mut deny = Vec::new();

    let Some(children) = node.children() else {
        return Ok((allow, deny));
    };

    for child in children.nodes() {
        match child.name().value() {
            "allow" => {
                let values = string_args(child)?;
                if values.is_empty() {
                    return Err(anyhow::anyhow!(
                        "'allow' with no entries would be read as no allowlist at all, \
                         permitting everything. Remove the line, or list what is permitted."
                    ));
                }
                allow.extend(values);
            }
            "deny" => {
                let values = string_args(child)?;
                if values.is_empty() {
                    return Err(anyhow::anyhow!("'deny' needs at least one entry"));
                }
                deny.extend(values);
            }
            other => {
                return Err(anyhow::anyhow!(
                    "Unknown entry '{other}'; expected 'allow' or 'deny'"
                ))
            }
        }
    }

    Ok((allow, deny))
}

fn parse_route_policy_settings(route: &kdl::KdlNode) -> Result<RoutePolicySettings> {
    let Some(policies) = get_unique_child(route, "policies")? else {
        return Ok(RoutePolicySettings {
            timeout_secs: None,
            max_body_size: None,
            rate_limit: None,
            failure_mode: FailureMode::default(),
        });
    };

    let timeout_secs = get_u64_entry(policies, "timeout-secs")?;

    // Accepts both `max-body-size "10MB"` and a plain byte count.
    enum Size {
        Text(String),
        Bytes(i128),
    }
    let max_body_size = match get_unique_child(policies, "max-body-size")? {
        None => None,
        Some(node) => match node_value(
            node,
            "a size: an integer number of bytes, or a string such as \"10MB\"",
            |v| match v.as_string() {
                Some(s) => Some(Size::Text(s.to_string())),
                None => v.as_integer().map(Size::Bytes),
            },
        )? {
            None => None,
            Some(Size::Text(s)) => Some(
                s.parse::<ByteSize>()
                    .map_err(|e| anyhow::anyhow!("Invalid max-body-size '{s}': {e}"))?,
            ),
            Some(Size::Bytes(v)) => Some(ByteSize(int_setting(node, "max-body-size", v)?)),
        },
    };

    let failure_mode = match get_string_entry(policies, "failure-mode")?.as_deref() {
        Some("open") => FailureMode::Open,
        Some("closed") => FailureMode::Closed,
        None => FailureMode::default(),
        Some(other) => {
            return Err(anyhow::anyhow!(
                "Unknown failure-mode '{other}'. Valid modes: open, closed"
            ))
        }
    };

    let rate_limit = get_unique_child(policies, "rate-limit")?
        .map(parse_route_rate_limit)
        .transpose()?;

    Ok(RoutePolicySettings {
        timeout_secs,
        max_body_size,
        rate_limit,
        failure_mode,
    })
}

/// Parse a route's `websocket-max-frame-size`: a byte count (`4194304`) or a
/// size string (`"4MB"`), as for `max-body-size`. Absent means the default.
///
/// Whether the value is within bounds is checked in validation, so that a
/// route built in code is checked the same way.
///
/// # Errors
///
/// Returns an error when the node is written more than once, or when its value
/// is not a byte count or a size.
fn parse_websocket_max_frame_size(route: &kdl::KdlNode, route_id: &str) -> Result<usize> {
    let Some(node) = get_unique_child(route, "websocket-max-frame-size")? else {
        return Ok(DEFAULT_WEBSOCKET_MAX_FRAME_SIZE);
    };
    let value = node.entries().first().map(|entry| entry.value());
    if let Some(text) = value.and_then(|v| v.as_string()) {
        return text.parse::<ByteSize>().map(|size| size.0).map_err(|e| {
            anyhow::anyhow!("Route '{route_id}': invalid websocket-max-frame-size '{text}': {e}")
        });
    }
    value
        .and_then(|v| v.as_integer())
        .and_then(|bytes| usize::try_from(bytes).ok())
        .ok_or_else(|| {
            anyhow::anyhow!(
                "Route '{route_id}': websocket-max-frame-size must be a byte count or a \
                 size such as \"4MB\", e.g. websocket-max-frame-size \"4MB\""
            )
        })
}

/// Parse a route-level `rate-limit` block.
fn parse_route_rate_limit(node: &kdl::KdlNode) -> Result<RateLimitPolicy> {
    let requests_per_second = get_u32_entry(node, "requests-per-second")?.ok_or_else(|| {
        anyhow::anyhow!(
            "Route rate-limit requires 'requests-per-second', e.g. requests-per-second 100"
        )
    })?;

    // A burst below the sustained rate would throttle below the configured
    // rate, which is never what an operator means by "burst".
    let burst = get_u32_entry(node, "burst")?.unwrap_or(requests_per_second);

    let key = match get_string_entry(node, "key")?.as_deref() {
        None => RateLimitKey::default(),
        // Both separators are accepted: the shipped config writes
        // `key "client_ip"` while the filter-level parser documents
        // `client-ip`, and silently resolving a mismatch to the default is
        // how these settings go missing in the first place.
        Some("client-ip") | Some("client_ip") => RateLimitKey::ClientIp,
        Some("path") => RateLimitKey::Path,
        Some("route") => RateLimitKey::Route,
        Some("client-ip-and-path") | Some("client_ip_and_path") => RateLimitKey::ClientIpAndPath,
        Some(header) if header.starts_with("header:") => {
            let name = header.trim_start_matches("header:").trim();
            if name.is_empty() {
                return Err(anyhow::anyhow!(
                    "Rate limit key 'header:' needs a header name, e.g. key \"header:X-API-Key\""
                ));
            }
            RateLimitKey::Header(name.to_string())
        }
        Some(other) => {
            return Err(anyhow::anyhow!(
                "Unknown rate limit key '{other}'. Valid keys: client-ip, path, route, \
                 client-ip-and-path, or header:<name>"
            ))
        }
    };

    Ok(RateLimitPolicy {
        requests_per_second,
        burst,
        key,
    })
}

fn parse_route_header_policies(
    node: &kdl::KdlNode,
) -> Result<(HeaderModifications, HeaderModifications)> {
    let mut request_headers = HeaderModifications::default();
    let mut response_headers = HeaderModifications::default();

    if let Some(route_children) = node.children() {
        if let Some(policies_node) = get_unique(route_children, "policies")? {
            if let Some(policy_children) = policies_node.children() {
                if let Some(req_node) = get_unique(policy_children, "request-headers")? {
                    request_headers = parse_header_modifications(req_node)?;
                }
                if let Some(resp_node) = get_unique(policy_children, "response-headers")? {
                    response_headers = parse_header_modifications(resp_node)?;
                }
            }
        }
    }

    Ok((request_headers, response_headers))
}

/// Parse a header modifications block (rename, set, add, remove).
fn parse_header_modifications(node: &kdl::KdlNode) -> Result<HeaderModifications> {
    let mut rename = HashMap::new();
    let mut set = HashMap::new();
    let mut add = HashMap::new();
    let mut remove = Vec::new();

    if let Some(children) = node.children() {
        if let Some(rename_node) = get_unique(children, "rename")? {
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
        if let Some(set_node) = get_unique(children, "set")? {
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
        if let Some(add_node) = get_unique(children, "add")? {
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
        if let Some(remove_node) = get_unique(children, "remove")? {
            remove.extend(string_args(remove_node)?);
        }
    }

    Ok(HeaderModifications {
        rename,
        set,
        add,
        remove,
    })
}

/// Parse static file configuration block
pub fn parse_static_file_config(node: &kdl::KdlNode) -> Result<StaticFileConfig> {
    let root = get_string_entry(node, "root")?.ok_or_else(|| {
        anyhow::anyhow!(
            "Static files configuration requires a 'root' directory, e.g., root \"/var/www/html\""
        )
    })?;

    Ok(StaticFileConfig {
        root: PathBuf::from(root),
        index: get_string_entry(node, "index")?.unwrap_or_else(|| "index.html".to_string()),
        directory_listing: get_bool_entry(node, "directory-listing")?.unwrap_or(false),
        cache_control: get_string_entry(node, "cache-control")?
            .unwrap_or_else(|| "public, max-age=3600".to_string()),
        compress: get_bool_entry(node, "compress")?.unwrap_or(true),
        mime_types: HashMap::new(),
        fallback: get_string_entry(node, "fallback")?,
    })
}

/// Parse optional cache configuration from a route
fn parse_cache_config_opt(node: &kdl::KdlNode) -> Result<Option<RouteCacheConfig>> {
    if let Some(route_children) = node.children() {
        if let Some(cache_node) = get_unique(route_children, "cache")? {
            return Ok(Some(parse_cache_config(cache_node)?));
        }
    }
    Ok(None)
}

/// Parse cache configuration block
///
/// Example KDL:
/// ```kdl
/// cache {
///     enabled true
///     default-ttl-secs 3600
///     max-size-bytes 10485760
///     cache-private false
///     stale-while-revalidate-secs 60
///     stale-if-error-secs 300
///     cacheable-methods "GET" "HEAD"
///     cacheable-status-codes 200 203 204 206 300 301 308 404 410
/// }
/// ```
///
/// `vary-headers` and `ignore-query-params` are read and not applied: the cache
/// key is the request URI, and the response's `Vary` header decides which
/// request headers keep entries apart (see `unapplied`).
fn parse_cache_config(node: &kdl::KdlNode) -> Result<RouteCacheConfig> {
    let enabled = get_bool_entry(node, "enabled")?.unwrap_or(false);
    let default_ttl_secs = get_u64_entry(node, "default-ttl-secs")?.unwrap_or(3600);
    let max_size_bytes = get_usize_entry(node, "max-size-bytes")?.unwrap_or(10 * 1024 * 1024);
    let cache_private = get_bool_entry(node, "cache-private")?.unwrap_or(false);
    // Passed on as a `u32` number of seconds, so they take no more than one.
    let stale_while_revalidate_secs =
        get_u32_entry(node, "stale-while-revalidate-secs")?.map_or(60, u64::from);
    let stale_if_error_secs = get_u32_entry(node, "stale-if-error-secs")?.map_or(300, u64::from);

    // Parse cacheable methods (string arguments)
    let cacheable_methods = if let Some(children) = node.children() {
        if let Some(methods_node) = get_unique(children, "cacheable-methods")? {
            string_args(methods_node)?
        } else {
            vec!["GET".to_string(), "HEAD".to_string()]
        }
    } else {
        vec!["GET".to_string(), "HEAD".to_string()]
    };

    // Parse cacheable status codes (integer arguments)
    let cacheable_status_codes = if let Some(children) = node.children() {
        if let Some(codes_node) = get_unique(children, "cacheable-status-codes")? {
            status_args(codes_node)?
        } else {
            vec![200, 203, 204, 206, 300, 301, 308, 404, 410]
        }
    } else {
        vec![200, 203, 204, 206, 300, 301, 308, 404, 410]
    };

    // Parse vary headers
    let vary_headers = if let Some(children) = node.children() {
        if let Some(vary_node) = get_unique(children, "vary-headers")? {
            string_args(vary_node)?
        } else {
            Vec::new()
        }
    } else {
        Vec::new()
    };

    // Parse ignore query params
    let ignore_query_params = if let Some(children) = node.children() {
        if let Some(ignore_node) = get_unique(children, "ignore-query-params")? {
            string_args(ignore_node)?
        } else {
            Vec::new()
        }
    } else {
        Vec::new()
    };

    // Parse exclude extensions (file extensions to skip caching)
    let exclude_extensions = if let Some(children) = node.children() {
        if let Some(ext_node) = get_unique(children, "exclude-extensions")? {
            string_args(ext_node)?
        } else {
            Vec::new()
        }
    } else {
        Vec::new()
    };

    // Parse exclude paths (glob patterns to skip caching)
    let exclude_paths = if let Some(children) = node.children() {
        if let Some(paths_node) = get_unique(children, "exclude-paths")? {
            string_args(paths_node)?
        } else {
            Vec::new()
        }
    } else {
        Vec::new()
    };

    trace!(
        enabled = enabled,
        default_ttl = default_ttl_secs,
        max_size = max_size_bytes,
        "Parsed cache configuration"
    );

    Ok(RouteCacheConfig {
        enabled,
        default_ttl_secs,
        max_size_bytes,
        cache_private,
        stale_while_revalidate_secs,
        stale_if_error_secs,
        cacheable_methods,
        cacheable_status_codes,
        vary_headers,
        ignore_query_params,
        exclude_extensions,
        exclude_paths,
    })
}

/// Parse optional API schema configuration from a route
fn parse_api_schema_config_opt(node: &kdl::KdlNode) -> Result<Option<ApiSchemaConfig>> {
    if let Some(route_children) = node.children() {
        if let Some(api_schema_node) = get_unique(route_children, "api-schema")? {
            return Ok(Some(parse_api_schema_config(api_schema_node)?));
        }
    }
    Ok(None)
}

/// Parse API schema configuration block
///
/// Example KDL with external file:
/// ```kdl
/// api-schema {
///     schema-file "/etc/zentinel/schemas/api-v1.yaml"
///     validate-requests #true
///     validate-responses #false
///     strict-mode #false
/// }
/// ```
///
/// Example KDL with inline OpenAPI spec:
/// ```kdl
/// api-schema {
///     validate-requests #true
///     schema-content r#"
/// openapi: 3.0.0
/// info:
///   title: User API
///   version: 1.0.0
/// paths:
///   /api/users:
///     post:
///       requestBody:
///         content:
///           application/json:
///             schema:
///               type: object
///               required: [email, password]
///               properties:
///                 email: { type: string, format: email }
///                 password: { type: string, minLength: 8 }
///     "#
/// }
/// ```
///
/// Example KDL with inline JSON schema:
/// ```kdl
/// api-schema {
///     validate-requests #true
///     request-schema {
///         type "object"
///         properties {
///             email {
///                 type "string"
///             }
///             password {
///                 type "string"
///                 minLength 8
///             }
///         }
///         required "email" "password"
///     }
/// }
/// ```
/// Convert an inline KDL schema to JSON Schema.
///
/// `kdl_to_json` turns a node with one argument into a scalar, so
/// `required "email"` became `"required": "email"`, which JSON Schema rejects:
/// `required` and `enum` must be arrays however many entries they have. The
/// schema then failed to compile and the route ran unvalidated (#524).
fn schema_from_kdl(node: &kdl::KdlNode) -> Result<serde_json::Value> {
    let mut schema = super::kdl_to_json(node)?;
    normalize_schema_arrays(&mut schema);
    Ok(schema)
}

/// Wrap a scalar `required`, `enum` or `examples` in an array, recursively.
///
/// Recursion goes through subschemas only. Under `properties`,
/// `patternProperties`, `definitions` and `$defs` the keys are names, not
/// keywords, so a property called `required` is left alone and only its schema
/// is visited.
fn normalize_schema_arrays(schema: &mut serde_json::Value) {
    let serde_json::Value::Object(map) = schema else {
        return;
    };
    for (key, value) in map.iter_mut() {
        match key.as_str() {
            "required" | "enum" | "examples" if !value.is_array() && !value.is_object() => {
                *value = serde_json::Value::Array(vec![value.take()]);
            }
            "properties" | "patternProperties" | "definitions" | "$defs" => {
                if let serde_json::Value::Object(named) = value {
                    named.values_mut().for_each(normalize_schema_arrays);
                }
            }
            _ => match value {
                serde_json::Value::Array(items) => {
                    items.iter_mut().for_each(normalize_schema_arrays)
                }
                serde_json::Value::Object(_) => normalize_schema_arrays(value),
                _ => {}
            },
        }
    }
}

fn parse_api_schema_config(node: &kdl::KdlNode) -> Result<ApiSchemaConfig> {
    let schema_file = get_string_entry(node, "schema-file")?.map(PathBuf::from);
    let schema_content = get_string_entry(node, "schema-content")?;
    let validate_requests = get_bool_entry(node, "validate-requests")?.unwrap_or(true);
    let validate_responses = get_bool_entry(node, "validate-responses")?.unwrap_or(false);
    let strict_mode = get_bool_entry(node, "strict-mode")?.unwrap_or(false);

    // Validate mutually exclusive options
    if schema_file.is_some() && schema_content.is_some() {
        return Err(anyhow::anyhow!(
            "schema-file and schema-content are mutually exclusive. Use one or the other."
        ));
    }

    // Parse inline request schema if present
    let request_schema = if let Some(children) = node.children() {
        if let Some(schema_node) = get_unique(children, "request-schema")? {
            Some(schema_from_kdl(schema_node)?)
        } else {
            None
        }
    } else {
        None
    };

    // Parse inline response schema if present
    let response_schema = if let Some(children) = node.children() {
        if let Some(schema_node) = get_unique(children, "response-schema")? {
            Some(schema_from_kdl(schema_node)?)
        } else {
            None
        }
    } else {
        None
    };

    trace!(
        has_schema_file = schema_file.is_some(),
        has_schema_content = schema_content.is_some(),
        has_request_schema = request_schema.is_some(),
        has_response_schema = response_schema.is_some(),
        validate_requests = validate_requests,
        validate_responses = validate_responses,
        strict_mode = strict_mode,
        "Parsed API schema configuration"
    );

    Ok(ApiSchemaConfig {
        schema_file,
        schema_content,
        request_schema,
        response_schema,
        validate_requests,
        validate_responses,
        strict_mode,
    })
}

/// Parse optional shadow (traffic mirroring) configuration from a route
fn parse_shadow_config_opt(node: &kdl::KdlNode) -> Result<Option<ShadowConfig>> {
    if let Some(route_children) = node.children() {
        if let Some(shadow_node) = get_unique(route_children, "shadow")? {
            return Ok(Some(parse_shadow_config(shadow_node)?));
        }
    }
    Ok(None)
}

/// Parse shadow (traffic mirroring) configuration block
///
/// Example KDL:
/// ```kdl
/// shadow {
///     upstream "canary"
///     percentage 10.0
///     sample-header "X-Debug-Shadow" "true"
///     timeout-ms 5000
///     buffer-body #true
///     max-body-bytes 1048576
/// }
/// ```
fn parse_shadow_config(node: &kdl::KdlNode) -> Result<ShadowConfig> {
    // Upstream is required
    let upstream = get_string_entry(node, "upstream")?.ok_or_else(|| {
        anyhow::anyhow!(
            "Shadow configuration requires an 'upstream' field, e.g., upstream \"canary\""
        )
    })?;

    // Percentage: accepts a number (`percentage 50` / `percentage 12.5`) or a
    // numeric string (`percentage "50"`). Invalid values are hard errors —
    // silently falling back to the 100% default would mirror far more traffic
    // than intended.
    enum Percentage {
        Text(String),
        Number(f64),
    }
    let percentage = match get_unique_child(node, "percentage")? {
        None => 100.0,
        Some(percentage_node) => match node_value(
            percentage_node,
            "a number, or a numeric string such as \"50\"",
            |v| match v.as_string() {
                Some(s) => Some(Percentage::Text(s.to_string())),
                None => number_of(v).map(Percentage::Number),
            },
        )? {
            None => 100.0,
            Some(Percentage::Text(pct_str)) => pct_str.parse::<f64>().map_err(|_| {
                anyhow::anyhow!(
                    "Shadow 'percentage' has invalid value \"{}\". \
                     Expected a number between 0 and 100, e.g., percentage 50",
                    pct_str
                )
            })?,
            Some(Percentage::Number(number)) => number,
        },
    };
    if !(0.0..=100.0).contains(&percentage) {
        return Err(anyhow::anyhow!(
            "Shadow 'percentage' is {} but must be between 0 and 100.",
            percentage
        ));
    }

    let timeout_ms = get_u64_entry(node, "timeout-ms")?.unwrap_or(5000);
    let buffer_body = get_bool_entry(node, "buffer-body")?.unwrap_or(false);
    let max_body_bytes = get_usize_entry(node, "max-body-bytes")?.unwrap_or(1048576);

    // Parse sample-header if present (tuple of name, value)
    let sample_header = if let Some(children) = node.children() {
        if let Some(header_node) = get_unique(children, "sample-header")? {
            let entries: Vec<_> = header_node.entries().iter().collect();
            if entries.len() >= 2 {
                let name = entries[0]
                    .value()
                    .as_string()
                    .ok_or_else(|| anyhow::anyhow!("sample-header name must be a string"))?;
                let value = entries[1]
                    .value()
                    .as_string()
                    .ok_or_else(|| anyhow::anyhow!("sample-header value must be a string"))?;
                Some((name.to_string(), value.to_string()))
            } else {
                None
            }
        } else {
            None
        }
    } else {
        None
    };

    trace!(
        upstream = %upstream,
        percentage = percentage,
        timeout_ms = timeout_ms,
        buffer_body = buffer_body,
        max_body_bytes = max_body_bytes,
        has_sample_header = sample_header.is_some(),
        "Parsed shadow configuration"
    );

    Ok(ShadowConfig {
        upstream,
        percentage,
        sample_header,
        timeout_ms,
        buffer_body,
        max_body_bytes,
    })
}

/// Every child node `parse_inference_config` reads.
pub(crate) const RECOGNIZED_INFERENCE_KEYS: &[&str] = &[
    "provider",
    "model-header",
    "rate-limit",
    "routing",
    "budget",
    "cost-attribution",
    "model-routing",
    "guardrails",
    "keys",
    "unknown-key",
    "response-cache",
];

/// Every child node `parse_inference_response_cache` reads.
pub(crate) const RECOGNIZED_INFERENCE_RESPONSE_CACHE_KEYS: &[&str] =
    &["ttl-seconds", "max-entry-bytes", "cache-sampled"];

/// Every child node `parse_token_rate_limit` reads.
pub(crate) const RECOGNIZED_TOKEN_RATE_LIMIT_KEYS: &[&str] = &[
    "tokens-per-minute",
    "requests-per-minute",
    "burst-tokens",
    "estimation-method",
    "key",
    "missing-key",
];

/// Every child node `parse_inference_routing` reads.
pub(crate) const RECOGNIZED_INFERENCE_ROUTING_KEYS: &[&str] = &["strategy", "queue-depth-header"];

/// Every child node `parse_token_budget` reads.
pub(crate) const RECOGNIZED_TOKEN_BUDGET_KEYS: &[&str] = &[
    "period",
    "limit",
    "alert-thresholds",
    "enforce",
    "rollover",
    "burst-allowance",
    "max-tenants",
    "key",
    "missing-key",
];

/// Every child node `parse_cost_attribution` reads.
pub(crate) const RECOGNIZED_COST_ATTRIBUTION_KEYS: &[&str] = &[
    "enabled",
    "default-input-cost",
    "default-output-cost",
    "currency",
    "pricing",
];

/// Every child node `parse_model_pricing_list` reads in a `model` node.
pub(crate) const RECOGNIZED_MODEL_PRICING_KEYS: &[&str] = &[
    "input-cost-per-million",
    "output-cost-per-million",
    "currency",
];

/// Every child node `parse_guardrails_config` reads.
pub(crate) const RECOGNIZED_GUARDRAILS_KEYS: &[&str] = &["prompt-injection", "pii-detection"];

/// Every child node `parse_prompt_injection_config` reads.
pub(crate) const RECOGNIZED_PROMPT_INJECTION_KEYS: &[&str] = &[
    "enabled",
    "agent",
    "action",
    "block-status",
    "block-message",
    "timeout-ms",
    "failure-mode",
];

/// Every child node `parse_pii_detection_config` reads.
pub(crate) const RECOGNIZED_PII_DETECTION_KEYS: &[&str] = &[
    "enabled",
    "agent",
    "action",
    "block-status",
    "block-message",
    "categories",
    "timeout-ms",
    "failure-mode",
];

/// Every property `parse_model_upstream_mapping` reads from a `model` node.
pub(crate) const RECOGNIZED_MODEL_RULE_PROPERTIES: &[&str] = &["upstream", "provider"];

/// Every child node `parse_fallback_config` reads.
pub(crate) const RECOGNIZED_FALLBACK_KEYS: &[&str] =
    &["max-attempts", "triggers", "fallback-upstream"];

/// Every child node `parse_fallback_triggers` reads.
pub(crate) const RECOGNIZED_FALLBACK_TRIGGER_KEYS: &[&str] = &[
    "on-health-failure",
    "on-budget-exhausted",
    "on-latency-threshold-ms",
    "on-error-codes",
    "on-connection-error",
];

/// Every child node `parse_fallback_upstreams` reads inside a
/// `fallback-upstream` block.
pub(crate) const RECOGNIZED_FALLBACK_UPSTREAM_KEYS: &[&str] =
    &["provider", "skip-if-unhealthy", "model-mapping"];

/// Every child node `parse_model_routing_config` reads.
pub(crate) const RECOGNIZED_MODEL_ROUTING_KEYS: &[&str] = &["default-upstream", "model"];

/// Parse optional fallback configuration from a route
fn parse_fallback_config_opt(node: &kdl::KdlNode) -> Result<Option<FallbackConfig>> {
    if let Some(route_children) = node.children() {
        if let Some(fallback_node) = get_unique(route_children, "fallback")? {
            return Ok(Some(parse_fallback_config(fallback_node)?));
        }
    }
    Ok(None)
}

/// Parse fallback configuration block
///
/// Example KDL:
/// ```kdl
/// fallback {
///     max-attempts 2
///
///     triggers {
///         on-health-failure true
///         on-budget-exhausted true
///         on-error-codes 429 500 502 503 504
///         on-connection-error true
///     }
///
///     fallback-upstream "anthropic-fallback" {
///         provider "anthropic"
///         skip-if-unhealthy true
///
///         model-mapping {
///             "gpt-4" "claude-3-opus"
///             "gpt-4o" "claude-3-5-sonnet"
///         }
///     }
/// }
/// ```
fn parse_fallback_config(node: &kdl::KdlNode) -> Result<FallbackConfig> {
    let max_attempts = get_u32_entry(node, "max-attempts")?.unwrap_or(3);

    // Parse triggers
    let triggers = if let Some(children) = node.children() {
        if let Some(triggers_node) = get_unique(children, "triggers")? {
            parse_fallback_triggers(triggers_node)?
        } else {
            FallbackTriggers::default()
        }
    } else {
        FallbackTriggers::default()
    };

    // Parse fallback upstreams
    let upstreams = parse_fallback_upstreams(node)?;

    trace!(
        max_attempts = max_attempts,
        upstream_count = upstreams.len(),
        on_health_failure = triggers.on_health_failure,
        on_connection_error = triggers.on_connection_error,
        "Parsed fallback configuration"
    );

    Ok(FallbackConfig {
        upstreams,
        triggers,
        max_attempts,
    })
}

/// Parse fallback triggers block
fn parse_fallback_triggers(node: &kdl::KdlNode) -> Result<FallbackTriggers> {
    let on_health_failure = get_bool_entry(node, "on-health-failure")?.unwrap_or(true);
    let on_budget_exhausted = get_bool_entry(node, "on-budget-exhausted")?.unwrap_or(false);
    let on_latency_threshold_ms = get_u64_entry(node, "on-latency-threshold-ms")?;
    let on_connection_error = get_bool_entry(node, "on-connection-error")?.unwrap_or(true);

    // Parse error codes (integer arguments)
    let on_error_codes = if let Some(children) = node.children() {
        if let Some(codes_node) = get_unique(children, "on-error-codes")? {
            status_args(codes_node)?
        } else {
            Vec::new()
        }
    } else {
        // Also check for inline arguments
        match get_unique_child(node, "on-error-codes")? {
            Some(n) => status_args(n)?,
            None => Vec::new(),
        }
    };

    Ok(FallbackTriggers {
        on_health_failure,
        on_budget_exhausted,
        on_latency_threshold_ms,
        on_error_codes,
        on_connection_error,
    })
}

/// Parse fallback upstreams from fallback block
fn parse_fallback_upstreams(node: &kdl::KdlNode) -> Result<Vec<FallbackUpstream>> {
    let mut upstreams = Vec::new();

    if let Some(children) = node.children() {
        for child in children.nodes() {
            if child.name().value() == "fallback-upstream" {
                let upstream_id = get_first_arg_string(child).ok_or_else(|| {
                    anyhow::anyhow!(
                        "fallback-upstream requires an upstream ID, e.g., fallback-upstream \"anthropic\" {{ ... }}"
                    )
                })?;

                let provider = parse_inference_provider(child)?;
                let skip_if_unhealthy =
                    get_bool_entry(child, "skip-if-unhealthy")?.unwrap_or(false);
                let model_mapping = parse_model_mapping(child)?;

                trace!(
                    upstream = %upstream_id,
                    provider = ?provider,
                    skip_if_unhealthy = skip_if_unhealthy,
                    model_mapping_count = model_mapping.len(),
                    "Parsed fallback upstream"
                );

                upstreams.push(FallbackUpstream {
                    upstream: upstream_id,
                    provider,
                    model_mapping,
                    skip_if_unhealthy,
                });
            }
        }
    }

    Ok(upstreams)
}

/// Parse model mapping block
///
/// Example KDL:
/// ```kdl
/// model-mapping {
///     "gpt-4" "claude-3-opus"
///     "gpt-4o" "claude-3-5-sonnet"
/// }
/// ```
fn parse_model_mapping(node: &kdl::KdlNode) -> Result<HashMap<String, String>> {
    let mut mapping = HashMap::new();

    if let Some(children) = node.children() {
        if let Some(mapping_node) = get_unique(children, "model-mapping")? {
            if let Some(mapping_children) = mapping_node.children() {
                reject_repeated_names(mapping_children)?;
                for entry_node in mapping_children.nodes() {
                    // Each node is like: "gpt-4" "claude-3-opus"
                    let entries = string_args(entry_node)?;

                    // The node name is the source model, first entry is target
                    let source = entry_node.name().value().to_string();
                    if let Some(target) = entries.first() {
                        mapping.insert(source, target.clone());
                    }
                }
            }

            // Also handle inline format: model-mapping { "gpt-4" "claude-3-opus" }
            // where entries are pairs
            let entries = string_args(mapping_node)?;

            // Process pairs
            for chunk in entries.chunks(2) {
                if chunk.len() == 2 {
                    if mapping.contains_key(&chunk[0]) {
                        return Err(anyhow::anyhow!(
                            "Duplicate model-mapping entry '{}'. Each model is mapped once.",
                            chunk[0]
                        ));
                    }
                    mapping.insert(chunk[0].clone(), chunk[1].clone());
                }
            }
        }
    }

    Ok(mapping)
}

/// Parse the `provider` of a `fallback-upstream`: `None` when not written,
/// so the route's own provider is kept.
fn parse_inference_provider(node: &kdl::KdlNode) -> Result<Option<InferenceProvider>> {
    Ok(
        get_string_entry(node, "provider")?.map(|provider| match provider.as_str() {
            "openai" => InferenceProvider::OpenAi,
            "anthropic" => InferenceProvider::Anthropic,
            _ => InferenceProvider::Generic,
        }),
    )
}

/// Parse optional model routing configuration from an inference block.
///
/// Example KDL:
/// ```kdl
/// model-routing {
///     model "gpt-4" upstream="openai-primary"
///     model "gpt-4*" upstream="openai-primary"
///     model "claude-*" upstream="anthropic-backend" provider="anthropic"
///     default-upstream "openai-primary"
/// }
/// ```
fn parse_model_routing_config_opt(node: &kdl::KdlNode) -> Result<Option<ModelRoutingConfig>> {
    if let Some(children) = node.children() {
        if let Some(routing_node) = get_unique(children, "model-routing")? {
            return Ok(Some(parse_model_routing_config(routing_node)?));
        }
    }
    Ok(None)
}

/// Parse model routing configuration block.
fn parse_model_routing_config(node: &kdl::KdlNode) -> Result<ModelRoutingConfig> {
    let mut mappings = Vec::new();
    let mut default_upstream = None;

    // Get default-upstream if present (as entry or child)
    if let Some(def) = get_string_entry(node, "default-upstream")? {
        default_upstream = Some(def);
    }

    // Parse children
    if let Some(children) = node.children() {
        // Check for default-upstream as a child node
        if let Some(def_node) = get_unique(children, "default-upstream")? {
            if let Some(first_entry) = def_node.entries().first() {
                if let Some(val) = first_entry.value().as_string() {
                    default_upstream = Some(val.to_string());
                }
            }
        }

        // Parse model entries
        for model_node in children.nodes() {
            if model_node.name().value() == "model" {
                if let Some(mapping) = parse_model_upstream_mapping(model_node)? {
                    mappings.push(mapping);
                }
            }
        }
    }

    tracing::trace!(
        mappings_count = mappings.len(),
        default_upstream = ?default_upstream,
        "Parsed model routing configuration"
    );

    Ok(ModelRoutingConfig {
        mappings,
        default_upstream,
    })
}

/// Parse a single model-to-upstream mapping entry.
///
/// Example KDL:
/// ```kdl
/// model "gpt-4" upstream="openai-primary"
/// model "claude-*" upstream="anthropic-backend" provider="anthropic"
/// ```
fn parse_model_upstream_mapping(node: &kdl::KdlNode) -> Result<Option<ModelUpstreamMapping>> {
    // Get the model pattern from the first positional entry (no name)
    let model_pattern = match node.entries().iter().position(|e| e.name().is_none()) {
        Some(index) => string_arg_at(node, index)?,
        None => None,
    };

    let model_pattern = match model_pattern {
        Some(p) => p,
        None => return Ok(None), // No model pattern specified
    };

    // Get upstream from inline entry (e.g., upstream="openai-primary")
    let upstream = property_string(node, "upstream")?
        .ok_or_else(|| anyhow::anyhow!("Model mapping requires 'upstream' attribute"))?;

    // Get optional provider override from inline entry
    let provider_str = property_string(node, "provider")?;

    let provider = match provider_str.as_deref() {
        Some("openai") => Some(InferenceProvider::OpenAi),
        Some("anthropic") => Some(InferenceProvider::Anthropic),
        Some("generic") => Some(InferenceProvider::Generic),
        Some(_) | None => None,
    };

    tracing::trace!(
        model_pattern = %model_pattern,
        upstream = %upstream,
        provider = ?provider,
        "Parsed model upstream mapping"
    );

    Ok(Some(ModelUpstreamMapping {
        model_pattern,
        upstream,
        provider,
    }))
}

/// Parse optional inference configuration from a route
fn parse_inference_config_opt(node: &kdl::KdlNode) -> Result<Option<InferenceConfig>> {
    if let Some(route_children) = node.children() {
        if let Some(inference_node) = get_unique(route_children, "inference")? {
            return Ok(Some(parse_inference_config(inference_node)?));
        }
    }
    Ok(None)
}

/// Parse inference configuration block
///
/// Example KDL:
/// ```kdl
/// inference {
///     provider "openai"
///
///     rate-limit {
///         tokens-per-minute 100000
///         requests-per-minute 500
///         burst-tokens 10000
///         estimation-method "chars"
///     }
/// }
/// ```
///
/// `model-header` and `routing` are read and not applied (see `unapplied`).
fn parse_inference_config(node: &kdl::KdlNode) -> Result<InferenceConfig> {
    // Parse provider
    let provider = match get_string_entry(node, "provider")?.as_deref() {
        Some("openai") | Some("open-ai") | Some("open_ai") => InferenceProvider::OpenAi,
        Some("anthropic") => InferenceProvider::Anthropic,
        Some("generic") | None => InferenceProvider::Generic,
        Some(other) => {
            return Err(anyhow::anyhow!(
                "Unknown inference provider '{}'. Valid providers: openai, anthropic, generic",
                other
            ));
        }
    };

    let model_header = get_string_entry(node, "model-header")?;

    // Parse rate-limit sub-block
    let rate_limit = if let Some(children) = node.children() {
        if let Some(rl_node) = get_unique(children, "rate-limit")? {
            Some(parse_token_rate_limit(rl_node)?)
        } else {
            None
        }
    } else {
        None
    };

    // Parse routing sub-block
    let routing = if let Some(children) = node.children() {
        if let Some(routing_node) = get_unique(children, "routing")? {
            Some(parse_inference_routing(routing_node)?)
        } else {
            None
        }
    } else {
        None
    };

    // Parse budget sub-block
    let budget = if let Some(children) = node.children() {
        if let Some(budget_node) = get_unique(children, "budget")? {
            Some(parse_token_budget(budget_node)?)
        } else {
            None
        }
    } else {
        None
    };

    // Parse cost-attribution sub-block
    let cost_attribution = if let Some(children) = node.children() {
        if let Some(cost_node) = get_unique(children, "cost-attribution")? {
            Some(parse_cost_attribution(cost_node)?)
        } else {
            None
        }
    } else {
        None
    };

    trace!(
        provider = ?provider,
        has_rate_limit = rate_limit.is_some(),
        has_routing = routing.is_some(),
        has_budget = budget.is_some(),
        has_cost = cost_attribution.is_some(),
        "Parsed inference configuration"
    );

    // Parse model-routing block if present
    let model_routing = parse_model_routing_config_opt(node)?;

    // Parse guardrails block if present
    let guardrails = parse_guardrails_config_opt(node)?;

    // Virtual keys
    let keys = match node.children() {
        Some(children) => match get_unique(children, "keys")? {
            Some(keys_node) => parse_inference_keys(keys_node)?,
            None => Vec::new(),
        },
        None => Vec::new(),
    };
    let unknown_key = match get_string_entry(node, "unknown-key")?.as_deref() {
        None | Some("reject") => UnknownKeyAction::Reject,
        Some("pass") => UnknownKeyAction::Pass,
        Some(other) => {
            return Err(anyhow::anyhow!(
                "inference: unknown unknown-key '{other}'. Valid values: reject, pass"
            ));
        }
    };

    // Exact-match response caching
    let response_cache = match node.children() {
        Some(children) => match get_unique(children, "response-cache")? {
            Some(cache_node) => Some(parse_inference_response_cache(cache_node)?),
            None => None,
        },
        None => None,
    };

    Ok(InferenceConfig {
        provider,
        model_header,
        rate_limit,
        budget,
        cost_attribution,
        routing,
        model_routing,
        guardrails,
        keys,
        unknown_key,
        response_cache,
    })
}

/// Parse the `response-cache` block of an inference block (#941).
///
/// ```kdl
/// response-cache {
///     ttl-seconds 600          // default 300
///     max-entry-bytes 1048576  // default 1 MiB
///     cache-sampled #false     // default
/// }
/// ```
///
/// Every setting is optional; `response-cache` alone turns caching on with
/// the defaults. The values are checked by
/// [`InferenceResponseCacheConfig::validate`] when the configuration is
/// validated, as for JSON and TOML.
fn parse_inference_response_cache(node: &kdl::KdlNode) -> Result<InferenceResponseCacheConfig> {
    if node.entries().iter().next().is_some() {
        return Err(anyhow::anyhow!(
            "inference response-cache takes a block of settings, not values on the same line: \
             response-cache {{ ttl-seconds 600 }}"
        ));
    }
    for child in node.children().into_iter().flat_map(|c| c.nodes()) {
        let setting = child.name().value();
        if !RECOGNIZED_INFERENCE_RESPONSE_CACHE_KEYS.contains(&setting) {
            return Err(anyhow::anyhow!(
                "Unknown setting '{setting}' in inference response-cache. Valid settings: {}",
                RECOGNIZED_INFERENCE_RESPONSE_CACHE_KEYS.join(", ")
            ));
        }
    }
    let mut config = InferenceResponseCacheConfig::default();
    if let Some(ttl) = get_u64_entry(node, "ttl-seconds")? {
        config.ttl_seconds = ttl;
    }
    if let Some(max) = get_usize_entry(node, "max-entry-bytes")? {
        config.max_entry_bytes = max;
    }
    if let Some(sampled) = get_bool_entry(node, "cache-sampled")? {
        config.cache_sampled = sampled;
    }
    Ok(config)
}

/// Settings a `keys { key "<name>" { } }` entry takes.
const INFERENCE_KEY_KEYS: &[&str] = &["credential", "models", "rate-limit", "budget"];

/// Settings a key's `credential { }` block takes.
const INFERENCE_KEY_CREDENTIAL_KEYS: &[&str] = &["bearer-env", "bearer-file", "header"];

/// Parse the `keys` block of an inference block.
///
/// ```kdl
/// keys {
///     key "team-search" hash="sha256:<64 hex>" {
///         credential { bearer-env "OPENAI_KEY_SEARCH" }  // or bearer-file "/path"
///         models "gpt-4o-mini" "gpt-4o"                 // optional
///         rate-limit { tokens-per-minute 50000 }         // optional
///         budget { limit 5000000; period "monthly" }     // optional
///     }
/// }
/// ```
///
/// Every value is checked by [`InferenceConfig::validate_keys`] when the
/// configuration is validated, as for JSON and TOML; only the shape is
/// checked here.
fn parse_inference_keys(node: &kdl::KdlNode) -> Result<Vec<InferenceKey>> {
    if node.entries().iter().next().is_some() {
        return Err(anyhow::anyhow!(
            "inference keys take a block of 'key' entries: keys {{ key \"<name>\" hash=... {{ }} }}"
        ));
    }
    let mut keys = Vec::new();
    let Some(children) = node.children() else {
        return Ok(keys);
    };
    for child in children.nodes() {
        if child.name().value() != "key" {
            return Err(anyhow::anyhow!(
                "Unknown setting '{}' in inference keys block. Valid settings: key",
                child.name().value()
            ));
        }
        keys.push(parse_inference_key(child)?);
    }
    Ok(keys)
}

/// Parse one `key "<name>" hash="sha256:..." { ... }` entry.
fn parse_inference_key(node: &kdl::KdlNode) -> Result<InferenceKey> {
    let name = string_arg_at(node, 0)?
        .filter(|_| node.entries()[0].name().is_none())
        .ok_or_else(|| {
            anyhow::anyhow!("inference key needs a name: key \"<name>\" hash=\"sha256:...\" {{ }}")
        })?;
    for entry in node.entries().iter().skip(1) {
        match entry.name().map(|n| n.value()) {
            Some("hash") => {}
            Some(other) => {
                return Err(anyhow::anyhow!(
                    "inference key '{name}': unknown property '{other}'. Valid properties: hash"
                ))
            }
            None => {
                return Err(anyhow::anyhow!(
                    "inference key '{name}' takes one name; write hash=\"sha256:...\""
                ))
            }
        }
    }
    let hash = property_string(node, "hash")?
        .ok_or_else(|| anyhow::anyhow!("inference key '{name}' needs hash=\"sha256:<64 hex>\""))?;

    let Some(children) = node.children() else {
        return Err(anyhow::anyhow!(
            "inference key '{name}' needs a credential {{ bearer-env \"VAR\" }} block"
        ));
    };
    for child in children.nodes() {
        let setting = child.name().value();
        if !INFERENCE_KEY_KEYS.contains(&setting) {
            return Err(anyhow::anyhow!(
                "Unknown setting '{setting}' in inference key '{name}'. Valid settings: {}",
                INFERENCE_KEY_KEYS.join(", ")
            ));
        }
    }
    let credential_node = get_unique(children, "credential")?.ok_or_else(|| {
        anyhow::anyhow!("inference key '{name}' needs a credential {{ bearer-env \"VAR\" }} block")
    })?;
    let credential = parse_inference_key_credential(credential_node, &name)?;
    let models = match get_unique(children, "models")? {
        Some(models) => string_args(models)?,
        None => Vec::new(),
    };
    let rate_limit = match get_unique(children, "rate-limit")? {
        Some(rl) => Some(parse_token_rate_limit(rl)?),
        None => None,
    };
    let budget = match get_unique(children, "budget")? {
        Some(budget) => Some(parse_token_budget(budget)?),
        None => None,
    };
    Ok(InferenceKey {
        name,
        hash,
        credential,
        models,
        rate_limit,
        budget,
    })
}

/// Parse a key's `credential { bearer-env "VAR" }` block.
fn parse_inference_key_credential(
    node: &kdl::KdlNode,
    name: &str,
) -> Result<InferenceKeyCredential> {
    if node.entries().iter().next().is_some() {
        return Err(anyhow::anyhow!(
            "inference key '{name}': credential takes a block of settings, not values on the \
             same line: credential {{ bearer-env \"VAR\" }}"
        ));
    }
    if let Some(children) = node.children() {
        for child in children.nodes() {
            let setting = child.name().value();
            if !INFERENCE_KEY_CREDENTIAL_KEYS.contains(&setting) {
                return Err(anyhow::anyhow!(
                    "Unknown setting '{setting}' in the credential of inference key '{name}'. \
                     Valid settings: {}",
                    INFERENCE_KEY_CREDENTIAL_KEYS.join(", ")
                ));
            }
        }
    }
    Ok(InferenceKeyCredential {
        bearer_env: get_string_entry(node, "bearer-env")?,
        bearer_file: get_string_entry(node, "bearer-file")?.map(PathBuf::from),
        header: get_string_entry(node, "header")?,
    })
}

/// Parse token rate limit configuration
fn parse_token_rate_limit(node: &kdl::KdlNode) -> Result<TokenRateLimit> {
    let tokens_per_minute = get_u64_entry(node, "tokens-per-minute")?
        .ok_or_else(|| anyhow::anyhow!("Token rate limit requires 'tokens-per-minute'"))?;

    let requests_per_minute = get_u64_entry(node, "requests-per-minute")?;

    let burst_tokens = get_u64_entry(node, "burst-tokens")?.unwrap_or(10000);

    let estimation_method = match get_string_entry(node, "estimation-method")?.as_deref() {
        Some("chars") | Some("characters") | None => TokenEstimation::Chars,
        Some("words") => TokenEstimation::Words,
        Some("tiktoken") => TokenEstimation::Tiktoken,
        Some(other) => {
            return Err(anyhow::anyhow!(
                "Unknown token estimation method '{}'. Valid methods: chars, words, tiktoken",
                other
            ));
        }
    };

    let (key, missing_key) = parse_inference_limit_key(node, "rate-limit")?;

    Ok(TokenRateLimit {
        tokens_per_minute,
        requests_per_minute,
        burst_tokens,
        estimation_method,
        key,
        missing_key,
    })
}

/// Parse the `key` and `missing-key` of an inference `rate-limit` or
/// `budget` block (`block` names it in errors).
///
/// `key` is `"client-ip"` (the default) or `"header:<name>"`; `missing-key`
/// is `"client-ip"` (the default: a request without the header is counted
/// against its client address) or `"reject"` (it is refused with 401).
fn parse_inference_limit_key(
    node: &kdl::KdlNode,
    block: &str,
) -> Result<(InferenceLimitKey, MissingKeyAction)> {
    let key = match get_string_entry(node, "key")?.as_deref() {
        None | Some("client-ip") => InferenceLimitKey::ClientIp,
        Some(other) => match other.strip_prefix("header:") {
            Some(name) => {
                let name = name.trim();
                if name.is_empty() {
                    return Err(anyhow::anyhow!(
                        "inference {block}: 'key \"header:\"' names no header; \
                         use 'key \"header:<name>\"', e.g. 'key \"header:X-API-Key\"'"
                    ));
                }
                // A header name is an RFC 9110 token.
                let tchar = |b: u8| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b);
                if !name.bytes().all(tchar) {
                    return Err(anyhow::anyhow!(
                        "inference {block}: '{name}' in 'key' is not a valid header name"
                    ));
                }
                InferenceLimitKey::Header(name.to_ascii_lowercase())
            }
            None => {
                return Err(anyhow::anyhow!(
                    "inference {block}: unknown key '{other}'. Valid keys: \
                     client-ip, header:<name>"
                ));
            }
        },
    };
    let missing_key = match get_string_entry(node, "missing-key")?.as_deref() {
        None | Some("client-ip") => MissingKeyAction::ClientIp,
        Some("reject") => MissingKeyAction::Reject,
        Some(other) => {
            return Err(anyhow::anyhow!(
                "inference {block}: unknown missing-key '{other}'. Valid values: \
                 client-ip, reject"
            ));
        }
    };
    if missing_key == MissingKeyAction::Reject && key == InferenceLimitKey::ClientIp {
        warn!(
            block,
            "inference: 'missing-key \"reject\"' has no effect without 'key \"header:<name>\"'"
        );
    }
    Ok((key, missing_key))
}

/// Parse inference routing configuration
fn parse_inference_routing(node: &kdl::KdlNode) -> Result<InferenceRouting> {
    let strategy = match get_string_entry(node, "strategy")?.as_deref() {
        Some("least-tokens-queued") | Some("least_tokens_queued") | None => {
            InferenceRoutingStrategy::LeastTokensQueued
        }
        Some("round-robin") | Some("round_robin") => InferenceRoutingStrategy::RoundRobin,
        Some("least-latency") | Some("least_latency") => InferenceRoutingStrategy::LeastLatency,
        Some(other) => {
            return Err(anyhow::anyhow!(
                "Unknown inference routing strategy '{}'. Valid strategies: least-tokens-queued, round-robin, least-latency",
                other
            ));
        }
    };

    let queue_depth_header = get_string_entry(node, "queue-depth-header")?;

    Ok(InferenceRouting {
        strategy,
        queue_depth_header,
    })
}

/// Parse token budget configuration
///
/// KDL format:
/// ```kdl
/// budget {
///     period "daily"
///     limit 1000000
///     alert-thresholds 0.80 0.90 0.95
///     enforce true
///     rollover false      // true: unused tokens (up to `limit`) carry over
///     burst-allowance 0.10
/// }
/// ```
fn parse_token_budget(node: &kdl::KdlNode) -> Result<TokenBudgetConfig> {
    let period = match get_string_entry(node, "period")?.as_deref() {
        Some("hourly") => BudgetPeriod::Hourly,
        Some("daily") | None => BudgetPeriod::Daily,
        Some("monthly") => BudgetPeriod::Monthly,
        Some(other) => {
            // Try to parse as custom seconds
            if let Ok(seconds) = other.parse::<u64>() {
                BudgetPeriod::Custom { seconds }
            } else {
                return Err(anyhow::anyhow!(
                    "Unknown budget period '{}'. Valid periods: hourly, daily, monthly, or a number of seconds",
                    other
                ));
            }
        }
    };

    let limit = get_u64_entry(node, "limit")?
        .ok_or_else(|| anyhow::anyhow!("Token budget requires 'limit'"))?;

    // Parse alert-thresholds as a list of floats from arguments
    let alert_thresholds = if let Some(children) = node.children() {
        if let Some(threshold_node) = get_unique(children, "alert-thresholds")? {
            node_args(threshold_node, EXPECT_NUMBER, number_of)?
        } else {
            vec![0.80, 0.90, 0.95]
        }
    } else {
        vec![0.80, 0.90, 0.95]
    };

    let enforce = get_bool_entry(node, "enforce")?.unwrap_or(true);
    let rollover = get_bool_entry(node, "rollover")?.unwrap_or(false);
    let burst_allowance = get_float_entry(node, "burst-allowance")?;
    let max_tenants = get_usize_entry(node, "max-tenants")?
        .unwrap_or_else(zentinel_common::budget::default_max_tenants);

    trace!(
        period = ?period,
        limit = limit,
        alert_thresholds = ?alert_thresholds,
        enforce = enforce,
        rollover = rollover,
        burst_allowance = ?burst_allowance,
        max_tenants = max_tenants,
        "Parsed token budget configuration"
    );

    let (key, missing_key) = parse_inference_limit_key(node, "budget")?;

    Ok(TokenBudgetConfig {
        period,
        limit,
        alert_thresholds,
        enforce,
        rollover,
        burst_allowance,
        max_tenants,
        key,
        missing_key,
    })
}

/// Parse cost attribution configuration
///
/// KDL format:
/// ```kdl
/// cost-attribution {
///     enabled true
///     default-input-cost 1.0
///     default-output-cost 2.0
///     currency "USD"
///
///     pricing {
///         model "gpt-4*" {
///             input-cost-per-million 30.0
///             output-cost-per-million 60.0
///         }
///         model "gpt-3.5*" {
///             input-cost-per-million 0.5
///             output-cost-per-million 1.5
///         }
///     }
/// }
/// ```
fn parse_cost_attribution(node: &kdl::KdlNode) -> Result<CostAttributionConfig> {
    let enabled = get_bool_entry(node, "enabled")?.unwrap_or(true);
    let default_input_cost = get_float_entry(node, "default-input-cost")?.unwrap_or(1.0);
    let default_output_cost = get_float_entry(node, "default-output-cost")?.unwrap_or(2.0);
    let currency = get_string_entry(node, "currency")?.unwrap_or_else(|| "USD".to_string());

    // Parse pricing sub-block
    let pricing = if let Some(children) = node.children() {
        if let Some(pricing_node) = get_unique(children, "pricing")? {
            parse_model_pricing_list(pricing_node)?
        } else {
            Vec::new()
        }
    } else {
        Vec::new()
    };

    trace!(
        enabled = enabled,
        default_input_cost = default_input_cost,
        default_output_cost = default_output_cost,
        currency = %currency,
        pricing_rules = pricing.len(),
        "Parsed cost attribution configuration"
    );

    Ok(CostAttributionConfig {
        enabled,
        pricing,
        default_input_cost,
        default_output_cost,
        currency,
    })
}

/// Parse model pricing list
fn parse_model_pricing_list(node: &kdl::KdlNode) -> Result<Vec<ModelPricing>> {
    let mut pricing = Vec::new();

    if let Some(children) = node.children() {
        for child in children.nodes() {
            if child.name().value() == "model" {
                let pattern = get_first_arg_string(child)
                    .ok_or_else(|| anyhow::anyhow!("Model pricing requires a pattern argument"))?;

                let input_cost =
                    get_float_entry(child, "input-cost-per-million")?.ok_or_else(|| {
                        anyhow::anyhow!("Model pricing requires 'input-cost-per-million'")
                    })?;

                let output_cost =
                    get_float_entry(child, "output-cost-per-million")?.ok_or_else(|| {
                        anyhow::anyhow!("Model pricing requires 'output-cost-per-million'")
                    })?;

                let currency = get_string_entry(child, "currency")?;

                pricing.push(ModelPricing {
                    model_pattern: pattern,
                    input_cost_per_million: input_cost,
                    output_cost_per_million: output_cost,
                    currency,
                });
            }
        }
    }

    Ok(pricing)
}

// ============================================================================
// Guardrails Configuration Parsing
// ============================================================================

/// Parse optional guardrails configuration from an inference block.
///
/// Example KDL:
/// ```kdl
/// guardrails {
///     prompt-injection {
///         enabled true
///         agent "prompt-guard"
///         action "block"
///         block-status 400
///         block-message "Request blocked: potential prompt injection detected"
///         timeout-ms 500
///         failure-mode "open"
///     }
///
///     pii-detection {
///         enabled true
///         agent "pii-scanner"
///         action "log"
///         categories "ssn" "credit-card" "email" "phone"
///         timeout-ms 1000
///         failure-mode "open"
///     }
/// }
/// ```
fn parse_guardrails_config_opt(node: &kdl::KdlNode) -> Result<Option<GuardrailsConfig>> {
    if let Some(children) = node.children() {
        if let Some(guardrails_node) = get_unique(children, "guardrails")? {
            return Ok(Some(parse_guardrails_config(guardrails_node)?));
        }
    }
    Ok(None)
}

/// Parse guardrails configuration block.
fn parse_guardrails_config(node: &kdl::KdlNode) -> Result<GuardrailsConfig> {
    // Parse prompt-injection sub-block
    let prompt_injection = if let Some(children) = node.children() {
        if let Some(pi_node) = get_unique(children, "prompt-injection")? {
            Some(parse_prompt_injection_config(pi_node)?)
        } else {
            None
        }
    } else {
        None
    };

    // Parse pii-detection sub-block
    let pii_detection = if let Some(children) = node.children() {
        if let Some(pii_node) = get_unique(children, "pii-detection")? {
            Some(parse_pii_detection_config(pii_node)?)
        } else {
            None
        }
    } else {
        None
    };

    trace!(
        has_prompt_injection = prompt_injection.is_some(),
        has_pii_detection = pii_detection.is_some(),
        "Parsed guardrails configuration"
    );

    Ok(GuardrailsConfig {
        prompt_injection,
        pii_detection,
    })
}

/// Parse prompt injection detection configuration.
fn parse_prompt_injection_config(node: &kdl::KdlNode) -> Result<PromptInjectionConfig> {
    let enabled = get_bool_entry(node, "enabled")?.unwrap_or(false);

    let agent = get_string_entry(node, "agent")?
        .ok_or_else(|| anyhow::anyhow!("Prompt injection config requires 'agent' field"))?;

    let action = match get_string_entry(node, "action")?.as_deref() {
        Some("block") => GuardrailAction::Block,
        Some("log") | None => GuardrailAction::Log,
        Some("warn") => GuardrailAction::Warn,
        Some(other) => {
            return Err(anyhow::anyhow!(
                "Unknown guardrail action '{}'. Valid actions: block, log, warn",
                other
            ));
        }
    };

    let block_status = get_status_entry(node, "block-status")?.unwrap_or(400);
    let block_message = get_string_entry(node, "block-message")?;
    let timeout_ms = get_u64_entry(node, "timeout-ms")?.unwrap_or(500);

    let failure_mode = match get_string_entry(node, "failure-mode")?.as_deref() {
        Some("open") | None => GuardrailFailureMode::Open,
        Some("closed") => GuardrailFailureMode::Closed,
        Some(other) => {
            return Err(anyhow::anyhow!(
                "Unknown failure mode '{}'. Valid modes: open, closed",
                other
            ));
        }
    };

    trace!(
        enabled = enabled,
        agent = %agent,
        action = ?action,
        block_status = block_status,
        timeout_ms = timeout_ms,
        failure_mode = ?failure_mode,
        "Parsed prompt injection configuration"
    );

    Ok(PromptInjectionConfig {
        enabled,
        agent,
        action,
        block_status,
        block_message,
        timeout_ms,
        failure_mode,
    })
}

/// Parse PII detection configuration.
fn parse_pii_detection_config(node: &kdl::KdlNode) -> Result<PiiDetectionConfig> {
    let enabled = get_bool_entry(node, "enabled")?.unwrap_or(false);

    let agent = get_string_entry(node, "agent")?
        .ok_or_else(|| anyhow::anyhow!("PII detection config requires 'agent' field"))?;

    let action = match get_string_entry(node, "action")?.as_deref() {
        Some("log") | None => PiiAction::Log,
        Some("block") => PiiAction::Block,
        // The agent is sent the text extracted from the body, not the body,
        // so a redacted text it returns cannot be put back into the request.
        Some("redact") => {
            return Err(anyhow::anyhow!(
                "PII action 'redact' is not implemented; use 'log' or 'block'"
            ));
        }
        Some(other) => {
            return Err(anyhow::anyhow!(
                "Unknown PII action '{}'. Valid actions: log, block",
                other
            ));
        }
    };

    let block_status = get_status_entry(node, "block-status")?.unwrap_or(400);
    let block_message = get_string_entry(node, "block-message")?;

    // Parse categories as string arguments
    let categories = if let Some(children) = node.children() {
        if let Some(cat_node) = get_unique(children, "categories")? {
            string_args(cat_node)?
        } else {
            Vec::new()
        }
    } else {
        Vec::new()
    };

    let timeout_ms = get_u64_entry(node, "timeout-ms")?.unwrap_or(1000);

    let failure_mode = match get_string_entry(node, "failure-mode")?.as_deref() {
        Some("open") | None => GuardrailFailureMode::Open,
        Some("closed") => GuardrailFailureMode::Closed,
        Some(other) => {
            return Err(anyhow::anyhow!(
                "Unknown failure mode '{}'. Valid modes: open, closed",
                other
            ));
        }
    };

    trace!(
        enabled = enabled,
        agent = %agent,
        action = ?action,
        block_status = block_status,
        categories = ?categories,
        timeout_ms = timeout_ms,
        failure_mode = ?failure_mode,
        "Parsed PII detection configuration"
    );

    Ok(PiiDetectionConfig {
        enabled,
        agent,
        action,
        block_status,
        block_message,
        categories,
        timeout_ms,
        failure_mode,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Six of these nine fields used to sit behind `..RoutePolicies::default()`
    /// and hold their defaults no matter what the config said. Each test below
    /// uses a value that differs from the default, so a field falling back to
    /// its default fails the test rather than passing by coincidence.
    /// The WebSocket example exists to demonstrate WebSocket proxying, and for
    /// some time demonstrated none: it wrote `websocket { enabled #true … }`
    /// as a block while the parser reads `websocket` as a scalar bool, so every
    /// route in it parsed to `websocket = false` (#369).
    #[test]
    fn the_websocket_example_actually_enables_websocket() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../config/examples/websocket.kdl"
        );
        let text = std::fs::read_to_string(path).expect("example should be readable");
        let config = crate::Config::from_kdl(&text).expect("example should parse");

        let ws_routes: Vec<&crate::RouteConfig> =
            config.routes.iter().filter(|r| r.websocket).collect();

        assert!(
            ws_routes.len() >= 3,
            "the WebSocket example should enable websocket on its websocket routes, \
             found {} of {}",
            ws_routes.len(),
            config.routes.len()
        );

        assert!(
            config.routes.iter().any(|r| r.websocket_inspection),
            "the example advertises frame inspection and should enable it on at least one route"
        );
    }

    mod purge_scope {
        use crate::routes::PurgeScope;

        fn parsed(line: &str) -> anyhow::Result<Option<PurgeScope>> {
            let config = crate::Config::from_kdl(&format!(
                r#"
                system {{ worker-threads 1 }}
                listeners {{ listener "http" {{ address "127.0.0.1:8080" }} }}
                routes {{
                    route "purge" {{
                        matches {{ method "PURGE" }}
                        builtin-handler "cache-purge"
                        {line}
                    }}
                }}
                "#
            ))?;
            Ok(config.routes[0].purge_scope)
        }

        #[test]
        fn takes_namespace_or_all_and_may_be_left_out() {
            assert_eq!(parsed("").unwrap(), None);
            assert_eq!(PurgeScope::default(), PurgeScope::Namespace);
            assert_eq!(
                parsed(r#"purge-scope "namespace""#).unwrap(),
                Some(PurgeScope::Namespace)
            );
            assert_eq!(
                parsed(r#"purge-scope "all""#).unwrap(),
                Some(PurgeScope::All)
            );
        }

        /// A value that is not one of the two never falls back to one of them,
        /// and neither does a list of namespaces.
        #[test]
        fn refuses_anything_else() {
            for line in [
                r#"purge-scope "al""#,
                r#"purge-scope "ALL""#,
                r#"purge-scope "shop""#,
                r#"purge-scope "all" "shop""#,
                r#"purge-scope "namespace" "shop""#,
                r#"purge-scope """#,
                r#"purge-scope to="all""#,
                "purge-scope #true",
                "purge-scope #null",
                "purge-scope",
            ] {
                let error = parsed(line).expect_err(line).to_string();
                assert!(error.contains("purge-scope"), "{line}: {error}");
            }
            let error = parsed(r#"purge-scope "shop""#).unwrap_err().to_string();
            for part in ["'purge'", r#""namespace""#, r#""all""#, r#""shop""#] {
                assert!(error.contains(part), "{part}: {error}");
            }
        }
    }

    mod websocket_max_frame_size {
        fn config_with(line: &str) -> anyhow::Result<crate::Config> {
            crate::Config::from_kdl(&format!(
                r#"
                system {{ worker-threads 2 }}
                listeners {{
                    listener "http" {{
                        address "127.0.0.1:8080"
                        protocol "http"
                    }}
                }}
                upstreams {{
                    upstream "backend" {{
                        target "127.0.0.1:9000"
                    }}
                }}
                routes {{
                    route "ws" {{
                        matches {{ path-prefix "/ws" }}
                        upstream "backend"
                        websocket #true
                        websocket-inspection #true
                        {line}
                    }}
                }}
                "#
            ))
        }

        #[test]
        fn defaults_to_one_mebibyte() {
            let config = config_with("").unwrap();
            assert_eq!(config.routes[0].websocket_max_frame_size, 1024 * 1024);
        }

        #[test]
        fn takes_a_byte_count_or_a_size() {
            let config = config_with("websocket-max-frame-size 65536").unwrap();
            assert_eq!(config.routes[0].websocket_max_frame_size, 65536);

            let config = config_with(r#"websocket-max-frame-size "4MB""#).unwrap();
            assert_eq!(config.routes[0].websocket_max_frame_size, 4 * 1024 * 1024);
        }

        #[test]
        fn refuses_a_value_that_is_not_a_size() {
            for line in [
                r#"websocket-max-frame-size "lots""#,
                "websocket-max-frame-size -1",
                "websocket-max-frame-size #true",
                "websocket-max-frame-size",
            ] {
                let error = config_with(line).unwrap_err().to_string();
                assert!(
                    error.contains("websocket-max-frame-size"),
                    "{line}: {error}"
                );
            }
        }

        #[test]
        fn zero_and_values_above_the_maximum_are_refused_by_validation() {
            for line in [
                "websocket-max-frame-size 0",
                r#"websocket-max-frame-size "32MB""#,
            ] {
                let config = config_with(line).unwrap();
                let error = crate::validation::validate_config_semantics(&config)
                    .unwrap_err()
                    .to_string();
                assert!(
                    error.contains("websocket-max-frame-size"),
                    "{line}: {error}"
                );
            }
        }
    }

    /// The whole point of this week: a config block that parses but never
    /// reaches the struct is worse than no config block. Every setting below is
    /// asserted against a value that differs from its default, so a field that
    /// silently falls back fails the test rather than passing by coincidence.
    mod agentic_blocks_are_parsed {
        use super::*;
        use crate::agentic::{UninspectableBody, UnknownMethods};

        fn route_with(body: &str) -> crate::RouteConfig {
            let kdl = format!(
                "routes {{\n  route \"agentic\" {{\n    matches {{\n      path-prefix \"/mcp\"\n    }}\n\
                 \x20   upstream \"backend\"\n{body}\n  }}\n}}\n"
            );
            let doc: kdl::KdlDocument = kdl.parse().expect("kdl should parse");
            parse_routes(doc.nodes().first().expect("routes node"))
                .expect("routes should parse")
                .remove(0)
        }

        /// Like `route_with`, but hands back the error instead of unwrapping —
        /// for the cases where refusing the config *is* the behaviour.
        fn route_result(body: &str) -> Result<Vec<crate::RouteConfig>> {
            let kdl = format!(
                "routes {{\n  route \"agentic\" {{\n    matches {{\n      path-prefix \"/mcp\"\n    }}\n\
                 \x20   upstream \"backend\"\n{body}\n  }}\n}}\n"
            );
            let doc: kdl::KdlDocument = kdl.parse().expect("kdl should parse");
            parse_routes(doc.nodes().first().expect("routes node"))
        }

        /// `credentials` on the route and on `upstreams` entries are read
        /// into the struct, holding where the secret is and nothing else.
        #[test]
        fn mcp_credentials_are_read() {
            let route = route_with(
                "    mcp {\n      credentials { bearer-file \"/run/secrets/t\"; }\n    }",
            );
            let creds = route.mcp.unwrap().credentials.expect("credentials parsed");
            assert_eq!(
                creds.bearer_file.as_deref(),
                Some(std::path::Path::new("/run/secrets/t"))
            );
            assert_eq!(creds.bearer_env, None);

            let route = route_with(
                "    mcp {\n      session-key \"00\"\n      upstreams {\n\
                 \x20       upstream \"a\" prefix=\"a\" { credentials { bearer-env \"A_TOKEN\"; } }\n\
                 \x20       upstream \"b\" prefix=\"b\"\n      }\n    }",
            );
            let mcp = route.mcp.unwrap();
            assert_eq!(mcp.credentials, None);
            assert_eq!(
                mcp.upstreams[0]
                    .credentials
                    .as_ref()
                    .and_then(|c| c.bearer_env.as_deref()),
                Some("A_TOKEN")
            );
            assert_eq!(mcp.upstreams[1].credentials, None);
        }

        #[test]
        fn mcp_credentials_that_cannot_be_used_are_refused() {
            let cases = [
                ("credentials { }", "exactly one of"),
                (
                    "credentials { bearer-env \"A\"; bearer-file \"/f\"; }",
                    "exactly one of",
                ),
                ("credentials { bearer-env \"\"; }", "names no variable"),
                ("credentials { bearer-env \"A=B\"; }", "not a variable name"),
                ("credentials { bearer-file \"\"; }", "names no file"),
                (
                    "credentials { bearer-env \"A\"; bearer-env \"B\"; }",
                    "bearer-env",
                ),
                ("credentials { token \"x\"; }", "Unknown setting 'token'"),
                ("credentials \"A\"", "block of settings"),
                (
                    "credentials { bearer-env \"A\"; }\n      credentials { bearer-env \"B\"; }",
                    "credentials",
                ),
            ];
            for (block, expected) in cases {
                let err = route_result(&format!("    mcp {{\n      {block}\n    }}"))
                    .expect_err(block)
                    .to_string();
                assert!(err.contains(expected), "{block}: {err}");
            }

            // On a multiplexing route the route-level block is refused, and
            // on a lone entry, which does not multiplex, the entry's.
            let err = route_result(
                "    mcp {\n      credentials { bearer-env \"A\"; }\n      upstreams {\n\
                 \x20       upstream \"a\" prefix=\"a\"\n        upstream \"b\" prefix=\"b\"\n      }\n    }",
            )
            .unwrap_err()
            .to_string();
            assert!(err.contains("belong on each upstream entry"), "{err}");
            let err = route_result(
                "    mcp {\n      upstreams {\n\
                 \x20       upstream \"a\" prefix=\"a\" { credentials { bearer-env \"A\"; } }\n      }\n    }",
            )
            .unwrap_err()
            .to_string();
            assert!(err.contains("does not multiplex"), "{err}");
            let err = route_result(
                "    mcp {\n      upstreams {\n\
                 \x20       upstream \"a\" prefix=\"a\" { token \"x\"; }\n      }\n    }",
            )
            .unwrap_err()
            .to_string();
            assert!(err.contains("Unknown setting 'token'"), "{err}");
        }

        /// A `client-credentials` block is read with every setting, and the
        /// defaults are what the documentation says.
        #[test]
        fn mcp_client_credentials_are_read() {
            let route = route_with(
                "    mcp {\n      credentials {\n        client-credentials {\n\
                 \x20         token-endpoint \"https://auth.example.com/oauth/token\"\n\
                 \x20         client-id \"zentinel-gw\"\n\
                 \x20         client-secret-env \"GW_CLIENT_SECRET\"\n\
                 \x20         scope \"mcp:call\"\n\
                 \x20         scope \"mcp:read\" \"mcp:list\"\n\
                 \x20         resource \"https://github-mcp.internal/mcp\"\n\
                 \x20         client-auth \"post\"\n\
                 \x20       }\n      }\n    }",
            );
            let creds = route.mcp.unwrap().credentials.expect("credentials parsed");
            assert_eq!(creds.bearer_env, None);
            let cc = creds.client_credentials.expect("client-credentials");
            assert_eq!(cc.token_endpoint, "https://auth.example.com/oauth/token");
            assert_eq!(cc.client_id, "zentinel-gw");
            assert_eq!(cc.client_secret_env.as_deref(), Some("GW_CLIENT_SECRET"));
            assert_eq!(cc.scopes, vec!["mcp:call", "mcp:read", "mcp:list"]);
            assert_eq!(
                cc.resource.as_deref(),
                Some("https://github-mcp.internal/mcp")
            );
            assert_eq!(cc.client_auth, McpClientAuth::Post);

            let route = route_with(
                "    mcp {\n      credentials {\n        client-credentials {\n\
                 \x20         token-endpoint \"http://127.0.0.1:9/token\"\n\
                 \x20         client-id \"gw\"\n\
                 \x20         client-secret-file \"/run/secrets/gw\"\n\
                 \x20       }\n      }\n    }",
            );
            let cc = route
                .mcp
                .unwrap()
                .credentials
                .unwrap()
                .client_credentials
                .unwrap();
            assert_eq!(cc.client_auth, McpClientAuth::Basic);
            assert!(cc.scopes.is_empty());
            assert_eq!(cc.resource, None);
        }

        #[test]
        fn mcp_client_credentials_that_cannot_be_used_are_refused() {
            let ok = "token-endpoint \"https://a.example/t\"; client-id \"gw\"; \
                      client-secret-env \"S\";";
            let cases = [
                (
                    format!("bearer-env \"A\"; client-credentials {{ {ok} }}"),
                    "exactly one of",
                ),
                (
                    "client-credentials { client-id \"gw\"; client-secret-env \"S\"; }".to_string(),
                    "needs a token-endpoint",
                ),
                (
                    "client-credentials { token-endpoint \"http://auth.example/t\"; \
                     client-id \"gw\"; client-secret-env \"S\"; }"
                        .to_string(),
                    "must be an https:// URL",
                ),
                (
                    "client-credentials { token-endpoint \"/token\"; client-id \"gw\"; \
                     client-secret-env \"S\"; }"
                        .to_string(),
                    "not an absolute URL",
                ),
                (
                    "client-credentials { token-endpoint \"https://u:p@a.example/t\"; \
                     client-id \"gw\"; client-secret-env \"S\"; }"
                        .to_string(),
                    "user name or password",
                ),
                (
                    "client-credentials { token-endpoint \"https://a.example/t\"; \
                     client-secret-env \"S\"; }"
                        .to_string(),
                    "needs a client-id",
                ),
                (
                    "client-credentials { token-endpoint \"https://a.example/t\"; \
                     client-id \"gw\"; }"
                        .to_string(),
                    "exactly one of client-secret-env and client-secret-file",
                ),
                (
                    format!("client-credentials {{ {ok} client-secret-file \"/f\"; }}"),
                    "exactly one of client-secret-env and client-secret-file",
                ),
                (
                    "client-credentials { token-endpoint \"https://a.example/t\"; \
                     client-id \"gw\"; client-secret-env \"A=B\"; }"
                        .to_string(),
                    "not a variable name",
                ),
                (
                    format!("client-credentials {{ {ok} scope \"a\\\"b\"; }}"),
                    "not a valid scope",
                ),
                (
                    format!("client-credentials {{ {ok} resource \"not a url\"; }}"),
                    "resource",
                ),
                (
                    format!("client-credentials {{ {ok} client-auth \"jwt\"; }}"),
                    "Unknown client-auth 'jwt'",
                ),
                (
                    format!("client-credentials {{ {ok} client-secret \"x\"; }}"),
                    "Unknown setting 'client-secret'",
                ),
                (
                    format!("client-credentials {{ {ok} }}\n        client-credentials {{ {ok} }}"),
                    "client-credentials",
                ),
                (
                    "client-credentials \"https://a.example/t\"".to_string(),
                    "block of settings",
                ),
            ];
            for (block, expected) in cases {
                let err = route_result(&format!(
                    "    mcp {{\n      credentials {{\n        {block}\n      }}\n    }}"
                ))
                .expect_err(&block)
                .to_string();
                assert!(err.contains(expected), "{block}: {err}");
            }
        }

        #[test]
        fn a_route_without_an_mcp_block_has_no_mcp_policy() {
            assert!(route_with("").mcp.is_none());
            assert!(route_with("").a2a.is_none());
        }

        #[test]
        fn mcp_tool_lists_are_read() {
            let route = route_with(
                "    mcp {\n      tools {\n        allow \"get_weather\" \"search_docs\"\n\
                 \x20       deny \"execute_sql\"\n      }\n    }",
            );
            let mcp = route.mcp.expect("mcp block should be parsed");
            assert_eq!(mcp.allowed_tools, ["get_weather", "search_docs"]);
            assert_eq!(mcp.denied_tools, ["execute_sql"]);
        }

        /// Read the struct back rather than trusting that the key parsed:
        /// a setting KDL accepts and nothing stores is how a policy stops
        /// applying without anyone noticing.
        #[test]
        fn filter_tool_list_can_be_turned_off() {
            let route = route_with("    mcp {\n      filter-tool-list #false\n    }");
            assert!(!route.mcp.expect("parsed").filter_tool_list);
        }

        #[test]
        fn filter_tool_list_defaults_on() {
            let route = route_with("    mcp {\n      tools {\n        deny \"x\"\n      }\n    }");
            assert!(route.mcp.expect("parsed").filter_tool_list);
        }

        mod audit {
            use super::*;
            use crate::agentic::McpAuditArguments;

            fn audit_of(block: &str) -> McpAudit {
                route_with(&format!("    mcp {{\n{block}\n    }}"))
                    .mcp
                    .expect("mcp")
                    .audit
            }

            fn refused(block: &str) -> String {
                route_result(&format!("    mcp {{\n{block}\n    }}"))
                    .expect_err("should refuse")
                    .to_string()
            }

            #[test]
            fn arguments_are_left_out_unless_asked_for() {
                assert_eq!(
                    audit_of("      tools { deny \"x\" }").arguments,
                    McpAuditArguments::None
                );
                assert_eq!(
                    audit_of("      audit { }").arguments,
                    McpAuditArguments::None
                );
            }

            #[test]
            fn every_value_is_read() {
                for (written, expected) in [
                    ("none", McpAuditArguments::None),
                    ("size", McpAuditArguments::Size),
                    ("hash", McpAuditArguments::Hash),
                ] {
                    let audit = audit_of(&format!("      audit {{ arguments \"{written}\" }}"));
                    assert_eq!(audit.arguments, expected, "{written}");
                }
            }

            #[test]
            fn an_unknown_value_is_refused() {
                let err = refused("      audit { arguments \"full\" }");
                assert!(err.contains("Unknown mcp audit arguments 'full'"), "{err}");
                assert!(err.contains("none, size, hash"), "{err}");
            }

            #[test]
            fn an_unknown_setting_is_refused() {
                let err = refused("      audit { results \"hash\" }");
                assert!(err.contains("Unknown setting 'results'"), "{err}");
            }

            #[test]
            fn a_value_on_the_same_line_is_refused() {
                let err = refused("      audit \"hash\"");
                assert!(err.contains("block of settings"), "{err}");
            }

            #[test]
            fn the_block_may_be_written_once() {
                refused("      audit { arguments \"size\" }\n      audit { arguments \"hash\" }");
            }
        }

        mod authorization {
            use super::*;

            fn block(settings: &str) -> String {
                format!("    mcp {{\n      authorization {{\n{settings}\n      }}\n    }}")
            }

            const MINIMAL: &str = "        resource \"https://gw.example.com/mcp\"\n\
                 \x20       authorization-server \"https://auth.example.com\"\n\
                 \x20       jwks-uri \"https://auth.example.com/jwks.json\"";

            fn parsed(settings: &str) -> McpAuthorization {
                route_with(&block(settings))
                    .mcp
                    .expect("mcp")
                    .authorization
                    .expect("authorization")
            }

            fn refused(settings: &str) -> String {
                route_result(&block(settings))
                    .expect_err("should refuse")
                    .to_string()
            }

            #[test]
            fn a_route_without_the_block_authenticates_nobody() {
                let route =
                    route_with("    mcp {\n      tools {\n        deny \"x\"\n      }\n    }");
                assert!(route.mcp.expect("parsed").authorization.is_none());
            }

            #[test]
            fn the_minimal_block_gets_its_defaults() {
                let auth = parsed(MINIMAL);
                assert_eq!(auth.resource, "https://gw.example.com/mcp");
                assert_eq!(auth.authorization_servers, ["https://auth.example.com"]);
                assert_eq!(auth.issuer, "https://auth.example.com", "the only server");
                assert_eq!(auth.jwks_uri, "https://auth.example.com/jwks.json");
                assert_eq!(auth.leeway_secs, 60);
                assert_eq!(
                    auth.algorithms,
                    crate::agentic::SUPPORTED_JWT_ALGORITHMS
                        .iter()
                        .map(|a| a.to_string())
                        .collect::<Vec<_>>()
                );
                assert!(auth.scopes_supported.is_empty());
                assert!(auth.challenge_scope.is_none());
            }

            #[test]
            fn every_setting_is_read() {
                let auth = parsed(
                    "        resource \"https://gw.example.com/mcp\"\n\
                     \x20       authorization-server \"https://a.example.com\"\n\
                     \x20       authorization-server \"https://b.example.com\"\n\
                     \x20       issuer \"https://b.example.com\"\n\
                     \x20       jwks-uri \"https://b.example.com/jwks\"\n\
                     \x20       algorithms \"ES256\" \"EdDSA\"\n\
                     \x20       leeway-secs 5\n\
                     \x20       scopes-supported \"mcp:read\" \"mcp:call\"\n\
                     \x20       challenge-scope \"mcp:read\"",
                );
                assert_eq!(
                    auth.authorization_servers,
                    ["https://a.example.com", "https://b.example.com"]
                );
                assert_eq!(auth.issuer, "https://b.example.com");
                assert_eq!(auth.algorithms, ["ES256", "EdDSA"]);
                assert_eq!(auth.leeway_secs, 5);
                assert_eq!(auth.scopes_supported, ["mcp:read", "mcp:call"]);
                assert_eq!(auth.challenge_scope.as_deref(), Some("mcp:read"));
            }

            #[test]
            fn several_servers_need_an_issuer() {
                let err = refused(
                    "        resource \"https://gw.example.com/mcp\"\n\
                     \x20       authorization-server \"https://a.example.com\"\n\
                     \x20       authorization-server \"https://b.example.com\"\n\
                     \x20       jwks-uri \"https://b.example.com/jwks\"",
                );
                assert!(err.contains("needs an issuer"), "{err}");
            }

            #[test]
            fn each_required_setting_is_required() {
                let without = |key: &str| {
                    MINIMAL
                        .lines()
                        .filter(|l| !l.trim_start().starts_with(key))
                        .collect::<Vec<_>>()
                        .join("\n")
                };
                assert!(refused(&without("resource")).contains("needs a resource"));
                assert!(refused(&without("authorization-server"))
                    .contains("at least one authorization-server"));
                assert!(refused(&without("jwks-uri")).contains("needs a jwks-uri"));
            }

            #[test]
            fn none_and_hmac_algorithms_are_refused() {
                for alg in ["none", "HS256", "hs512", "NONE"] {
                    let err = refused(&format!(
                        "{MINIMAL}\n        algorithms \"RS256\" \"{alg}\""
                    ));
                    assert!(err.contains("is refused"), "{alg}: {err}");
                }
            }

            #[test]
            fn an_unknown_algorithm_is_refused() {
                let err = refused(&format!("{MINIMAL}\n        algorithms \"RS1\""));
                assert!(err.contains("Unknown mcp authorization algorithm"), "{err}");
            }

            #[test]
            fn an_empty_algorithm_list_is_refused() {
                let err = refused(&format!("{MINIMAL}\n        algorithms"));
                assert!(err.contains("would accept no token"), "{err}");
            }

            #[test]
            fn leeway_is_bounded() {
                assert_eq!(
                    parsed(&format!("{MINIMAL}\n        leeway-secs 300")).leeway_secs,
                    300
                );
                assert_eq!(
                    parsed(&format!("{MINIMAL}\n        leeway-secs 0")).leeway_secs,
                    0
                );
                let err = refused(&format!("{MINIMAL}\n        leeway-secs 301"));
                assert!(err.contains("leeway-secs"), "{err}");
                assert!(
                    refused(&format!("{MINIMAL}\n        leeway-secs -1")).contains("leeway-secs")
                );
            }

            #[test]
            fn plain_http_is_refused_except_to_loopback() {
                let err = refused(&MINIMAL.replace(
                    "https://auth.example.com/jwks.json",
                    "http://auth.example.com/jwks.json",
                ));
                assert!(
                    err.contains("jwks-uri") && err.contains("https://"),
                    "{err}"
                );
                let auth = parsed(
                    &MINIMAL
                        .replace(
                            "https://auth.example.com/jwks.json",
                            "http://127.0.0.1:9/jwks",
                        )
                        .replace("https://gw.example.com/mcp", "http://localhost:8080/mcp"),
                );
                assert_eq!(auth.jwks_uri, "http://127.0.0.1:9/jwks");
                let err = refused(
                    &MINIMAL.replace("https://gw.example.com/mcp", "http://gw.example.com/mcp"),
                );
                assert!(err.contains("resource"), "{err}");
            }

            #[test]
            fn a_resource_that_is_not_an_absolute_url_is_refused() {
                for bad in ["/mcp", "gw.example.com/mcp", "https://gw.example.com/mcp#x"] {
                    let err = refused(&MINIMAL.replace("https://gw.example.com/mcp", bad));
                    assert!(err.contains("resource"), "{bad}: {err}");
                }
                let err = refused(&MINIMAL.replace(
                    "https://gw.example.com/mcp",
                    "https://gw.example.com/mcp?tenant=a",
                ));
                assert!(err.contains("must not have a query"), "{err}");
            }

            #[test]
            fn a_challenge_scope_must_be_supported_when_scopes_are_listed() {
                let err = refused(&format!(
                    "{MINIMAL}\n        scopes-supported \"mcp:read\"\n        challenge-scope \"mcp:write\""
                ));
                assert!(err.contains("not in scopes-supported"), "{err}");
                let auth = parsed(&format!("{MINIMAL}\n        challenge-scope \"a b\""));
                assert_eq!(auth.challenge_scope.as_deref(), Some("a b"));
            }

            #[test]
            fn a_scope_that_would_break_the_challenge_header_is_refused() {
                let err = refused(&format!("{MINIMAL}\n        challenge-scope \"a\\\"b\""));
                assert!(err.contains("challenge-scope"), "{err}");
                let err = refused(&format!(
                    "{MINIMAL}\n        scopes-supported \"two words\""
                ));
                assert!(err.contains("not a valid scope"), "{err}");
            }

            #[test]
            fn unknown_and_repeated_settings_are_refused() {
                let err = refused(&format!("{MINIMAL}\n        audience \"x\""));
                assert!(err.contains("Unknown setting 'audience'"), "{err}");
                let err = refused(&format!(
                    "{MINIMAL}\n        jwks-uri \"https://x.example.com/j\""
                ));
                assert!(err.contains("jwks-uri"), "{err}");
            }

            #[test]
            fn the_typ_check_is_on_unless_turned_off() {
                assert!(parsed(MINIMAL).require_at_jwt_typ);
                assert!(
                    !parsed(&format!("{MINIMAL}\n        require-at-jwt-typ #false"))
                        .require_at_jwt_typ
                );
            }

            #[test]
            fn the_block_is_written_once() {
                let err = route_result(&format!(
                    "    mcp {{\n      authorization {{\n{MINIMAL}\n      }}\n      authorization {{\n{MINIMAL}\n      }}\n    }}"
                ))
                .expect_err("should refuse");
                assert!(err.to_string().contains("authorization"), "{err}");
            }
        }

        mod grants {
            use super::*;

            const AUTH: &str = "      authorization {\n\
                 \x20       resource \"https://gw.example.com/mcp\"\n\
                 \x20       authorization-server \"https://auth.example.com\"\n\
                 \x20       jwks-uri \"https://auth.example.com/jwks.json\"\n\
                 \x20       scopes-supported \"mcp:read\" \"mcp:call\"\n\
                 \x20     }";

            fn mcp(body: &str) -> String {
                format!("    mcp {{\n{body}\n    }}")
            }

            fn refused(body: &str) -> String {
                route_result(&mcp(body))
                    .expect_err("should refuse")
                    .to_string()
            }

            #[test]
            fn grants_are_read_with_their_lists() {
                let route = route_with(&mcp(&format!(
                    "      grant scope=\"mcp:call\" {{\n\
                     \x20       methods {{ allow \"tools/call\" \"tools/list\"; }}\n\
                     \x20       tools {{ allow \"search\" \"fetch\"; deny \"deploy\"; }}\n\
                     \x20     }}\n\
                     \x20     grant client=\"https://app.example.com/c.json\" {{ tools {{ deny \"fetch\"; }} }}\n\
                     \x20     grant subject=\"ops-bot\" {{ tools {{ allow \"deploy\"; }} }}\n{AUTH}"
                )));
                let grants = route.mcp.expect("mcp").grants;
                assert_eq!(grants.len(), 3);
                assert_eq!(grants[0].scope.as_deref(), Some("mcp:call"));
                assert_eq!(grants[0].allowed_methods, ["tools/call", "tools/list"]);
                assert_eq!(grants[0].allowed_tools, ["search", "fetch"]);
                assert_eq!(grants[0].denied_tools, ["deploy"]);
                assert_eq!(
                    grants[1].client.as_deref(),
                    Some("https://app.example.com/c.json")
                );
                assert_eq!(grants[1].denied_tools, ["fetch"]);
                assert_eq!(grants[2].subject.as_deref(), Some("ops-bot"));
            }

            #[test]
            fn a_grant_needs_authorization() {
                let err = refused("      grant scope=\"mcp:call\" { tools { allow \"search\"; } }");
                assert!(err.contains("needs an 'authorization' block"), "{err}");
            }

            #[test]
            fn a_grant_matches_by_exactly_one_selector() {
                for grant in [
                    "grant { tools { allow \"a\"; } }",
                    "grant \"mcp:call\" { tools { allow \"a\"; } }",
                    "grant scope=\"mcp:call\" client=\"c\" { tools { allow \"a\"; } }",
                    "grant scope=\"mcp:call\" scope=\"mcp:read\" { tools { allow \"a\"; } }",
                    "grant audience=\"x\" { tools { allow \"a\"; } }",
                ] {
                    let err = refused(&format!("      {grant}\n{AUTH}"));
                    assert!(
                        err.contains("scope=") || err.contains("property"),
                        "{grant}: {err}"
                    );
                }
            }

            #[test]
            fn a_grant_scope_must_be_supported_and_valid() {
                let err = refused(&format!(
                    "      grant scope=\"mcp:write\" {{ tools {{ allow \"a\"; }} }}\n{AUTH}"
                ));
                assert!(
                    err.contains("not in the authorization's scopes-supported"),
                    "{err}"
                );
                let err = refused(&format!(
                    "      grant scope=\"two words\" {{ tools {{ allow \"a\"; }} }}\n{AUTH}"
                ));
                assert!(err.contains("not a valid scope"), "{err}");
            }

            #[test]
            fn an_empty_or_repeated_grant_is_refused() {
                let err = refused(&format!("      grant scope=\"mcp:call\"\n{AUTH}"));
                assert!(err.contains("gives and refuses nothing"), "{err}");
                let err = refused(&format!(
                    "      grant scope=\"mcp:call\" {{ tools {{ allow \"a\"; }} }}\n\
                     \x20     grant scope=\"mcp:call\" {{ tools {{ allow \"b\"; }} }}\n{AUTH}"
                ));
                assert!(err.contains("written twice"), "{err}");
                let err = refused(&format!(
                    "      grant scope=\"mcp:call\" {{ upstreams {{ }} }}\n{AUTH}"
                ));
                assert!(err.contains("Valid settings: methods, tools"), "{err}");
            }
        }

        mod multiplexing {
            use super::*;

            #[test]
            fn upstreams_and_prefixes_are_read() {
                let route = route_with(
                    "    mcp {\n      upstreams {\n        upstream \"docs\" prefix=\"docs\"\n        upstream \"wh\" prefix=\"warehouse\" path=\"/mcp\"\n      }\n    }",
                );
                let ups = route.mcp.expect("parsed").upstreams;
                assert_eq!(ups.len(), 2);
                assert_eq!(ups[0].upstream, "docs");
                assert_eq!(ups[0].prefix, "docs");
                assert_eq!(ups[0].path, "/", "path defaults to root");
                assert_eq!(ups[1].upstream, "wh");
                assert_eq!(ups[1].prefix, "warehouse");
                assert_eq!(ups[1].path, "/mcp");
            }

            #[test]
            fn the_session_key_is_read() {
                let route = route_with("    mcp {\n      session-key \"abc123\"\n    }");
                // Read as written, and kept out of the route's `Debug`.
                assert!(!format!("{route:?}").contains("abc123"));
                assert_eq!(
                    route.mcp.expect("parsed").session_key.as_deref(),
                    Some("abc123")
                );
            }

            /// The ordinary route is untouched: no upstreams, no key, and none
            /// of the multiplexing machinery applies.
            #[test]
            fn a_route_without_the_block_multiplexes_nothing() {
                let route =
                    route_with("    mcp {\n      tools {\n        deny \"x\"\n      }\n    }");
                let mcp = route.mcp.expect("parsed");
                assert!(mcp.upstreams.is_empty());
                assert!(mcp.session_key.is_none());
            }

            /// Deriving the prefix from the upstream name was rejected, so a
            /// missing one is an error rather than a default.
            #[test]
            fn a_missing_prefix_is_refused() {
                let err = route_result(
                    "    mcp {\n      upstreams {\n        upstream \"docs\"\n      }\n    }",
                )
                .expect_err("should refuse");
                assert!(err.to_string().contains("needs a prefix"), "{err}");
            }

            /// Two upstreams sharing a prefix would make every tool from one
            /// indistinguishable from the other's.
            #[test]
            fn duplicate_prefixes_are_refused() {
                let err = route_result(
                    "    mcp {\n      upstreams {\n        upstream \"a\" prefix=\"p\"\n        upstream \"b\" prefix=\"p\"\n      }\n    }",
                )
                .expect_err("should refuse");
                assert!(err.to_string().contains("share the prefix"), "{err}");
            }

            /// The separator in a prefix would make routing ambiguous.
            #[test]
            fn a_prefix_containing_the_separator_is_refused() {
                let err = route_result(
                    "    mcp {\n      upstreams {\n        upstream \"a\" prefix=\"a.b\"\n      }\n    }",
                )
                .expect_err("should refuse");
                assert!(
                    err.to_string().contains("would make routing ambiguous"),
                    "{err}"
                );
            }

            #[test]
            fn an_unknown_node_in_the_block_is_refused() {
                let err = route_result(
                    "    mcp {\n      upstreams {\n        server \"a\" prefix=\"p\"\n      }\n    }",
                )
                .expect_err("should refuse");
                assert!(err.to_string().contains("Expected 'upstream'"), "{err}");
            }
        }

        #[test]
        fn mcp_method_lists_are_read() {
            let route = route_with(
                "    mcp {\n      methods {\n        allow \"tools/call\"\n        deny \"resources/read\"\n      }\n    }",
            );
            let mcp = route.mcp.expect("parsed");
            assert_eq!(mcp.allowed_methods, ["tools/call"]);
            assert_eq!(mcp.denied_methods, ["resources/read"]);
        }

        #[test]
        fn require_validated_version_is_read() {
            let route = route_with("    mcp {\n      require-validated-version #false\n    }");
            assert_eq!(
                route.mcp.expect("parsed").require_validated_version,
                Some(false)
            );
            let route = route_with("    mcp {\n      require-validated-version #true\n    }");
            assert_eq!(
                route.mcp.expect("parsed").require_validated_version,
                Some(true)
            );
        }

        /// Unset is its own state: the proxy then accepts the published
        /// earlier revisions as well as 2026-07-28 and later. Reading it as
        /// `#true` would refuse most clients in use; as `#false`, any version.
        #[test]
        fn require_validated_version_defaults_to_unset() {
            let route = route_with("    mcp {\n      tools {\n        deny \"x\"\n      }\n    }");
            assert_eq!(route.mcp.expect("parsed").require_validated_version, None);
        }

        /// Defaults to Deny, so the test uses allow.
        /// Defaults to true, so the test uses false to prove it is read.
        #[test]
        fn validate_param_headers_is_read() {
            let route = route_with("    mcp {\n      validate-param-headers #false\n    }");
            assert!(!route.mcp.expect("parsed").validate_param_headers);
        }

        #[test]
        fn validate_param_headers_defaults_to_true() {
            let route = route_with("    mcp {\n      tools {\n        deny \"x\"\n      }\n    }");
            assert!(route.mcp.expect("parsed").validate_param_headers);
        }

        #[test]
        fn on_uninspectable_body_is_read() {
            let route = route_with("    mcp {\n      on-uninspectable-body \"allow\"\n    }");
            assert_eq!(
                route.mcp.expect("parsed").on_uninspectable_body,
                UninspectableBody::Allow
            );
        }

        #[test]
        fn on_uninspectable_body_defaults_to_deny() {
            let route = route_with("    mcp {\n      tools {\n        deny \"x\"\n      }\n    }");
            assert_eq!(
                route.mcp.expect("parsed").on_uninspectable_body,
                UninspectableBody::Deny
            );
        }

        #[test]
        fn a2a_method_lists_are_read() {
            let route = route_with(
                "    a2a {\n      methods {\n        allow \"GetTask\" \"ListTasks\"\n\
                 \x20       deny \"CancelTask\"\n      }\n    }",
            );
            let a2a = route.a2a.expect("a2a block should be parsed");
            assert_eq!(a2a.allowed_methods, ["GetTask", "ListTasks"]);
            assert_eq!(a2a.denied_methods, ["CancelTask"]);
        }

        /// Defaults to Allow, so the test uses deny.
        #[test]
        fn a2a_unknown_methods_is_read() {
            let route = route_with("    a2a {\n      unknown-methods \"deny\"\n    }");
            assert_eq!(
                route.a2a.expect("parsed").unknown_methods,
                UnknownMethods::Deny
            );
        }

        /// The earlier spelling still reaches the same setting.
        #[test]
        fn a2a_deny_uninspectable_body_is_read() {
            let route = route_with("    a2a {\n      deny-uninspectable-body #false\n    }");
            assert_eq!(
                route.a2a.expect("parsed").on_uninspectable_body,
                UninspectableBody::Allow
            );
        }

        #[test]
        fn a2a_on_uninspectable_body_is_read() {
            let route = route_with("    a2a {\n      on-uninspectable-body \"allow\"\n    }");
            assert_eq!(
                route.a2a.expect("parsed").on_uninspectable_body,
                UninspectableBody::Allow
            );
            let route =
                route_with("    a2a {\n      methods {\n        deny \"x\"\n      }\n    }");
            assert_eq!(
                route.a2a.expect("parsed").on_uninspectable_body,
                UninspectableBody::Deny
            );
        }

        /// Two spellings of one setting that could disagree are refused rather
        /// than resolved by an order the operator cannot see.
        #[test]
        fn a2a_both_uninspectable_spellings_are_rejected() {
            let kdl = "routes {\n  route \"r\" {\n    matches {\n      path-prefix \"/\"\n    }\n\
                       \x20   upstream \"b\"\n    a2a {\n      on-uninspectable-body \"allow\"\n\
                       \x20     deny-uninspectable-body #true\n    }\n  }\n}\n";
            let doc: kdl::KdlDocument = kdl.parse().unwrap();
            let err = parse_routes(doc.nodes().first().unwrap())
                .expect_err("conflicting spellings must be refused");
            assert!(
                err.to_string().contains("deny-uninspectable-body"),
                "got: {err}"
            );
        }

        #[test]
        fn a2a_agent_card_settings_are_read() {
            let route = route_with(
                "    a2a {\n      filter-agent-card #false\n      \
                 agent-card-url \"https://gw.example.com/a2a\"\n    }",
            );
            let a2a = route.a2a.expect("parsed");
            assert!(!a2a.filter_agent_card);
            assert_eq!(
                a2a.agent_card_url.as_deref(),
                Some("https://gw.example.com/a2a")
            );
        }

        #[test]
        fn a2a_agent_card_defaults() {
            let route =
                route_with("    a2a {\n      methods {\n        deny \"x\"\n      }\n    }");
            let a2a = route.a2a.expect("parsed");
            assert!(a2a.filter_agent_card);
            assert!(a2a.agent_card_url.is_none());
        }

        #[test]
        fn a2a_agent_card_url_must_be_absolute() {
            for bad in ["/a2a", "gw.example.com/a2a", "ftp://gw/a2a", "https://"] {
                let kdl = format!(
                    "routes {{\n  route \"r\" {{\n    matches {{\n      path-prefix \"/\"\n    }}\n\
                     \x20   upstream \"b\"\n    a2a {{\n      agent-card-url \"{bad}\"\n    }}\n  }}\n}}\n"
                );
                let doc: kdl::KdlDocument = kdl.parse().unwrap();
                let err = parse_routes(doc.nodes().first().unwrap())
                    .expect_err("a relative or non-http URL must be refused");
                assert!(err.to_string().contains("agent-card-url"), "{bad}: {err}");
            }
        }

        #[test]
        fn both_blocks_can_coexist_on_one_route() {
            let route = route_with(
                "    mcp {\n      tools {\n        deny \"execute_sql\"\n      }\n    }\n\
                 \x20   a2a {\n      methods {\n        deny \"CancelTask\"\n      }\n    }",
            );
            assert_eq!(route.mcp.expect("mcp").denied_tools, ["execute_sql"]);
            assert_eq!(route.a2a.expect("a2a").denied_methods, ["CancelTask"]);
        }

        /// A misspelled key inside a security policy must not be discarded —
        /// that is the failure mode this whole codebase spent the week on.
        #[test]
        fn an_unknown_setting_in_the_mcp_block_is_rejected() {
            let kdl = "routes {\n  route \"r\" {\n    matches {\n      path-prefix \"/\"\n    }\n\
                       \x20   upstream \"b\"\n    mcp {\n      allowed_tools \"x\"\n    }\n  }\n}\n";
            let doc: kdl::KdlDocument = kdl.parse().unwrap();
            let err = parse_routes(doc.nodes().first().unwrap())
                .expect_err("a misspelled mcp setting must not be silently ignored");
            assert!(err.to_string().contains("allowed_tools"), "got: {err}");
        }

        #[test]
        fn an_unknown_value_for_on_uninspectable_body_is_rejected() {
            let kdl = "routes {\n  route \"r\" {\n    matches {\n      path-prefix \"/\"\n    }\n\
                       \x20   upstream \"b\"\n    mcp {\n      on-uninspectable-body \"maybe\"\n    }\n  }\n}\n";
            let doc: kdl::KdlDocument = kdl.parse().unwrap();
            let err = parse_routes(doc.nodes().first().unwrap()).expect_err("rejected");
            assert!(err.to_string().contains("maybe"), "got: {err}");
        }

        /// `allow` with nothing after it reads as "no allowlist", which permits
        /// everything — the opposite of what the word says.
        #[test]
        fn an_empty_allow_list_is_rejected_rather_than_read_as_unrestricted() {
            let kdl = "routes {\n  route \"r\" {\n    matches {\n      path-prefix \"/\"\n    }\n\
                       \x20   upstream \"b\"\n    mcp {\n      tools {\n        allow\n      }\n    }\n  }\n}\n";
            let doc: kdl::KdlDocument = kdl.parse().unwrap();
            let err = parse_routes(doc.nodes().first().unwrap()).expect_err("rejected");
            assert!(
                err.to_string().contains("permitting everything"),
                "the error should explain the trap, got: {err}"
            );
        }
    }

    mod route_policies_are_parsed {
        use super::*;

        fn policies_of(body: &str) -> RoutePolicies {
            let kdl = format!(
                "routes {{\n  route \"api\" {{\n    matches {{ path-prefix \"/api\" }}\n    upstream \"backend\"\n    policies {{\n      {body}\n    }}\n  }}\n}}\n"
            );
            let doc: kdl::KdlDocument = kdl.parse().expect("kdl should parse");
            let node = doc.nodes().first().expect("routes node");
            parse_routes(node)
                .expect("routes should parse")
                .remove(0)
                .policies
        }

        #[test]
        fn timeout_secs_is_read() {
            assert_eq!(policies_of("timeout-secs 7").timeout_secs, Some(7));
        }

        #[test]
        fn max_body_size_accepts_a_suffixed_string() {
            let p = policies_of("max-body-size \"5MB\"");
            assert_eq!(p.max_body_size.map(|b| b.0), Some(5 * 1024 * 1024));
        }

        #[test]
        fn max_body_size_accepts_a_plain_byte_count() {
            assert_eq!(
                policies_of("max-body-size 4096").max_body_size.map(|b| b.0),
                Some(4096)
            );
        }

        /// The one that mattered: the proxy consumes this to decide whether to
        /// block a request when an agent fails, and it was pinned to Closed.
        #[test]
        fn failure_mode_open_is_honoured() {
            assert_eq!(
                policies_of("failure-mode \"open\"").failure_mode,
                FailureMode::Open
            );
        }

        #[test]
        fn failure_mode_closed_is_honoured() {
            assert_eq!(
                policies_of("failure-mode \"closed\"").failure_mode,
                FailureMode::Closed
            );
        }

        /// Absent configuration stays fail-closed: a route becomes fail-open
        /// only by asking for it.
        #[test]
        fn failure_mode_defaults_to_closed() {
            assert_eq!(
                policies_of("timeout-secs 1").failure_mode,
                FailureMode::Closed
            );
        }

        #[test]
        fn an_unknown_failure_mode_is_rejected() {
            let kdl = "routes {\n  route \"api\" {\n    matches { path-prefix \"/api\" }\n    upstream \"backend\"\n    policies {\n      failure-mode \"fail-open\"\n    }\n  }\n}\n";
            let doc: kdl::KdlDocument = kdl.parse().unwrap();
            let err = parse_routes(doc.nodes().first().unwrap())
                .expect_err("an unknown failure-mode should not be silently ignored");
            assert!(err.to_string().contains("Unknown failure-mode"));
        }

        #[test]
        fn rate_limit_is_read() {
            let p = policies_of(
                "rate-limit {\n        requests-per-second 100\n        burst 200\n        key \"client-ip\"\n      }",
            );
            let rl = p.rate_limit.expect("rate limit should be parsed");
            assert_eq!(rl.requests_per_second, 100);
            assert_eq!(rl.burst, 200);
            assert_eq!(rl.key, RateLimitKey::ClientIp);
        }

        /// The shipped config writes the underscore form.
        #[test]
        fn rate_limit_key_accepts_either_separator() {
            for spelling in ["client_ip", "client-ip"] {
                let body = format!(
                    "rate-limit {{\n        requests-per-second 10\n        key \"{spelling}\"\n      }}"
                );
                let rl = policies_of(&body).rate_limit.expect("parsed");
                assert_eq!(rl.key, RateLimitKey::ClientIp, "for {spelling}");
            }
        }

        #[test]
        fn rate_limit_key_supports_headers() {
            let rl = policies_of(
                "rate-limit {\n        requests-per-second 10\n        key \"header:X-API-Key\"\n      }",
            )
            .rate_limit
            .expect("parsed");
            assert_eq!(rl.key, RateLimitKey::Header("X-API-Key".to_string()));
        }

        /// A burst below the sustained rate would throttle below the rate the
        /// operator configured, so it defaults to the rate rather than to a
        /// smaller constant.
        #[test]
        fn burst_defaults_to_the_configured_rate() {
            let rl = policies_of("rate-limit {\n        requests-per-second 42\n      }")
                .rate_limit
                .expect("parsed");
            assert_eq!(rl.burst, 42);
        }

        #[test]
        fn a_rate_limit_without_a_rate_is_rejected() {
            let kdl = "routes {\n  route \"api\" {\n    matches { path-prefix \"/api\" }\n    upstream \"backend\"\n    policies {\n      rate-limit {\n        burst 10\n      }\n    }\n  }\n}\n";
            let doc: kdl::KdlDocument = kdl.parse().unwrap();
            let err = parse_routes(doc.nodes().first().unwrap())
                .expect_err("a rate-limit with no rate should be rejected");
            assert!(err.to_string().contains("requests-per-second"));
        }

        #[test]
        fn an_unknown_rate_limit_key_is_rejected() {
            let kdl = "routes {\n  route \"api\" {\n    matches { path-prefix \"/api\" }\n    upstream \"backend\"\n    policies {\n      rate-limit {\n        requests-per-second 10\n        key \"whatever\"\n      }\n    }\n  }\n}\n";
            let doc: kdl::KdlDocument = kdl.parse().unwrap();
            let err = parse_routes(doc.nodes().first().unwrap())
                .expect_err("an unknown rate limit key should not resolve to the default");
            assert!(err.to_string().contains("Unknown rate limit key"));
        }

        #[test]
        fn a_route_without_a_policies_block_gets_defaults() {
            let kdl = "routes {\n  route \"api\" {\n    matches { path-prefix \"/api\" }\n    upstream \"backend\"\n  }\n}\n";
            let doc: kdl::KdlDocument = kdl.parse().unwrap();
            let p = parse_routes(doc.nodes().first().unwrap())
                .expect("should parse")
                .remove(0)
                .policies;
            assert_eq!(p.timeout_secs, None);
            assert_eq!(p.max_body_size, None);
            assert!(p.rate_limit.is_none());
            assert_eq!(p.failure_mode, FailureMode::Closed);
        }

        /// Pins the regression to the shipped config, whose api-v1 route
        /// declares four policies and used to get none of them.
        #[test]
        fn shipped_config_route_policies_take_effect() {
            let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../config/zentinel.kdl");
            let text = std::fs::read_to_string(path).expect("shipped config readable");
            let config = crate::Config::from_kdl(&text).expect("shipped config parses");

            let api = config
                .routes
                .iter()
                .find(|r| r.id == "api-v1")
                .expect("api-v1 route");

            assert_eq!(api.policies.timeout_secs, Some(30));
            assert_eq!(
                api.policies.max_body_size.map(|b| b.0),
                Some(10 * 1024 * 1024)
            );
            assert_eq!(api.policies.failure_mode, FailureMode::Closed);

            let rl = api
                .policies
                .rate_limit
                .as_ref()
                .expect("api-v1 declares a rate limit and should get one");
            assert_eq!(rl.requests_per_second, 100);
            assert_eq!(rl.burst, 200);
            assert_eq!(rl.key, RateLimitKey::ClientIp);
        }
    }

    use zentinel_common::types::Priority;

    /// Parse a KDL fragment like `route "test" { priority ... }` and return
    /// the resulting `Priority`. The parser expects a `route` parent node, so
    /// we wrap the priority directive in a minimal route block.
    fn parse_priority_from(kdl: &str) -> Priority {
        let doc: ::kdl::KdlDocument = kdl.parse().expect("KDL parses");
        let route_node = doc.get("route").expect("route node present");
        resolve_priority(route_node, "r").unwrap().0
    }

    #[test]
    fn priority_accepts_integer() {
        assert_eq!(
            parse_priority_from(r#"route "r" { priority 100 }"#),
            Priority(100)
        );
        assert_eq!(
            parse_priority_from(r#"route "r" { priority 1000 }"#),
            Priority::CRITICAL
        );
        assert_eq!(
            parse_priority_from(r#"route "r" { priority 1 }"#),
            Priority(1)
        );
    }

    #[test]
    fn priority_accepts_large_and_negative_integers() {
        assert_eq!(
            parse_priority_from(r#"route "r" { priority 999999 }"#),
            Priority(999_999)
        );
        assert_eq!(
            parse_priority_from(r#"route "r" { priority -50 }"#),
            Priority(-50)
        );
    }

    #[test]
    fn priority_accepts_all_string_aliases() {
        assert_eq!(
            parse_priority_from(r#"route "r" { priority "critical" }"#),
            Priority::CRITICAL
        );
        assert_eq!(
            parse_priority_from(r#"route "r" { priority "high" }"#),
            Priority::HIGH
        );
        assert_eq!(
            parse_priority_from(r#"route "r" { priority "normal" }"#),
            Priority::NORMAL
        );
        assert_eq!(
            parse_priority_from(r#"route "r" { priority "low" }"#),
            Priority::LOW
        );
    }

    #[test]
    fn priority_string_aliases_are_case_insensitive() {
        assert_eq!(
            parse_priority_from(r#"route "r" { priority "HIGH" }"#),
            Priority::HIGH
        );
        assert_eq!(
            parse_priority_from(r#"route "r" { priority "Critical" }"#),
            Priority::CRITICAL
        );
    }

    #[test]
    fn priority_unknown_string_falls_back_to_normal() {
        assert_eq!(
            parse_priority_from(r#"route "r" { priority "medium" }"#),
            Priority::NORMAL
        );
    }

    #[test]
    fn priority_missing_is_normal() {
        assert_eq!(
            parse_priority_from(r#"route "r" { upstream "backend" }"#),
            Priority::NORMAL
        );
    }

    #[test]
    fn numeric_priorities_sort_before_named_aliases() {
        // Regression: documentation-style gap-based priorities must preserve
        // the numeric ordering the docs advertise (e.g. 500 > HIGH > 50).
        assert!(Priority(500) > Priority::HIGH);
        assert!(Priority::HIGH > Priority(75));
        assert!(Priority(75) > Priority::NORMAL);
        assert!(Priority::NORMAL > Priority(25));
        assert!(Priority(25) > Priority::LOW);
    }

    /// retry-policy stanza present, all values normally set, use those values
    /// Retain this test here to ensure block parser works
    #[test]
    fn test_parse_retry_policy_normal() {
        let kdl = r#"
        routes {
            route "test-rp" {
                upstream "backend";
                retry-policy {
                    max-attempts 10
                }
            }
        }
        "#;

        let doc: kdl::KdlDocument = kdl.parse().unwrap();
        let routes_node = doc.get("routes").unwrap();

        let routes = parse_routes(routes_node).unwrap();

        let rp = routes.first().unwrap().retry_policy.as_ref().unwrap();

        assert_eq!(rp.max_attempts, 10);
    }

    /// retry-policy stanza missing, Option<RetryPolicy> will be None
    #[test]
    fn test_parse_retry_policy_stanza_missing() {
        let kdl = r#"
        routes {
            route "test-rp" {
                upstream "backend";
            }
        }
        "#;

        let doc: kdl::KdlDocument = kdl.parse().unwrap();
        let routes_node = doc.get("routes").unwrap();
        let routes = parse_routes(routes_node).unwrap();

        let rp = routes.first().unwrap().retry_policy.as_ref();

        assert!(rp.is_none());
    }

    /// Parse a `routes { ... }` KDL fragment through `parse_routes`.
    fn parse_routes_from(kdl: &str) -> Result<Vec<RouteConfig>> {
        let doc: kdl::KdlDocument = kdl.parse().expect("KDL parses");
        let routes_node = doc.get("routes").expect("routes node present");
        parse_routes(routes_node)
    }

    #[test]
    fn match_condition_unknown_name_is_an_error_with_suggestion() {
        // `path_prefix` (underscore) is the classic typo for `path-prefix`.
        // Silently dropping it would make the route match everything.
        let err = parse_routes_from(
            r#"
            routes {
                route "assets" {
                    matches { path_prefix "/assets" }
                    upstream "backend"
                }
            }
            "#,
        )
        .unwrap_err()
        .to_string();

        assert!(err.contains("Route 'assets'"), "missing route id: {err}");
        assert!(
            err.contains("unknown match condition 'path_prefix'"),
            "missing offending name: {err}"
        );
        assert!(
            err.contains("Did you mean 'path-prefix'?"),
            "missing suggestion: {err}"
        );
        assert!(
            err.contains("path, path-prefix, path-regex, host, header, method, query-param"),
            "missing valid condition list: {err}"
        );
    }

    #[test]
    fn match_condition_unknown_name_without_close_candidate_lists_valid_names() {
        let err = parse_routes_from(
            r#"
            routes {
                route "api" {
                    matches { banana "/api" }
                    upstream "backend"
                }
            }
            "#,
        )
        .unwrap_err()
        .to_string();

        assert!(err.contains("unknown match condition 'banana'"), "{err}");
        assert!(!err.contains("Did you mean"), "{err}");
        assert!(err.contains("Valid match conditions are:"), "{err}");
    }

    #[test]
    fn match_condition_missing_value_is_an_error() {
        let err = parse_routes_from(
            r#"
            routes {
                route "api" {
                    matches { path-prefix }
                    upstream "backend"
                }
            }
            "#,
        )
        .unwrap_err()
        .to_string();

        assert!(err.contains("Route 'api'"), "{err}");
        assert!(
            err.contains("match condition 'path-prefix' is missing its value"),
            "{err}"
        );
        assert!(
            err.contains("path-prefix \"/api\""),
            "missing example: {err}"
        );
    }

    #[test]
    fn match_condition_non_string_value_is_an_error() {
        let err = parse_routes_from(
            r#"
            routes {
                route "api" {
                    matches { method 42 }
                    upstream "backend"
                }
            }
            "#,
        )
        .unwrap_err()
        .to_string();

        assert!(
            err.contains("match condition 'method' has a non-string value 42"),
            "{err}"
        );
        assert!(err.contains("method \"GET\""), "missing example: {err}");
    }

    #[test]
    fn match_condition_valid_forms_still_parse() {
        let routes = parse_routes_from(
            r#"
            routes {
                route "kitchen-sink" {
                    matches {
                        path "/exact"
                        path-prefix "/api"
                        path-regex "^/v[0-9]+/"
                        host "*.example.com"
                        header "x-version" "2"
                        header "x-flag"
                        method "GET"
                        query-param "debug" "true"
                        query-param "trace"
                    }
                    upstream "backend"
                }
            }
            "#,
        )
        .unwrap();

        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].matches.len(), 9);
        assert!(matches!(
            routes[0].matches[4],
            MatchCondition::Header { ref name, ref value } if name == "x-version" && value.as_deref() == Some("2")
        ));
        assert!(matches!(
            routes[0].matches[5],
            MatchCondition::Header { ref name, ref value } if name == "x-flag" && value.is_none()
        ));
        assert!(matches!(
            routes[0].matches[8],
            MatchCondition::QueryParam { ref name, ref value } if name == "trace" && value.is_none()
        ));
    }

    #[test]
    fn shadow_percentage_rejects_non_numeric_string() {
        // Previously `percentage "lots"` silently became 100% mirroring.
        let err = parse_routes_from(
            r#"
            routes {
                route "api" {
                    matches { path-prefix "/" }
                    upstream "backend"
                    shadow {
                        upstream "canary"
                        percentage "lots"
                    }
                }
            }
            "#,
        )
        .unwrap_err()
        .to_string();

        assert!(
            err.contains("Shadow 'percentage' has invalid value \"lots\""),
            "{err}"
        );
        assert!(err.contains("between 0 and 100"), "{err}");
    }

    #[test]
    fn shadow_percentage_rejects_out_of_range_values() {
        let err = parse_routes_from(
            r#"
            routes {
                route "api" {
                    matches { path-prefix "/" }
                    upstream "backend"
                    shadow {
                        upstream "canary"
                        percentage 150
                    }
                }
            }
            "#,
        )
        .unwrap_err()
        .to_string();

        assert!(
            err.contains("Shadow 'percentage' is 150 but must be between 0 and 100"),
            "{err}"
        );
    }

    #[test]
    fn shadow_percentage_accepts_numeric_forms() {
        let routes = parse_routes_from(
            r#"
            routes {
                route "int-pct" {
                    matches { path-prefix "/" }
                    upstream "backend"
                    shadow { upstream "canary"; percentage 50 }
                }
            }
            "#,
        )
        .unwrap();
        assert_eq!(routes[0].shadow.as_ref().unwrap().percentage, 50.0);

        // Float form was previously (silently) ignored and became 100.0.
        let routes = parse_routes_from(
            r#"
            routes {
                route "float-pct" {
                    matches { path-prefix "/" }
                    upstream "backend"
                    shadow { upstream "canary"; percentage 12.5 }
                }
            }
            "#,
        )
        .unwrap();
        assert_eq!(routes[0].shadow.as_ref().unwrap().percentage, 12.5);

        let routes = parse_routes_from(
            r#"
            routes {
                route "string-pct" {
                    matches { path-prefix "/" }
                    upstream "backend"
                    shadow { upstream "canary"; percentage "75" }
                }
            }
            "#,
        )
        .unwrap();
        assert_eq!(routes[0].shadow.as_ref().unwrap().percentage, 75.0);
    }

    /// `service-type` was accepted and never read, so `service-type "api"`
    /// left the route as `web` and it served HTML errors instead of JSON.
    #[test]
    fn explicit_service_type_is_applied() {
        let routes = parse_routes_from(
            r#"
            routes {
                route "api" {
                    matches { path-prefix "/api" }
                    upstream "backend"
                    service-type "api"
                }
                route "web" {
                    matches { path-prefix "/" }
                    upstream "backend"
                }
            }
            "#,
        )
        .unwrap();
        assert_eq!(routes[0].service_type, ServiceType::Api);
        assert_eq!(routes[1].service_type, ServiceType::Web);
    }

    #[test]
    fn service_type_matching_its_block_is_accepted() {
        let routes = parse_routes_from(
            r#"
            routes {
                route "health" {
                    matches { path "/health" }
                    service-type "builtin"
                    builtin-handler "health"
                }
            }
            "#,
        )
        .unwrap();
        assert_eq!(routes[0].service_type, ServiceType::Builtin);
    }

    /// A value the route's blocks contradict, or one that is not a type, has
    /// been loading fine for as long as `service-type` was ignored. It keeps
    /// loading, with the implied type, and is reported instead.
    #[test]
    fn contradicting_or_unknown_service_type_keeps_the_implied_type() {
        let routes = parse_routes_from(
            r#"
            routes {
                route "assets" {
                    matches { path-prefix "/static" }
                    upstream "backend"
                    service-type "static"
                }
                route "grpc" {
                    matches { path-prefix "/grpc" }
                    upstream "backend"
                    service-type "grpc"
                }
            }
            "#,
        )
        .unwrap();
        assert_eq!(routes[0].service_type, ServiceType::Web);
        assert_eq!(routes[1].service_type, ServiceType::Web);
    }

    #[test]
    fn service_type_problems_are_described() {
        let doc: kdl::KdlDocument = r#"
            route "assets" {
                upstream "backend"
                service-type "static"
            }
            route "grpc" {
                upstream "backend"
                service-type "grpc"
            }
            route "api" {
                upstream "backend"
                service-type "api"
            }
        "#
        .parse()
        .unwrap();
        let problems: Vec<_> = doc
            .nodes()
            .iter()
            .map(|n| {
                resolve_service_type(n, &get_first_arg_string(n).unwrap())
                    .unwrap()
                    .1
            })
            .collect();
        let assets = problems[0].as_deref().unwrap();
        assert!(assets.contains("needs a static-files block"), "{assets}");
        assert!(assets.contains("is being ignored"), "{assets}");
        let grpc = problems[1].as_deref().unwrap();
        assert!(grpc.contains("is not a service type"), "{grpc}");
        assert!(problems[2].is_none());
    }

    fn api_route_schema(schema_body: &str) -> serde_json::Value {
        let routes = parse_routes_from(&format!(
            r#"
            routes {{
                route "api" {{
                    matches {{ path-prefix "/api" }}
                    upstream "backend"
                    api-schema {{
                        request-schema {{
{schema_body}
                        }}
                    }}
                }}
            }}
            "#
        ))
        .unwrap();
        routes[0]
            .api_schema
            .as_ref()
            .unwrap()
            .request_schema
            .clone()
            .unwrap()
    }

    /// #524: one name made `required` a string, the schema failed to compile,
    /// and the route ran without validation.
    #[test]
    fn single_required_entry_becomes_an_array() {
        let schema = api_route_schema(
            r#"
            type "object"
            properties {
                email { type "string" }
                address {
                    type "object"
                    properties {
                        city { type "string" }
                    }
                    required "city"
                }
            }
            required "email"
            "#,
        );
        assert_eq!(schema["required"], serde_json::json!(["email"]));
        assert_eq!(
            schema["properties"]["address"]["required"],
            serde_json::json!(["city"])
        );
        assert!(jsonschema::draft7::new(&schema).is_ok());
    }

    #[test]
    fn a_property_named_required_is_not_rewritten() {
        let schema = api_route_schema(
            r#"
            type "object"
            properties {
                required { type "boolean" }
            }
            required "required" "other"
            "#,
        );
        assert_eq!(
            schema["properties"]["required"],
            serde_json::json!({"type": "boolean"})
        );
        assert_eq!(schema["required"], serde_json::json!(["required", "other"]));
    }

    /// A schema that still does not compile is a configuration error, not a
    /// route that silently runs unvalidated.
    #[test]
    fn an_uncompilable_schema_fails_validation() {
        let kdl = r#"
            system { worker-threads 1 }
            listeners {
                listener "http" {
                    address "127.0.0.1:8080"
                    protocol "http"
                }
            }
            routes {
                route "api" {
                    matches { path-prefix "/api" }
                    upstream "backend"
                    api-schema {
                        request-schema {
                            type "object"
                            minProperties "two"
                        }
                    }
                }
            }
            upstreams {
                upstream "backend" { target "127.0.0.1:3000"; }
            }
        "#;
        let config = crate::Config::from_kdl(kdl).unwrap();
        let err = config.validate().unwrap_err().to_string();
        assert!(
            err.contains("request-schema is not a valid JSON Schema"),
            "{err}"
        );
    }

    fn api_schema_config(api_schema: &str) -> crate::Config {
        crate::Config::from_kdl(&format!(
            r#"
            system {{ worker-threads 1 }}
            listeners {{
                listener "http" {{
                    address "127.0.0.1:8080"
                    protocol "http"
                }}
            }}
            routes {{
                route "api" {{
                    matches {{ path-prefix "/api" }}
                    upstream "backend"
                    api-schema {{
{api_schema}
                    }}
                }}
            }}
            upstreams {{
                upstream "backend" {{ target "127.0.0.1:3000"; }}
            }}
        "#
        ))
        .unwrap()
    }

    /// An inline OpenAPI document must parse and be an OpenAPI 3 document.
    #[test]
    fn schema_content_must_be_an_openapi_document() {
        for (content, expected) in [
            (r#"schema-content "{ not json""#, "not valid JSON or YAML"),
            (r#"schema-content "{\"paths\":{}}""#, "no 'openapi' version"),
            (
                r#"schema-content "{\"openapi\":\"3.0.0\"}""#,
                "no 'paths' mapping",
            ),
            (
                r#"schema-content "swagger: '2.0'\nopenapi: '2.0'\npaths: {}""#,
                "is not supported",
            ),
        ] {
            let err = api_schema_config(content)
                .validate()
                .unwrap_err()
                .to_string();
            assert!(err.contains("schema-content is not usable"), "{err}");
            assert!(err.contains(expected), "{content}: {err}");
        }
    }

    #[test]
    fn schema_content_in_json_or_yaml_passes_validation() {
        for content in [
            r#"schema-content "{\"openapi\":\"3.0.0\",\"paths\":{}}""#,
            r#"schema-content "openapi: 3.0.0\npaths:\n  /x:\n    post:\n      responses:\n        200:\n          description: ok\n""#,
        ] {
            api_schema_config(content)
                .validate()
                .unwrap_or_else(|e| panic!("{content}: {e}"));
        }
    }

    /// Responses are not validated, so asking for it is refused rather than
    /// silently ignored.
    #[test]
    fn validate_responses_is_refused() {
        let err = api_schema_config(
            r#"validate-responses #true
               request-schema { type "object"; }"#,
        )
        .validate()
        .unwrap_err()
        .to_string();
        assert!(
            err.contains("validate-responses #true, which is not supported yet"),
            "{err}"
        );
        api_schema_config(
            r#"validate-responses #false
               request-schema { type "object"; }"#,
        )
        .validate()
        .expect("validate-responses #false is accepted");
    }

    /// Values that name nothing the parser knows keep today's fallback, and
    /// are reported instead of vanishing (#521).
    mod ignored_values {
        use super::*;

        fn route_node(body: &str) -> kdl::KdlDocument {
            format!("route \"r\" {{\n{body}\n}}")
                .parse()
                .expect("kdl should parse")
        }

        fn methods_of(matches: &str) -> Vec<String> {
            let doc: kdl::KdlDocument =
                format!("routes {{ route \"r\" {{ matches {{ {matches} }}\n upstream \"b\" }} }}")
                    .parse()
                    .expect("kdl should parse");
            let route = parse_routes(doc.nodes().first().unwrap())
                .expect("routes should parse")
                .remove(0);
            match &route.matches[..] {
                [MatchCondition::Method(methods)] => methods.clone(),
                other => panic!("expected one method condition, got {other:?}"),
            }
        }

        /// Every argument used to be dropped after the first, so the route
        /// below matched GET and never POST.
        #[test]
        fn every_method_argument_is_kept() {
            assert_eq!(methods_of(r#"method "GET" "POST""#), ["GET", "POST"]);
            assert_eq!(methods_of(r#"method "PUT""#), ["PUT"]);
        }

        #[test]
        fn a_non_string_method_is_still_rejected() {
            let doc: kdl::KdlDocument = "routes { route \"r\" { matches { method 42 } } }"
                .parse()
                .unwrap();
            assert!(parse_routes(doc.nodes().first().unwrap()).is_err());
        }

        #[test]
        fn an_unknown_priority_keeps_normal_and_is_reported() {
            let doc = route_node(r#"priority "urgent""#);
            let (priority, problem) = resolve_priority(doc.nodes().first().unwrap(), "r").unwrap();
            assert_eq!(priority, Priority::NORMAL);
            let problem = problem.expect("an unknown priority should be reported");
            assert!(problem.contains("\"urgent\""), "{problem}");
            assert!(problem.contains("is being ignored"), "{problem}");
        }

        #[test]
        fn known_priorities_are_not_reported() {
            for value in ["100", "\"high\"", "\"LOW\"", "-5"] {
                let doc = route_node(&format!("priority {value}"));
                assert_eq!(
                    resolve_priority(doc.nodes().first().unwrap(), "r")
                        .unwrap()
                        .1,
                    None
                );
            }
            let doc = route_node("upstream \"b\"");
            assert_eq!(
                resolve_priority(doc.nodes().first().unwrap(), "r")
                    .unwrap()
                    .1,
                None
            );
        }

        #[test]
        fn an_unknown_builtin_handler_is_reported_with_a_suggestion() {
            let doc = route_node(r#"builtin-handler "helth""#);
            let (handler, problem) =
                resolve_builtin_handler(doc.nodes().first().unwrap(), "r").unwrap();
            assert_eq!(handler, None);
            let problem = problem.expect("an unknown handler should be reported");
            assert!(problem.contains("is being ignored"), "{problem}");
            assert!(problem.contains("Did you mean 'health'?"), "{problem}");
        }

        #[test]
        fn every_listed_builtin_handler_is_one() {
            for name in BUILTIN_HANDLER_NAMES {
                assert!(parse_builtin_handler(name).is_some(), "{name}");
            }
        }

        #[test]
        fn known_builtin_handlers_are_not_reported() {
            let doc = route_node(r#"builtin-handler "cache_purge""#);
            let (handler, problem) =
                resolve_builtin_handler(doc.nodes().first().unwrap(), "r").unwrap();
            assert_eq!(handler, Some(BuiltinHandler::CachePurge));
            assert_eq!(problem, None);
        }
    }

    mod pii_detection {
        fn config_with(settings: &str) -> anyhow::Result<crate::Config> {
            crate::Config::from_kdl(&format!(
                r#"
                system {{ worker-threads 2 }}
                listeners {{
                    listener "http" {{
                        address "127.0.0.1:8080"
                        protocol "http"
                    }}
                }}
                upstreams {{
                    upstream "backend" {{
                        target "127.0.0.1:9000"
                    }}
                }}
                agents {{
                    agent "pii" type="custom" {{
                        unix-socket "/tmp/pii.sock"
                        events "guardrail"
                    }}
                }}
                routes {{
                    route "chat" {{
                        matches {{ path-prefix "/chat" }}
                        upstream "backend"
                        service-type "inference"
                        inference {{
                            provider "generic"
                            guardrails {{
                                pii-detection {{
                                    enabled #true
                                    agent "pii"
                                    {settings}
                                }}
                            }}
                        }}
                    }}
                }}
                "#
            ))
        }

        fn pii(config: &crate::Config) -> &crate::PiiDetectionConfig {
            config.routes[0]
                .inference
                .as_ref()
                .and_then(|inference| inference.guardrails.as_ref())
                .and_then(|guardrails| guardrails.pii_detection.as_ref())
                .unwrap()
        }

        /// `redact` used to be accepted and then did nothing: the request
        /// went through unchanged and the response was not redacted.
        #[test]
        fn refuses_redact() {
            let error = config_with(r#"action "redact""#).unwrap_err();
            let message = format!("{error:#}");
            assert!(
                message.contains("'redact' is not implemented; use 'log' or 'block'"),
                "{message}"
            );
        }

        #[test]
        fn defaults_to_log_with_a_400_refusal() {
            let config = config_with("").unwrap();
            let pii = pii(&config);
            assert_eq!(pii.action, crate::PiiAction::Log);
            assert_eq!(pii.block_status, 400);
            assert_eq!(pii.block_message, None);
        }

        #[test]
        fn reads_block_with_its_status_and_message() {
            let config = config_with(
                r#"action "block"; block-status 451; block-message "no PII"; failure-mode "closed""#,
            )
            .unwrap();
            let pii = pii(&config);
            assert_eq!(pii.action, crate::PiiAction::Block);
            assert_eq!(pii.block_status, 451);
            assert_eq!(pii.block_message.as_deref(), Some("no PII"));
            assert_eq!(pii.failure_mode, crate::GuardrailFailureMode::Closed);
        }
    }

    /// `key` and `missing-key` of an inference `rate-limit` and `budget`
    /// (#861).
    mod inference_limit_key {
        use crate::{InferenceLimitKey, MissingKeyAction};

        fn config_with(rate_limit: &str, budget: &str) -> anyhow::Result<crate::Config> {
            crate::Config::from_kdl(&format!(
                r#"
                system {{ worker-threads 2 }}
                listeners {{
                    listener "http" {{
                        address "127.0.0.1:8080"
                        protocol "http"
                    }}
                }}
                upstreams {{
                    upstream "backend" {{
                        target "127.0.0.1:9000"
                    }}
                }}
                routes {{
                    route "chat" {{
                        matches {{ path-prefix "/chat" }}
                        upstream "backend"
                        service-type "inference"
                        inference {{
                            provider "openai"
                            rate-limit {{
                                tokens-per-minute 1000
                                {rate_limit}
                            }}
                            budget {{
                                limit 100000
                                {budget}
                            }}
                        }}
                    }}
                }}
                "#
            ))
        }

        fn keys(
            config: &crate::Config,
        ) -> (
            (InferenceLimitKey, MissingKeyAction),
            (InferenceLimitKey, MissingKeyAction),
        ) {
            let inference = config.routes[0].inference.as_ref().unwrap();
            let rate_limit = inference.rate_limit.as_ref().unwrap();
            let budget = inference.budget.as_ref().unwrap();
            (
                (rate_limit.key.clone(), rate_limit.missing_key),
                (budget.key.clone(), budget.missing_key),
            )
        }

        #[test]
        fn defaults_to_the_client_address() {
            let config = config_with("", "").unwrap();
            let client = (InferenceLimitKey::ClientIp, MissingKeyAction::ClientIp);
            assert_eq!(keys(&config), (client.clone(), client));
        }

        #[test]
        fn reads_a_header_key_and_missing_key_in_each_block() {
            let config = config_with(
                r#"key "header:X-API-Key"; missing-key "reject""#,
                r#"key "header:X-Org-Id"; missing-key "client-ip""#,
            )
            .unwrap();
            assert_eq!(
                keys(&config),
                (
                    (
                        InferenceLimitKey::Header("x-api-key".into()),
                        MissingKeyAction::Reject
                    ),
                    (
                        InferenceLimitKey::Header("x-org-id".into()),
                        MissingKeyAction::ClientIp
                    ),
                )
            );
            let config = config_with(r#"key "client-ip""#, r#"key "client-ip""#).unwrap();
            assert_eq!(keys(&config).0 .0, InferenceLimitKey::ClientIp);
            assert_eq!(keys(&config).1 .0, InferenceLimitKey::ClientIp);
        }

        #[test]
        fn an_empty_header_name_is_an_error() {
            for (rate_limit, budget, block) in [
                (r#"key "header:""#, "", "rate-limit"),
                ("", r#"key "header:""#, "budget"),
                (r#"key "header:  ""#, "", "rate-limit"),
            ] {
                let error = format!("{:#}", config_with(rate_limit, budget).unwrap_err());
                assert!(
                    error.contains(&format!("inference {block}"))
                        && error.contains("names no header"),
                    "{error}"
                );
            }
        }

        #[test]
        fn an_invalid_header_name_or_unknown_key_is_an_error() {
            let error = format!(
                "{:#}",
                config_with(r#"key "header:X API Key""#, "").unwrap_err()
            );
            assert!(error.contains("not a valid header name"), "{error}");
            let error = format!("{:#}", config_with("", r#"key "path""#).unwrap_err());
            assert!(error.contains("unknown key 'path'"), "{error}");
            let error = format!(
                "{:#}",
                config_with(r#"missing-key "allow""#, "").unwrap_err()
            );
            assert!(error.contains("unknown missing-key 'allow'"), "{error}");
        }
    }

    /// Virtual keys of an inference route (#940): `keys` and `unknown-key`,
    /// read from KDL, JSON and TOML, and checked when validated.
    mod inference_keys {
        use crate::{Config, UnknownKeyAction};
        use std::path::PathBuf;

        const HASH_A: &str =
            "sha256:2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae";
        const HASH_B: &str =
            "sha256:fcde2b2edba56bf408601fb721fe9b5c338d10ee429ea04fae5511b68fbf8fb9";

        fn config_with(route_extra: &str, inference: &str) -> anyhow::Result<Config> {
            Config::from_kdl(&format!(
                r#"
                system {{ worker-threads 2 }}
                listeners {{
                    listener "http" {{
                        address "127.0.0.1:8080"
                        protocol "http"
                    }}
                }}
                upstreams {{
                    upstream "backend" {{ target "127.0.0.1:9000" }}
                    upstream "other" {{ target "127.0.0.1:9001" }}
                }}
                routes {{
                    route "chat" {{
                        matches {{ path-prefix "/chat" }}
                        upstream "backend"
                        {route_extra}
                        inference {{
                            provider "openai"
                            {inference}
                        }}
                    }}
                }}
                "#
            ))
        }

        fn two_keys() -> String {
            format!(
                r#"
                keys {{
                    key "team-search" hash="{HASH_A}" {{
                        credential {{ bearer-env "OPENAI_KEY_SEARCH" }}
                        models "gpt-4o-mini" "gpt-4o"
                        rate-limit {{ tokens-per-minute 50000 }}
                        budget {{ limit 5000000; period "monthly"; }}
                    }}
                    key "team-chat" hash="{HASH_B}" {{
                        credential {{
                            bearer-file "/run/secrets/openai"
                            header "api-key"
                        }}
                    }}
                }}
                unknown-key "pass"
                "#
            )
        }

        /// The error of validating a configuration that parses.
        fn validation_error(route_extra: &str, inference: &str) -> String {
            config_with(route_extra, inference)
                .expect("parses")
                .validate()
                .expect_err("is refused")
                .to_string()
        }

        #[test]
        fn keys_are_read_with_their_credential_models_and_limits() {
            let config = config_with(r#"service-type "inference""#, &two_keys()).unwrap();
            config.validate().expect("valid");
            let inference = config.routes[0].inference.as_ref().unwrap();
            assert_eq!(inference.unknown_key, UnknownKeyAction::Pass);
            assert_eq!(inference.keys.len(), 2);
            let search = &inference.keys[0];
            assert_eq!(search.name, "team-search");
            assert_eq!(search.hash, HASH_A);
            assert_eq!(
                search.credential.bearer_env.as_deref(),
                Some("OPENAI_KEY_SEARCH")
            );
            assert_eq!(search.models, vec!["gpt-4o-mini", "gpt-4o"]);
            assert_eq!(search.rate_limit.as_ref().unwrap().tokens_per_minute, 50000);
            let budget = search.budget.as_ref().unwrap();
            assert_eq!(budget.limit, 5_000_000);
            assert_eq!(
                budget.period,
                zentinel_common::budget::BudgetPeriod::Monthly
            );
            let chat = &inference.keys[1];
            assert_eq!(
                chat.credential.bearer_file,
                Some(PathBuf::from("/run/secrets/openai"))
            );
            assert_eq!(chat.credential.header.as_deref(), Some("api-key"));
            assert!(chat.models.is_empty() && chat.rate_limit.is_none() && chat.budget.is_none());
        }

        #[test]
        fn unknown_key_defaults_to_reject() {
            let config = config_with(
                r#"service-type "inference""#,
                &format!(
                    r#"keys {{ key "a" hash="{HASH_A}" {{ credential {{ bearer-env "K" }} }} }}"#
                ),
            )
            .unwrap();
            config.validate().unwrap();
            let inference = config.routes[0].inference.as_ref().unwrap();
            assert_eq!(inference.unknown_key, UnknownKeyAction::Reject);
        }

        #[test]
        fn the_shape_is_checked_when_parsed() {
            for (inference, expected) in [
                (
                    format!(r#"keys {{ key "a" hash="{HASH_A}" }}"#),
                    "needs a credential",
                ),
                (
                    r#"keys { key "a" { credential { bearer-env "K" } } }"#.to_string(),
                    "needs hash=",
                ),
                (
                    format!(
                        r#"keys {{ key hash="{HASH_A}" {{ credential {{ bearer-env "K" }} }} }}"#
                    ),
                    "needs a name",
                ),
                (
                    format!(
                        r#"keys {{ key "a" hash="{HASH_A}" {{ credential {{ bearer-env "K" }}; tenant "x" }} }}"#
                    ),
                    "Unknown setting 'tenant' in inference key 'a'",
                ),
                (
                    format!(
                        r#"keys {{ key "a" hash="{HASH_A}" {{ credential {{ token "K" }} }} }}"#
                    ),
                    "Unknown setting 'token' in the credential of inference key 'a'",
                ),
                (
                    r#"keys { route "a" }"#.to_string(),
                    "Unknown setting 'route' in inference keys block",
                ),
                (
                    format!(
                        r#"keys {{ key "a" hash="{HASH_A}" {{ credential {{ bearer-env "K" }} }} }}
                        unknown-key "allow""#
                    ),
                    "unknown unknown-key 'allow'",
                ),
            ] {
                let error = format!(
                    "{:#}",
                    config_with(r#"service-type "inference""#, &inference).unwrap_err()
                );
                assert!(error.contains(expected), "{expected}: {error}");
            }
        }

        #[test]
        fn hashes_names_and_credentials_are_validated_naming_the_route_and_key() {
            let key = |name: &str, hash: &str, credential: &str| {
                format!(r#"key "{name}" hash="{hash}" {{ credential {{ {credential} }} }}"#)
            };
            let env = r#"bearer-env "K""#;
            let cases = [
                (
                    key("a", "2c26b46b", env),
                    "inference key 'a': hash must be 'sha256:'",
                ),
                (
                    key("a", &HASH_A.to_uppercase().replace("SHA256", "sha256"), env),
                    "64 lowercase hex digits",
                ),
                (
                    key("a", &format!("{HASH_A}00"), env),
                    "64 lowercase hex digits",
                ),
                (
                    format!("{}; {}", key("a", HASH_A, env), key("a", HASH_B, env)),
                    "inference key 'a' is listed twice",
                ),
                (
                    format!("{}; {}", key("a", HASH_A, env), key("b", HASH_A, env)),
                    "inference key 'b' has the same hash as key 'a'",
                ),
                (
                    key("a", HASH_A, r#"bearer-env "K"; bearer-file "/f""#),
                    "exactly one of bearer-env and bearer-file",
                ),
                (
                    key("a", HASH_A, ""),
                    "exactly one of bearer-env and bearer-file",
                ),
                (
                    key("a", HASH_A, r#"bearer-env "K"; header "bad header""#),
                    "is not a valid header name",
                ),
                (
                    key("a b", HASH_A, env),
                    "a key name is at most 64 characters",
                ),
            ];
            for (keys, expected) in cases {
                let error =
                    validation_error(r#"service-type "inference""#, &format!("keys {{ {keys} }}"));
                assert!(error.contains("Route 'chat'"), "{error}");
                assert!(error.contains(expected), "{expected}: {error}");
            }
        }

        /// In KDL a route with an `inference` block is an inference route; a
        /// JSON one can say otherwise.
        #[test]
        fn keys_need_an_inference_route() {
            let keys = format!(
                r#"keys {{ key "a" hash="{HASH_A}" {{ credential {{ bearer-env "K" }} }} }}"#
            );
            let config = config_with(r#"service-type "inference""#, &keys).unwrap();
            let mut value = serde_json::to_value(&config).unwrap();
            value["routes"][0]["service_type"] = "web".into();
            let error = Config::from_json(&value.to_string())
                .expect("loads")
                .validate()
                .expect_err("keys on a web route are refused")
                .to_string();
            assert!(
                error.contains("Route 'chat' has inference 'keys' but is not an inference route"),
                "{error}"
            );
        }

        #[test]
        fn unknown_key_without_keys_is_an_error() {
            let error = validation_error(r#"service-type "inference""#, r#"unknown-key "pass""#);
            assert!(error.contains("has no effect without 'keys'"), "{error}");
        }

        /// The tenant of a request with a key is the key: a route
        /// `rate-limit` or `budget` keyed by a header as well is ambiguous,
        /// and so is a key's own block naming a `key`.
        #[test]
        fn a_header_tenant_with_keys_is_an_error() {
            let key = format!(r#"key "a" hash="{HASH_A}" {{ credential {{ bearer-env "K" }} }}"#);
            let error = validation_error(
                r#"service-type "inference""#,
                &format!(
                    r#"keys {{ {key} }}
                    rate-limit {{ tokens-per-minute 100; key "header:X-Team" }}"#
                ),
            );
            assert!(
                error.contains("inference rate-limit sets 'key' or 'missing-key'"),
                "{error}"
            );
            let error = validation_error(
                r#"service-type "inference""#,
                &format!(
                    r#"keys {{ key "a" hash="{HASH_A}" {{
                        credential {{ bearer-env "K" }}
                        budget {{ limit 10; key "header:X-Team" }}
                    }} }}"#
                ),
            );
            assert!(
                error.contains("inference key 'a': its budget cannot set 'key'"),
                "{error}"
            );
            // Keyed by the client address (the default), it is fine.
            config_with(
                r#"service-type "inference""#,
                &format!(
                    r#"keys {{ {key} }}; rate-limit {{ tokens-per-minute 100; key "client-ip" }}"#
                ),
            )
            .unwrap()
            .validate()
            .unwrap();
        }

        #[test]
        fn a_fallback_to_another_provider_is_an_error() {
            let key = format!(
                r#"keys {{ key "a" hash="{HASH_A}" {{ credential {{ bearer-env "K" }} }} }}"#
            );
            let error = validation_error(
                r#"service-type "inference"
                fallback { fallback-upstream "other" { provider "anthropic" } }"#,
                &key,
            );
            assert!(
                error.contains("fallback-upstream 'other' speaks provider 'anthropic'"),
                "{error}"
            );
            let error = validation_error(
                r#"service-type "inference""#,
                &format!(
                    r#"{key}
                    model-routing {{ model "claude-*" upstream="other" provider="anthropic" }}"#
                ),
            );
            assert!(
                error.contains("model-routing 'other' speaks provider 'anthropic'"),
                "{error}"
            );
            // A fallback to an upstream of the same provider keeps the key's
            // credential.
            config_with(
                r#"service-type "inference"
                fallback { fallback-upstream "other" { provider "openai" } }"#,
                &key,
            )
            .unwrap()
            .validate()
            .unwrap();
        }

        /// JSON and TOML read the same blocks, and get the same checks.
        #[test]
        fn json_and_toml_read_keys_and_are_validated() {
            let config = config_with(r#"service-type "inference""#, &two_keys()).unwrap();
            let value = serde_json::to_value(&config).unwrap();
            let keys = &value["routes"][0]["inference"]["keys"];
            assert_eq!(keys[0]["name"], "team-search");
            assert_eq!(keys[0]["hash"], HASH_A);
            assert_eq!(keys[1]["credential"]["header"], "api-key");
            assert_eq!(value["routes"][0]["inference"]["unknown_key"], "pass");

            let from_json = Config::from_json(&value.to_string()).expect("json loads");
            from_json.validate().expect("json is valid");
            assert_eq!(
                from_json.routes[0].inference.as_ref().unwrap().keys,
                config.routes[0].inference.as_ref().unwrap().keys
            );

            let toml = toml::to_string(&config).expect("serializes to toml");
            let from_toml = Config::from_toml(&toml).expect("toml loads");
            from_toml.validate().expect("toml is valid");
            assert_eq!(
                from_toml.routes[0].inference.as_ref().unwrap().keys,
                config.routes[0].inference.as_ref().unwrap().keys
            );

            let mut bad = value.clone();
            bad["routes"][0]["inference"]["keys"][1]["hash"] = HASH_A.into();
            let error = Config::from_json(&bad.to_string())
                .expect("loads")
                .validate()
                .expect_err("a repeated hash is refused")
                .to_string();
            assert!(
                error.contains("has the same hash as key 'team-search'"),
                "{error}"
            );

            let mut bad = value.clone();
            bad["routes"][0]["inference"]["keys"][0]["rate_limit"]["key"] =
                serde_json::json!({ "header": "x-team" });
            let error = Config::from_json(&bad.to_string())
                .expect("loads")
                .validate()
                .expect_err("a key's rate limit keyed by a header is refused")
                .to_string();
            assert!(error.contains("its rate-limit cannot set 'key'"), "{error}");

            let mut bad = value;
            bad["routes"][0]["inference"]["keys"][0]["credential"]["token"] = "x".into();
            assert!(
                Config::from_json(&bad.to_string()).is_err(),
                "an unknown credential field is refused"
            );
        }
    }

    /// Exact-match response caching of an inference route (#941): the
    /// route's `response-cache` and the top-level `inference-cache`, read
    /// from KDL, JSON and TOML, and checked when validated.
    mod inference_response_cache {
        use crate::{Config, InferenceCacheConfig, InferenceResponseCacheConfig};

        fn config_with(route_extra: &str, inference: &str, top: &str) -> anyhow::Result<Config> {
            Config::from_kdl(&format!(
                r#"
                system {{ worker-threads 2 }}
                listeners {{
                    listener "http" {{
                        address "127.0.0.1:8080"
                        protocol "http"
                    }}
                }}
                upstreams {{
                    upstream "backend" {{ target "127.0.0.1:9000" }}
                }}
                agents {{
                    agent "buffered" type="custom" {{
                        unix-socket "/tmp/buffered.sock"
                        events "request_headers" "request_body"
                    }}
                    agent "first" type="custom" {{
                        unix-socket "/tmp/first.sock"
                        events "request_headers" "request_body"
                        request-body-mode "inspect-first"
                    }}
                    agent "headers" type="custom" {{
                        unix-socket "/tmp/headers.sock"
                        events "request_headers"
                    }}
                }}
                filters {{
                    filter "buffered" {{ type "agent"; agent "buffered"; }}
                    filter "buffered-no-body" {{
                        type "agent"
                        agent "buffered"
                        inspect-body #false
                    }}
                    filter "first" {{ type "agent"; agent "first"; }}
                    filter "headers" {{ type "agent"; agent "headers"; }}
                }}
                routes {{
                    route "chat" {{
                        matches {{ path-prefix "/chat" }}
                        upstream "backend"
                        {route_extra}
                        inference {{
                            provider "openai"
                            {inference}
                        }}
                    }}
                }}
                {top}
                "#
            ))
        }

        fn validation_error(route_extra: &str, inference: &str, top: &str) -> String {
            config_with(route_extra, inference, top)
                .expect("parses")
                .validate()
                .expect_err("is refused")
                .to_string()
        }

        const INFERENCE: &str = r#"service-type "inference""#;

        #[test]
        fn the_block_is_read_with_its_settings_and_defaults() {
            let config = config_with(
                INFERENCE,
                "response-cache {
                    ttl-seconds 600
                    max-entry-bytes 2048
                    cache-sampled #true
                }",
                "inference-cache { max-size-bytes 1000000 }",
            )
            .unwrap();
            config.validate().expect("valid");
            assert_eq!(
                config.routes[0].inference.as_ref().unwrap().response_cache,
                Some(InferenceResponseCacheConfig {
                    ttl_seconds: 600,
                    max_entry_bytes: 2048,
                    cache_sampled: true,
                })
            );
            assert_eq!(
                config.inference_cache,
                Some(InferenceCacheConfig {
                    max_size_bytes: 1_000_000
                })
            );

            let defaults = config_with(INFERENCE, "response-cache", "").unwrap();
            defaults.validate().expect("valid");
            assert_eq!(
                defaults.routes[0]
                    .inference
                    .as_ref()
                    .unwrap()
                    .response_cache,
                Some(InferenceResponseCacheConfig {
                    ttl_seconds: 300,
                    max_entry_bytes: 1024 * 1024,
                    cache_sampled: false,
                })
            );
            assert_eq!(defaults.inference_cache, None);
            assert_eq!(
                InferenceCacheConfig::default().max_size_bytes,
                64 * 1024 * 1024
            );

            let off = config_with(INFERENCE, "", "").unwrap();
            assert_eq!(
                off.routes[0].inference.as_ref().unwrap().response_cache,
                None
            );
        }

        #[test]
        fn unknown_settings_are_errors() {
            let error = format!(
                "{:#}",
                config_with(INFERENCE, "response-cache { ttl 60 }", "").unwrap_err()
            );
            assert!(
                error.contains("Unknown setting 'ttl' in inference response-cache"),
                "{error}"
            );
            let error = format!(
                "{:#}",
                config_with(INFERENCE, "", "inference-cache { max-size 10 }").unwrap_err()
            );
            assert!(
                error.contains("Unknown setting 'max-size' in inference-cache"),
                "{error}"
            );
            let error = format!(
                "{:#}",
                config_with(INFERENCE, "response-cache 60", "").unwrap_err()
            );
            assert!(error.contains("takes a block of settings"), "{error}");
        }

        #[test]
        fn values_that_cache_nothing_are_errors() {
            let error = validation_error(INFERENCE, "response-cache { ttl-seconds 0 }", "");
            assert!(error.contains("'ttl-seconds' is 0"), "{error}");
            let error = validation_error(INFERENCE, "response-cache { ttl-seconds 2592001 }", "");
            assert!(error.contains("at most 2592000 (30 days)"), "{error}");
            config_with(INFERENCE, "response-cache { ttl-seconds 2592000 }", "")
                .unwrap()
                .validate()
                .expect("30 days is allowed");
            let error = validation_error(INFERENCE, "response-cache { max-entry-bytes 0 }", "");
            assert!(error.contains("'max-entry-bytes' is 0"), "{error}");
            let error = validation_error(
                INFERENCE,
                "response-cache",
                "inference-cache { max-size-bytes 0 }",
            );
            assert!(error.contains("'max-size-bytes' is 0"), "{error}");
            let error = validation_error(
                INFERENCE,
                "response-cache",
                "inference-cache { max-size-bytes 1000 }",
            );
            assert!(
                error.contains("'max-entry-bytes' (1048576) is larger than inference-cache"),
                "{error}"
            );
        }

        /// A KDL route with an `inference` block is an inference route; a
        /// JSON one can say otherwise.
        #[test]
        fn only_an_inference_route_takes_a_response_cache() {
            let config = config_with(INFERENCE, "response-cache", "").unwrap();
            let mut value = serde_json::to_value(&config).unwrap();
            value["routes"][0]["service_type"] = "web".into();
            let error = Config::from_json(&value.to_string())
                .expect("loads")
                .validate()
                .expect_err("a response cache on a web route is refused")
                .to_string();
            assert!(
                error.contains("has an inference 'response-cache' but is not an inference route"),
                "{error}"
            );
        }

        /// A hit is answered before any body is forwarded, so an agent that
        /// sees bodies only as they are forwarded would be skipped.
        #[test]
        fn body_agents_must_inspect_first() {
            let error = validation_error(
                &format!(
                    r#"{INFERENCE}
                filters "headers" "buffered""#
                ),
                "response-cache",
                "",
            );
            assert!(
                error.contains(
                    "its filter 'buffered' sends request bodies to agent 'buffered', whose \
                     request-body-mode is not \"inspect-first\""
                ),
                "{error}"
            );
            for filters in [
                r#"filters "first""#,
                r#"filters "headers""#,
                r#"filters "buffered-no-body""#,
            ] {
                config_with(&format!("{INFERENCE}\n{filters}"), "response-cache", "")
                    .unwrap()
                    .validate()
                    .unwrap_or_else(|e| panic!("{filters}: {e}"));
            }
            // Without a response-cache a buffered body agent is fine.
            config_with(&format!("{INFERENCE}\nfilters \"buffered\""), "", "")
                .unwrap()
                .validate()
                .unwrap();
            // Nor does it matter when no request body goes to any agent.
            config_with(
                &format!("{INFERENCE}\nfilters \"buffered\""),
                "response-cache",
                r#"waf { mode "off"; body-inspection { inspect-request-body #false; }; }"#,
            )
            .unwrap()
            .validate()
            .unwrap();
        }

        /// JSON and TOML read the same blocks, and get the same checks.
        #[test]
        fn json_and_toml_read_the_cache_and_are_validated() {
            let config = config_with(
                INFERENCE,
                "response-cache { ttl-seconds 60; cache-sampled #true; }",
                "inference-cache { max-size-bytes 4194304 }",
            )
            .unwrap();
            let value = serde_json::to_value(&config).unwrap();
            let cache = &value["routes"][0]["inference"]["response_cache"];
            assert_eq!(cache["ttl_seconds"], 60);
            assert_eq!(cache["max_entry_bytes"], 1024 * 1024);
            assert_eq!(cache["cache_sampled"], true);
            assert_eq!(value["inference_cache"]["max_size_bytes"], 4194304);

            let from_json = Config::from_json(&value.to_string()).expect("json loads");
            from_json.validate().expect("json is valid");
            assert_eq!(
                from_json.routes[0]
                    .inference
                    .as_ref()
                    .unwrap()
                    .response_cache,
                config.routes[0].inference.as_ref().unwrap().response_cache
            );
            assert_eq!(from_json.inference_cache, config.inference_cache);

            let toml = toml::to_string(&config).expect("serializes to toml");
            let from_toml = Config::from_toml(&toml).expect("toml loads");
            from_toml.validate().expect("toml is valid");
            assert_eq!(
                from_toml.routes[0]
                    .inference
                    .as_ref()
                    .unwrap()
                    .response_cache,
                config.routes[0].inference.as_ref().unwrap().response_cache
            );

            let mut bad = value.clone();
            bad["routes"][0]["inference"]["response_cache"]["ttl_seconds"] = 0.into();
            let error = Config::from_json(&bad.to_string())
                .expect("loads")
                .validate()
                .expect_err("a zero ttl is refused")
                .to_string();
            assert!(error.contains("'ttl-seconds' is 0"), "{error}");

            let mut bad = value;
            bad["routes"][0]["inference"]["response_cache"]["ttl"] = 1.into();
            assert!(
                Config::from_json(&bad.to_string()).is_err(),
                "an unknown field is refused"
            );
        }
    }
}
