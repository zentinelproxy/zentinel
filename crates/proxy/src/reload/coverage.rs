//! What a reload does with each top-level configuration block (#572).
//!
//! The same bug has shipped three times: state built once at startup and
//! never rebuilt on reload (health checks #516/#540, rate limiters #549,
//! agents #564, route components #572). Each time the reload logged
//! success and the running proxy no longer matched the file.
//!
//! Every field of [`Config`] is listed here with its [`ReloadBehaviour`],
//! through an exhaustive destructure: a new field does not compile until it
//! declares one. A block that a reload does not apply is
//! [`ReloadBehaviour::RestartRequired`], and a reload that changes it logs a
//! warning naming it, so "silently ignored on reload" cannot be written.

use zentinel_config::Config;

/// What a reload does with a top-level configuration block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReloadBehaviour {
    /// The running proxy follows the new value: rebuilt by the reload
    /// handler, or read from the current configuration where it is used.
    /// The text says how.
    Reconciled(&'static str),
    /// Not applied by a reload. A reload that changes it warns, naming the
    /// block, that a restart is needed.
    RestartRequired(&'static str),
    /// Not a block of the file: derived from the others, or only checked
    /// when the file is loaded.
    NotABlock(&'static str),
}

/// A top-level configuration block: its KDL name, its reload behaviour and
/// its value, compared between the old and new configuration.
pub struct Block {
    /// The block's name as written in KDL.
    pub name: &'static str,
    /// What a reload does with it.
    pub behaviour: ReloadBehaviour,
    /// Its value, for telling whether a reload changed it.
    pub value: Option<serde_json::Value>,
}

fn block<T: serde::Serialize>(name: &'static str, behaviour: ReloadBehaviour, value: &T) -> Block {
    Block {
        name,
        behaviour,
        value: serde_json::to_value(value).ok(),
    }
}

/// Every top-level block of `config`, with its reload behaviour.
pub fn blocks(config: &Config) -> Vec<Block> {
    use ReloadBehaviour::*;
    // Exhaustive on purpose: no `..`. A new field of `Config` must be added
    // here, with its behaviour, before this compiles.
    let Config {
        schema_version,
        server,
        listeners,
        routes,
        upstreams,
        filters,
        agents,
        waf,
        namespaces,
        limits,
        observability,
        rate_limits,
        cache,
        inference_cache,
        default_upstream: _,
        scope_index: _,
    } = config;
    vec![
        block(
            "schema-version",
            NotABlock("checked when the file is loaded"),
            schema_version,
        ),
        block(
            "system",
            RestartRequired(
                "worker threads and process-level settings are fixed when the process starts",
            ),
            server,
        ),
        block(
            "listeners",
            RestartRequired(
                "listeners (addresses, ports, TLS settings) are bound at startup; the proxy \
                 keeps serving on the previously bound ones. A bound listener's certificates \
                 are applied by a reload, and their files are re-read on SIGHUP",
            ),
            listeners,
        ),
        block(
            "routes",
            Reconciled(
                "route matchers, rate limiters, each route's cache settings, each \
                 inference route's token limits, and each route's error pages, API \
                 schema validator and static file server are rebuilt",
            ),
            routes,
        ),
        block(
            "upstreams",
            Reconciled("pools are rebuilt and health checks reconciled"),
            upstreams,
        ),
        block(
            "filters",
            Reconciled(
                "read from the current configuration per request; rate limiters rebuilt; \
                 geo filters registered, replaced and removed",
            ),
            filters,
        ),
        block(
            "agents",
            Reconciled("AgentManager::reconcile loads, replaces and removes agents"),
            agents,
        ),
        block(
            "waf",
            Reconciled("read from the current configuration per request"),
            waf,
        ),
        block(
            "namespaces",
            Reconciled("lowered into the top-level blocks, which are reconciled"),
            namespaces,
        ),
        block(
            "limits",
            Reconciled("read from the current configuration per request and per connection"),
            limits,
        ),
        block(
            "observability",
            RestartRequired(
                "logging, access/error/audit logs, metrics and tracing are set up at startup",
            ),
            observability,
        ),
        block(
            "rate-limits",
            Reconciled("rate limiters are rebuilt; unchanged ones keep their buckets"),
            rate_limits,
        ),
        block(
            "cache",
            RestartRequired(
                "cache storage (backend, size, disk path) is configured once at startup",
            ),
            cache,
        ),
        block(
            "inference-cache",
            Reconciled(
                "the inference response cache is emptied on every reload and takes the new \
                 size",
            ),
            inference_cache,
        ),
    ]
}

/// Clear the fields of `tls` that a reload applies to a bound listener: its
/// certificates, which the listener's resolver swaps. The rest (versions,
/// cipher suites, client authentication, session resumption) is part of
/// the TLS setup made when the listener is bound.
fn without_certificates(tls: &zentinel_config::TlsConfig) -> zentinel_config::TlsConfig {
    let mut rest = tls.clone();
    rest.cert_file = None;
    rest.key_file = None;
    rest.additional_certs = Vec::new();
    rest.cert_folders = Vec::new();
    rest.allow_sni_overlaps = false;
    rest
}

/// The listeners of `new` whose certificates a reload from `old` applies:
/// those bound under the same id, address and protocol, with TLS in both,
/// that differ from the old listener in their certificates only. Each comes
/// with its new TLS configuration.
pub fn listener_certificate_updates(
    old: &Config,
    new: &Config,
) -> Vec<(String, zentinel_config::TlsConfig)> {
    new.listeners
        .iter()
        .filter_map(|listener| {
            let new_tls = listener.tls.as_ref()?;
            let before = old.listeners.iter().find(|l| {
                l.id == listener.id
                    && l.address == listener.address
                    && l.protocol == listener.protocol
            })?;
            let old_tls = before.tls.as_ref()?;
            let same = |a: &zentinel_config::TlsConfig, b: &zentinel_config::TlsConfig| {
                serde_json::to_value(a).ok() == serde_json::to_value(b).ok()
            };
            (!same(old_tls, new_tls)
                && same(
                    &without_certificates(old_tls),
                    &without_certificates(new_tls),
                ))
            .then(|| (listener.id.clone(), new_tls.clone()))
        })
        .collect()
}

/// The `listeners` block as far as a reload cannot apply it: the
/// certificates of the listeners in `updates` are left out.
fn listeners_needing_restart(
    config: &Config,
    updates: &[(String, zentinel_config::TlsConfig)],
) -> Option<serde_json::Value> {
    let listeners: Vec<_> = config
        .listeners
        .iter()
        .map(|listener| {
            let mut listener = listener.clone();
            if updates.iter().any(|(id, _)| *id == listener.id) {
                listener.tls = listener.tls.as_ref().map(without_certificates);
            }
            listener
        })
        .collect();
    serde_json::to_value(listeners).ok()
}

/// The restart-required blocks a reload from `old` to `new` changes, each
/// with why a restart is needed. A change to a bound listener's certificates
/// alone is applied by the reload, so it is not one of them.
pub fn restart_required_changes(old: &Config, new: &Config) -> Vec<(&'static str, &'static str)> {
    let updates = listener_certificate_updates(old, new);
    blocks(old)
        .into_iter()
        .zip(blocks(new))
        .map(|(mut before, mut after)| {
            if after.name == "listeners" {
                before.value = listeners_needing_restart(old, &updates);
                after.value = listeners_needing_restart(new, &updates);
            }
            (before, after)
        })
        .filter_map(|(before, after)| match after.behaviour {
            ReloadBehaviour::RestartRequired(why) if before.value != after.value => {
                Some((after.name, why))
            }
            _ => None,
        })
        .collect()
}

/// The warning a reload logs for a changed restart-required block.
pub fn restart_required_message(name: &str, why: &str) -> String {
    format!(
        "'{name}' changed in the new configuration, but it is NOT applied by hot reload \
         ({why}); restart zentinel to apply it"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tls(
        cert: &str,
        sni: &[&str],
        min: zentinel_common::types::TlsVersion,
    ) -> zentinel_config::TlsConfig {
        zentinel_config::TlsConfig {
            cert_folders: Vec::new(),
            allow_sni_overlaps: false,
            cert_file: Some(format!("/certs/{cert}.crt").into()),
            key_file: Some(format!("/certs/{cert}.key").into()),
            additional_certs: sni
                .iter()
                .map(|name| zentinel_config::SniCertificate {
                    hostnames: vec![name.to_string()],
                    priority_hostnames: vec![],
                    cert_file: Some(format!("/certs/{name}.crt").into()),
                    key_file: Some(format!("/certs/{name}.key").into()),
                    acme: None,
                })
                .collect(),
            ca_file: None,
            min_version: min,
            max_version: None,
            cipher_suites: vec![],
            client_auth: false,
            ocsp_stapling: true,
            session_resumption: true,
            acme: None,
        }
    }

    /// `config("")` with one HTTPS listener `https` on 127.0.0.1:8443.
    fn with_https(tls: zentinel_config::TlsConfig) -> Config {
        let mut config = config("");
        let mut listener = config.listeners[0].clone();
        listener.id = "https".to_string();
        listener.address = "127.0.0.1:8443".to_string();
        listener.protocol = zentinel_config::ListenerProtocol::Https;
        listener.tls = Some(tls);
        config.listeners.push(listener);
        config
    }

    #[test]
    fn a_change_of_certificates_alone_is_applied_by_the_reload() {
        use zentinel_common::types::TlsVersion::Tls12;
        let old = with_https(tls("bootstrap", &[], Tls12));
        let new = with_https(tls("gateway", &["example.org"], Tls12));

        let updates = listener_certificate_updates(&old, &new);
        assert_eq!(updates.len(), 1);
        assert_eq!(updates[0].0, "https");
        assert_eq!(updates[0].1.additional_certs.len(), 1);
        assert!(restart_required_changes(&old, &new).is_empty());
    }

    #[test]
    fn other_tls_changes_still_need_a_restart() {
        use zentinel_common::types::TlsVersion::{Tls12, Tls13};
        let old = with_https(tls("bootstrap", &[], Tls12));

        // A version change with or without new certificates is not applied.
        for new in [
            with_https(tls("bootstrap", &[], Tls13)),
            with_https(tls("gateway", &[], Tls13)),
        ] {
            assert!(listener_certificate_updates(&old, &new).is_empty());
            let changed: Vec<_> = restart_required_changes(&old, &new)
                .into_iter()
                .map(|(name, _)| name)
                .collect();
            assert_eq!(changed, ["listeners"]);
        }

        // Nor is a certificate change on a listener that moved.
        let mut moved = with_https(tls("gateway", &[], Tls12));
        moved.listeners[1].address = "127.0.0.1:9443".to_string();
        assert!(listener_certificate_updates(&old, &moved).is_empty());
        assert!(!restart_required_changes(&old, &moved).is_empty());
    }

    fn config(extra: &str) -> Config {
        Config::from_kdl(&format!(
            r#"
            system {{ worker-threads 1 }}
            listeners {{ listener "l" {{ address "127.0.0.1:8080" }} }}
            upstreams {{ upstream "u" {{ target "127.0.0.1:9000" }} }}
            routes {{ route "r" {{ matches {{ path-prefix "/" }}
                                 upstream "u" }} }}
            {extra}
            "#
        ))
        .expect("parses")
    }

    /// Every top-level block of the KDL schema has a declared behaviour,
    /// and is listed once.
    #[test]
    fn every_block_declares_its_reload_behaviour() {
        let blocks = blocks(&config(""));
        let mut names: Vec<_> = blocks.iter().map(|b| b.name).collect();
        let total = names.len();
        names.sort();
        names.dedup();
        assert_eq!(names.len(), total, "a block is listed twice: {names:?}");
        assert_eq!(
            names,
            [
                "agents",
                "cache",
                "filters",
                "inference-cache",
                "limits",
                "listeners",
                "namespaces",
                "observability",
                "rate-limits",
                "routes",
                "schema-version",
                "system",
                "upstreams",
                "waf",
            ]
        );
    }

    #[test]
    fn a_changed_restart_required_block_is_reported_by_name() {
        let old = config("");
        let new = config(
            r#"observability { logging { level "debug" } }
               cache { max-size 67108864 }"#,
        );
        let changed: Vec<_> = restart_required_changes(&old, &new)
            .into_iter()
            .map(|(name, _)| name)
            .collect();
        assert_eq!(changed, ["observability", "cache"]);
        let message = restart_required_message("cache", "why");
        assert!(message.contains("'cache'") && message.contains("restart zentinel"));
    }

    /// The prefix length that clients are counted by is read once at startup,
    /// so changing it is reported as needing a restart.
    #[test]
    fn a_changed_client_ipv6_prefix_length_is_reported_as_needing_a_restart() {
        let system = |extra: &str| {
            Config::from_kdl(&format!(
                r#"
                system {{ worker-threads 1; {extra} }}
                listeners {{ listener "l" {{ address "127.0.0.1:8080" }} }}
                upstreams {{ upstream "u" {{ target "127.0.0.1:9000" }} }}
                routes {{ route "r" {{ matches {{ path-prefix "/" }}
                                     upstream "u" }} }}
                "#
            ))
            .expect("parses")
        };
        let default = system("");
        let explicit_default = system("client-ipv6-prefix-length 64");
        let changed = system("client-ipv6-prefix-length 128");

        assert_eq!(restart_required_changes(&default, &explicit_default), []);
        let reported: Vec<_> = restart_required_changes(&default, &changed)
            .into_iter()
            .map(|(name, _)| name)
            .collect();
        assert_eq!(reported, ["system"]);
    }

    #[test]
    fn a_change_to_a_reconciled_block_needs_no_restart() {
        let old = config("");
        let new = Config::from_kdl(
            r#"
            system { worker-threads 1 }
            listeners { listener "l" { address "127.0.0.1:8080" } }
            upstreams { upstream "u" { target "127.0.0.1:9001" } }
            routes { route "r2" { matches { path-prefix "/x" }
                                 upstream "u" } }
            limits { max-body-size-bytes 1024 }
            "#,
        )
        .expect("parses");
        assert_eq!(restart_required_changes(&old, &new), Vec::new());
    }

    #[test]
    fn unchanged_configuration_reports_nothing() {
        assert_eq!(
            restart_required_changes(&config(""), &config("")),
            Vec::new()
        );
    }
}
