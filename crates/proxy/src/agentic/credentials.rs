//! Static credentials for upstream MCP servers (#793, phase 3).
//!
//! A route with `mcp { authorization }` never passes the client's access
//! token on: it was issued for the proxy, not for the upstream (MCP
//! "Access Token Privilege Restriction"). An upstream that needs a
//! credential of its own gets the one the operator configured, from an
//! environment variable or a file, as `Authorization: Bearer <token>`.
//!
//! # Where the secret goes, and where it does not
//!
//! The configuration holds only where a secret is read from
//! ([`McpCredentials`]), so it can be logged, diffed and dumped like any
//! other setting. The secret itself lives in this module's table, in a
//! [`Credential`] whose `Debug` prints the source and never the value, and
//! whose header value is marked sensitive (`http`'s `Debug` prints
//! `Sensitive`; HPACK never indexes it). It leaves the proxy only in the
//! header of a request to the upstream it was configured for. Errors name
//! the source and what is wrong with the value, never the value.
//!
//! # When it is read
//!
//! As the ACME DNS provider credentials are: when the configuration is
//! loaded. A credential that cannot be read (an unset variable, a missing,
//! unreadable or empty file, a value that is not one token) stops startup,
//! and rejects a reload, which leaves the running configuration in place.
//! Every reload reads every credential again, so a rotated file or
//! variable is picked up by `SIGHUP`. A file readable by group or others
//! is used, with a warning.

use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;

use arc_swap::ArcSwap;
use http::HeaderValue;
use tracing::{info, warn};
use zentinel_config::agentic::McpCredentials;
use zentinel_config::Config;

/// The header a credential is sent in.
pub const HEADER: &str = "authorization";

/// A credential read from where the configuration said, ready to be sent.
pub struct Credential {
    /// `Bearer <token>`, marked sensitive.
    value: HeaderValue,
    /// Where it was read from, for messages.
    source: String,
}

impl std::fmt::Debug for Credential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Credential")
            .field("source", &self.source)
            .field("value", &"<redacted>")
            .finish()
    }
}

impl Credential {
    /// Read the credential `cfg` points at.
    ///
    /// # Errors
    ///
    /// When the variable is unset, the file cannot be read, or the value is
    /// empty or not one token. The message names the source, never the
    /// value.
    pub fn load(cfg: &McpCredentials) -> Result<Self, String> {
        let source = cfg.source();
        let raw = match (&cfg.bearer_env, &cfg.bearer_file) {
            (Some(var), None) => read_env(var)?,
            (None, Some(path)) => read_file(path)?,
            _ => return Err(format!("{source}: exactly one source is required")),
        };
        let value = bearer_value(&raw).map_err(|why| format!("{source}: {why}"))?;
        Ok(Self { value, source })
    }

    /// The `Authorization` header value: `Bearer <token>`.
    pub fn header_value(&self) -> &HeaderValue {
        &self.value
    }

    /// Where the credential was read from.
    pub fn source(&self) -> &str {
        &self.source
    }
}

fn read_env(var: &str) -> Result<String, String> {
    match std::env::var(var) {
        Ok(value) => Ok(value),
        Err(std::env::VarError::NotPresent) => {
            Err(format!("environment variable '{var}' is not set"))
        }
        Err(std::env::VarError::NotUnicode(_)) => Err(format!(
            "environment variable '{var}' does not hold valid UTF-8"
        )),
    }
}

fn read_file(path: &Path) -> Result<String, String> {
    let unreadable =
        |e: std::io::Error| format!("credentials file '{}' cannot be read: {e}", path.display());
    let metadata = std::fs::metadata(path).map_err(unreadable)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = metadata.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            warn!(
                path = %path.display(),
                mode = format!("{mode:o}"),
                "MCP credentials file has overly permissive permissions (should be 0600 or 0400)"
            );
        }
    }
    #[cfg(not(unix))]
    let _ = metadata;
    std::fs::read_to_string(path).map_err(unreadable)
}

/// `Bearer <token>` for a value read from a source, trimmed of surrounding
/// whitespace (a file's trailing newline).
///
/// The token must be one run of visible ASCII: a bearer token has no spaces
/// (RFC 6750 §2.1), and a value that has them is most likely `Bearer x`
/// written into the secret, which would go out as `Bearer Bearer x`.
fn bearer_value(raw: &str) -> Result<HeaderValue, &'static str> {
    let token = raw.trim();
    if token.is_empty() {
        return Err("the credential is empty");
    }
    if !token.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return Err(
            "the credential is not one token: it holds whitespace or a character a header \
             cannot carry (write the token alone, without 'Bearer ')",
        );
    }
    let mut value =
        HeaderValue::from_str(&format!("Bearer {token}")).map_err(|_| "not a header value")?;
    value.set_sensitive(true);
    Ok(value)
}

/// Every credential of one configuration, read.
#[derive(Default)]
pub struct Prepared {
    /// A plain route's credential, by route id.
    routes: HashMap<String, Arc<Credential>>,
    /// A multiplexing route's credential for one upstream, by route id and
    /// the entry's prefix.
    upstreams: HashMap<(String, String), Arc<Credential>>,
}

impl std::fmt::Debug for Prepared {
    /// Where each credential came from; never a value.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Prepared")
            .field("routes", &self.routes)
            .field("upstreams", &self.upstreams)
            .finish()
    }
}

impl Prepared {
    /// How many credentials were read.
    pub fn len(&self) -> usize {
        self.routes.len() + self.upstreams.len()
    }

    /// Whether there are none.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// The credentials of the running configuration.
pub struct UpstreamCredentials {
    table: ArcSwap<Prepared>,
}

impl UpstreamCredentials {
    /// Read every credential of `config` and hold them.
    ///
    /// # Errors
    ///
    /// When any credential cannot be read ([`Self::prepare`]).
    pub fn from_config(config: &Config) -> anyhow::Result<Self> {
        let store = Self {
            table: ArcSwap::from_pointee(Prepared::default()),
        };
        store.apply(Self::prepare(config)?);
        Ok(store)
    }

    /// Read every credential of `config`, without changing what is held.
    ///
    /// `config` is the lowered configuration, so a scoped route is keyed by
    /// the id requests are matched under.
    ///
    /// # Errors
    ///
    /// When any credential cannot be read. The error names every one that
    /// could not, with its route and source, and never a value.
    pub fn prepare(config: &Config) -> anyhow::Result<Prepared> {
        let mut prepared = Prepared::default();
        let mut failures = Vec::new();
        for route in &config.routes {
            let Some(mcp) = route.mcp.as_ref() else {
                continue;
            };
            if let Some(cfg) = &mcp.credentials {
                match Credential::load(cfg) {
                    Ok(c) => {
                        prepared.routes.insert(route.id.clone(), Arc::new(c));
                    }
                    Err(e) => failures.push(format!("route '{}' mcp credentials {e}", route.id)),
                }
            }
            for entry in &mcp.upstreams {
                let Some(cfg) = &entry.credentials else {
                    continue;
                };
                match Credential::load(cfg) {
                    Ok(c) => {
                        prepared
                            .upstreams
                            .insert((route.id.clone(), entry.prefix.clone()), Arc::new(c));
                    }
                    Err(e) => failures.push(format!(
                        "route '{}' mcp upstream '{}' credentials {e}",
                        route.id, entry.upstream
                    )),
                }
            }
        }
        if failures.is_empty() {
            Ok(prepared)
        } else {
            Err(anyhow::anyhow!(
                "MCP upstream credentials could not be read: {}",
                failures.join("; ")
            ))
        }
    }

    /// Check that every credential of `config` can be read, keeping none.
    ///
    /// # Errors
    ///
    /// As [`Self::prepare`].
    pub fn check(config: &Config) -> anyhow::Result<()> {
        Self::prepare(config).map(drop)
    }

    /// Put credentials [`Self::prepare`]d from a configuration in use.
    pub fn apply(&self, prepared: Prepared) {
        if !prepared.is_empty() {
            info!(
                credentials = prepared.len(),
                "MCP upstream credentials loaded"
            );
        }
        self.table.store(Arc::new(prepared));
    }

    /// The credential of plain route `route_id`, if it has one.
    pub fn for_route(&self, route_id: &str) -> Option<Arc<Credential>> {
        self.table.load().routes.get(route_id).cloned()
    }

    /// The credential multiplexing route `route_id` sends the upstream whose
    /// entry has `prefix`, if it has one.
    pub fn for_upstream(&self, route_id: &str, prefix: &str) -> Option<Arc<Credential>> {
        self.table
            .load()
            .upstreams
            .get(&(route_id.to_string(), prefix.to_string()))
            .cloned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(var: &str) -> McpCredentials {
        McpCredentials {
            bearer_env: Some(var.to_string()),
            bearer_file: None,
        }
    }

    fn file(path: &Path) -> McpCredentials {
        McpCredentials {
            bearer_env: None,
            bearer_file: Some(path.to_path_buf()),
        }
    }

    const SECRET: &str = "s3cr3t-token-value";

    #[test]
    fn a_file_is_read_trimmed_and_sent_as_a_bearer_token() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("token");
        std::fs::write(&path, format!("{SECRET}\n")).unwrap();
        let c = Credential::load(&file(&path)).unwrap();
        assert_eq!(
            c.header_value().to_str().unwrap(),
            format!("Bearer {SECRET}")
        );
        assert!(c.header_value().is_sensitive());
    }

    #[test]
    fn an_env_var_is_read() {
        // Unique to this test: the environment is shared by the process.
        let var = "ZENTINEL_TEST_MCP_CREDENTIAL_ENV_READ";
        std::env::set_var(var, SECRET);
        let c = Credential::load(&env(var)).unwrap();
        assert_eq!(
            c.header_value().to_str().unwrap(),
            format!("Bearer {SECRET}")
        );
        std::env::remove_var(var);
    }

    #[test]
    fn what_cannot_be_used_is_an_error_naming_the_source_and_not_the_value() {
        let missing = Credential::load(&env("ZENTINEL_TEST_MCP_CREDENTIAL_UNSET")).unwrap_err();
        assert!(
            missing.contains("ZENTINEL_TEST_MCP_CREDENTIAL_UNSET"),
            "{missing}"
        );
        assert!(missing.contains("not set"), "{missing}");

        let dir = tempfile::tempdir().unwrap();
        let absent = Credential::load(&file(&dir.path().join("nope"))).unwrap_err();
        assert!(absent.contains("cannot be read"), "{absent}");

        let empty = dir.path().join("empty");
        std::fs::write(&empty, " \n").unwrap();
        let e = Credential::load(&file(&empty)).unwrap_err();
        assert!(e.contains("is empty"), "{e}");

        let spaced = dir.path().join("spaced");
        std::fs::write(&spaced, format!("Bearer {SECRET}\n")).unwrap();
        let e = Credential::load(&file(&spaced)).unwrap_err();
        assert!(e.contains("not one token"), "{e}");
        assert!(!e.contains(SECRET), "{e}");
    }

    #[test]
    fn debug_never_prints_the_secret() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("token");
        std::fs::write(&path, SECRET).unwrap();
        let c = Credential::load(&file(&path)).unwrap();
        let debug = format!("{c:?} {:?}", c.header_value());
        assert!(!debug.contains(SECRET), "{debug}");
        assert!(debug.contains("redacted"), "{debug}");
        assert!(debug.contains("bearer-file"), "{debug}");
    }

    fn config(kdl: &str) -> Config {
        Config::from_kdl(kdl).unwrap()
    }

    fn kdl(plain_creds: &str, a_creds: &str) -> String {
        format!(
            r#"
system {{ worker-threads 1 }}
listeners {{ listener "http" {{ address "127.0.0.1:1"; protocol "http"; }} }}
upstreams {{
    upstream "plain" {{ target "127.0.0.1:2"; }}
    upstream "a" {{ target "127.0.0.1:3"; }}
    upstream "b" {{ target "127.0.0.1:4"; }}
}}
routes {{
    route "plain" {{
        matches {{ path "/mcp"; }}
        upstream "plain"
        mcp {{ {plain_creds} }}
    }}
    route "mux" {{
        matches {{ path "/mux"; }}
        upstream "a"
        mcp {{
            session-key "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
            upstreams {{
                upstream "a" prefix="a" {{ {a_creds} }}
                upstream "b" prefix="b"
            }}
        }}
    }}
}}
"#
        )
    }

    #[test]
    fn the_table_holds_each_route_and_upstream_credential_and_rereads_on_prepare() {
        let dir = tempfile::tempdir().unwrap();
        let plain = dir.path().join("plain");
        let a = dir.path().join("a");
        std::fs::write(&plain, "plain-token").unwrap();
        std::fs::write(&a, "a-token").unwrap();
        let cfg = config(&kdl(
            &format!(r#"credentials {{ bearer-file "{}"; }}"#, plain.display()),
            &format!(r#"credentials {{ bearer-file "{}"; }}"#, a.display()),
        ));
        let store = UpstreamCredentials::from_config(&cfg).unwrap();
        let value =
            |c: Option<Arc<Credential>>| c.map(|c| c.header_value().to_str().unwrap().to_string());
        assert_eq!(
            value(store.for_route("plain")).as_deref(),
            Some("Bearer plain-token")
        );
        assert_eq!(
            value(store.for_upstream("mux", "a")).as_deref(),
            Some("Bearer a-token")
        );
        assert_eq!(value(store.for_upstream("mux", "b")), None);
        assert_eq!(value(store.for_route("mux")), None);

        std::fs::write(&a, "rotated").unwrap();
        store.apply(UpstreamCredentials::prepare(&cfg).unwrap());
        assert_eq!(
            value(store.for_upstream("mux", "a")).as_deref(),
            Some("Bearer rotated")
        );

        // A failure names every credential that failed, and changes nothing.
        std::fs::remove_file(&plain).unwrap();
        std::fs::write(&a, "").unwrap();
        let e = UpstreamCredentials::prepare(&cfg).unwrap_err().to_string();
        assert!(e.contains("route 'plain'"), "{e}");
        assert!(e.contains("route 'mux' mcp upstream 'a'"), "{e}");
        assert!(UpstreamCredentials::check(&cfg).is_err());
        assert_eq!(
            value(store.for_upstream("mux", "a")).as_deref(),
            Some("Bearer rotated")
        );
    }
}
