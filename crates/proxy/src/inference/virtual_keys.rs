//! Virtual keys of inference routes (#940).
//!
//! A route with `inference { keys { } }` takes the keys it lists in place of
//! a provider key. A client presents its key in `Authorization: Bearer
//! <key>` or, without one, in `x-api-key` (Anthropic clients) or `api-key`
//! (Azure OpenAI clients). The key is hashed with SHA-256 and the digest
//! looked up among the route's keys; the key itself is never kept, logged or
//! compared as text.
//!
//! A request with a known key has every client credential header removed,
//! and the key's provider credential set in the header the provider reads.
//! The credential is read where the configuration says, when it is loaded
//! and on every reload, by the same code that reads MCP upstream
//! credentials (`crate::agentic::credentials`): a credential that cannot be
//! read stops startup and rejects a reload. It is held here in a header
//! value marked sensitive, and never printed.

use std::collections::HashMap;
use std::sync::Arc;

use http::{HeaderMap, HeaderName, HeaderValue};
use sha2::{Digest, Sha256};
use zentinel_config::routes::parse_inference_key_hash;
use zentinel_config::{InferenceConfig, InferenceKey, InferenceProvider};

use crate::agentic::credentials::{read_env, read_file, static_token};

/// The headers a client credential may arrive in. Every one is removed from
/// a request that presented a virtual key, before anything else sees it.
pub const CLIENT_CREDENTIAL_HEADERS: [&str; 3] = ["authorization", "x-api-key", "api-key"];

/// What a virtual key's name is prefixed with as the key of a token rate
/// limit or budget. A client key is an address and a header key starts with
/// `key:`, so no other key can take this form.
pub const TENANT_PREFIX: &str = "vkey:";

/// The rate limit and budget key of the virtual key named `name`.
pub fn tenant_key(name: &str) -> String {
    format!("{TENANT_PREFIX}{name}")
}

/// One virtual key, with its provider credential read.
pub struct VirtualKey {
    name: String,
    models: Vec<String>,
    header: HeaderName,
    /// The credential as it is sent, marked sensitive.
    value: HeaderValue,
    /// Where the credential was read from, for messages.
    source: String,
}

impl std::fmt::Debug for VirtualKey {
    /// The name, the models and where the credential came from; never the
    /// credential.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VirtualKey")
            .field("name", &self.name)
            .field("models", &self.models)
            .field("header", &self.header)
            .field("value", &"<redacted>")
            .field("source", &self.source)
            .finish()
    }
}

impl VirtualKey {
    /// Read the credential of `key`, sent in the header `provider` reads
    /// unless the key names another.
    fn load(key: &InferenceKey, provider: InferenceProvider) -> Result<Self, String> {
        let credential = &key.credential;
        let source = credential.source();
        let raw = match (&credential.bearer_env, &credential.bearer_file) {
            (Some(var), None) => read_env(var),
            (None, Some(path)) => read_file(path),
            _ => Err("exactly one of bearer-env and bearer-file is required".to_string()),
        }
        .map_err(|e| format!("{source}: {e}"))?;
        let token = static_token(&raw).map_err(|why| format!("{source}: {why}"))?;
        let header_name = credential.header_for(provider);
        let header = HeaderName::from_bytes(header_name.as_bytes())
            .map_err(|_| format!("'{header_name}' is not a header name"))?;
        let mut value = if header == http::header::AUTHORIZATION {
            HeaderValue::from_str(&format!("Bearer {token}"))
        } else {
            HeaderValue::from_str(token)
        }
        .map_err(|_| format!("{source}: not a header value"))?;
        value.set_sensitive(true);
        Ok(Self {
            name: key.name.clone(),
            models: key.models.clone(),
            header,
            value,
            source,
        })
    }

    /// The key's name: the tenant its requests are counted against.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Whether the key lists the models it may request.
    pub fn restricts_models(&self) -> bool {
        !self.models.is_empty()
    }

    /// Whether the key may request `model`: it lists no models, or lists
    /// this one by its exact name.
    pub fn allows_model(&self, model: &str) -> bool {
        self.models.is_empty() || self.models.iter().any(|m| m == model)
    }

    /// The header the provider credential is sent in.
    pub fn header(&self) -> &HeaderName {
        &self.header
    }

    /// The provider credential as it is sent.
    pub fn value(&self) -> &HeaderValue {
        &self.value
    }

    /// Where the credential was read from.
    pub fn source(&self) -> &str {
        &self.source
    }
}

/// The virtual keys of one inference route, by the SHA-256 of the key.
///
/// Built from the configuration only, so its size is the number of keys
/// the route lists; nothing a client sends is added to it.
#[derive(Debug, Default)]
pub struct RouteKeys {
    by_hash: HashMap<[u8; 32], Arc<VirtualKey>>,
}

impl RouteKeys {
    /// Read the credential of every key of `config`.
    ///
    /// # Errors
    ///
    /// Every key whose hash is malformed or whose credential cannot be read
    /// (an unset variable, an unreadable or empty file, a value that is not
    /// one token), each naming the key and the source, never a value.
    pub fn load(config: &InferenceConfig) -> Result<Self, Vec<String>> {
        let mut by_hash = HashMap::with_capacity(config.keys.len());
        let mut errors = Vec::new();
        for key in &config.keys {
            let digest = match parse_inference_key_hash(&key.hash) {
                Ok(digest) => digest,
                Err(e) => {
                    errors.push(format!("key '{}': {e}", key.name));
                    continue;
                }
            };
            match VirtualKey::load(key, config.provider) {
                Ok(loaded) => {
                    by_hash.insert(digest, Arc::new(loaded));
                }
                Err(e) => errors.push(format!("key '{}' credential {e}", key.name)),
            }
        }
        if errors.is_empty() {
            Ok(Self { by_hash })
        } else {
            Err(errors)
        }
    }

    /// How many keys the route has.
    pub fn len(&self) -> usize {
        self.by_hash.len()
    }

    /// Whether the route has none.
    pub fn is_empty(&self) -> bool {
        self.by_hash.is_empty()
    }

    /// The key `presented` is, if the route lists it.
    pub fn lookup(&self, presented: &[u8]) -> Option<Arc<VirtualKey>> {
        let digest: [u8; 32] = Sha256::digest(presented).into();
        self.by_hash.get(&digest).cloned()
    }
}

/// The key a client presents: the token of `Authorization: Bearer <key>`,
/// else the value of `x-api-key`, else the value of `api-key`, each the
/// first value of its header, trimmed. An `Authorization` of another scheme
/// presents no key. Empty values present none.
pub fn presented_key(headers: &HeaderMap) -> Option<&[u8]> {
    let bearer = headers.get(http::header::AUTHORIZATION).and_then(|value| {
        let value = value.as_bytes().trim_ascii();
        let (scheme, rest) = value.split_at_checked(6)?;
        if !scheme.eq_ignore_ascii_case(b"bearer") || !rest.first().is_some_and(|b| *b == b' ') {
            return None;
        }
        Some(rest.trim_ascii())
    });
    bearer
        .into_iter()
        .chain(
            ["x-api-key", "api-key"]
                .into_iter()
                .filter_map(|name| headers.get(name).map(|v| v.as_bytes().trim_ascii())),
        )
        .find(|key| !key.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;
    use zentinel_config::{InferenceKeyCredential, UnknownKeyAction};

    const KEY: &str = "zk-test-key-1";
    const PROVIDER_TOKEN: &str = "sk-provider-secret";

    fn hash(key: &str) -> String {
        format!("sha256:{}", hex::encode(Sha256::digest(key.as_bytes())))
    }

    fn key(
        name: &str,
        presented: &str,
        file: &std::path::Path,
        header: Option<&str>,
    ) -> InferenceKey {
        InferenceKey {
            name: name.to_string(),
            hash: hash(presented),
            credential: InferenceKeyCredential {
                bearer_env: None,
                bearer_file: Some(file.to_path_buf()),
                header: header.map(str::to_string),
            },
            models: vec!["gpt-4o".to_string()],
            rate_limit: None,
            budget: None,
        }
    }

    fn config(provider: InferenceProvider, keys: Vec<InferenceKey>) -> InferenceConfig {
        InferenceConfig {
            provider,
            model_header: None,
            rate_limit: None,
            budget: None,
            cost_attribution: None,
            routing: None,
            model_routing: None,
            guardrails: None,
            keys,
            unknown_key: UnknownKeyAction::Reject,
            response_cache: None,
        }
    }

    fn token_file(dir: &tempfile::TempDir) -> std::path::PathBuf {
        let path = dir.path().join("token");
        std::fs::write(&path, format!("{PROVIDER_TOKEN}\n")).unwrap();
        path
    }

    #[test]
    fn the_key_is_found_by_its_hash_and_carries_the_provider_form() {
        let dir = tempfile::tempdir().unwrap();
        let file = token_file(&dir);
        let cases = [
            (InferenceProvider::OpenAi, None, "authorization", "Bearer "),
            (InferenceProvider::Generic, None, "authorization", "Bearer "),
            (InferenceProvider::Anthropic, None, "x-api-key", ""),
            (InferenceProvider::OpenAi, Some("api-key"), "api-key", ""),
            (
                InferenceProvider::Anthropic,
                Some("Authorization"),
                "authorization",
                "Bearer ",
            ),
        ];
        for (provider, header, expected_header, prefix) in cases {
            let keys =
                RouteKeys::load(&config(provider, vec![key("a", KEY, &file, header)])).unwrap();
            let found = keys.lookup(KEY.as_bytes()).expect("the key is found");
            assert_eq!(found.name(), "a");
            assert_eq!(found.header().as_str(), expected_header);
            assert_eq!(
                found.value().to_str().unwrap(),
                format!("{prefix}{PROVIDER_TOKEN}")
            );
            assert!(found.value().is_sensitive());
            assert!(keys.lookup(b"zk-other").is_none());
        }
    }

    #[test]
    fn the_model_allowlist_is_exact() {
        let dir = tempfile::tempdir().unwrap();
        let file = token_file(&dir);
        let keys = RouteKeys::load(&config(
            InferenceProvider::OpenAi,
            vec![key("a", KEY, &file, None)],
        ))
        .unwrap();
        let found = keys.lookup(KEY.as_bytes()).unwrap();
        assert!(found.restricts_models());
        assert!(found.allows_model("gpt-4o"));
        assert!(!found.allows_model("gpt-4o-mini"));
        assert!(!found.allows_model("GPT-4O"));
    }

    #[test]
    fn an_unreadable_credential_names_the_key_and_source_and_not_the_value() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("missing");
        let empty = dir.path().join("empty");
        std::fs::write(&empty, "\n").unwrap();
        let mut env_key = key("env", "k2", &missing, None);
        env_key.credential = InferenceKeyCredential {
            bearer_env: Some("ZENTINEL_TEST_VIRTUAL_KEY_UNSET".to_string()),
            bearer_file: None,
            header: None,
        };
        let errors = RouteKeys::load(&config(
            InferenceProvider::OpenAi,
            vec![
                key("missing", "k1", &missing, None),
                key("empty", "k3", &empty, None),
                env_key,
            ],
        ))
        .unwrap_err();
        let all = errors.join("\n");
        assert_eq!(errors.len(), 3, "{all}");
        assert!(
            all.contains("key 'missing' credential bearer-file"),
            "{all}"
        );
        assert!(all.contains("cannot be read"), "{all}");
        assert!(all.contains("key 'empty'"), "{all}");
        assert!(all.contains("is empty"), "{all}");
        assert!(all.contains("ZENTINEL_TEST_VIRTUAL_KEY_UNSET"), "{all}");
        assert!(all.contains("not set"), "{all}");
    }

    #[test]
    fn debug_never_prints_the_credential() {
        let dir = tempfile::tempdir().unwrap();
        let file = token_file(&dir);
        let keys = RouteKeys::load(&config(
            InferenceProvider::OpenAi,
            vec![key("a", KEY, &file, None)],
        ))
        .unwrap();
        let debug = format!("{keys:?}");
        assert!(!debug.contains(PROVIDER_TOKEN), "{debug}");
        assert!(debug.contains("redacted"), "{debug}");
    }

    #[test]
    fn the_presented_key_is_read_from_bearer_then_x_api_key_then_api_key() {
        let headers = |pairs: &[(&'static str, &str)]| {
            let mut map = HeaderMap::new();
            for (name, value) in pairs {
                map.append(*name, HeaderValue::from_str(value).unwrap());
            }
            map
        };
        let key = |pairs: &[(&'static str, &str)]| {
            presented_key(&headers(pairs)).map(|k| String::from_utf8(k.to_vec()).unwrap())
        };
        assert_eq!(
            key(&[("authorization", "Bearer abc")]).as_deref(),
            Some("abc")
        );
        assert_eq!(
            key(&[("authorization", "bearer  abc ")]).as_deref(),
            Some("abc")
        );
        assert_eq!(
            key(&[("authorization", "Bearer abc"), ("x-api-key", "def")]).as_deref(),
            Some("abc")
        );
        assert_eq!(key(&[("x-api-key", "def")]).as_deref(), Some("def"));
        assert_eq!(key(&[("api-key", "ghi")]).as_deref(), Some("ghi"));
        assert_eq!(
            key(&[("authorization", "Basic Zm9vOmJhcg=="), ("api-key", "ghi")]).as_deref(),
            Some("ghi")
        );
        assert_eq!(key(&[("authorization", "Bearer ")]), None);
        assert_eq!(key(&[("authorization", "Bearerabc")]), None);
        assert_eq!(key(&[]), None);
    }
}
