//! JWT access tokens (RFC 7519, RFC 9068) and the keys that sign them
//! (RFC 7517), verified with `aws-lc-rs`.
//!
//! Deliberately small. It verifies the asymmetric algorithms a resource server
//! meets in practice and nothing else: no `none`, no HMAC, no encrypted tokens,
//! no `crit` extensions. A token naming anything outside that is refused before
//! any key is looked at.

use base64::Engine;
use serde_json::{Map, Value};

/// Largest token accepted, in bytes. Header limits bound it already; this
/// keeps the decoding work bounded whatever those are set to.
pub const MAX_TOKEN_BYTES: usize = 16 * 1024;

/// Most keys a key set may hold.
pub const MAX_KEYS: usize = 32;

/// A signature algorithm the proxy verifies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Alg {
    RS256,
    RS384,
    RS512,
    PS256,
    PS384,
    PS512,
    ES256,
    ES384,
    EdDSA,
}

impl Alg {
    /// The algorithm named `name` (the JOSE spelling), if it is one the proxy
    /// verifies. `none` and `HS*` are not.
    pub fn parse(name: &str) -> Option<Self> {
        Some(match name {
            "RS256" => Self::RS256,
            "RS384" => Self::RS384,
            "RS512" => Self::RS512,
            "PS256" => Self::PS256,
            "PS384" => Self::PS384,
            "PS512" => Self::PS512,
            "ES256" => Self::ES256,
            "ES384" => Self::ES384,
            "EdDSA" => Self::EdDSA,
            _ => return None,
        })
    }

    /// The JOSE name.
    pub fn name(self) -> &'static str {
        match self {
            Self::RS256 => "RS256",
            Self::RS384 => "RS384",
            Self::RS512 => "RS512",
            Self::PS256 => "PS256",
            Self::PS384 => "PS384",
            Self::PS512 => "PS512",
            Self::ES256 => "ES256",
            Self::ES384 => "ES384",
            Self::EdDSA => "EdDSA",
        }
    }
}

/// An elliptic curve a key may be on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Curve {
    P256,
    P384,
}

/// The public part of a signing key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyMaterial {
    /// Modulus and exponent, big-endian, without leading zeros.
    Rsa { n: Vec<u8>, e: Vec<u8> },
    /// The uncompressed point, `04 || x || y`.
    Ec { curve: Curve, point: Vec<u8> },
    /// The 32-byte public key.
    Ed25519 { x: Vec<u8> },
}

impl KeyMaterial {
    /// Whether a token signed with `alg` can have been signed by this key.
    ///
    /// Checked before verifying, so a token cannot choose how a key is used:
    /// an RSA key only ever verifies RS/PS signatures, a P-256 key only ES256.
    pub fn fits(&self, alg: Alg) -> bool {
        matches!(
            (self, alg),
            (
                Self::Rsa { .. },
                Alg::RS256 | Alg::RS384 | Alg::RS512 | Alg::PS256 | Alg::PS384 | Alg::PS512
            ) | (
                Self::Ec {
                    curve: Curve::P256,
                    ..
                },
                Alg::ES256
            ) | (
                Self::Ec {
                    curve: Curve::P384,
                    ..
                },
                Alg::ES384
            ) | (Self::Ed25519 { .. }, Alg::EdDSA)
        )
    }

    /// Verify `signature` over `message` with this key under `alg`.
    ///
    /// False for a key that does not fit `alg`, as well as for a bad
    /// signature.
    pub fn verify(&self, alg: Alg, message: &[u8], signature: &[u8]) -> bool {
        use aws_lc_rs::signature as sig;

        if !self.fits(alg) {
            return false;
        }
        match self {
            Self::Rsa { n, e } => {
                let params: &'static sig::RsaParameters = match alg {
                    Alg::RS256 => &sig::RSA_PKCS1_2048_8192_SHA256,
                    Alg::RS384 => &sig::RSA_PKCS1_2048_8192_SHA384,
                    Alg::RS512 => &sig::RSA_PKCS1_2048_8192_SHA512,
                    Alg::PS256 => &sig::RSA_PSS_2048_8192_SHA256,
                    Alg::PS384 => &sig::RSA_PSS_2048_8192_SHA384,
                    Alg::PS512 => &sig::RSA_PSS_2048_8192_SHA512,
                    _ => return false,
                };
                sig::RsaPublicKeyComponents {
                    n: n.as_slice(),
                    e: e.as_slice(),
                }
                .verify(params, message, signature)
                .is_ok()
            }
            Self::Ec { curve, point } => {
                let algorithm: &'static sig::EcdsaVerificationAlgorithm = match curve {
                    Curve::P256 => &sig::ECDSA_P256_SHA256_FIXED,
                    Curve::P384 => &sig::ECDSA_P384_SHA384_FIXED,
                };
                sig::UnparsedPublicKey::new(algorithm, point)
                    .verify(message, signature)
                    .is_ok()
            }
            Self::Ed25519 { x } => sig::UnparsedPublicKey::new(&sig::ED25519, x)
                .verify(message, signature)
                .is_ok(),
        }
    }
}

/// One key of a key set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Jwk {
    /// `kid`, when the set names its keys.
    pub kid: Option<String>,
    /// `alg`, when the key is restricted to one algorithm.
    pub alg: Option<String>,
    pub material: KeyMaterial,
}

impl Jwk {
    /// Whether this key may verify a token signed with `alg`: the key type
    /// fits, and the key's own `alg`, if it names one, is the same.
    pub fn accepts(&self, alg: Alg) -> bool {
        self.material.fits(alg) && self.alg.as_deref().is_none_or(|a| a == alg.name())
    }
}

/// A key set (RFC 7517 §5), holding only the keys this proxy can use.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KeySet {
    pub keys: Vec<Jwk>,
}

impl KeySet {
    /// Parse a JWKS document.
    ///
    /// Keys of a type this proxy does not verify, keys for encryption
    /// (`use` other than `sig`), and private keys' extra members are passed
    /// over; a document with more than [`MAX_KEYS`] keys, or that is not a
    /// key set at all, is refused whole.
    pub fn parse(body: &[u8]) -> Result<Self, String> {
        let doc: Value =
            serde_json::from_slice(body).map_err(|e| format!("not a JSON document: {e}"))?;
        let keys = doc
            .get("keys")
            .and_then(Value::as_array)
            .ok_or("no \"keys\" array")?;
        if keys.len() > MAX_KEYS {
            return Err(format!(
                "{} keys, more than the {MAX_KEYS} accepted",
                keys.len()
            ));
        }
        let mut set = KeySet::default();
        for key in keys {
            let Some(key) = key.as_object() else { continue };
            if let Some(usage) = key.get("use").and_then(Value::as_str) {
                if usage != "sig" {
                    continue;
                }
            }
            if let Some(material) = key_material(key) {
                set.keys.push(Jwk {
                    kid: key.get("kid").and_then(Value::as_str).map(str::to_string),
                    alg: key.get("alg").and_then(Value::as_str).map(str::to_string),
                    material,
                });
            }
        }
        Ok(set)
    }

    /// The keys that may verify a token with `kid` and `alg`.
    ///
    /// A token that names a key gets that key only. One that names none gets
    /// every key that fits its algorithm.
    pub fn candidates<'a>(
        &'a self,
        kid: Option<&'a str>,
        alg: Alg,
    ) -> impl Iterator<Item = &'a Jwk> + 'a {
        self.keys.iter().filter(move |k| {
            k.accepts(alg)
                && match kid {
                    Some(kid) => k.kid.as_deref() == Some(kid),
                    None => true,
                }
        })
    }

    /// Whether the set holds a key called `kid`, of any type.
    pub fn has_kid(&self, kid: &str) -> bool {
        self.keys.iter().any(|k| k.kid.as_deref() == Some(kid))
    }
}

/// Base64url without padding, tolerating padding: some key sets pad.
fn b64_lenient(value: &str) -> Option<Vec<u8>> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD_INDIFFERENT
        .decode(value)
        .ok()
}

fn member(key: &Map<String, Value>, name: &str) -> Option<Vec<u8>> {
    key.get(name).and_then(Value::as_str).and_then(b64_lenient)
}

/// The public key material of one JWK, if it is a type this proxy verifies.
fn key_material(key: &Map<String, Value>) -> Option<KeyMaterial> {
    match key.get("kty").and_then(Value::as_str)? {
        "RSA" => {
            let strip = |mut v: Vec<u8>| {
                let zeros = v.iter().take_while(|b| **b == 0).count();
                v.drain(..zeros);
                v
            };
            let n = strip(member(key, "n")?);
            let e = strip(member(key, "e")?);
            (!n.is_empty() && !e.is_empty()).then_some(KeyMaterial::Rsa { n, e })
        }
        "EC" => {
            let (curve, len) = match key.get("crv").and_then(Value::as_str)? {
                "P-256" => (Curve::P256, 32),
                "P-384" => (Curve::P384, 48),
                _ => return None,
            };
            let x = member(key, "x")?;
            let y = member(key, "y")?;
            if x.len() != len || y.len() != len {
                return None;
            }
            let mut point = Vec::with_capacity(1 + 2 * len);
            point.push(0x04);
            point.extend_from_slice(&x);
            point.extend_from_slice(&y);
            Some(KeyMaterial::Ec { curve, point })
        }
        "OKP" => {
            if key.get("crv").and_then(Value::as_str)? != "Ed25519" {
                return None;
            }
            let x = member(key, "x")?;
            (x.len() == 32).then_some(KeyMaterial::Ed25519 { x })
        }
        _ => None,
    }
}

/// A token split and decoded, its signature not yet checked.
#[derive(Debug)]
pub struct Decoded<'a> {
    /// `alg` of the header, as written.
    pub alg: String,
    /// `kid` of the header.
    pub kid: Option<String>,
    /// `typ` of the header.
    pub typ: Option<String>,
    /// The claims.
    pub claims: Map<String, Value>,
    /// What the signature covers: the first two segments.
    pub signing_input: &'a [u8],
    pub signature: Vec<u8>,
}

/// Split and decode a compact JWS.
///
/// Refuses anything that is not three base64url segments holding a JSON
/// header and JSON claims, and any header with `crit`: no extension is
/// understood, so none may be required.
pub fn decode(token: &str) -> Result<Decoded<'_>, &'static str> {
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    if token.len() > MAX_TOKEN_BYTES {
        return Err("token too large");
    }
    let mut parts = token.split('.');
    let (Some(header), Some(payload), Some(signature), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err("not a signed JWT");
    };
    if header.is_empty() || payload.is_empty() || signature.is_empty() {
        return Err("not a signed JWT");
    }
    let header: Map<String, Value> = b64
        .decode(header)
        .ok()
        .and_then(|h| serde_json::from_slice(&h).ok())
        .ok_or("malformed token header")?;
    let claims: Map<String, Value> = b64
        .decode(payload)
        .ok()
        .and_then(|c| serde_json::from_slice(&c).ok())
        .ok_or("malformed token claims")?;
    let signature = b64.decode(signature).map_err(|_| "malformed signature")?;
    if header.contains_key("crit") {
        return Err("token requires an extension that is not supported");
    }
    let alg = header
        .get("alg")
        .and_then(Value::as_str)
        .ok_or("token header has no alg")?
        .to_string();
    let kid = match header.get("kid") {
        None => None,
        Some(Value::String(k)) => Some(k.clone()),
        Some(_) => return Err("token kid is not a string"),
    };
    let typ = match header.get("typ") {
        None => None,
        Some(Value::String(t)) => Some(t.clone()),
        Some(_) => return Err("token typ is not a string"),
    };
    let signing_input_len = token.len() - token.rsplit('.').next().map_or(0, str::len) - 1;
    Ok(Decoded {
        alg,
        kid,
        typ,
        claims,
        signing_input: &token.as_bytes()[..signing_input_len],
        signature,
    })
}

/// Whether `typ` marks a JWT access token (RFC 9068 §2.1): `at+jwt`, or
/// its full media type `application/at+jwt`, compared case-insensitively.
pub fn is_access_token_typ(typ: Option<&str>) -> bool {
    typ.is_some_and(|t| {
        t.eq_ignore_ascii_case("at+jwt") || t.eq_ignore_ascii_case("application/at+jwt")
    })
}

/// A date claim that is present and is not a NumericDate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidDate;

/// A NumericDate claim (RFC 7519 §2), in whole seconds.
pub fn numeric_date(claims: &Map<String, Value>, name: &str) -> Result<Option<i64>, InvalidDate> {
    match claims.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => n
            .as_i64()
            .or_else(|| {
                n.as_f64()
                    .filter(|f| f.is_finite())
                    .map(|f| f.floor() as i64)
            })
            .map(Some)
            .ok_or(InvalidDate),
        Some(_) => Err(InvalidDate),
    }
}

/// A string claim.
pub fn string_claim(claims: &Map<String, Value>, name: &str) -> Option<String> {
    claims.get(name).and_then(Value::as_str).map(str::to_string)
}

/// The audiences of `aud`, a string or an array of strings.
pub fn audiences(claims: &Map<String, Value>) -> Vec<&str> {
    match claims.get("aud") {
        Some(Value::String(a)) => vec![a.as_str()],
        Some(Value::Array(a)) => a.iter().filter_map(Value::as_str).collect(),
        _ => Vec::new(),
    }
}

/// The scopes granted: `scope`, space-separated (RFC 9068 §2.2.3), or an
/// `scp` array as some servers write it.
pub fn scopes(claims: &Map<String, Value>) -> Vec<String> {
    match (claims.get("scope"), claims.get("scp")) {
        (Some(Value::String(s)), _) => s
            .split(' ')
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect(),
        (_, Some(Value::Array(a))) => a
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect(),
        (_, Some(Value::String(s))) => s
            .split(' ')
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect(),
        _ => Vec::new(),
    }
}

#[cfg(test)]
pub(crate) mod test_keys {
    //! Keys and tokens for tests, generated with `aws-lc-rs`.

    use super::*;
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::{self as sig, KeyPair};

    pub fn b64(data: &[u8]) -> String {
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(data)
    }

    /// Read `SEQUENCE { INTEGER n, INTEGER e }` (PKCS#1 RSAPublicKey).
    pub fn rsa_components(der: &[u8]) -> (Vec<u8>, Vec<u8>) {
        fn read(der: &[u8], at: &mut usize) -> (u8, Vec<u8>) {
            let tag = der[*at];
            *at += 1;
            let mut len = der[*at] as usize;
            *at += 1;
            if len & 0x80 != 0 {
                let n = len & 0x7f;
                len = 0;
                for _ in 0..n {
                    len = (len << 8) | der[*at] as usize;
                    *at += 1;
                }
            }
            let value = der[*at..*at + len].to_vec();
            *at += len;
            (tag, value)
        }
        let mut at = 0;
        let (_, seq) = read(der, &mut at);
        let mut at = 0;
        let (_, n) = read(&seq, &mut at);
        let (_, e) = read(&seq, &mut at);
        let strip = |v: Vec<u8>| v.into_iter().skip_while(|b| *b == 0).collect::<Vec<_>>();
        (strip(n), strip(e))
    }

    pub struct Rsa(pub sig::RsaKeyPair);

    impl Rsa {
        pub fn generate() -> Self {
            Self(sig::RsaKeyPair::generate(aws_lc_rs::rsa::KeySize::Rsa2048).unwrap())
        }

        pub fn jwk(&self, kid: &str) -> Value {
            let (n, e) = rsa_components(self.0.public_key().as_ref());
            serde_json::json!({"kty":"RSA","kid":kid,"use":"sig","n":b64(&n),"e":b64(&e)})
        }

        pub fn sign(&self, header: &Value, claims: &Value) -> String {
            let input = format!(
                "{}.{}",
                b64(header.to_string().as_bytes()),
                b64(claims.to_string().as_bytes())
            );
            let mut out = vec![0; self.0.public_modulus_len()];
            self.0
                .sign(
                    &sig::RSA_PKCS1_SHA256,
                    &SystemRandom::new(),
                    input.as_bytes(),
                    &mut out,
                )
                .unwrap();
            format!("{input}.{}", b64(&out))
        }
    }

    pub struct P256(pub sig::EcdsaKeyPair);

    impl P256 {
        pub fn generate() -> Self {
            Self(sig::EcdsaKeyPair::generate(&sig::ECDSA_P256_SHA256_FIXED_SIGNING).unwrap())
        }

        pub fn jwk(&self, kid: &str) -> Value {
            let point = self.0.public_key().as_ref();
            serde_json::json!({"kty":"EC","crv":"P-256","kid":kid,
                "x":b64(&point[1..33]),"y":b64(&point[33..65])})
        }

        pub fn sign(&self, header: &Value, claims: &Value) -> String {
            let input = format!(
                "{}.{}",
                b64(header.to_string().as_bytes()),
                b64(claims.to_string().as_bytes())
            );
            let s = self.0.sign(&SystemRandom::new(), input.as_bytes()).unwrap();
            format!("{input}.{}", b64(s.as_ref()))
        }
    }

    pub struct Ed(pub sig::Ed25519KeyPair);

    impl Ed {
        pub fn generate() -> Self {
            Self(sig::Ed25519KeyPair::generate().unwrap())
        }

        pub fn jwk(&self, kid: &str) -> Value {
            serde_json::json!({"kty":"OKP","crv":"Ed25519","kid":kid,
                "x":b64(self.0.public_key().as_ref())})
        }

        pub fn sign(&self, header: &Value, claims: &Value) -> String {
            let input = format!(
                "{}.{}",
                b64(header.to_string().as_bytes()),
                b64(claims.to_string().as_bytes())
            );
            let s = self.0.sign(input.as_bytes());
            format!("{input}.{}", b64(s.as_ref()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_keys::*;
    use super::*;
    use serde_json::json;

    fn set(keys: Vec<Value>) -> KeySet {
        KeySet::parse(json!({ "keys": keys }).to_string().as_bytes()).expect("parses")
    }

    fn verifies(set: &KeySet, token: &str) -> bool {
        let d = decode(token).expect("decodes");
        let Some(alg) = Alg::parse(&d.alg) else {
            return false;
        };
        let verified = set
            .candidates(d.kid.as_deref(), alg)
            .any(|k| k.material.verify(alg, d.signing_input, &d.signature));
        verified
    }

    #[test]
    fn each_key_type_verifies_its_own_signature() {
        let rsa = Rsa::generate();
        let ec = P256::generate();
        let ed = Ed::generate();
        let keys = set(vec![rsa.jwk("r"), ec.jwk("e"), ed.jwk("d")]);
        assert_eq!(keys.keys.len(), 3);
        let claims = json!({"sub":"alice"});
        assert!(verifies(
            &keys,
            &rsa.sign(&json!({"alg":"RS256","kid":"r"}), &claims)
        ));
        assert!(verifies(
            &keys,
            &ec.sign(&json!({"alg":"ES256","kid":"e"}), &claims)
        ));
        assert!(verifies(
            &keys,
            &ed.sign(&json!({"alg":"EdDSA","kid":"d"}), &claims)
        ));
        // Without a kid, every key of the right type is tried.
        assert!(verifies(&keys, &rsa.sign(&json!({"alg":"RS256"}), &claims)));
    }

    #[test]
    fn a_tampered_token_does_not_verify() {
        let rsa = Rsa::generate();
        let keys = set(vec![rsa.jwk("r")]);
        let token = rsa.sign(&json!({"alg":"RS256","kid":"r"}), &json!({"sub":"alice"}));
        let mut parts: Vec<String> = token.split('.').map(str::to_string).collect();
        parts[1] = b64(json!({"sub":"mallory"}).to_string().as_bytes());
        assert!(!verifies(&keys, &parts.join(".")));
    }

    /// The token cannot choose how a key is used: an RSA key does not verify
    /// a token that claims to be ES256, and the kid does not override that.
    #[test]
    fn an_algorithm_that_does_not_fit_the_key_is_refused() {
        let rsa = Rsa::generate();
        let keys = set(vec![rsa.jwk("r")]);
        let token = rsa.sign(&json!({"alg":"ES256","kid":"r"}), &json!({}));
        assert!(!verifies(&keys, &token));
        assert!(keys.candidates(Some("r"), Alg::ES256).next().is_none());
    }

    #[test]
    fn a_key_restricted_to_one_algorithm_is_used_for_no_other() {
        let rsa = Rsa::generate();
        let mut jwk = rsa.jwk("r");
        jwk["alg"] = json!("PS256");
        let keys = set(vec![jwk]);
        assert!(keys.candidates(Some("r"), Alg::RS256).next().is_none());
        assert!(keys.candidates(Some("r"), Alg::PS256).next().is_some());
    }

    #[test]
    fn none_and_hmac_are_not_algorithms() {
        assert_eq!(Alg::parse("none"), None);
        assert_eq!(Alg::parse("HS256"), None);
        assert_eq!(Alg::parse("rs256"), None);
    }

    #[test]
    fn encryption_and_unknown_keys_are_passed_over() {
        let rsa = Rsa::generate();
        let mut enc = rsa.jwk("enc");
        enc["use"] = json!("enc");
        let keys = set(vec![
            enc,
            json!({"kty":"oct","k":"c2VjcmV0"}),
            json!({"kty":"EC","crv":"P-521","x":"AA","y":"AA"}),
            rsa.jwk("sig"),
        ]);
        assert_eq!(keys.keys.len(), 1);
        assert_eq!(keys.keys[0].kid.as_deref(), Some("sig"));
    }

    #[test]
    fn a_key_set_over_the_limit_is_refused() {
        let ed = Ed::generate();
        let keys: Vec<Value> = (0..=MAX_KEYS).map(|i| ed.jwk(&i.to_string())).collect();
        let err = KeySet::parse(json!({ "keys": keys }).to_string().as_bytes()).unwrap_err();
        assert!(err.contains("more than"), "{err}");
        assert!(KeySet::parse(b"[]").is_err());
        assert!(KeySet::parse(b"not json").is_err());
    }

    #[test]
    fn malformed_tokens_are_refused() {
        for bad in [
            "",
            "a",
            "a.b",
            "a.b.c.d",
            "e30.e30.",
            "!!.e30.c2ln",
            "e30.e30.c2ln",
        ] {
            assert!(decode(bad).is_err(), "{bad}");
        }
        let crit = format!(
            "{}.{}.c2ln",
            b64(br#"{"alg":"RS256","crit":["x"]}"#),
            b64(b"{}")
        );
        assert!(decode(&crit).is_err());
    }

    #[test]
    fn claims_are_read() {
        let claims = json!({"aud":["a","b"],"scope":"x y","exp":10.7,"nbf":"soon"});
        let claims = claims.as_object().unwrap();
        assert_eq!(audiences(claims), ["a", "b"]);
        assert_eq!(scopes(claims), ["x", "y"]);
        assert_eq!(numeric_date(claims, "exp"), Ok(Some(10)));
        assert_eq!(numeric_date(claims, "iat"), Ok(None));
        assert_eq!(numeric_date(claims, "nbf"), Err(InvalidDate));
        let scp = json!({"aud":"a","scp":["p","q"]});
        assert_eq!(audiences(scp.as_object().unwrap()), ["a"]);
        assert_eq!(scopes(scp.as_object().unwrap()), ["p", "q"]);
    }
}
