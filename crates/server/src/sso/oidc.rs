//! Pure OIDC primitives for the "Sign in with Sulkta" flow: PKCE, the
//! authorize-URL builder, ID-token claim shapes, JWKS modelling, and RS256
//! ID-token validation. No network I/O lives here — [`crate::sso::OidcClient`]
//! does the HTTP (discovery / JWKS fetch / code exchange) and calls into these.
//!
//! Keeping the security-critical bits (signature + iss/aud/exp/nonce checks,
//! PKCE challenge derivation, group→admin mapping) as pure functions makes them
//! fully unit-testable offline against an embedded RSA test key — no live IdP.

use base64::Engine;
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use serde::de::Deserializer;
use serde::Deserialize;
use sha2::{Digest, Sha256};

/// Scopes requested on the authorize call. `openid` is mandatory; `profile`
/// carries `preferred_username`; `groups` drives admin mapping; `offline_access`
/// asks for a refresh token (unused today but standard for a confidential client).
pub const SCOPES: &str = "openid profile groups offline_access";

/// Errors from the OIDC token/claim path. Deliberately coarse — the route maps
/// every variant to a generic 401/500 and never echoes IdP internals to the
/// client (or logs a token).
#[derive(Debug, thiserror::Error)]
pub enum OidcError {
    #[error("oidc: id_token header decode failed: {0}")]
    Header(jsonwebtoken::errors::Error),
    #[error("oidc: unsupported id_token signature algorithm")]
    UnsupportedAlg,
    #[error("oidc: no matching JWKS key for id_token")]
    NoMatchingKey,
    #[error("oidc: id_token validation failed: {0}")]
    Validation(jsonwebtoken::errors::Error),
    #[error("oidc: id_token nonce mismatch")]
    NonceMismatch,
}

/// base64url **without** padding — the encoding OAuth/PKCE/JWT use everywhere.
pub fn b64url(bytes: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

/// A cryptographically-random URL-safe token carrying `n_bytes` of entropy,
/// base64url-encoded. Backs the OAuth `state`, the OIDC `nonce`, the PKCE
/// verifier, the web-session cookie value, and the per-session CSRF token. Uses
/// `rand::thread_rng()` — the OS-seeded ChaCha CSPRNG the app-token and PBKDF2
/// salt generation already use.
pub fn random_token(n_bytes: usize) -> String {
    use rand::RngCore;
    let mut buf = vec![0u8; n_bytes];
    rand::thread_rng().fill_bytes(&mut buf);
    b64url(&buf)
}

/// PKCE S256 code challenge for a verifier: `base64url(SHA-256(verifier))`.
/// The verifier itself must be a high-entropy `random_token`.
pub fn pkce_challenge(verifier: &str) -> String {
    b64url(&Sha256::digest(verifier.as_bytes()))
}

/// The subset of the OIDC discovery document we use. Endpoints come straight from
/// the IdP so we never hardcode the provider's URL layout.
#[derive(Debug, Clone, Deserialize)]
pub struct OidcMetadata {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: String,
}

/// Build the authorization-request redirect URL (auth-code flow with PKCE).
/// Every value is appended via `url`'s percent-encoding serializer, so a state /
/// nonce / challenge can't break out of the query.
pub fn build_authorize_url(
    meta: &OidcMetadata,
    client_id: &str,
    redirect_uri: &str,
    state: &str,
    nonce: &str,
    code_challenge: &str,
) -> Result<String, url::ParseError> {
    let mut url = url::Url::parse(&meta.authorization_endpoint)?;
    url.query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", client_id)
        .append_pair("redirect_uri", redirect_uri)
        .append_pair("scope", SCOPES)
        .append_pair("state", state)
        .append_pair("nonce", nonce)
        .append_pair("code_challenge", code_challenge)
        .append_pair("code_challenge_method", "S256");
    Ok(url.into())
}

/// The token endpoint's response (the fields we use). `id_token` is required for
/// the flow; the rest are accepted-and-ignored.
#[derive(Debug, Deserialize)]
pub struct TokenResponse {
    pub id_token: String,
    #[serde(default)]
    #[allow(dead_code)]
    pub access_token: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    pub token_type: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    pub refresh_token: Option<String>,
}

/// The ID-token claims we read. `exp`/`aud`/`iss`/`sub` are *also* validated by
/// `jsonwebtoken` against the raw token (it deserializes the registered claims
/// independently), so this struct only needs the fields we consume downstream.
#[derive(Debug, Clone, Deserialize)]
pub struct IdTokenClaims {
    pub iss: String,
    pub sub: String,
    #[serde(default)]
    pub nonce: Option<String>,
    #[serde(default)]
    pub preferred_username: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    pub email: Option<String>,
    /// IdP group memberships. Authentik emits an array; we also tolerate a single
    /// string or absence, normalising all to a `Vec`.
    #[serde(default, deserialize_with = "de_string_or_seq")]
    pub groups: Vec<String>,
}

/// Accept `groups` as a JSON array, a single string, or null → `Vec<String>`.
fn de_string_or_seq<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum OneOrMany {
        One(String),
        Many(Vec<String>),
    }
    Ok(match Option::<OneOrMany>::deserialize(d)? {
        Some(OneOrMany::One(s)) => vec![s],
        Some(OneOrMany::Many(v)) => v,
        None => Vec::new(),
    })
}

/// A JSON Web Key Set, modelled enough to build an RSA `DecodingKey`.
#[derive(Debug, Clone, Deserialize)]
pub struct Jwks {
    pub keys: Vec<Jwk>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Jwk {
    #[serde(default)]
    pub kid: Option<String>,
    pub kty: String,
    #[serde(default)]
    #[allow(dead_code)]
    pub alg: Option<String>,
    #[serde(default)]
    pub n: Option<String>,
    #[serde(default)]
    pub e: Option<String>,
}

impl Jwks {
    /// True if a key with this `kid` is present — used to decide whether a JWKS
    /// refresh is worth attempting on an unknown-kid miss (IdP key rotation).
    pub fn has_kid(&self, kid: &str) -> bool {
        self.keys.iter().any(|k| k.kid.as_deref() == Some(kid))
    }
}

/// Validate an ID token end-to-end: signature (RS256 against the JWKS key named
/// by the token's `kid`), then `iss` / `aud` / `exp` (via `jsonwebtoken`), then
/// the `nonce` binding (constant-time, against the value we stashed at
/// `/sso/login`). Returns the parsed claims only when ALL checks pass.
///
/// Hardening notes:
/// - The algorithm is pinned to RS256 from the `Validation`, AND the token
///   header's own alg is checked first — so an attacker can't downgrade to
///   `none` or trick us into HMAC-verifying with the RSA public key as the
///   secret (the classic alg-confusion attack).
/// - The `kid` selects the key; a token with no/unknown kid that doesn't resolve
///   to an RSA key is rejected (no silent "try every key").
pub fn validate_id_token(
    id_token: &str,
    jwks: &Jwks,
    expected_issuer: &str,
    expected_audience: &str,
    expected_nonce: &str,
) -> Result<IdTokenClaims, OidcError> {
    let header = jsonwebtoken::decode_header(id_token).map_err(OidcError::Header)?;
    if header.alg != Algorithm::RS256 {
        return Err(OidcError::UnsupportedAlg);
    }

    // Select the signing key. Prefer an exact `kid` match; fall back to the sole
    // RSA key only when the token carries no `kid` (single-key IdPs).
    let jwk = match &header.kid {
        Some(kid) => jwks
            .keys
            .iter()
            .find(|k| k.kid.as_deref() == Some(kid.as_str())),
        None => {
            let rsa: Vec<&Jwk> = jwks.keys.iter().filter(|k| k.kty == "RSA").collect();
            (rsa.len() == 1).then(|| rsa[0])
        }
    }
    .ok_or(OidcError::NoMatchingKey)?;

    if jwk.kty != "RSA" {
        return Err(OidcError::NoMatchingKey);
    }
    let (n, e) = match (jwk.n.as_deref(), jwk.e.as_deref()) {
        (Some(n), Some(e)) => (n, e),
        _ => return Err(OidcError::NoMatchingKey),
    };
    let key = DecodingKey::from_rsa_components(n, e).map_err(|_| OidcError::NoMatchingKey)?;

    let mut validation = Validation::new(Algorithm::RS256);
    validation.set_issuer(&[expected_issuer]);
    validation.set_audience(&[expected_audience]);
    validation.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
    // Small clock-skew tolerance between rustyfin and the IdP.
    validation.leeway = 60;

    let data = jsonwebtoken::decode::<IdTokenClaims>(id_token, &key, &validation)
        .map_err(OidcError::Validation)?;
    let claims = data.claims;

    // Nonce binding: the IdP echoes the `nonce` we sent on the authorize request;
    // requiring it back defends against token replay / injection. Constant-time
    // compare to avoid a timing oracle on the (cookie-held) expected value.
    match &claims.nonce {
        Some(got) if ct_eq(got, expected_nonce) => {}
        _ => return Err(OidcError::NonceMismatch),
    }
    Ok(claims)
}

/// Constant-time string equality (lengths may differ; differing lengths are not
/// constant-time but reveal nothing beyond "not equal"). Shared with the route
/// layer for `state` and CSRF-token comparison.
pub(crate) fn ct_eq(a: &str, b: &str) -> bool {
    use subtle::ConstantTimeEq;
    a.len() == b.len() && a.as_bytes().ct_eq(b.as_bytes()).into()
}

/// Whether a provisioned user should be an admin: true iff an `admin_group` is
/// configured AND the token's `groups` contains it (exact, case-sensitive match —
/// IdP group names are canonical).
pub fn groups_grant_admin(groups: &[String], admin_group: Option<&str>) -> bool {
    match admin_group {
        Some(g) => groups.iter().any(|m| m == g),
        None => false,
    }
}

/// Test-only signing/JWKS fixtures, shared by this module's unit tests and the
/// `routes::sso` callback integration test (which needs to sign ID tokens with
/// the same key whose public half is in the test JWKS).
#[cfg(test)]
pub(crate) mod testkit {
    use super::{Jwk, Jwks};
    use base64::Engine as _;
    use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
    use rsa::pkcs8::{EncodePrivateKey, LineEnding};
    use rsa::traits::PublicKeyParts;
    use rsa::RsaPrivateKey;
    use std::sync::OnceLock;

    // A throwaway 2048-bit RSA key, generated fresh at test runtime (never
    // committed) and used ONLY to sign mock ID tokens whose public components
    // are served as the test JWKS below. Cached so keygen runs at most once per
    // test binary. It authenticates to nothing real.
    struct TestKey {
        pem: String,
        n: String,
        e: String,
    }

    fn test_key() -> &'static TestKey {
        static KEY: OnceLock<TestKey> = OnceLock::new();
        KEY.get_or_init(|| {
            let mut rng = rand::thread_rng();
            let priv_key = RsaPrivateKey::new(&mut rng, 2048).expect("test RSA keygen");
            let pem = priv_key
                .to_pkcs8_pem(LineEnding::LF)
                .expect("encode test RSA key")
                .to_string();
            let pub_key = priv_key.to_public_key();
            let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
            TestKey {
                pem,
                n: b64.encode(pub_key.n().to_bytes_be()),
                e: b64.encode(pub_key.e().to_bytes_be()),
            }
        })
    }

    pub const KID: &str = "test-key-1";
    pub const ISS: &str = "https://auth.example.test/application/o/rustyfin/";
    pub const AUD: &str = "test-client-id";

    pub fn test_jwks() -> Jwks {
        let k = test_key();
        Jwks {
            keys: vec![Jwk {
                kid: Some(KID.to_string()),
                kty: "RSA".to_string(),
                alg: Some("RS256".to_string()),
                n: Some(k.n.clone()),
                e: Some(k.e.clone()),
            }],
        }
    }

    pub fn now() -> i64 {
        chrono::Utc::now().timestamp()
    }

    /// Sign an ID token with the test key. `claims` is the full payload.
    pub fn sign(claims: serde_json::Value, kid: Option<&str>) -> String {
        let mut header = Header::new(Algorithm::RS256);
        header.kid = kid.map(|k| k.to_string());
        let key = EncodingKey::from_rsa_pem(test_key().pem.as_bytes()).unwrap();
        encode(&header, &claims, &key).unwrap()
    }

    pub fn good_claims(nonce: &str) -> serde_json::Value {
        serde_json::json!({
            "iss": ISS,
            "sub": "ak-subject-abc",
            "aud": AUD,
            "exp": now() + 300,
            "iat": now(),
            "nonce": nonce,
            "preferred_username": "cobb",
            "email": "cobb@sulkta.com",
            "groups": ["Sulkta Admin", "users"],
        })
    }
}

#[cfg(test)]
mod tests {
    use super::testkit::*;
    use super::*;
    use serde_json::json;

    #[test]
    fn pkce_challenge_matches_rfc7636_vector() {
        // The canonical RFC 7636 Appendix B verifier/challenge pair.
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        assert_eq!(
            pkce_challenge(verifier),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }

    #[test]
    fn random_token_is_distinct_and_url_safe() {
        let a = random_token(32);
        let b = random_token(32);
        assert_ne!(a, b);
        assert!(a
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'));
    }

    #[test]
    fn authorize_url_has_all_pkce_params() {
        let meta = OidcMetadata {
            issuer: ISS.to_string(),
            authorization_endpoint: "https://auth.example.test/application/o/authorize/"
                .to_string(),
            token_endpoint: "https://auth.example.test/application/o/token/".to_string(),
            jwks_uri: "https://auth.example.test/application/o/rustyfin/jwks/".to_string(),
        };
        let url = build_authorize_url(
            &meta,
            AUD,
            "https://rfin.sulkta.com/sso/callback",
            "state-xyz",
            "nonce-xyz",
            "challenge-xyz",
        )
        .unwrap();
        let parsed = url::Url::parse(&url).unwrap();
        let q: std::collections::HashMap<_, _> = parsed.query_pairs().into_owned().collect();
        assert_eq!(q.get("response_type").map(String::as_str), Some("code"));
        assert_eq!(q.get("client_id").map(String::as_str), Some(AUD));
        assert_eq!(
            q.get("redirect_uri").map(String::as_str),
            Some("https://rfin.sulkta.com/sso/callback")
        );
        assert_eq!(q.get("scope").map(String::as_str), Some(SCOPES));
        assert_eq!(q.get("state").map(String::as_str), Some("state-xyz"));
        assert_eq!(q.get("nonce").map(String::as_str), Some("nonce-xyz"));
        assert_eq!(
            q.get("code_challenge").map(String::as_str),
            Some("challenge-xyz")
        );
        assert_eq!(
            q.get("code_challenge_method").map(String::as_str),
            Some("S256")
        );
    }

    #[test]
    fn validate_accepts_a_good_token() {
        let tok = sign(good_claims("nonce-xyz"), Some(KID));
        let claims = validate_id_token(&tok, &test_jwks(), ISS, AUD, "nonce-xyz").unwrap();
        assert_eq!(claims.sub, "ak-subject-abc");
        assert_eq!(claims.preferred_username.as_deref(), Some("cobb"));
        assert!(claims.groups.contains(&"Sulkta Admin".to_string()));
        assert!(groups_grant_admin(&claims.groups, Some("Sulkta Admin")));
        assert!(!groups_grant_admin(&claims.groups, Some("Other Group")));
        assert!(!groups_grant_admin(&claims.groups, None));
    }

    #[test]
    fn validate_rejects_wrong_nonce() {
        let tok = sign(good_claims("real-nonce"), Some(KID));
        let err = validate_id_token(&tok, &test_jwks(), ISS, AUD, "attacker-nonce").unwrap_err();
        assert!(matches!(err, OidcError::NonceMismatch));
    }

    #[test]
    fn validate_rejects_wrong_audience() {
        let tok = sign(good_claims("n"), Some(KID));
        let err = validate_id_token(&tok, &test_jwks(), ISS, "different-client", "n").unwrap_err();
        assert!(matches!(err, OidcError::Validation(_)));
    }

    #[test]
    fn validate_rejects_wrong_issuer() {
        let tok = sign(good_claims("n"), Some(KID));
        let err =
            validate_id_token(&tok, &test_jwks(), "https://evil.test/", AUD, "n").unwrap_err();
        assert!(matches!(err, OidcError::Validation(_)));
    }

    #[test]
    fn validate_rejects_expired_token() {
        let mut c = good_claims("n");
        c["exp"] = json!(now() - 3600);
        c["iat"] = json!(now() - 7200);
        let tok = sign(c, Some(KID));
        let err = validate_id_token(&tok, &test_jwks(), ISS, AUD, "n").unwrap_err();
        assert!(matches!(err, OidcError::Validation(_)));
    }

    #[test]
    fn validate_rejects_unknown_kid() {
        let tok = sign(good_claims("n"), Some("some-other-kid"));
        let err = validate_id_token(&tok, &test_jwks(), ISS, AUD, "n").unwrap_err();
        assert!(matches!(err, OidcError::NoMatchingKey));
    }

    #[test]
    fn validate_rejects_alg_none() {
        // An unsigned ("alg":"none") token must never validate — the alg-confusion
        // / downgrade guard. jsonwebtoken won't even encode `none` without the
        // unsafe path, so craft the compact token by hand.
        let header = b64url(br#"{"alg":"none","typ":"JWT"}"#);
        let payload = b64url(serde_json::to_string(&good_claims("n")).unwrap().as_bytes());
        let tok = format!("{header}.{payload}.");
        let err = validate_id_token(&tok, &test_jwks(), ISS, AUD, "n").unwrap_err();
        // Either the header-alg guard or the decode rejects it; both are failures.
        assert!(matches!(
            err,
            OidcError::UnsupportedAlg | OidcError::Header(_) | OidcError::Validation(_)
        ));
    }

    #[test]
    fn validate_rejects_tampered_signature() {
        let tok = sign(good_claims("n"), Some(KID));
        // Flip the last char of the signature segment.
        let mut parts: Vec<&str> = tok.split('.').collect();
        let mut sig = parts[2].to_string();
        let last = sig.pop().unwrap();
        sig.push(if last == 'A' { 'B' } else { 'A' });
        let tampered = format!("{}.{}.{}", parts[0], parts[1], sig);
        let _ = &mut parts;
        let err = validate_id_token(&tampered, &test_jwks(), ISS, AUD, "n").unwrap_err();
        assert!(matches!(err, OidcError::Validation(_)));
    }

    #[test]
    fn groups_tolerates_single_string_and_absence() {
        let one: IdTokenClaims =
            serde_json::from_value(json!({"iss":"i","sub":"s","groups":"solo"})).unwrap();
        assert_eq!(one.groups, vec!["solo".to_string()]);
        let none: IdTokenClaims = serde_json::from_value(json!({"iss":"i","sub":"s"})).unwrap();
        assert!(none.groups.is_empty());
        let null: IdTokenClaims =
            serde_json::from_value(json!({"iss":"i","sub":"s","groups":null})).unwrap();
        assert!(null.groups.is_empty());
    }
}
