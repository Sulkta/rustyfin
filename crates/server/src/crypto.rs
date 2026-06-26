//! Password hashing compatible with Jellyfin/Emby, byte-for-byte.
//!
//! Jellyfin stores password hashes in a PHC-like string with ONE deliberate
//! amendment: the salt and hash bytes are hex (not base64-no-pad). The grammar
//! (from `MediaBrowser.Model.Cryptography.PasswordHash`) is:
//!
//! ```text
//! $<id>[$<param>=<value>(,<param>=<value>)*][$<salt-hex>[$<hash-hex>]]
//! ```
//!
//! The production default (`CryptographyProvider`) is:
//!   id = `PBKDF2-SHA512`, iterations = 210000, salt = 16 bytes, output = 64 bytes,
//! and the legacy id `PBKDF2` means HMAC-SHA1 with a 32-byte output.
//!
//! This module reproduces `PasswordHash.Parse`, `CryptographyProvider.Verify`,
//! and `CreatePasswordHash` exactly so existing user hashes migrate verbatim —
//! no password resets on the Emby→rustyfin cutover. The parse rules and error
//! conditions are ported bug-for-bug from Jellyfin 10.11.11; the unit tests pin
//! the algorithm against vectors produced by an independent implementation
//! (Python `hashlib.pbkdf2_hmac`).

use pbkdf2::pbkdf2_hmac;
use sha1::Sha1;
use sha2::Sha512;
use subtle::ConstantTimeEq;

/// Default salt length in bytes (128 bits) — Jellyfin `Constants.DefaultSaltLength`.
pub const DEFAULT_SALT_LEN: usize = 16;
/// Default derived-key length in bytes (512 bits) — `Constants.DefaultOutputLength`.
pub const DEFAULT_OUTPUT_LEN: usize = 64;
/// Default PBKDF2 iteration count — `Constants.DefaultIterations`.
pub const DEFAULT_ITERATIONS: u32 = 210_000;
/// The id rustyfin writes for new hashes — `CryptographyProvider.DefaultHashMethod`.
pub const DEFAULT_HASH_ID: &str = "PBKDF2-SHA512";
/// Legacy SHA-1 PBKDF2 output length (Jellyfin hardcodes 32 for the `PBKDF2` id).
const LEGACY_SHA1_OUTPUT_LEN: usize = 32;

#[derive(Debug, thiserror::Error)]
pub enum CryptoError {
    #[error("hash string can't be empty")]
    Empty,
    #[error("hash string must start with a $")]
    MissingDollar,
    #[error("hash string must contain a valid id")]
    MissingId,
    #[error("malformed parameter in password hash string")]
    MalformedParameter,
    #[error("hash string contains an empty segment")]
    EmptySegment,
    #[error("hash string contains too many segments")]
    TooManySegments,
    #[error("hash segment is empty")]
    EmptyHashSegment,
    #[error("invalid hex in password hash: {0}")]
    InvalidHex(#[from] hex::FromHexError),
    #[error("password hash with id '{0}' is missing required 'iterations' parameter")]
    MissingIterations(String),
    #[error("password hash with id '{0}' has invalid 'iterations' parameter: '{1}'")]
    InvalidIterations(String, String),
    #[error("can't verify hash with id: {0}")]
    Unsupported(String),
}

/// A parsed Jellyfin password hash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasswordHash {
    id: String,
    /// Insertion-ordered parameters (matches Jellyfin's dictionary iteration order
    /// for round-trip serialization; in practice only `iterations` is present).
    params: Vec<(String, String)>,
    salt: Vec<u8>,
    hash: Vec<u8>,
}

impl PasswordHash {
    // Accessors are part of the crypto API consumed by the migration CLI + tests.
    #[allow(dead_code)]
    pub fn id(&self) -> &str {
        &self.id
    }

    #[allow(dead_code)]
    pub fn salt(&self) -> &[u8] {
        &self.salt
    }

    #[allow(dead_code)]
    pub fn hash(&self) -> &[u8] {
        &self.hash
    }

    fn param(&self, key: &str) -> Option<&str> {
        self.params
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }

    /// Port of `PasswordHash.Parse`. Delimiters and content are ASCII in every real
    /// hash, so byte-index slicing on `$`/`=`/`,` lands on char boundaries.
    pub fn parse(s: &str) -> Result<Self, CryptoError> {
        if s.is_empty() {
            return Err(CryptoError::Empty);
        }
        if !s.starts_with('$') {
            return Err(CryptoError::MissingDollar);
        }

        // Drop the leading '$'.
        let mut rest = &s[1..];

        // --- id ---
        let next = rest.find('$');
        match next {
            None => {
                // Whole remainder is the id, no params/salt/hash.
                if rest.is_empty() {
                    return Err(CryptoError::MissingId);
                }
                Ok(PasswordHash {
                    id: rest.to_string(),
                    params: Vec::new(),
                    salt: Vec::new(),
                    hash: Vec::new(),
                })
            }
            Some(0) => Err(CryptoError::MissingId),
            Some(idx) => {
                let id = rest[..idx].to_string();
                rest = &rest[idx + 1..];

                let mut params: Vec<(String, String)> = Vec::new();
                let mut next_seg = rest.find('$');

                // Optional parameters: the segment up to the next '$' (or end) is
                // treated as parameters only if it contains '='. Otherwise it's the
                // salt and we fall through to salt/hash parsing with `rest`/`next_seg`
                // untouched.
                let params_span = match next_seg {
                    Some(n) => &rest[..n],
                    None => rest,
                };
                if params_span.contains('=') {
                    let mut span = params_span;
                    while !span.is_empty() {
                        let (param, remainder) = match span.find(',') {
                            Some(i) => (&span[..i], &span[i + 1..]),
                            None => (span, ""),
                        };
                        span = remainder;
                        match param.find('=') {
                            // -1, first char, or last char are all malformed.
                            None => return Err(CryptoError::MalformedParameter),
                            Some(0) => return Err(CryptoError::MalformedParameter),
                            Some(si) if si == param.len() - 1 => {
                                return Err(CryptoError::MalformedParameter)
                            }
                            Some(si) => {
                                params.push((param[..si].to_string(), param[si + 1..].to_string()));
                            }
                        }
                    }

                    // No salt/hash after the parameters.
                    if next_seg.is_none() {
                        return Ok(PasswordHash {
                            id,
                            params,
                            salt: Vec::new(),
                            hash: Vec::new(),
                        });
                    }

                    let n = next_seg.unwrap();
                    rest = &rest[n + 1..];
                    next_seg = rest.find('$');
                }

                // --- salt + hash ---
                if next_seg == Some(0) {
                    return Err(CryptoError::EmptySegment);
                }

                let (salt, hash) = match next_seg {
                    None => (Vec::new(), hex::decode(rest)?),
                    Some(n) => {
                        let salt = hex::decode(&rest[..n])?;
                        let tail = &rest[n + 1..];
                        if tail.contains('$') {
                            return Err(CryptoError::TooManySegments);
                        }
                        if tail.is_empty() {
                            return Err(CryptoError::EmptyHashSegment);
                        }
                        (salt, hex::decode(tail)?)
                    }
                };

                Ok(PasswordHash {
                    id,
                    params,
                    salt,
                    hash,
                })
            }
        }
    }

    /// Create a new hash for `password` using the production defaults
    /// (PBKDF2-SHA512, 210000 iterations, 16-byte salt, 64-byte output).
    pub fn create(password: &str) -> Self {
        use rand::RngCore;
        let mut salt = vec![0u8; DEFAULT_SALT_LEN];
        rand::thread_rng().fill_bytes(&mut salt);
        let mut hash = vec![0u8; DEFAULT_OUTPUT_LEN];
        pbkdf2_hmac::<Sha512>(password.as_bytes(), &salt, DEFAULT_ITERATIONS, &mut hash);
        PasswordHash {
            id: DEFAULT_HASH_ID.to_string(),
            params: vec![("iterations".to_string(), DEFAULT_ITERATIONS.to_string())],
            salt,
            hash,
        }
    }

    fn iterations(&self) -> Result<u32, CryptoError> {
        let raw = self
            .param("iterations")
            .ok_or_else(|| CryptoError::MissingIterations(self.id.clone()))?;
        raw.parse::<u32>()
            .map_err(|_| CryptoError::InvalidIterations(self.id.clone(), raw.to_string()))
    }

    /// Port of `CryptographyProvider.Verify`. Returns Ok(true)/Ok(false) for a
    /// supported id; Err for an unsupported id or malformed iterations (matching
    /// Jellyfin, which throws in those cases rather than silently failing).
    pub fn verify(&self, password: &str) -> Result<bool, CryptoError> {
        match self.id.as_str() {
            "PBKDF2" => {
                let iterations = self.iterations()?;
                let mut derived = [0u8; LEGACY_SHA1_OUTPUT_LEN];
                pbkdf2_hmac::<Sha1>(password.as_bytes(), &self.salt, iterations, &mut derived);
                Ok(ct_eq(&derived, &self.hash))
            }
            "PBKDF2-SHA512" => {
                let iterations = self.iterations()?;
                let mut derived = vec![0u8; DEFAULT_OUTPUT_LEN];
                pbkdf2_hmac::<Sha512>(password.as_bytes(), &self.salt, iterations, &mut derived);
                Ok(ct_eq(&derived, &self.hash))
            }
            other => Err(CryptoError::Unsupported(other.to_string())),
        }
    }
}

impl std::fmt::Display for PasswordHash {
    /// Port of `PasswordHash.ToString` — uppercase hex, params comma-joined.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "${}", self.id)?;
        if !self.params.is_empty() {
            let joined = self
                .params
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join(",");
            write!(f, "${joined}")?;
        }
        if !self.salt.is_empty() {
            write!(f, "${}", hex::encode_upper(&self.salt))?;
        }
        if !self.hash.is_empty() {
            write!(f, "${}", hex::encode_upper(&self.hash))?;
        }
        Ok(())
    }
}

/// Constant-time byte comparison. Different lengths short-circuit to false, but
/// equal-length comparison is timing-independent (better than Jellyfin's
/// `SequenceEqual`).
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.ct_eq(b).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    // Cross-implementation known-answer vectors generated with Python's
    // hashlib.pbkdf2_hmac (a wholly independent PBKDF2 implementation). If these
    // pass, rustyfin verifies real Jellyfin/Emby hashes verbatim.
    const KAT_SHA512: &str = "$PBKDF2-SHA512$iterations=210000$000102030405060708090A0B0C0D0E0F$C383C431388E94F2EA9224ACEE41C946682E0C1A5EFC1B203037B83E8BD4A74AC38E03B876C3A7ED041487AD93D0F4C894402EAE2675878B62B5AB362B777740";
    const KAT_SHA1: &str =
        "$PBKDF2$iterations=1000$69F420$8EAC6FDBA7D05BE88BCF88561621327A312A8A45563A4898DCEDB2D1DC80D749";

    #[test]
    fn verify_sha512_known_answer() {
        let h = PasswordHash::parse(KAT_SHA512).unwrap();
        assert_eq!(h.id(), "PBKDF2-SHA512");
        assert_eq!(h.salt().len(), 16);
        assert_eq!(h.hash().len(), 64);
        assert!(h.verify("testpassword").unwrap());
        assert!(!h.verify("wrongpassword").unwrap());
        assert!(!h.verify("").unwrap());
    }

    #[test]
    fn verify_legacy_sha1_known_answer() {
        let h = PasswordHash::parse(KAT_SHA1).unwrap();
        assert_eq!(h.id(), "PBKDF2");
        assert_eq!(h.salt(), &hex::decode("69F420").unwrap()[..]);
        assert_eq!(h.hash().len(), 32);
        assert!(h.verify("password").unwrap());
        assert!(!h.verify("Password").unwrap());
    }

    #[test]
    fn create_then_verify_roundtrips() {
        let h = PasswordHash::create("hunter2");
        assert_eq!(h.id(), "PBKDF2-SHA512");
        assert_eq!(h.salt().len(), DEFAULT_SALT_LEN);
        assert_eq!(h.hash().len(), DEFAULT_OUTPUT_LEN);
        assert!(h.verify("hunter2").unwrap());
        assert!(!h.verify("hunter3").unwrap());
    }

    #[test]
    fn create_supports_empty_password() {
        // Jellyfin's default admin has an empty password until one is set.
        let h = PasswordHash::create("");
        assert!(h.verify("").unwrap());
        assert!(!h.verify("x").unwrap());
    }

    #[test]
    fn display_is_uppercase_hex_and_reparses() {
        let h = PasswordHash::create("roundtrip");
        let s = h.to_string();
        assert!(s.starts_with("$PBKDF2-SHA512$iterations=210000$"));
        // The salt + hash are the last two '$'-segments and must be uppercase hex
        // (the `iterations` param key is legitimately lowercase, so only check those).
        let segments: Vec<&str> = s.split('$').collect();
        for hex_seg in &segments[segments.len() - 2..] {
            assert!(!hex_seg.is_empty());
            assert!(!hex_seg.contains(|c: char| c.is_ascii_lowercase()));
            assert!(hex::decode(hex_seg).is_ok());
        }
        let reparsed = PasswordHash::parse(&s).unwrap();
        assert_eq!(h, reparsed);
        assert!(reparsed.verify("roundtrip").unwrap());
    }

    #[test]
    fn known_answer_string_survives_reparse() {
        let h = PasswordHash::parse(KAT_SHA512).unwrap();
        assert_eq!(h.to_string(), KAT_SHA512);
    }

    #[test]
    fn missing_iterations_errors_on_verify() {
        let h =
            PasswordHash::parse("$PBKDF2-SHA512$69F420$62FBA410AFCA5B4475F35137AB2E8596B127E4D927BA23F6CC05C067E897042D")
                .unwrap();
        assert!(matches!(
            h.verify("password"),
            Err(CryptoError::MissingIterations(_))
        ));
    }

    #[test]
    fn invalid_iterations_errors_on_verify() {
        let h = PasswordHash::parse(
            "$PBKDF2-SHA512$iterations=notanumber$69F420$62FBA410AFCA5B4475F35137AB2E8596B127E4D927BA23F6CC05C067E897042D",
        )
        .unwrap();
        assert!(matches!(
            h.verify("password"),
            Err(CryptoError::InvalidIterations(_, _))
        ));
    }

    #[test]
    fn unsupported_id_errors_on_verify() {
        let h = PasswordHash::parse(
            "$UNKNOWN$69F420$62FBA410AFCA5B4475F35137AB2E8596B127E4D927BA23F6CC05C067E897042D",
        )
        .unwrap();
        assert!(matches!(
            h.verify("password"),
            Err(CryptoError::Unsupported(_))
        ));
    }

    #[test]
    fn parse_rejects_malformed() {
        assert!(matches!(PasswordHash::parse(""), Err(CryptoError::Empty)));
        assert!(matches!(
            PasswordHash::parse("PBKDF2$x"),
            Err(CryptoError::MissingDollar)
        ));
        assert!(matches!(
            PasswordHash::parse("$$x"),
            Err(CryptoError::MissingId)
        ));
        // Empty salt segment.
        assert!(matches!(
            PasswordHash::parse("$PBKDF2$iterations=1000$$62FBA410"),
            Err(CryptoError::EmptySegment)
        ));
        // Empty hash segment.
        assert!(matches!(
            PasswordHash::parse("$PBKDF2$iterations=1000$69F420$"),
            Err(CryptoError::EmptyHashSegment)
        ));
        // Too many segments.
        assert!(matches!(
            PasswordHash::parse("$PBKDF2$iterations=1000$69F420$AABB$CCDD"),
            Err(CryptoError::TooManySegments)
        ));
        // Malformed parameter.
        assert!(matches!(
            PasswordHash::parse("$PBKDF2$=1000$69F420$AABB"),
            Err(CryptoError::MalformedParameter)
        ));
    }
}
