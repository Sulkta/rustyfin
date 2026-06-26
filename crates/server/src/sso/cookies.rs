//! Cookie helpers for the OIDC web surface.
//!
//! Two cookies, both `__Host-`-prefixed (so the browser enforces `Secure` +
//! `Path=/` + no `Domain` — a subdomain can't set or override them):
//!
//! - the **flow** cookie holds the in-flight `state|verifier|nonce` between
//!   `/sso/login` and `/sso/callback` (stateless PKCE — no server-side pending
//!   table). `SameSite=Lax` so it survives the IdP's top-level redirect back.
//! - the **session** cookie holds the opaque web-session token after a successful
//!   login. `SameSite=Lax` so a cross-site `fetch`/POST can't attach it (closing
//!   the permissive-CORS read-exfil and CSRF on the mint/revoke POSTs); a CSRF
//!   token in the page forms is the defence-in-depth second layer.
//!
//! `Secure` is always set (the deploy is HTTPS at rfin.sulkta.com). Tests assert
//! the emitted header string, not browser behaviour.

/// Web-session cookie: opaque token → server-side `web_sessions` row.
pub const SESSION_COOKIE: &str = "__Host-rfin_session";
/// In-flight OIDC flow cookie: `state.verifier.nonce`, base64url tokens joined
/// by `.` (`.` is not in the base64url alphabet, so it's an unambiguous split).
pub const FLOW_COOKIE: &str = "__Host-rfin_oidc_flow";

/// The in-flight flow state carried by the flow cookie.
pub struct FlowState {
    pub state: String,
    pub verifier: String,
    pub nonce: String,
}

impl FlowState {
    /// Serialize to the cookie value `state.verifier.nonce`.
    pub fn encode(&self) -> String {
        format!("{}.{}.{}", self.state, self.verifier, self.nonce)
    }

    /// Parse the cookie value back. Returns `None` if it isn't exactly three
    /// non-empty `.`-separated parts.
    pub fn decode(raw: &str) -> Option<FlowState> {
        let mut it = raw.split('.');
        let state = it.next()?.to_string();
        let verifier = it.next()?.to_string();
        let nonce = it.next()?.to_string();
        if it.next().is_some() || state.is_empty() || verifier.is_empty() || nonce.is_empty() {
            return None;
        }
        Some(FlowState {
            state,
            verifier,
            nonce,
        })
    }
}

/// Build a `Set-Cookie` value that sets `name=value` for `max_age` seconds.
pub fn set(name: &str, value: &str, max_age_secs: i64) -> String {
    format!("{name}={value}; Max-Age={max_age_secs}; Path=/; Secure; HttpOnly; SameSite=Lax")
}

/// Build a `Set-Cookie` value that immediately expires `name`.
pub fn clear(name: &str) -> String {
    format!("{name}=; Max-Age=0; Path=/; Secure; HttpOnly; SameSite=Lax")
}

/// Read a cookie value from the request's `Cookie` header. Returns the first
/// match (browsers don't send duplicates for one name under normal use).
pub fn read(headers: &axum::http::HeaderMap, name: &str) -> Option<String> {
    let raw = headers.get(axum::http::header::COOKIE)?.to_str().ok()?;
    raw.split(';').find_map(|pair| {
        let pair = pair.trim();
        let (k, v) = pair.split_once('=')?;
        (k == name).then(|| v.to_string())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::{HeaderMap, HeaderValue};

    #[test]
    fn flow_state_round_trips() {
        let fs = FlowState {
            state: "st-ABC".into(),
            verifier: "vf-DEF".into(),
            nonce: "no-GHI".into(),
        };
        let enc = fs.encode();
        let back = FlowState::decode(&enc).unwrap();
        assert_eq!(back.state, "st-ABC");
        assert_eq!(back.verifier, "vf-DEF");
        assert_eq!(back.nonce, "no-GHI");
    }

    #[test]
    fn flow_state_rejects_malformed() {
        assert!(FlowState::decode("only-one").is_none());
        assert!(FlowState::decode("a.b").is_none());
        assert!(FlowState::decode("a.b.c.d").is_none());
        assert!(FlowState::decode("a..c").is_none());
        assert!(FlowState::decode("").is_none());
    }

    #[test]
    fn set_cookie_has_security_attrs() {
        let c = set(SESSION_COOKIE, "tok", 3600);
        assert!(c.starts_with("__Host-rfin_session=tok;"));
        assert!(c.contains("Secure"));
        assert!(c.contains("HttpOnly"));
        assert!(c.contains("SameSite=Lax"));
        assert!(c.contains("Path=/"));
        assert!(c.contains("Max-Age=3600"));
    }

    #[test]
    fn clear_cookie_expires_immediately() {
        let c = clear(SESSION_COOKIE);
        assert!(c.contains("Max-Age=0"));
        assert!(c.contains("Secure"));
    }

    #[test]
    fn read_finds_named_cookie_among_many() {
        let mut h = HeaderMap::new();
        h.insert(
            axum::http::header::COOKIE,
            HeaderValue::from_static("foo=1; __Host-rfin_session=abc123; bar=2"),
        );
        assert_eq!(read(&h, SESSION_COOKIE), Some("abc123".to_string()));
        assert_eq!(read(&h, "missing"), None);
    }

    #[test]
    fn read_none_without_cookie_header() {
        let h = HeaderMap::new();
        assert_eq!(read(&h, SESSION_COOKIE), None);
    }
}
