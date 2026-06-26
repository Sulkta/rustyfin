//! OIDC SSO ("Sign in with Sulkta") — the standalone web-login surface.
//! NOT a Jellyfin port: core Jellyfin has no native OIDC. This is the
//! household bridge — a browser signs in with Authentik, rustyfin provisions a
//! local account keyed to the IdP identity, and the user mints per-device
//! app-tokens (routes::apptokens) for native clients so the real Authentik
//! password never lands on a device.
//!
//! This module is the I/O surface: [`OidcClient`] does discovery, JWKS fetch,
//! and the authorization-code exchange, delegating all the security-critical
//! pure logic (PKCE, signature + claim validation) to [`oidc`]. The HTTP
//! handlers live in [`crate::routes::sso`].

pub mod cookies;
pub mod oidc;

use tokio::sync::RwLock;

use crate::config::OidcConfig;
use oidc::{IdTokenClaims, Jwks, OidcMetadata, TokenResponse};

/// Coarse error from the OIDC I/O path. The route maps `Upstream` → 503 (IdP
/// unreachable / misconfigured — retryable) and `InvalidToken` → 401 (the user's
/// code/token didn't check out). Neither variant leaks IdP internals or any
/// token to the client.
#[derive(Debug, thiserror::Error)]
pub enum SsoError {
    #[error("sso upstream error")]
    Upstream,
    #[error("sso token/code invalid")]
    InvalidToken,
}

/// OIDC client: config + an HTTPS client + lazily-fetched, cached provider
/// metadata and JWKS.
pub struct OidcClient {
    cfg: OidcConfig,
    http: reqwest::Client,
    metadata: RwLock<Option<OidcMetadata>>,
    jwks: RwLock<Option<Jwks>>,
}

impl OidcClient {
    pub fn new(cfg: OidcConfig) -> Self {
        let http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(15))
            .build()
            .unwrap_or_default();
        OidcClient {
            cfg,
            http,
            metadata: RwLock::new(None),
            jwks: RwLock::new(None),
        }
    }

    pub fn config(&self) -> &OidcConfig {
        &self.cfg
    }

    /// Provider metadata (discovery), cached after first fetch. The discovered
    /// `issuer` must match the configured one (trailing-slash-insensitive) — a
    /// mismatch means rustyfin is pointed at the wrong application and tokens
    /// would validate against the wrong `iss`, so we refuse.
    async fn metadata(&self) -> Result<OidcMetadata, SsoError> {
        if let Some(m) = self.metadata.read().await.clone() {
            return Ok(m);
        }
        let discovery = format!(
            "{}/.well-known/openid-configuration",
            self.cfg.issuer.trim_end_matches('/')
        );
        let meta: OidcMetadata = get_json_capped(&self.http, &discovery, "oidc discovery").await?;
        if meta.issuer.trim_end_matches('/') != self.cfg.issuer.trim_end_matches('/') {
            tracing::error!(
                configured = %self.cfg.issuer,
                discovered = %meta.issuer,
                "OIDC discovery issuer does not match configured issuer"
            );
            return Err(SsoError::Upstream);
        }
        // Refuse non-https discovered endpoints (a tampered discovery doc could
        // otherwise point the server-side token/JWKS fetches at an attacker over
        // cleartext). Loopback is allowed for a dev/test mock IdP.
        if !crate::config::is_secure_oidc_url(&meta.token_endpoint)
            || !crate::config::is_secure_oidc_url(&meta.jwks_uri)
        {
            tracing::error!("OIDC discovered token/jwks endpoint is not https");
            return Err(SsoError::Upstream);
        }
        // Host-pin the discovered endpoints to the configured issuer's host. A
        // compromised/poisoned discovery doc could otherwise aim the
        // credential-bearing token POST (client_secret) and the JWKS GET at an
        // internal host (constrained SSRF / secret exfil). A single-host
        // Authentik deployment is unaffected — its endpoints already live under
        // the issuer host.
        let issuer_host = url::Url::parse(&self.cfg.issuer)
            .ok()
            .and_then(|u| u.host_str().map(str::to_string));
        let same_host = |endpoint: &str| -> bool {
            match (&issuer_host, url::Url::parse(endpoint).ok()) {
                (Some(ih), Some(eu)) => eu.host_str() == Some(ih.as_str()),
                _ => false,
            }
        };
        if !same_host(&meta.token_endpoint) || !same_host(&meta.jwks_uri) {
            tracing::error!(
                issuer = %self.cfg.issuer,
                "OIDC discovered token/jwks endpoint host does not match the issuer host"
            );
            return Err(SsoError::Upstream);
        }
        *self.metadata.write().await = Some(meta.clone());
        Ok(meta)
    }

    /// The IdP's JWKS, cached. `force` refetches (used once on an unknown-`kid`
    /// miss, to pick up key rotation).
    async fn jwks(&self, force: bool) -> Result<Jwks, SsoError> {
        if !force {
            if let Some(j) = self.jwks.read().await.clone() {
                return Ok(j);
            }
        }
        let meta = self.metadata().await?;
        // `meta.jwks_uri` was https-verified in `metadata()`.
        let jwks: Jwks = get_json_capped(&self.http, &meta.jwks_uri, "jwks").await?;
        *self.jwks.write().await = Some(jwks.clone());
        Ok(jwks)
    }

    /// Build the `/sso/login` authorize redirect URL for a fresh flow.
    pub async fn authorize_url(
        &self,
        state: &str,
        nonce: &str,
        code_challenge: &str,
    ) -> Result<String, SsoError> {
        let meta = self.metadata().await?;
        oidc::build_authorize_url(
            &meta,
            &self.cfg.client_id,
            &self.cfg.redirect_uri,
            state,
            nonce,
            code_challenge,
        )
        .map_err(|_| SsoError::Upstream)
    }

    /// Exchange an authorization `code` for tokens (confidential client +
    /// PKCE `code_verifier`). The client secret is sent only here, server→IdP.
    pub async fn exchange_code(
        &self,
        code: &str,
        code_verifier: &str,
    ) -> Result<TokenResponse, SsoError> {
        let meta = self.metadata().await?;
        let params = [
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", self.cfg.redirect_uri.as_str()),
            ("client_id", self.cfg.client_id.as_str()),
            ("client_secret", self.cfg.client_secret.as_str()),
            ("code_verifier", code_verifier),
        ];
        let resp = self
            .http
            .post(&meta.token_endpoint)
            .form(&params)
            .send()
            .await
            .map_err(|e| upstream("token exchange request failed", e))?;
        let status = resp.status();
        if !status.is_success() {
            // 4xx ⇒ the code/PKCE/redirect is wrong (the user's problem) → 401;
            // 5xx ⇒ the IdP is unhealthy → 503. Never log the response body
            // (it can carry token material on some IdPs).
            tracing::warn!(%status, "OIDC token endpoint returned non-success");
            return if status.is_server_error() {
                Err(SsoError::Upstream)
            } else {
                Err(SsoError::InvalidToken)
            };
        }
        // Size-cap the body before decoding (a compromised IdP could otherwise
        // stream an unbounded token response).
        let bytes = read_capped(resp, "token response").await?;
        serde_json::from_slice::<TokenResponse>(&bytes).map_err(|_| {
            tracing::warn!("token response decode failed");
            SsoError::Upstream
        })
    }

    /// Validate an ID token against the IdP JWKS, the configured issuer and
    /// audience, and the per-flow `expected_nonce`. Refetches the JWKS once if the
    /// token's `kid` isn't in the cached set (key rotation).
    pub async fn validate_id_token(
        &self,
        id_token: &str,
        expected_nonce: &str,
    ) -> Result<IdTokenClaims, SsoError> {
        let meta = self.metadata().await?;
        let mut jwks = self.jwks(false).await?;
        if let Ok(header) = jsonwebtoken::decode_header(id_token) {
            if let Some(kid) = header.kid {
                if !jwks.has_kid(&kid) {
                    jwks = self.jwks(true).await?;
                }
            }
        }
        oidc::validate_id_token(
            id_token,
            &jwks,
            &meta.issuer,
            &self.cfg.client_id,
            expected_nonce,
        )
        .map_err(|e| {
            // Logs the failure reason (never the token) for ops; the client just
            // gets a generic 401.
            tracing::warn!(error = %e, "OIDC id_token validation failed");
            SsoError::InvalidToken
        })
    }

    /// Test constructor that pre-seeds the metadata + JWKS caches so the
    /// code-exchange + validation paths can run against a mock IdP without a
    /// discovery round-trip.
    #[cfg(test)]
    pub fn with_seeded(cfg: OidcConfig, meta: OidcMetadata, jwks: Jwks) -> Self {
        let c = OidcClient::new(cfg);
        *c.metadata.try_write().unwrap() = Some(meta);
        *c.jwks.try_write().unwrap() = Some(jwks);
        c
    }
}

/// Log a reqwest error without its URL (a transport error must never
/// surface a credential-bearing URL to logs) and collapse to `Upstream`.
fn upstream(ctx: &str, e: reqwest::Error) -> SsoError {
    tracing::warn!(error = %e.without_url(), "{ctx}");
    SsoError::Upstream
}

/// Cap on any OIDC response body (discovery / JWKS / token). These are small JSON
/// docs (a few KB); the cap stops a hostile or compromised IdP from streaming an
/// unbounded body into memory. Mirrors the streaming byte-budget in
/// `metadata::images::download_and_store`.
const MAX_OIDC_BODY: usize = 1024 * 1024;

/// Read a response body with a running byte budget (so a missing Content-Length
/// can't be used to send an unbounded body) — the `MAX_OIDC_BODY` cap (L5).
async fn read_capped(resp: reqwest::Response, what: &'static str) -> Result<Vec<u8>, SsoError> {
    if let Some(len) = resp.content_length() {
        if len as usize > MAX_OIDC_BODY {
            tracing::warn!(what, len, "OIDC response exceeds size cap");
            return Err(SsoError::Upstream);
        }
    }
    let mut resp = resp;
    let mut out: Vec<u8> = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|e| upstream(what, e))? {
        if out.len() + chunk.len() > MAX_OIDC_BODY {
            tracing::warn!(what, "OIDC response exceeds size cap");
            return Err(SsoError::Upstream);
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

/// GET `url` and deserialize a size-capped JSON body.
async fn get_json_capped<T: serde::de::DeserializeOwned>(
    client: &reqwest::Client,
    url: &str,
    what: &'static str,
) -> Result<T, SsoError> {
    let resp = client
        .get(url)
        .send()
        .await
        .and_then(|r| r.error_for_status())
        .map_err(|e| upstream(what, e))?;
    let bytes = read_capped(resp, what).await?;
    serde_json::from_slice(&bytes).map_err(|_| {
        tracing::warn!(what, "OIDC response decode failed");
        SsoError::Upstream
    })
}
