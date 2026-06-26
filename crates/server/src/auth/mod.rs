//! Authentication: extracting the caller's identity from a request.
//!
//! `AuthInfo` is the parsed credential context (token + client metadata) — always
//! succeeds, fields optional. `AuthUser` resolves the token to a real user and
//! rejects with 401 if it can't, for protected routes.

pub mod header;

use axum::extract::FromRequestParts;
use axum::http::request::Parts;

use crate::db::{self, User};
use crate::error::AppError;
use crate::state::AppState;

/// Parsed credential context for a request.
#[derive(Debug, Default, Clone)]
pub struct AuthInfo {
    pub token: Option<String>,
    pub client: Option<String>,
    pub device: Option<String>,
    pub device_id: Option<String>,
    pub version: Option<String>,
}

impl AuthInfo {
    /// Extract from request parts, following Jellyfin's token-source precedence:
    /// `Authorization: MediaBrowser …` → `X-Emby-Authorization` → `X-Emby-Token`
    /// → `X-MediaBrowser-Token` → `?api_key=`.
    pub fn from_parts(parts: &Parts) -> Self {
        let headers = &parts.headers;
        let mut info = AuthInfo::default();

        let parsed = headers
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(header::parse_authorization)
            .or_else(|| {
                headers
                    .get("X-Emby-Authorization")
                    .and_then(|v| v.to_str().ok())
                    .and_then(header::parse_authorization)
            });

        if let Some(map) = parsed {
            info.token = map.get("Token").cloned().filter(|s| !s.is_empty());
            info.client = nonempty(map.get("Client"));
            info.device = nonempty(map.get("Device"));
            info.device_id = nonempty(map.get("DeviceId"));
            info.version = nonempty(map.get("Version"));
        }

        // The legacy header/query token sources (X-Emby-Token,
        // X-MediaBrowser-Token, ?api_key=) are accepted unconditionally for
        // broad client compatibility. Jellyfin gates these behind its
        // EnableLegacyAuthorization option; we leave them always-on by design,
        // since older players and links still rely on them.
        if info.token.is_none() {
            info.token = header_token(headers, "X-Emby-Token")
                .or_else(|| header_token(headers, "X-MediaBrowser-Token"));
        }
        if info.token.is_none() {
            if let Some(query) = parts.uri.query() {
                info.token = query_param(query, "api_key").or_else(|| query_param(query, "ApiKey"));
            }
        }

        info
    }
}

fn nonempty(v: Option<&String>) -> Option<String> {
    v.filter(|s| !s.is_empty()).cloned()
}

fn header_token(headers: &axum::http::HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
}

/// Find `key=value` in a raw query string (tokens are URL-safe; no decode needed).
fn query_param(query: &str, key: &str) -> Option<String> {
    query.split('&').find_map(|pair| {
        let (k, v) = pair.split_once('=')?;
        (k == key && !v.is_empty()).then(|| v.to_string())
    })
}

#[axum::async_trait]
impl FromRequestParts<AppState> for AuthInfo {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(
        parts: &mut Parts,
        _state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        Ok(AuthInfo::from_parts(parts))
    }
}

/// An authenticated user resolved from a valid access token.
pub struct AuthUser {
    pub user: User,
    #[allow(dead_code)] // consumed by later phases (session reporting)
    pub info: AuthInfo,
}

#[axum::async_trait]
impl FromRequestParts<AppState> for AuthUser {
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, AppError> {
        let mut info = AuthInfo::from_parts(parts);
        let token = info.token.clone().ok_or(AppError::Unauthorized)?;
        let user = db::find_user_by_token(&state.db, &token)
            .await?
            .ok_or(AppError::Unauthorized)?;
        // Jellyfin resolves a request's client/deviceId from the token's stored
        // device, not just the request itself. Fill any gap so a `/socket` upgrade
        // (or any call) that omits the MediaBrowser header still binds to the same
        // session id its login registered. Only one extra query, and only when the
        // header didn't already carry the device (the hot path is unaffected).
        if info.client.is_none() || info.device_id.is_none() {
            if let Some(id) = db::token_identity(&state.db, &token).await? {
                if info.client.is_none() {
                    info.client = id.client;
                }
                if info.device.is_none() {
                    info.device = id.device_name;
                }
                if info.device_id.is_none() {
                    info.device_id = id.device_id;
                }
                if info.version.is_none() {
                    info.version = id.app_version;
                }
            }
        }
        Ok(AuthUser { user, info })
    }
}
