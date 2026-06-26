//! `/Sulkta/AppTokens/*` — per-user, revocable app-tokens (this server's own auth).
//!
//! NOT a Jellyfin port — Jellyfin has no per-device token a user can mint. The
//! household runs Authentik SSO and the rule is that a media client must NEVER
//! hold a copy of the user's master Authentik/Sulkta password. Native
//! Jellyfin/Emby clients (Findroid/Kodi/official) only do
//! `POST /Users/AuthenticateByName {Username, Pw}`, so a user mints a
//! per-device app-token here and pastes THAT into the client's password field;
//! `authenticate_by_name` accepts it as a fallback (see `routes::users`).
//!
//! The token plaintext is shown exactly ONCE (at mint); only its SHA-256 hash is
//! stored. All three routes are gated by `AuthUser` and scoped to the caller — a
//! user manages only its OWN tokens.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;
use rand::RngCore;
use serde::{Deserialize, Serialize};

use crate::auth::AuthUser;
use crate::db;
use crate::error::AppError;
use crate::models::jellyfin_now;
use crate::state::AppState;

/// App-token prefix. A native client pastes `rfat_…` into its password field;
/// `authenticate_by_name` only runs the token lookup for a value with this
/// prefix, so an ordinary password never hits the app-token table. Lives here
/// (the app-token module) and is re-exported to `routes::users` for the
/// AuthenticateByName fallback.
pub const APP_TOKEN_PREFIX: &str = "rfat_";

/// Bytes of CSPRNG entropy behind a token (256 bits, hex-encoded after the prefix).
const TOKEN_ENTROPY_BYTES: usize = 32;

/// Generate a fresh app-token: `rfat_` + 64 lowercase hex chars from 32 bytes of
/// CSPRNG entropy. Uses `rand::thread_rng()` — the same ChaCha-based CSPRNG the
/// PBKDF2 salt generation uses (`crypto::PasswordHash::create`), seeded from OS
/// entropy. This is real per-token entropy, NOT a weak v4-from-counter.
pub(crate) fn generate_token() -> String {
    let mut bytes = [0u8; TOKEN_ENTROPY_BYTES];
    rand::thread_rng().fill_bytes(&mut bytes);
    format!("{APP_TOKEN_PREFIX}{}", hex::encode(bytes))
}

/// `POST /Sulkta/AppTokens` request body.
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct CreateAppTokenBody {
    pub name: String,
}

/// `POST /Sulkta/AppTokens` response — the ONLY place the plaintext `Token` is
/// ever returned. The caller must store it now; it can't be recovered later.
#[derive(Debug, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct CreatedAppToken {
    pub id: String,
    pub name: String,
    pub token: String,
    pub date_created: String,
}

/// The list projection (no token, no hash).
#[derive(Debug, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct AppTokenInfo {
    pub id: String,
    pub name: String,
    pub date_created: String,
    pub last_used: Option<String>,
}

/// `POST /Sulkta/AppTokens` — mint an app-token for the caller. The plaintext is
/// returned ONCE here and never again (only its hash is stored).
pub async fn create(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(body): Json<CreateAppTokenBody>,
) -> Result<Json<CreatedAppToken>, AppError> {
    let name = body.name.trim();
    if name.is_empty() {
        return Err(AppError::BadRequest("token name is required".into()));
    }
    let id = db::new_id();
    let token = generate_token();
    let token_hash = db::sha256_hex(&token);
    let created_at = jellyfin_now();
    db::create_app_token(
        &state.db,
        &id,
        &auth.user.id,
        &token_hash,
        name,
        &created_at,
    )
    .await?;
    Ok(Json(CreatedAppToken {
        id,
        name: name.to_string(),
        token,
        date_created: created_at,
    }))
}

/// `GET /Sulkta/AppTokens` — the caller's live tokens (no plaintext/hash).
pub async fn list(
    State(state): State<AppState>,
    auth: AuthUser,
) -> Result<Json<Vec<AppTokenInfo>>, AppError> {
    let rows = db::list_app_tokens(&state.db, &auth.user.id).await?;
    let out = rows
        .into_iter()
        .map(|r| AppTokenInfo {
            id: r.id,
            name: r.name,
            date_created: r.created_at,
            last_used: r.last_used_at,
        })
        .collect();
    Ok(Json(out))
}

/// `DELETE /Sulkta/AppTokens/{id}` — revoke one of the caller's tokens. 204 on
/// success; 404 if the id isn't one of the caller's live tokens (the scope is
/// enforced in `db::revoke_app_token`, so a foreign id can't be revoked).
pub async fn revoke(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<String>,
) -> Result<StatusCode, AppError> {
    if db::revoke_app_token(&state.db, &auth.user.id, &id).await? {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(AppError::NotFound)
    }
}
