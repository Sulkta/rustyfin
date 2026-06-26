//! `/System/*` routes.

use axum::extract::State;
use axum::Json;
use serde_json::{json, Value};

use crate::auth::AuthUser;
use crate::models::{PublicSystemInfo, SystemInfo};
use crate::state::AppState;

/// `GET /System/Info/Public` — unauthenticated; clients hit this first to
/// discover the server.
pub async fn public_info(State(state): State<AppState>) -> Json<PublicSystemInfo> {
    Json(PublicSystemInfo::new(&state))
}

/// `GET /System/Info` — requires a valid access token.
pub async fn info(State(state): State<AppState>, _auth: AuthUser) -> Json<SystemInfo> {
    Json(SystemInfo::new(&state))
}

/// `GET /Branding/Configuration` — unauthenticated; clients fetch login
/// disclaimer / custom CSS / splash-screen flag at the server-add screen. We
/// ship no branding, so mirror a vanilla Jellyfin server's response exactly.
pub async fn branding_configuration() -> Json<Value> {
    Json(json!({ "SplashscreenEnabled": false }))
}

/// `GET /QuickConnect/Enabled` — unauthenticated; clients probe whether the
/// QuickConnect login flow is available. rustyfin doesn't implement it, so the
/// honest answer is `false` (the SDK falls back to username/password).
pub async fn quick_connect_enabled() -> Json<bool> {
    Json(false)
}
