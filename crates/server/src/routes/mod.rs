//! HTTP route handlers.

pub mod apptokens;
pub mod displaypreferences;
pub mod images;
pub mod items;
pub mod library;
pub mod mediainfo;
pub mod playstate;
pub mod sessions;
pub mod shows;
pub mod sso;
pub mod syncplay;
pub mod system;
pub mod users;
pub mod videos;

use axum::Json;
use serde_json::{json, Value};

/// Liveness probe (not part of the Jellyfin API; used by the container healthcheck).
pub async fn healthz() -> Json<Value> {
    Json(json!({ "status": "ok" }))
}

/// `GET /` → `302 /web/`. Real Jellyfin redirects the bare host to its web app;
/// we do the same so hitting `host:port` lands on the SPA rather than a 404.
pub async fn root_to_web() -> axum::response::Response {
    axum::response::Response::builder()
        .status(axum::http::StatusCode::FOUND)
        .header(axum::http::header::LOCATION, "/web/")
        .body(axum::body::Body::empty())
        .unwrap_or_default()
}

/// Normalize a client-supplied id to our storage form (32 lowercase hex, no
/// dashes). Jellyfin clients may echo back a dashed GUID; our ids are dash-free,
/// so we strip dashes and lowercase before matching.
pub fn normalize_id(raw: &str) -> String {
    raw.chars()
        .filter(|c| *c != '-')
        .map(|c| c.to_ascii_lowercase())
        .collect()
}
