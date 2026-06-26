//! Shared application state.

use std::sync::Arc;

use chrono::{DateTime, Utc};
use sqlx::SqlitePool;
use tokio::sync::Mutex;

use crate::config::Config;
use crate::session::SessionManager;
use crate::sso::OidcClient;
use crate::syncplay::SyncPlayManager;
use crate::transcode::TranscodeManager;

#[derive(Clone)]
pub struct AppState {
    pub db: SqlitePool,
    pub config: Arc<Config>,
    /// Transcode job registry + ffmpeg spawner. Shared across requests so
    /// every segment request for a session resolves to the same running job.
    pub transcode: Arc<TranscodeManager>,
    /// Live session registry + WebSocket connection table. Tracks who's
    /// connected / playing what, and fans out remote-control + `Sessions` /
    /// `UserDataChanged` pushes.
    pub sessions: Arc<SessionManager>,
    /// SyncPlay group registry. Drives group create/join/leave + the
    /// play/pause/seek sync state machine; reaches clients via `sessions`'
    /// `/socket` push channel.
    pub syncplay: Arc<SyncPlayManager>,
    /// OIDC SSO client for the `/sso/*` web surface, or `None` when SSO isn't
    /// configured (`RUSTYFIN_OIDC_*` unset) — then those routes 404.
    pub oidc: Option<Arc<OidcClient>>,
    /// Stable per-install server GUID (32-hex), reported to clients.
    pub server_id: String,
    /// Process start time (surfaced in System/Info uptime reporting).
    #[allow(dead_code)]
    pub started_at: DateTime<Utc>,
    /// Serializes library scans — a held lock means a scan is in progress, so
    /// overlapping `/Library/Refresh` calls can't race each other's prune step
    /// (which would transiently delete still-valid items).
    pub scan_lock: Arc<Mutex<()>>,
}
