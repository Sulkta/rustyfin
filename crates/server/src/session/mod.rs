//! Session tracking + remote control — a faithful port of Jellyfin's
//! `SessionManager` runtime view layered on top of the persistent `access_tokens`
//! device store.
//!
//! A *session* is the live runtime state of one (app, device) pair: who's logged
//! in, what they're playing, what the client can be told to do. Unlike the
//! `user_data` store (persistent) sessions live only in memory — they come
//! and go with clients. The session id is deterministic — `MD5(userId|client|
//! deviceId)` (Jellyfin keys on `appName+deviceId`; we namespace by user — see
//! [`session_id`]) — so the id a client gets in its login `AuthenticationResult`
//! is the same id its `/socket` connection and `GET /Sessions` row carry, which
//! is what makes remote control addressable.
//!
//! The manager is db-free: it holds the registry + the live WebSocket connection
//! table and exposes push primitives. Building a `SessionInfoDto` (which hydrates
//! the `NowPlayingItem` from the DB) is done by callers that hold `AppState`
//! ([`build_session_dto`]).

pub mod message;
pub mod socket;

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use chrono::{DateTime, Utc};
use md5::{Digest, Md5};
use serde::Serialize;
use tokio::sync::mpsc;

use crate::dto::{BaseItemDto, DtoFields};
use crate::models::{jellyfin_datetime, JELLYFIN_MIN_DATE};
use crate::state::AppState;

/// A session is "active" for `GET /Sessions` if it has a live socket or its last
/// activity is within this window. Mirrors Jellyfin's recent-activity heuristic.
const ACTIVE_WITHIN: chrono::Duration = chrono::Duration::minutes(10);

/// Sessions with no live connection idle longer than this are pruned by the
/// background sweep so the registry can't grow without bound. Jellyfin keeps
/// sessions longer, but for a single-tenant server an hour of dead-session retention is
/// plenty and bounds memory.
pub const SESSION_IDLE_PRUNE: chrono::Duration = chrono::Duration::hours(1);

// Hard caps so an authenticated client can't exhaust memory by minting endless
// sessions (vary deviceId) or opening endless sockets. On overflow we evict the
// oldest idle session / refuse the newest connection rather than grow unbounded.
const MAX_SESSIONS_PER_USER: usize = 64;
const MAX_SESSIONS_TOTAL: usize = 4096;
const MAX_CONNS_PER_USER: usize = 8;
const MAX_CONNS_TOTAL: usize = 512;
/// Per-connection outbound queue depth. Bounded so a stalled/slow socket consumer
/// can't make a sender's backlog grow without bound — excess pushes are dropped
/// (a `RefreshSessions` drop just coalesces; the socket rebuilds on the next one).
pub const CONN_QUEUE: usize = 64;
/// Upper bound (1 year) on the `activeWithinSeconds` filter window. The value is
/// client-supplied as a raw `i64`; clamping it keeps `chrono::Duration`
/// construction inside its valid range (it panics past ~`i64::MAX/1000` seconds)
/// while staying far larger than any sane session-activity window.
const MAX_ACTIVE_WINDOW_SECS: i64 = 31_536_000;

/// What a client can do — reported via `POST /Sessions/Capabilities[/Full]`
/// (Jellyfin `ClientCapabilities`). Runtime mirror; the wire form is
/// [`ClientCapabilitiesDto`].
#[derive(Debug, Clone, Default)]
pub struct ClientCapabilities {
    pub playable_media_types: Vec<String>,
    pub supported_commands: Vec<String>,
    pub supports_media_control: bool,
    pub supports_persistent_identifier: bool,
}

/// Live player state for a session (Jellyfin `PlayerStateInfo`). Updated from the
/// `/Sessions/Playing*` reports.
#[derive(Debug, Clone, Default)]
pub struct PlayerState {
    pub position_ticks: Option<i64>,
    pub can_seek: bool,
    pub is_paused: bool,
    pub is_muted: bool,
    pub volume_level: Option<i32>,
    pub audio_stream_index: Option<i32>,
    pub subtitle_stream_index: Option<i32>,
    pub media_source_id: Option<String>,
    pub play_method: Option<String>,
}

/// The runtime state of one session.
#[derive(Debug, Clone)]
pub struct SessionInfo {
    pub id: String,
    pub user_id: String,
    pub user_name: String,
    pub client: Option<String>,
    pub device_name: Option<String>,
    pub device_id: Option<String>,
    pub app_version: Option<String>,
    pub remote_endpoint: Option<String>,
    pub last_activity: DateTime<Utc>,
    pub last_playback_check_in: Option<DateTime<Utc>>,
    pub last_paused: Option<DateTime<Utc>>,
    pub now_playing_item_id: Option<String>,
    pub play_state: PlayerState,
    pub capabilities: ClientCapabilities,
}

impl SessionInfo {
    /// The capability the client reported. Whether it's actually controllable
    /// *right now* additionally requires a live socket — see `list`/
    /// `build_session_dto`, which AND this with `has_connection`.
    fn supports_media_control(&self) -> bool {
        self.capabilities.supports_media_control
    }
}

/// A single outbound payload destined for a WebSocket connection. `Json` is a
/// pre-serialized envelope; `RefreshSessions` asks the owning socket task to
/// build + send a `Sessions` push filtered for *its own* viewer (so per-user
/// scoping stays correct without the manager touching the DB).
#[derive(Debug, Clone)]
pub enum Outbound {
    Json(String),
    RefreshSessions,
}

/// A live `/socket` connection bound to a session.
struct Conn {
    session_id: String,
    user_id: String,
    tx: mpsc::Sender<Outbound>,
    /// The client sent `SessionsStart` — it wants periodic + triggered `Sessions`
    /// pushes.
    sessions_sub: bool,
}

/// In-memory session registry + live-connection table. Held as
/// `Arc<SessionManager>` in [`AppState`].
#[derive(Default)]
pub struct SessionManager {
    sessions: Mutex<HashMap<String, SessionInfo>>,
    conns: Mutex<HashMap<u64, Conn>>,
    next_conn: AtomicU64,
    /// Session ids removed by cap-eviction, awaiting dependent-state reaping by
    /// the background sweep. Eviction happens under the `sessions` lock on the
    /// hot login path; reaping SyncPlay membership there would invert lock order
    /// with the SyncPlay manager, so evicted ids are queued and drained by the
    /// same sweep that reaps pruned sessions (see `take_evicted`).
    evicted: Mutex<Vec<String>>,
}

/// The session key. Jellyfin uses `MD5(appName + deviceId)` — but that lets two
/// different users on the same (app, device) pair share one registry slot, so a
/// second user logging in with another's client+deviceId would re-own their
/// session (a cross-user remote-control vector). We **namespace by user id** and
/// use explicit separators: `MD5(userId|client|deviceId)`. The id is opaque to
/// clients (they echo back whatever the login response / `GET /Sessions` gave
/// them), so this is wire-safe and strictly more isolating than the C#.
pub fn session_id(user_id: &str, client: Option<&str>, device_id: Option<&str>) -> String {
    let key = format!(
        "{}|{}|{}",
        user_id,
        client.unwrap_or_default(),
        device_id.unwrap_or_default()
    );
    let digest = Md5::digest(key.as_bytes());
    hex::encode(digest)
}

impl SessionManager {
    pub fn new() -> Self {
        Self::default()
    }

    /// Create or refresh the session for a login / authenticated client. Returns
    /// a snapshot of the session; its `id` is deterministic
    /// (`MD5(userId|client|deviceId)`) so the login response, the later `/socket`
    /// bind, and `GET /Sessions` all agree.
    #[allow(clippy::too_many_arguments)]
    pub fn ensure_session(
        &self,
        user_id: &str,
        user_name: &str,
        client: Option<&str>,
        device_name: Option<&str>,
        device_id: Option<&str>,
        app_version: Option<&str>,
        remote_endpoint: Option<&str>,
    ) -> SessionInfo {
        let id = session_id(user_id, client, device_id);
        let now = Utc::now();
        // Snapshot which sessions are backed by a live socket (lock conns then
        // release BEFORE taking the sessions lock — same order as `list`/`prune`,
        // so the two locks are never nested and can't deadlock).
        let live = self.live_session_ids();
        let mut sessions = self.sessions.lock().unwrap();
        // Cap the registry: a new key that would push us over the per-user / total
        // limit evicts the oldest idle (no live socket) session first. Evicted ids
        // are queued for SyncPlay-membership reaping below (after the lock drops).
        let evicted = if !sessions.contains_key(&id) {
            evict_over_cap(&mut sessions, &live, user_id)
        } else {
            Vec::new()
        };
        let entry = sessions.entry(id.clone()).or_insert_with(|| SessionInfo {
            id: id.clone(),
            user_id: user_id.to_string(),
            user_name: user_name.to_string(),
            client: client.map(str::to_string),
            device_name: device_name.map(str::to_string),
            device_id: device_id.map(str::to_string),
            app_version: app_version.map(str::to_string),
            remote_endpoint: remote_endpoint.map(str::to_string),
            last_activity: now,
            last_playback_check_in: None,
            last_paused: None,
            now_playing_item_id: None,
            play_state: PlayerState::default(),
            capabilities: ClientCapabilities::default(),
        });
        // Refresh the mutable identity fields (a re-login can change user/version).
        entry.user_id = user_id.to_string();
        entry.user_name = user_name.to_string();
        if client.is_some() {
            entry.client = client.map(str::to_string);
        }
        if device_name.is_some() {
            entry.device_name = device_name.map(str::to_string);
        }
        if app_version.is_some() {
            entry.app_version = app_version.map(str::to_string);
        }
        if remote_endpoint.is_some() {
            entry.remote_endpoint = remote_endpoint.map(str::to_string);
        }
        entry.last_activity = now;
        let snapshot = entry.clone();
        drop(sessions);
        // Queue cap-evicted ids for the background sweep to reap dependent state
        // (SyncPlay membership). Done after releasing the `sessions` lock so the
        // sweep — not this hot path under the lock — touches the SyncPlay manager.
        if !evicted.is_empty() {
            self.evicted.lock().unwrap().extend(evicted);
        }
        snapshot
    }

    /// Drain the queue of cap-evicted session ids so the caller can reap their
    /// dependent state (SyncPlay membership). Mirrors `prune_idle`'s contract: the
    /// background sweep reaps each returned id — but must skip any id that's been
    /// re-created in the registry since (a re-login on the same user/client/device
    /// regenerates the deterministic id, and that live session must NOT be reaped).
    pub fn take_evicted(&self) -> Vec<String> {
        std::mem::take(&mut self.evicted.lock().unwrap())
    }

    /// Bump a session's last-activity clock (any authenticated activity).
    pub fn touch(&self, session_id: &str) {
        if let Some(s) = self.sessions.lock().unwrap().get_mut(session_id) {
            s.last_activity = Utc::now();
        }
    }

    /// Store a client's reported capabilities.
    pub fn set_capabilities(&self, session_id: &str, caps: ClientCapabilities) {
        if let Some(s) = self.sessions.lock().unwrap().get_mut(session_id) {
            s.capabilities = caps;
            s.last_activity = Utc::now();
        }
    }

    /// Update the now-playing item + player state from a playback report. `None`
    /// position is treated as "no checkpoint", matching the report semantics.
    pub fn update_playback(&self, session_id: &str, item_id: &str, state: PlayerState) {
        let now = Utc::now();
        if let Some(s) = self.sessions.lock().unwrap().get_mut(session_id) {
            s.now_playing_item_id = Some(item_id.to_string());
            s.last_paused = if state.is_paused { Some(now) } else { None };
            s.play_state = state;
            s.last_activity = now;
            s.last_playback_check_in = Some(now);
        }
    }

    /// Clear the now-playing item on stop.
    pub fn clear_playback(&self, session_id: &str) {
        if let Some(s) = self.sessions.lock().unwrap().get_mut(session_id) {
            s.now_playing_item_id = None;
            s.play_state = PlayerState::default();
            s.last_paused = None;
            s.last_activity = Utc::now();
        }
    }

    /// Whether a session currently has at least one live socket.
    fn has_connection(&self, session_id: &str) -> bool {
        self.conns
            .lock()
            .unwrap()
            .values()
            .any(|c| c.session_id == session_id)
    }

    /// The set of session ids backed by a live socket. Locks `conns` and releases
    /// it before the caller takes the `sessions` lock (consistent lock order).
    fn live_session_ids(&self) -> std::collections::HashSet<String> {
        self.conns
            .lock()
            .unwrap()
            .values()
            .map(|c| c.session_id.clone())
            .collect()
    }

    /// Snapshot one session (clone) if present.
    pub fn get(&self, session_id: &str) -> Option<SessionInfo> {
        self.sessions.lock().unwrap().get(session_id).cloned()
    }

    /// List sessions for `GET /Sessions`, applying Jellyfin's filters:
    /// `controllableByUserId` → only remote-controllable sessions; `deviceId` →
    /// exact device; `activeWithinSeconds` → recent activity. Non-admin callers
    /// only see their own sessions.
    pub fn list(
        &self,
        viewer_user_id: &str,
        viewer_is_admin: bool,
        device_id: Option<&str>,
        active_within_seconds: Option<i64>,
        controllable_only: bool,
    ) -> Vec<SessionInfo> {
        let now = Utc::now();
        let live = self.live_session_ids();
        let mut out: Vec<SessionInfo> = self
            .sessions
            .lock()
            .unwrap()
            .values()
            .filter(|s| viewer_is_admin || s.user_id == viewer_user_id)
            .filter(|s| device_id.is_none_or(|d| s.device_id.as_deref() == Some(d)))
            // Controllable = client reports media control AND has a live socket to
            // receive commands (Jellyfin requires both — capability alone isn't
            // enough; a session with no socket can't be told to do anything).
            .filter(|s| !controllable_only || (s.supports_media_control() && live.contains(&s.id)))
            // `activeWithinSeconds` keeps only recently-active sessions. Jellyfin
            // applies the filter only for a positive value (`> 0`); a non-positive
            // or absent value means "no window". A live socket always counts as
            // active. The window is clamped so a hostile/huge value can't panic
            // `Duration` construction.
            .filter(|s| match active_within_seconds {
                Some(secs) if secs > 0 => {
                    let window = chrono::Duration::try_seconds(secs.min(MAX_ACTIVE_WINDOW_SECS))
                        .unwrap_or_else(chrono::Duration::zero);
                    live.contains(&s.id) || (now - s.last_activity) <= window
                }
                _ => true,
            })
            .cloned()
            .collect();
        // Stable order: most-recently-active first.
        out.sort_by_key(|s| std::cmp::Reverse(s.last_activity));
        out
    }

    /// Register a live socket. Returns `Some(conn_id)` to deregister with, or
    /// `None` if the per-user or global connection cap is hit (the caller then
    /// closes the socket) — this bounds the connection table + task count against
    /// an authenticated client opening endless sockets.
    fn add_connection(
        &self,
        session_id: String,
        user_id: String,
        tx: mpsc::Sender<Outbound>,
    ) -> Option<u64> {
        let mut conns = self.conns.lock().unwrap();
        if conns.len() >= MAX_CONNS_TOTAL {
            return None;
        }
        if conns.values().filter(|c| c.user_id == user_id).count() >= MAX_CONNS_PER_USER {
            return None;
        }
        let id = self.next_conn.fetch_add(1, Ordering::Relaxed);
        conns.insert(
            id,
            Conn {
                session_id,
                user_id,
                tx,
                sessions_sub: false,
            },
        );
        Some(id)
    }

    fn remove_connection(&self, conn_id: u64) {
        self.conns.lock().unwrap().remove(&conn_id);
    }

    fn set_sessions_sub(&self, conn_id: u64, sub: bool) {
        if let Some(c) = self.conns.lock().unwrap().get_mut(&conn_id) {
            c.sessions_sub = sub;
        }
    }

    /// Deliver a payload to every live connection bound to `session_id`.
    /// Non-blocking `try_send` on a bounded queue: a stalled consumer's backlog
    /// is capped, not grown — an overflowed message is dropped (a dropped
    /// `RefreshSessions` just coalesces; the socket rebuilds on the next one).
    pub fn send_to_session(&self, session_id: &str, msg: Outbound) {
        for c in self.conns.lock().unwrap().values() {
            if c.session_id == session_id {
                let _ = c.tx.try_send(msg.clone());
            }
        }
    }

    /// Deliver a payload to every live connection owned by `user_id`.
    pub fn send_to_user(&self, user_id: &str, msg: Outbound) {
        for c in self.conns.lock().unwrap().values() {
            if c.user_id == user_id {
                let _ = c.tx.try_send(msg.clone());
            }
        }
    }

    /// Nudge every `Sessions`-subscribed connection to re-send its filtered
    /// session list (used after playback / capability changes). `try_send` so a
    /// flood of playback reports can't amplify into unbounded queued refreshes.
    pub fn notify_sessions_changed(&self) {
        for c in self.conns.lock().unwrap().values() {
            if c.sessions_sub {
                let _ = c.tx.try_send(Outbound::RefreshSessions);
            }
        }
    }

    /// Drop sessions that have no live socket and have been idle past the prune
    /// window. Returns the ids that were pruned so the caller can reap dependent
    /// state (e.g. SyncPlay group membership for a session that never opened a
    /// socket and so never hit the disconnect path).
    pub fn prune_idle(&self) -> Vec<String> {
        let now = Utc::now();
        let live = self.live_session_ids();
        let mut pruned = Vec::new();
        self.sessions.lock().unwrap().retain(|id, s| {
            let keep = live.contains(id) || (now - s.last_activity) <= SESSION_IDLE_PRUNE;
            if !keep {
                pruned.push(id.clone());
            }
            keep
        });
        pruned
    }
}

/// Evict the oldest idle (no live socket) session(s) so a new insert stays under
/// the per-user and total registry caps. Called with the `sessions` lock held.
/// Live sessions are never evicted (their count is bounded separately by the
/// connection cap, which is far below the session cap, so an idle victim always
/// exists when we're over).
fn evict_over_cap(
    sessions: &mut HashMap<String, SessionInfo>,
    live: &std::collections::HashSet<String>,
    user_id: &str,
) -> Vec<String> {
    let mut evicted = Vec::new();
    let over_user =
        |s: &HashMap<String, SessionInfo>| s.values().filter(|v| v.user_id == user_id).count();
    // Per-user cap.
    while over_user(sessions) >= MAX_SESSIONS_PER_USER {
        let Some(victim) = sessions
            .values()
            .filter(|v| v.user_id == user_id && !live.contains(&v.id))
            .min_by_key(|v| v.last_activity)
            .map(|v| v.id.clone())
        else {
            break;
        };
        sessions.remove(&victim);
        evicted.push(victim);
    }
    // Total cap.
    while sessions.len() >= MAX_SESSIONS_TOTAL {
        let Some(victim) = sessions
            .values()
            .filter(|v| !live.contains(&v.id))
            .min_by_key(|v| v.last_activity)
            .map(|v| v.id.clone())
        else {
            break;
        };
        sessions.remove(&victim);
        evicted.push(victim);
    }
    evicted
}

// ── Wire DTOs ────────────────────────────────────────────────────────────────

/// `PlayerStateInfo` — the playback slice of a `SessionInfoDto`.
#[derive(Debug, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct PlayerStateInfo {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub position_ticks: Option<i64>,
    pub can_seek: bool,
    pub is_paused: bool,
    pub is_muted: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub volume_level: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub audio_stream_index: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subtitle_stream_index: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub media_source_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub play_method: Option<String>,
    pub repeat_mode: String,
    pub playback_order: String,
}

/// `ClientCapabilitiesDto` as echoed back inside a `SessionInfoDto`.
#[derive(Debug, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct ClientCapabilitiesDto {
    pub playable_media_types: Vec<String>,
    pub supported_commands: Vec<String>,
    pub supports_media_control: bool,
    pub supports_persistent_identifier: bool,
}

/// `SessionInfoDto` — the wire shape for `GET /Sessions`, the periodic `Sessions`
/// WebSocket push, and the login `AuthenticationResult`. The trailing block of
/// fields is non-nullable in the Jellyfin spec — the kotlinx-serialization SDK
/// (Findroid) throws if any are absent — so they are always emitted.
#[derive(Debug, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct SessionInfoDto {
    pub id: String,
    pub user_id: String,
    pub user_name: String,
    pub client: Option<String>,
    pub device_name: Option<String>,
    pub device_id: Option<String>,
    pub application_version: Option<String>,
    pub server_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remote_end_point: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub now_playing_item: Option<Box<BaseItemDto>>,
    pub play_state: PlayerStateInfo,
    pub capabilities: ClientCapabilitiesDto,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_paused_date: Option<String>,
    // ── non-nullable in the spec ──
    pub is_active: bool,
    pub supports_media_control: bool,
    pub supports_remote_control: bool,
    pub has_custom_device_name: bool,
    pub playable_media_types: Vec<String>,
    pub supported_commands: Vec<String>,
    pub last_activity_date: String,
    pub last_playback_check_in: String,
}

/// Build the wire DTO for a session, hydrating `NowPlayingItem` from the DB. Item
/// lookups that fail are swallowed (the field drops to `None`) so one bad item
/// never sinks a whole `Sessions` push.
pub async fn build_session_dto(state: &AppState, info: &SessionInfo) -> SessionInfoDto {
    let now_playing = match &info.now_playing_item_id {
        Some(item_id) => hydrate_now_playing(state, item_id, &info.user_id).await,
        None => None,
    };
    let has_socket = state.sessions.has_connection(&info.id);
    let is_active = has_socket || (Utc::now() - info.last_activity) <= ACTIVE_WITHIN;
    // Controllable only when the client reported the capability AND a live socket
    // exists to deliver commands (Jellyfin requires both).
    let controllable = info.supports_media_control() && has_socket;
    let ps = &info.play_state;
    SessionInfoDto {
        id: info.id.clone(),
        user_id: info.user_id.clone(),
        user_name: info.user_name.clone(),
        client: info.client.clone(),
        device_name: info.device_name.clone(),
        device_id: info.device_id.clone(),
        application_version: info.app_version.clone(),
        server_id: state.server_id.clone(),
        remote_end_point: info.remote_endpoint.clone(),
        now_playing_item: now_playing.map(Box::new),
        play_state: PlayerStateInfo {
            position_ticks: ps.position_ticks,
            can_seek: ps.can_seek,
            is_paused: ps.is_paused,
            is_muted: ps.is_muted,
            volume_level: ps.volume_level,
            audio_stream_index: ps.audio_stream_index,
            subtitle_stream_index: ps.subtitle_stream_index,
            media_source_id: ps.media_source_id.clone(),
            play_method: ps.play_method.clone(),
            repeat_mode: "RepeatNone".to_string(),
            playback_order: "Default".to_string(),
        },
        capabilities: ClientCapabilitiesDto {
            playable_media_types: info.capabilities.playable_media_types.clone(),
            supported_commands: info.capabilities.supported_commands.clone(),
            supports_media_control: info.capabilities.supports_media_control,
            supports_persistent_identifier: info.capabilities.supports_persistent_identifier,
        },
        last_paused_date: info.last_paused.map(jellyfin_datetime),
        is_active,
        supports_media_control: controllable,
        supports_remote_control: controllable,
        has_custom_device_name: false,
        playable_media_types: info.capabilities.playable_media_types.clone(),
        supported_commands: info.capabilities.supported_commands.clone(),
        last_activity_date: jellyfin_datetime(info.last_activity),
        last_playback_check_in: info
            .last_playback_check_in
            .map_or_else(|| JELLYFIN_MIN_DATE.to_string(), jellyfin_datetime),
    }
}

async fn hydrate_now_playing(
    state: &AppState,
    item_id: &str,
    user_id: &str,
) -> Option<BaseItemDto> {
    let rec = match crate::db::get_item(&state.db, item_id).await {
        Ok(Some(rec)) => rec,
        Ok(None) => return None,
        Err(e) => {
            tracing::warn!(error = %e, item = %item_id, "session NowPlayingItem lookup failed");
            return None;
        }
    };
    match crate::routes::items::build_items(state, &[rec], DtoFields::default(), user_id).await {
        Ok(mut items) => items.pop(),
        Err(e) => {
            tracing::warn!(error = %e, item = %item_id, "session NowPlayingItem build failed");
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_id_is_md5_of_user_client_device() {
        let a = session_id("u1", Some("Findroid"), Some("dev1"));
        let b = session_id("u1", Some("Findroid"), Some("dev1"));
        assert_eq!(a, b, "same inputs → same id");
        assert_eq!(a.len(), 32, "32 hex chars (ToString(\"N\"))");
        assert!(a.chars().all(|c| c.is_ascii_hexdigit()));
        // Namespaced by user: a different user with the SAME client+device gets a
        // DIFFERENT id (this is what prevents cross-user session takeover).
        assert_ne!(a, session_id("u2", Some("Findroid"), Some("dev1")));
        // Separators make field boundaries unambiguous.
        assert_ne!(
            session_id("u1", Some("Find"), Some("roiddev1")),
            session_id("u1", Some("Findroid"), Some("dev1"))
        );
        // Matches an explicit md5("u1|Findroid|dev1").
        let want = hex::encode(md5::Md5::digest(b"u1|Findroid|dev1"));
        assert_eq!(a, want);
    }

    #[test]
    fn ensure_refreshes_then_get_returns_clone() {
        let m = SessionManager::new();
        let s = m.ensure_session(
            "u1",
            "kayos",
            Some("Findroid"),
            Some("Pixel"),
            Some("dev1"),
            Some("1.0"),
            None,
        );
        assert_eq!(s.user_id, "u1");
        assert_eq!(s.id, session_id("u1", Some("Findroid"), Some("dev1")));
        let got = m.get(&s.id).unwrap();
        assert_eq!(got.user_name, "kayos");
    }

    // A test-only stand-in for a live socket: registers a connection (keeping the
    // receiver alive so the sender stays valid).
    fn fake_socket(m: &SessionManager, sid: &str, user: &str) -> mpsc::Receiver<Outbound> {
        let (tx, rx) = mpsc::channel::<Outbound>(CONN_QUEUE);
        m.add_connection(sid.to_string(), user.to_string(), tx)
            .unwrap();
        rx
    }

    #[test]
    fn list_scopes_non_admin_to_own_sessions() {
        let m = SessionManager::new();
        m.ensure_session("u1", "a", Some("C"), None, Some("d1"), None, None);
        m.ensure_session("u2", "b", Some("C"), None, Some("d2"), None, None);
        // Admin sees both.
        assert_eq!(m.list("u1", true, None, None, false).len(), 2);
        // Non-admin u1 sees only its own.
        let mine = m.list("u1", false, None, None, false);
        assert_eq!(mine.len(), 1);
        assert_eq!(mine[0].user_id, "u1");
    }

    #[test]
    fn controllable_filter_needs_capability_and_live_socket() {
        let m = SessionManager::new();
        let s = m.ensure_session("u1", "a", Some("C"), None, Some("d1"), None, None);
        m.set_capabilities(
            &s.id,
            ClientCapabilities {
                supports_media_control: true,
                ..Default::default()
            },
        );
        // Capability alone is NOT enough — without a live socket the session can't
        // receive a command, so it isn't controllable (matches Jellyfin).
        assert!(
            m.list("u1", true, None, None, true).is_empty(),
            "caps but no socket → not controllable"
        );
        let _rx = fake_socket(&m, &s.id, "u1");
        assert_eq!(
            m.list("u1", true, None, None, true).len(),
            1,
            "caps + live socket → controllable"
        );
    }

    #[test]
    fn registry_evicts_oldest_idle_over_per_user_cap() {
        let m = SessionManager::new();
        // Mint well past the per-user cap with distinct device ids (all idle).
        for i in 0..(MAX_SESSIONS_PER_USER + 20) {
            m.ensure_session(
                "u1",
                "a",
                Some("C"),
                None,
                Some(&format!("d{i}")),
                None,
                None,
            );
        }
        let count = m.list("u1", true, None, None, false).len();
        assert!(
            count <= MAX_SESSIONS_PER_USER,
            "per-user registry capped at {MAX_SESSIONS_PER_USER}, got {count}"
        );
    }

    #[test]
    fn active_within_seconds_extreme_values_dont_panic() {
        let m = SessionManager::new();
        m.ensure_session("u1", "a", Some("C"), None, Some("d1"), None, None);
        // i64::MAX must NOT panic `chrono::Duration` construction (the H1 fix); the
        // window clamps and the (just-active) session is kept.
        assert_eq!(
            m.list("u1", true, None, Some(i64::MAX), false).len(),
            1,
            "huge activeWithinSeconds clamps without panicking"
        );
        // A negative/zero window means "no filter" (Jellyfin only filters for > 0).
        // The old code did `(now - last) <= Duration::seconds(-5)`, which for a
        // fresh socket-less session is `0 <= -5` → false → wrongly hidden.
        assert_eq!(
            m.list("u1", true, None, Some(-5), false).len(),
            1,
            "negative window = unfiltered, not an inverted comparison"
        );
        assert_eq!(
            m.list("u1", true, None, Some(0), false).len(),
            1,
            "zero = unfiltered"
        );
    }

    #[test]
    fn cap_eviction_queues_evicted_for_reaping() {
        let m = SessionManager::new();
        assert!(
            m.take_evicted().is_empty(),
            "nothing evicted before any minting"
        );
        for i in 0..(MAX_SESSIONS_PER_USER + 5) {
            m.ensure_session(
                "u1",
                "a",
                Some("C"),
                None,
                Some(&format!("d{i}")),
                None,
                None,
            );
        }
        // Over-cap minting evicts the oldest idle sessions and queues their ids for
        // the background sweep to reap dependent state (SyncPlay membership) — the
        // M4 fix (eviction used to drop sessions with no reap).
        let evicted = m.take_evicted();
        assert!(
            !evicted.is_empty(),
            "over-cap minting should evict + queue sessions"
        );
        assert!(m.take_evicted().is_empty(), "take_evicted drains the queue");
        for id in &evicted {
            assert!(
                m.get(id).is_none(),
                "an evicted session is gone from the registry"
            );
        }
    }

    #[test]
    fn connection_cap_refuses_over_limit() {
        let m = SessionManager::new();
        let mut keep = Vec::new();
        for _ in 0..MAX_CONNS_PER_USER {
            let (tx, rx) = mpsc::channel::<Outbound>(CONN_QUEUE);
            assert!(m.add_connection("s".into(), "u1".into(), tx).is_some());
            keep.push(rx);
        }
        // The (cap+1)th connection for the user is refused.
        let (tx, _rx) = mpsc::channel::<Outbound>(CONN_QUEUE);
        assert!(
            m.add_connection("s".into(), "u1".into(), tx).is_none(),
            "over per-user connection cap → refused"
        );
    }

    #[test]
    fn update_and_clear_playback() {
        let m = SessionManager::new();
        let s = m.ensure_session("u1", "a", Some("C"), None, Some("d1"), None, None);
        m.update_playback(
            &s.id,
            "item9",
            PlayerState {
                position_ticks: Some(123),
                is_paused: true,
                ..Default::default()
            },
        );
        let got = m.get(&s.id).unwrap();
        assert_eq!(got.now_playing_item_id.as_deref(), Some("item9"));
        assert_eq!(got.play_state.position_ticks, Some(123));
        assert!(got.last_paused.is_some());
        m.clear_playback(&s.id);
        assert!(m.get(&s.id).unwrap().now_playing_item_id.is_none());
    }
}
