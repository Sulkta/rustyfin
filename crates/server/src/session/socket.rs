//! The `/socket` WebSocket endpoint — keep-alive + live push channel.
//!
//! Keep-alive is a faithful port of `SessionWebSocketListener`: the server checks
//! every `WEBSOCKET_LOST_TIMEOUT * 0.2` seconds; at `* 0.75` (45s) with no
//! inbound traffic it sends a `ForceKeepAlive` prompting the client to reply with
//! a `KeepAlive`; at the full timeout (60s) the connection is considered lost and
//! dropped. Any inbound frame resets the clock.
//!
//! A client subscribes to live session updates by sending `SessionsStart` (and
//! `SessionsStop` to cancel); the server then pushes a per-recipient-filtered
//! `Sessions` list on the requested interval and whenever playback/capabilities
//! change.

use std::time::Instant;

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{RawQuery, State};
use axum::response::Response;
use tokio::time::{interval, Duration, MissedTickBehavior};

use super::message::{self, Inbound};
use super::{build_session_dto, Outbound};
use crate::auth::AuthUser;
use crate::state::AppState;

/// `SessionWebSocketListener.WebSocketLostTimeout` (seconds).
const WEBSOCKET_LOST_TIMEOUT: u64 = 60;
/// `* IntervalFactor (0.2)` → the keep-alive check cadence (seconds).
const KEEPALIVE_CHECK_SECS: u64 = 12;
/// `* ForceKeepAliveFactor (0.75)` → when to send `ForceKeepAlive` (seconds).
const FORCE_KEEPALIVE_AT_SECS: u64 = 45;

/// Periodic `Sessions` push cadence is client-requested via `SessionsStart`,
/// clamped to this floor/ceiling so a misbehaving client can't make us rebuild +
/// hydrate the session list in a tight loop.
const SESSIONS_PUSH_MIN_MS: u64 = 1_000;
const SESSIONS_PUSH_MAX_MS: u64 = 60_000;

/// `GET /socket` — upgrade to a WebSocket. Auth is required (the `AuthUser`
/// extractor reads `?api_key=` / the MediaBrowser header), matching Jellyfin's
/// "Token is required" gate on the socket.
pub async fn socket_handler(
    ws: WebSocketUpgrade,
    auth: AuthUser,
    RawQuery(raw): RawQuery,
    State(state): State<AppState>,
) -> Response {
    // The socket binds to the same session id the client got at login:
    // MD5(client + deviceId). Prefer the auth header's values; fall back to the
    // `deviceId`/`client` query params some clients put on the ws URL.
    let raw_q = raw.unwrap_or_default();
    let client = auth
        .info
        .client
        .clone()
        .or_else(|| query_param(&raw_q, "client"));
    let device_id = auth
        .info
        .device_id
        .clone()
        .or_else(|| query_param(&raw_q, "deviceId"));
    let session_id = state
        .sessions
        .ensure_session(
            &auth.user.id,
            &auth.user.username,
            client.as_deref(),
            auth.info.device.as_deref(),
            device_id.as_deref(),
            auth.info.version.as_deref(),
            None,
        )
        .id;
    // Only the user id is captured at upgrade; the admin flag is NOT — every
    // `Sessions` push re-resolves the user + its current permission from the DB
    // (see `push_sessions`), so a demote/disable/delete takes effect on the next
    // push instead of being frozen for the connection's lifetime.
    let user_id = auth.user.id.clone();
    ws.on_upgrade(move |socket| connection(socket, state, session_id, user_id))
}

fn query_param(query: &str, key: &str) -> Option<String> {
    query.split('&').find_map(|pair| {
        let (k, v) = pair.split_once('=')?;
        (k == key && !v.is_empty()).then(|| v.to_string())
    })
}

/// One outcome of the select loop. Decoupling the decision from the socket I/O
/// lets the loop borrow the socket in exactly one place (the recv arm) and do all
/// sends afterward, so a single owned `WebSocket` serves both directions without
/// splitting.
enum Step {
    Inbound(Option<Result<Message, axum::Error>>),
    Out(Option<Outbound>),
    KeepAliveCheck,
    SessionsTick,
}

async fn connection(mut socket: WebSocket, state: AppState, session_id: String, user_id: String) {
    let (tx, mut rx) = tokio::sync::mpsc::channel::<Outbound>(super::CONN_QUEUE);
    let Some(conn_id) = state
        .sessions
        .add_connection(session_id.clone(), user_id.clone(), tx)
    else {
        // Over the per-user / global connection cap — refuse this socket (close
        // immediately) rather than grow the connection table without bound.
        let _ = socket.close().await;
        return;
    };

    let mut last_seen = Instant::now();
    let mut force_sent = false;
    let mut keepalive_tick = interval(Duration::from_secs(KEEPALIVE_CHECK_SECS));
    keepalive_tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
    // First tick fires immediately; skip it so we don't evaluate at t=0.
    keepalive_tick.tick().await;
    let mut sessions_tick: Option<tokio::time::Interval> = None;

    loop {
        let step = tokio::select! {
            m = socket.recv() => Step::Inbound(m),
            o = rx.recv() => Step::Out(o),
            _ = keepalive_tick.tick() => Step::KeepAliveCheck,
            _ = tick_or_pending(&mut sessions_tick) => Step::SessionsTick,
        };

        match step {
            Step::Inbound(None) | Step::Inbound(Some(Err(_))) => break,
            Step::Inbound(Some(Ok(frame))) => {
                last_seen = Instant::now();
                force_sent = false;
                match frame {
                    Message::Text(t) => {
                        if !handle_inbound(
                            &state,
                            conn_id,
                            &user_id,
                            &t,
                            &mut socket,
                            &mut sessions_tick,
                        )
                        .await
                        {
                            break;
                        }
                    }
                    Message::Ping(p) => {
                        if socket.send(Message::Pong(p)).await.is_err() {
                            break;
                        }
                    }
                    Message::Close(_) => break,
                    Message::Pong(_) | Message::Binary(_) => {}
                }
            }
            Step::Out(None) => break,
            Step::Out(Some(Outbound::Json(s))) => {
                if socket.send(Message::Text(s)).await.is_err() {
                    break;
                }
            }
            Step::Out(Some(Outbound::RefreshSessions)) | Step::SessionsTick => {
                if !push_sessions(&state, &user_id, &mut socket).await {
                    break;
                }
            }
            Step::KeepAliveCheck => {
                let elapsed = last_seen.elapsed().as_secs();
                if elapsed >= WEBSOCKET_LOST_TIMEOUT {
                    break;
                }
                if elapsed >= FORCE_KEEPALIVE_AT_SECS && !force_sent {
                    force_sent = true;
                    let msg = message::force_keep_alive(WEBSOCKET_LOST_TIMEOUT as i32);
                    if socket.send(Message::Text(msg)).await.is_err() {
                        break;
                    }
                }
            }
        }
    }

    state.sessions.remove_connection(conn_id);

    // SyncPlay auto-leave (Jellyfin's `OnSessionEnded`): once this session has no
    // live socket left, it can no longer receive group commands, so drop it from
    // any SyncPlay group it's in.
    if !state.sessions.has_connection(&session_id) {
        state.syncplay.on_session_ended(&session_id);
    }
}

/// Await the periodic-sessions interval, or pend forever when not subscribed.
async fn tick_or_pending(iv: &mut Option<tokio::time::Interval>) {
    match iv.as_mut() {
        Some(i) => {
            i.tick().await;
        }
        None => std::future::pending::<()>().await,
    }
}

/// Handle one inbound text frame. Returns `false` to close the connection.
async fn handle_inbound(
    state: &AppState,
    conn_id: u64,
    user_id: &str,
    text: &str,
    socket: &mut WebSocket,
    sessions_tick: &mut Option<tokio::time::Interval>,
) -> bool {
    let Some(msg) = Inbound::parse(text) else {
        // Unparseable frames are ignored (Jellyfin tolerates noise), not fatal.
        return true;
    };
    if msg.message_type.eq_ignore_ascii_case(message::KEEP_ALIVE) {
        // The clock was already reset on any inbound frame. Jellyfin's
        // WebSocketConnection also echoes a KeepAlive back to the client
        // (`SendKeepAliveResponse`), so do the same for clients that block on it.
        return socket
            .send(Message::Text(message::keep_alive()))
            .await
            .is_ok();
    }
    if msg
        .message_type
        .eq_ignore_ascii_case(message::SESSIONS_START)
    {
        let period = parse_subscription_interval(&msg.data);
        state.sessions.set_sessions_sub(conn_id, true);
        let mut iv = interval(Duration::from_millis(period));
        iv.set_missed_tick_behavior(MissedTickBehavior::Skip);
        iv.tick().await; // consume the immediate first tick
        *sessions_tick = Some(iv);
        // Send an initial snapshot right away (the requested initial delay is
        // small in practice; clients expect prompt data).
        return push_sessions(state, user_id, socket).await;
    }
    if msg
        .message_type
        .eq_ignore_ascii_case(message::SESSIONS_STOP)
    {
        state.sessions.set_sessions_sub(conn_id, false);
        *sessions_tick = None;
    }
    // KeepAlive (clock already reset) and every other subscription type
    // (ActivityLogEntryStart, ScheduledTasksInfoStart, …) are accepted as no-ops.
    true
}

/// Parse `SessionsStart`'s `Data` (`"<initialDelayMs>,<intervalMs>"`) into a
/// clamped push period. Defaults to the floor if the shape is unexpected.
fn parse_subscription_interval(data: &serde_json::Value) -> u64 {
    let raw = data
        .as_str()
        .and_then(|s| s.split(',').nth(1))
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(SESSIONS_PUSH_MIN_MS);
    raw.clamp(SESSIONS_PUSH_MIN_MS, SESSIONS_PUSH_MAX_MS)
}

/// Build the per-recipient-filtered session list and push it. Returns `false` on
/// a send error (connection gone) OR when the user can no longer receive it.
///
/// The user's identity + admin status are RE-RESOLVED here on every push, not
/// trusted from the WS-upgrade snapshot — this mirrors Jellyfin's `GetSessions`,
/// which re-checks `HasPermission(IsAdministrator)` at query time. So a
/// since-demoted admin narrows to only its own sessions on the next push, and a
/// since-disabled or deleted user's socket is closed — otherwise a once-admin
/// connection would keep leaking every user's `SessionInfoDto` (now-playing,
/// device name, client IP). Fail-closed: any resolve failure closes the socket
/// (the client reconnects + re-authenticates).
async fn push_sessions(state: &AppState, user_id: &str, socket: &mut WebSocket) -> bool {
    let Some(user) = crate::db::find_user_by_id(&state.db, user_id)
        .await
        .ok()
        .flatten()
    else {
        return false;
    };
    if user.is_disabled() {
        return false;
    }
    let infos = state
        .sessions
        .list(user_id, user.is_admin(), None, None, false);
    let mut dtos = Vec::with_capacity(infos.len());
    for info in &infos {
        dtos.push(build_session_dto(state, info).await);
    }
    socket
        .send(Message::Text(message::sessions(&dtos)))
        .await
        .is_ok()
}
