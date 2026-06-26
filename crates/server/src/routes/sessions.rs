//! `/Sessions/*` routes — capability reporting, the active-session list, and
//! remote control (Jellyfin `SessionController`).
//!
//! Remote-control commands are pushed to the *target* session's live `/socket`
//! connection(s). A non-admin caller may only control a session it owns; control
//! of another user's session requires admin (Jellyfin's
//! `EnableRemoteControlOfOtherUsers` gate, simplified to admin-only here).

use std::collections::BTreeMap;

use axum::extract::{Path, RawQuery, State};
use axum::http::StatusCode;
use axum::Json;
use serde::Deserialize;

use crate::auth::AuthUser;
use crate::error::AppError;
use crate::query::Query;
use crate::routes::normalize_id;
use crate::session::message::{self, GeneralCommand, PlayRequest, PlaystateRequest};
use crate::session::{
    build_session_dto, ClientCapabilities, Outbound, SessionInfo, SessionInfoDto,
};
use crate::state::AppState;

/// `ClientCapabilities` request body (Jellyfin). Parsed permissively; the device
/// profile / icon / store-url fields are accepted but unused.
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub(crate) struct ClientCapabilitiesBody {
    playable_media_types: Vec<String>,
    supported_commands: Vec<String>,
    supports_media_control: bool,
    supports_persistent_identifier: bool,
}

async fn report_capabilities(
    state: &AppState,
    auth: &AuthUser,
    body: Option<ClientCapabilitiesBody>,
) -> StatusCode {
    let body = body.unwrap_or_default();
    // Ensure the caller's own session exists, then attach its capabilities.
    let session = state.sessions.ensure_session(
        &auth.user.id,
        &auth.user.username,
        auth.info.client.as_deref(),
        auth.info.device.as_deref(),
        auth.info.device_id.as_deref(),
        auth.info.version.as_deref(),
        None,
    );
    state.sessions.set_capabilities(
        &session.id,
        ClientCapabilities {
            playable_media_types: body.playable_media_types,
            supported_commands: body.supported_commands,
            supports_media_control: body.supports_media_control,
            supports_persistent_identifier: body.supports_persistent_identifier,
        },
    );
    state.sessions.notify_sessions_changed();
    StatusCode::NO_CONTENT
}

/// `POST /Sessions/Capabilities/Full` — the client reports its full capabilities
/// right after login.
pub async fn capabilities_full(
    State(state): State<AppState>,
    auth: AuthUser,
    body: Option<Json<ClientCapabilitiesBody>>,
) -> StatusCode {
    report_capabilities(&state, &auth, body.map(|Json(b)| b)).await
}

/// `POST /Sessions/Capabilities` — query-param form (older clients); we read the
/// body if present, otherwise record an empty capability set.
pub async fn capabilities(
    State(state): State<AppState>,
    auth: AuthUser,
    body: Option<Json<ClientCapabilitiesBody>>,
) -> StatusCode {
    report_capabilities(&state, &auth, body.map(|Json(b)| b)).await
}

/// `GET /Sessions` — list active sessions (admins see all; users see their own).
pub async fn get_sessions(
    State(state): State<AppState>,
    auth: AuthUser,
    RawQuery(raw): RawQuery,
) -> Result<Json<Vec<SessionInfoDto>>, AppError> {
    let q = Query::parse(raw.as_deref());
    let device_id = q.get("deviceId").map(str::to_string);
    let active_within = q.int("activeWithinSeconds");
    let controllable_only = q.get("controllableByUserId").is_some();
    let infos = state.sessions.list(
        &auth.user.id,
        auth.user.is_admin(),
        device_id.as_deref(),
        active_within,
        controllable_only,
    );
    let mut dtos = Vec::with_capacity(infos.len());
    for info in &infos {
        dtos.push(build_session_dto(&state, info).await);
    }
    Ok(Json(dtos))
}

/// Resolve the target session and enforce control authorization.
fn authorize_target(
    state: &AppState,
    auth: &AuthUser,
    session_id: &str,
) -> Result<SessionInfo, AppError> {
    let target = state.sessions.get(session_id).ok_or(AppError::NotFound)?;
    if !auth.user.is_admin() && target.user_id != auth.user.id {
        return Err(AppError::Forbidden);
    }
    Ok(target)
}

/// `POST /Sessions/{sessionId}/Playing` — tell a session to start playing items.
pub async fn send_play(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(session_id): Path<String>,
    RawQuery(raw): RawQuery,
) -> Result<StatusCode, AppError> {
    let sid = normalize_id(&session_id);
    authorize_target(&state, &auth, &sid)?;
    let q = Query::parse(raw.as_deref());
    let play_command = q.get("playCommand").unwrap_or("PlayNow");
    let canon = message::canon_command(message::PLAY_COMMANDS, play_command)
        .ok_or_else(|| AppError::BadRequest("invalid playCommand".into()))?;
    let item_ids: Vec<String> = q.csv("itemIds").iter().map(|s| normalize_id(s)).collect();
    let req = PlayRequest {
        item_ids,
        start_position_ticks: q.int("startPositionTicks"),
        play_command: canon.to_string(),
        controlling_user_id: auth.user.id.clone(),
        subtitle_stream_index: q.int("subtitleStreamIndex").map(|v| v as i32),
        audio_stream_index: q.int("audioStreamIndex").map(|v| v as i32),
        media_source_id: q.get("mediaSourceId").map(str::to_string),
        start_index: q.int("startIndex").map(|v| v as i32),
    };
    state
        .sessions
        .send_to_session(&sid, Outbound::Json(message::play(&req)));
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /Sessions/{sessionId}/Playing/{command}` — Pause/Unpause/Seek/….
pub async fn send_playstate(
    State(state): State<AppState>,
    auth: AuthUser,
    Path((session_id, command)): Path<(String, String)>,
    RawQuery(raw): RawQuery,
) -> Result<StatusCode, AppError> {
    let sid = normalize_id(&session_id);
    authorize_target(&state, &auth, &sid)?;
    let canon = message::canon_command(message::PLAYSTATE_COMMANDS, &command)
        .ok_or_else(|| AppError::BadRequest("invalid playstate command".into()))?;
    let q = Query::parse(raw.as_deref());
    let req = PlaystateRequest {
        command: canon.to_string(),
        seek_position_ticks: q.int("seekPositionTicks"),
        controlling_user_id: auth.user.id.clone(),
    };
    state
        .sessions
        .send_to_session(&sid, Outbound::Json(message::playstate(&req)));
    Ok(StatusCode::NO_CONTENT)
}

/// Shared handler for the path-form general commands
/// (`/Sessions/{id}/Command/{command}` and `/Sessions/{id}/System/{command}`).
pub async fn send_command_named(
    State(state): State<AppState>,
    auth: AuthUser,
    Path((session_id, command)): Path<(String, String)>,
) -> Result<StatusCode, AppError> {
    let sid = normalize_id(&session_id);
    authorize_target(&state, &auth, &sid)?;
    let canon = message::canon_command(message::GENERAL_COMMANDS, &command)
        .ok_or_else(|| AppError::BadRequest("invalid command".into()))?;
    let cmd = GeneralCommand {
        name: canon.to_string(),
        controlling_user_id: auth.user.id.clone(),
        arguments: BTreeMap::new(),
    };
    state
        .sessions
        .send_to_session(&sid, Outbound::Json(message::general_command(&cmd)));
    Ok(StatusCode::NO_CONTENT)
}

/// `GeneralCommand` request body for the `/Sessions/{id}/Command` form.
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub(crate) struct GeneralCommandBody {
    name: String,
    arguments: BTreeMap<String, String>,
}

/// `POST /Sessions/{sessionId}/Command` — a full `GeneralCommand` (with args).
pub async fn send_command_body(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(session_id): Path<String>,
    Json(body): Json<GeneralCommandBody>,
) -> Result<StatusCode, AppError> {
    let sid = normalize_id(&session_id);
    authorize_target(&state, &auth, &sid)?;
    let canon = message::canon_command(message::GENERAL_COMMANDS, &body.name)
        .ok_or_else(|| AppError::BadRequest("invalid command name".into()))?;
    let cmd = GeneralCommand {
        name: canon.to_string(),
        controlling_user_id: auth.user.id.clone(),
        arguments: body.arguments,
    };
    state
        .sessions
        .send_to_session(&sid, Outbound::Json(message::general_command(&cmd)));
    Ok(StatusCode::NO_CONTENT)
}

/// `MessageCommand` body — surfaced to the target client as a `DisplayMessage`
/// `GeneralCommand` (how Jellyfin clients receive it).
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub(crate) struct MessageBody {
    header: String,
    text: String,
    timeout_ms: Option<i64>,
}

/// `POST /Sessions/{sessionId}/Message` — show a message on the target client.
pub async fn send_message(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(session_id): Path<String>,
    Json(body): Json<MessageBody>,
) -> Result<StatusCode, AppError> {
    let sid = normalize_id(&session_id);
    authorize_target(&state, &auth, &sid)?;
    let mut arguments = BTreeMap::new();
    arguments.insert("Header".to_string(), body.header);
    arguments.insert("Text".to_string(), body.text);
    if let Some(ms) = body.timeout_ms {
        arguments.insert("TimeoutMs".to_string(), ms.to_string());
    }
    let cmd = GeneralCommand {
        name: "DisplayMessage".to_string(),
        controlling_user_id: auth.user.id.clone(),
        arguments,
    };
    state
        .sessions
        .send_to_session(&sid, Outbound::Json(message::general_command(&cmd)));
    Ok(StatusCode::NO_CONTENT)
}
