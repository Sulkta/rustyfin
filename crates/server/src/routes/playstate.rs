//! Playback reporting + played/favorite marking — a faithful port of Jellyfin's
//! `PlaystateController` write paths (Jellyfin.Api/Controllers/
//! PlaystateController.cs) layered on the pure `playstate` rules and the
//! `user_data` store.
//!
//! Endpoints persist per-user play state and answer 204 (reports) or the
//! updated `UserItemDataDto` (mark played/favorite), matching Jellyfin. The
//! write always targets the *authenticated* user — the legacy `/Users/{id}/…`
//! path's user segment is accepted but not used to write another user's data
//! (cross-user admin writes are deferred to the OAuth/permissions phase).

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::Json;
use serde::Deserialize;

use crate::auth::AuthUser;
use crate::db::{self, UserDataRow};
use crate::dto::UserItemDataDto;
use crate::error::AppError;
use crate::models::jellyfin_now;
use crate::playstate::{self, ResumeConfig};
use crate::session::message;
use crate::session::{Outbound, PlayerState};
use crate::state::AppState;

/// Register or refresh the reporting client's session and return its id
/// (`MD5(client + deviceId)`).
fn ensure_reporter(state: &AppState, auth: &AuthUser) -> String {
    state
        .sessions
        .ensure_session(
            &auth.user.id,
            &auth.user.username,
            auth.info.client.as_deref(),
            auth.info.device.as_deref(),
            auth.info.device_id.as_deref(),
            auth.info.version.as_deref(),
            None,
        )
        .id
}

/// Player state captured from a report body.
fn player_state(body: &PlaybackReportBody) -> PlayerState {
    PlayerState {
        position_ticks: body.position_ticks,
        can_seek: true,
        is_paused: body.is_paused,
        is_muted: false,
        volume_level: None,
        audio_stream_index: body.audio_stream_index,
        subtitle_stream_index: body.subtitle_stream_index,
        media_source_id: body.media_source_id.clone(),
        play_method: None,
    }
}

/// Push a `UserDataChanged` to every live socket the user owns so other clients
/// reflect the new resume point / watched / favorite state immediately.
fn broadcast_user_data(state: &AppState, user_id: &str, dto: &UserItemDataDto) {
    let json = message::user_data_changed(user_id, std::slice::from_ref(dto));
    state.sessions.send_to_user(user_id, Outbound::Json(json));
}

/// Shared loose body for the three `/Sessions/Playing*` reports
/// (`PlaybackStartInfo` / `PlaybackProgressInfo` / `PlaybackStopInfo`). Parsed
/// permissively — unknown/rich fields from a real client never 400.
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct PlaybackReportBody {
    pub item_id: Option<String>,
    pub media_source_id: Option<String>,
    pub play_session_id: Option<String>,
    #[serde(default, deserialize_with = "crate::streaming::profile::de_opt_i64")]
    pub position_ticks: Option<i64>,
    #[serde(default, deserialize_with = "crate::streaming::profile::de_opt_i32")]
    pub audio_stream_index: Option<i32>,
    #[serde(default, deserialize_with = "crate::streaming::profile::de_opt_i32")]
    pub subtitle_stream_index: Option<i32>,
    pub is_paused: bool,
    /// Stop-only: the client abandoned playback (don't persist progress).
    pub failed: bool,
}

/// Resolve the item the report targets, or `None` to no-op with 204 (Jellyfin
/// silently ignores reports for items it can't resolve). Per-user library ACL:
/// an item the auth user can't access is treated as unresolved, so a user can't
/// write user_data against an item they can't see.
async fn resolve_item(
    state: &AppState,
    user: &db::User,
    item_id: &Option<String>,
) -> Result<Option<db::ItemRecord>, AppError> {
    let Some(id) = item_id.as_deref().filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    match db::get_item(&state.db, id).await? {
        Some(rec) if db::user_can_access_item(user, rec.top_parent_id.as_deref()) => Ok(Some(rec)),
        _ => Ok(None),
    }
}

fn load_row_or_default(row: Option<UserDataRow>, item_id: &str) -> UserDataRow {
    row.unwrap_or_else(|| UserDataRow::unplayed(item_id))
}

fn remember_streams(row: &mut UserDataRow, body: &PlaybackReportBody) {
    if body.audio_stream_index.is_some() {
        row.audio_stream_index = body.audio_stream_index;
    }
    if body.subtitle_stream_index.is_some() {
        row.subtitle_stream_index = body.subtitle_stream_index;
    }
}

/// `POST /Sessions/Playing` — playback started. Increments play count, stamps
/// last-played, remembers stream selections (Jellyfin `OnPlaybackStart`).
pub async fn report_start(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(body): Json<PlaybackReportBody>,
) -> Result<StatusCode, AppError> {
    let Some(item) = resolve_item(&state, &auth.user, &body.item_id).await? else {
        return Ok(StatusCode::NO_CONTENT);
    };
    let mut row = load_row_or_default(
        db::get_user_data(&state.db, &auth.user.id, &item.id).await?,
        &item.id,
    );
    row.play_count += 1;
    row.last_played_date = Some(jellyfin_now());
    remember_streams(&mut row, &body);
    // Items that track played-status but can't resume (no position) are marked
    // played the moment they start (Jellyfin OnPlaybackStart).
    if playstate::supports_played_status(&item.item_type)
        && !playstate::supports_position_ticks_resume(&item.item_type)
    {
        row.played = true;
    }
    db::put_user_data(&state.db, &auth.user.id, &row).await?;

    // Mirror into the live session: now-playing item + player state, and tell
    // subscribed clients (Jellyfin pushes Sessions on playback start).
    let sid = ensure_reporter(&state, &auth);
    state
        .sessions
        .update_playback(&sid, &item.id, player_state(&body));
    state.sessions.notify_sessions_changed();
    broadcast_user_data(
        &state,
        &auth.user.id,
        &UserItemDataDto::from_row(&row, item.run_time_ticks),
    );
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /Sessions/Playing/Progress` — periodic checkpoint. Runs the play-state
/// rules over the reported position and persists the resume point / watched flag.
pub async fn report_progress(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(body): Json<PlaybackReportBody>,
) -> Result<StatusCode, AppError> {
    let Some(item) = resolve_item(&state, &auth.user, &body.item_id).await? else {
        return Ok(StatusCode::NO_CONTENT);
    };
    let mut row = load_row_or_default(
        db::get_user_data(&state.db, &auth.user.id, &item.id).await?,
        &item.id,
    );
    // Jellyfin `OnPlaybackProgress` (SessionManager.cs:940) runs the play-state
    // rules ONLY when a position is present. A position-less progress ping
    // (paused/buffering checkpoint, audio/subtitle-track toggle) must not touch
    // Played/PlaybackPositionTicks — otherwise `update_play_state`'s
    // `unwrap_or(runtime_ticks)` would assume completion and wipe the resume
    // point. The stop-only "no position = watched to the end" assumption lives
    // in `report_stopped`, mirroring `OnPlaybackStopped`.
    if let Some(pos) = body.position_ticks {
        let outcome = playstate::update_play_state(
            &item.item_type,
            item.run_time_ticks,
            Some(pos),
            row.played,
            &ResumeConfig::default(),
        );
        row.playback_position_ticks = outcome.position_ticks;
        row.played = outcome.played;
    }
    remember_streams(&mut row, &body);
    db::put_user_data(&state.db, &auth.user.id, &row).await?;

    let sid = ensure_reporter(&state, &auth);
    state
        .sessions
        .update_playback(&sid, &item.id, player_state(&body));
    // A transcoding client that pauses still pings progress; keep its job warm.
    if let Some(psid) = body.play_session_id.as_deref() {
        state.transcode.touch_session(&auth.user.id, psid).await;
    }
    state.sessions.notify_sessions_changed();
    broadcast_user_data(
        &state,
        &auth.user.id,
        &UserItemDataDto::from_row(&row, item.run_time_ticks),
    );
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /Sessions/Playing/Stopped` — playback ended. Finalizes the resume
/// point unless the client reported `Failed` (then nothing is persisted, so an
/// aborted load doesn't wipe an existing resume point). Transcode teardown is
/// also driven by `DELETE /Videos/ActiveEncodings` + idle reaper; the stop here
/// ties directly to the job lifecycle.
pub async fn report_stopped(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(body): Json<PlaybackReportBody>,
) -> Result<StatusCode, AppError> {
    if body.failed {
        return Ok(StatusCode::NO_CONTENT);
    }
    let Some(item) = resolve_item(&state, &auth.user, &body.item_id).await? else {
        return Ok(StatusCode::NO_CONTENT);
    };
    let mut row = load_row_or_default(
        db::get_user_data(&state.db, &auth.user.id, &item.id).await?,
        &item.id,
    );
    // Jellyfin `OnPlaybackStopped` (SessionManager.cs:1117): a stop WITH a
    // position runs the play-state rules; a stop with NO position counts a play
    // and marks it complete (watched to the end without ever checking in).
    match body.position_ticks {
        Some(_) => {
            let outcome = playstate::update_play_state(
                &item.item_type,
                item.run_time_ticks,
                body.position_ticks,
                row.played,
                &ResumeConfig::default(),
            );
            row.playback_position_ticks = outcome.position_ticks;
            row.played = outcome.played;
        }
        None => {
            row.play_count += 1;
            // Only items that track a played status get marked watched here;
            // others (e.g. live/folder types) just count the play.
            row.played = playstate::supports_played_status(&item.item_type);
            row.playback_position_ticks = 0;
        }
    }
    remember_streams(&mut row, &body);
    db::put_user_data(&state.db, &auth.user.id, &row).await?;

    // Clear the session's now-playing + tear the transcode down promptly
    // (Jellyfin `OnPlaybackStopped` ends the encode; previously this waited on
    // the idle reaper). The kill is scoped to the caller's own session/device.
    let sid = ensure_reporter(&state, &auth);
    state.sessions.clear_playback(&sid);
    state
        .transcode
        .kill_session_device(
            &auth.user.id,
            body.play_session_id.as_deref().unwrap_or(""),
            auth.info.device_id.as_deref().unwrap_or(""),
        )
        .await;
    state.sessions.notify_sessions_changed();
    broadcast_user_data(
        &state,
        &auth.user.id,
        &UserItemDataDto::from_row(&row, item.run_time_ticks),
    );
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct PingQuery {
    #[serde(alias = "PlaySessionId")]
    pub play_session_id: Option<String>,
}

/// `POST /Sessions/Playing/Ping` — transcode keep-alive. Refreshes the session
/// clock and the caller's transcode job(s) for this play session so a paused or
/// buffering client holds its NVENC encode open past the idle window.
pub async fn ping(
    State(state): State<AppState>,
    auth: AuthUser,
    Query(q): Query<PingQuery>,
) -> StatusCode {
    let sid = ensure_reporter(&state, &auth);
    state.sessions.touch(&sid);
    if let Some(psid) = q.play_session_id.as_deref() {
        state.transcode.touch_session(&auth.user.id, psid).await;
    }
    StatusCode::NO_CONTENT
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct DatePlayedQuery {
    #[serde(alias = "DatePlayed")]
    pub date_played: Option<String>,
}

// The mark-played / -unplayed / -favorite endpoints all share the same body:
// load (or default) the row, mutate one aspect, persist, return the updated DTO.
// Each has a current `/UserPlayedItems/{id}`-style route and a legacy
// `/Users/{userId}/…/{id}` route; both forms write the *authenticated* user's
// data (the path's userId is accepted but not used to write another user).

/// Resolve an item for a mark-played/favorite write, enforcing the per-user
/// library ACL: a missing OR inaccessible item is reported as not-found, so a
/// user can never write user_data against an item they can't see.
async fn accessible_item(
    state: &AppState,
    user: &db::User,
    item_id: &str,
) -> Result<db::ItemRecord, AppError> {
    let item = db::get_item(&state.db, item_id)
        .await?
        .ok_or(AppError::NotFound)?;
    if !db::user_can_access_item(user, item.top_parent_id.as_deref()) {
        return Err(AppError::NotFound);
    }
    Ok(item)
}

async fn mark_played_inner(
    state: &AppState,
    user: &db::User,
    item_id: &str,
    date_played: Option<String>,
) -> Result<Json<UserItemDataDto>, AppError> {
    let item = accessible_item(state, user, item_id).await?;
    let user_id = &user.id;
    let mut row = load_row_or_default(
        db::get_user_data(&state.db, user_id, item_id).await?,
        item_id,
    );
    // Mirrors Jellyfin `BaseItem.MarkPlayed`: an explicit play date counts a new
    // play; the count is then floored at one; the last-played date prefers the
    // supplied value, else the existing one, else now — so re-marking without a
    // date doesn't clobber a real prior watch time.
    if date_played.is_some() {
        row.play_count += 1;
    }
    row.play_count = row.play_count.max(1);
    row.played = true;
    row.playback_position_ticks = 0;
    row.last_played_date = date_played
        .or(row.last_played_date.take())
        .or_else(|| Some(jellyfin_now()));
    db::put_user_data(&state.db, user_id, &row).await?;
    let dto = UserItemDataDto::from_row(&row, item.run_time_ticks);
    broadcast_user_data(state, user_id, &dto);
    state.sessions.notify_sessions_changed();
    Ok(Json(dto))
}

async fn mark_unplayed_inner(
    state: &AppState,
    user: &db::User,
    item_id: &str,
) -> Result<Json<UserItemDataDto>, AppError> {
    let item = accessible_item(state, user, item_id).await?;
    let user_id = &user.id;
    let mut row = load_row_or_default(
        db::get_user_data(&state.db, user_id, item_id).await?,
        item_id,
    );
    row.played = false;
    row.playback_position_ticks = 0;
    row.play_count = 0;
    db::put_user_data(&state.db, user_id, &row).await?;
    let dto = UserItemDataDto::from_row(&row, item.run_time_ticks);
    broadcast_user_data(state, user_id, &dto);
    state.sessions.notify_sessions_changed();
    Ok(Json(dto))
}

async fn set_favorite_inner(
    state: &AppState,
    user: &db::User,
    item_id: &str,
    favorite: bool,
) -> Result<Json<UserItemDataDto>, AppError> {
    let item = accessible_item(state, user, item_id).await?;
    let user_id = &user.id;
    let mut row = load_row_or_default(
        db::get_user_data(&state.db, user_id, item_id).await?,
        item_id,
    );
    row.is_favorite = favorite;
    db::put_user_data(&state.db, user_id, &row).await?;
    let dto = UserItemDataDto::from_row(&row, item.run_time_ticks);
    broadcast_user_data(state, user_id, &dto);
    state.sessions.notify_sessions_changed();
    Ok(Json(dto))
}

/// `POST /UserPlayedItems/{itemId}` — mark fully watched.
pub async fn mark_played(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(item_id): Path<String>,
    Query(q): Query<DatePlayedQuery>,
) -> Result<Json<UserItemDataDto>, AppError> {
    mark_played_inner(&state, &auth.user, &item_id, q.date_played).await
}

/// `DELETE /UserPlayedItems/{itemId}` — mark unwatched.
pub async fn mark_unplayed(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(item_id): Path<String>,
) -> Result<Json<UserItemDataDto>, AppError> {
    mark_unplayed_inner(&state, &auth.user, &item_id).await
}

/// `POST /UserFavoriteItems/{itemId}` — mark favorite.
pub async fn add_favorite(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(item_id): Path<String>,
) -> Result<Json<UserItemDataDto>, AppError> {
    set_favorite_inner(&state, &auth.user, &item_id, true).await
}

/// `DELETE /UserFavoriteItems/{itemId}` — unmark favorite.
pub async fn remove_favorite(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(item_id): Path<String>,
) -> Result<Json<UserItemDataDto>, AppError> {
    set_favorite_inner(&state, &auth.user, &item_id, false).await
}

// ── Legacy `/Users/{userId}/…` forms (older clients) ────────────────────────

/// `POST /Users/{userId}/PlayedItems/{itemId}`.
pub async fn mark_played_legacy(
    State(state): State<AppState>,
    auth: AuthUser,
    Path((_user_id, item_id)): Path<(String, String)>,
    Query(q): Query<DatePlayedQuery>,
) -> Result<Json<UserItemDataDto>, AppError> {
    mark_played_inner(&state, &auth.user, &item_id, q.date_played).await
}

/// `DELETE /Users/{userId}/PlayedItems/{itemId}`.
pub async fn mark_unplayed_legacy(
    State(state): State<AppState>,
    auth: AuthUser,
    Path((_user_id, item_id)): Path<(String, String)>,
) -> Result<Json<UserItemDataDto>, AppError> {
    mark_unplayed_inner(&state, &auth.user, &item_id).await
}

/// `POST /Users/{userId}/FavoriteItems/{itemId}`.
pub async fn add_favorite_legacy(
    State(state): State<AppState>,
    auth: AuthUser,
    Path((_user_id, item_id)): Path<(String, String)>,
) -> Result<Json<UserItemDataDto>, AppError> {
    set_favorite_inner(&state, &auth.user, &item_id, true).await
}

/// `DELETE /Users/{userId}/FavoriteItems/{itemId}`.
pub async fn remove_favorite_legacy(
    State(state): State<AppState>,
    auth: AuthUser,
    Path((_user_id, item_id)): Path<(String, String)>,
) -> Result<Json<UserItemDataDto>, AppError> {
    set_favorite_inner(&state, &auth.user, &item_id, false).await
}
