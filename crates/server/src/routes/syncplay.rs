//! `/SyncPlay/*` routes (Jellyfin `SyncPlayController`) + `GET /GetUtcTime`
//! (`TimeSyncController`).
//!
//! Every handler resolves the caller's [`SyncSession`] (its registry id + user),
//! enforces the same access policies as Jellyfin's `SyncPlayAccessHandler` (class
//! `SyncPlayHasAccess` + a per-route requirement), then dispatches to the
//! [`SyncPlayManager`]. The `HandleRequest`-style endpoints resolve item runtimes
//! and assign fresh `PlaylistItemId`s HERE (async/DB) before handing a built
//! [`Req`] to the lock-free state machine.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::{json, Value};

use std::collections::HashMap;

use crate::auth::AuthUser;
use crate::db::User;
use crate::error::AppError;
use crate::models::jellyfin_datetime;
use crate::routes::normalize_id;
use crate::state::AppState;
use crate::syncplay::group::{GroupQueueMode, QueueItem, Req};
use crate::syncplay::wire::{GroupRepeatMode, GroupShuffleMode};
use crate::syncplay::{self, SyncSession};

/// Resolve (and refresh) the caller's session, returning the SyncPlay view of it.
/// Mirrors `report_capabilities`: `ensure_session` so the session id the group
/// addresses matches the one `/socket` registered.
fn caller(state: &AppState, auth: &AuthUser) -> SyncSession {
    let info = state.sessions.ensure_session(
        &auth.user.id,
        &auth.user.username,
        auth.info.client.as_deref(),
        auth.info.device.as_deref(),
        auth.info.device_id.as_deref(),
        auth.info.version.as_deref(),
        None,
    );
    SyncSession {
        id: info.id,
        user_id: auth.user.id.clone(),
        user_name: auth.user.username.clone(),
    }
}

/// `SyncPlayHasAccess` — required by every endpoint (the controller class policy).
fn require_access(state: &AppState, auth: &AuthUser) -> Result<(), AppError> {
    if syncplay::policy_has_access(&state.syncplay, &auth.user) {
        Ok(())
    } else {
        Err(AppError::Forbidden)
    }
}

fn forbid_unless(cond: bool) -> Result<(), AppError> {
    if cond {
        Ok(())
    } else {
        Err(AppError::Forbidden)
    }
}

// ── SyncPlay library-access (Group.HasAccessToQueue / AllUsersHaveAccessToQueue) ─
//
// Faithful to Jellyfin's `Group.HasAccessToQueue`: a user has access to a queue
// iff EVERY item in it is visible to them (the per-user library ACL). These
// checks live in the route — not the lock-free state machine — because resolving an
// item's owning library is a DB read.

/// Per-item ACL given a pre-resolved item→owning-library map. An id missing from
/// the map is an unknown item ⇒ no access (Jellyfin `GetItemById` returns null).
/// An empty `item_ids` list ⇒ accessible (an empty queue is visible to everyone).
fn all_items_accessible(
    user: &User,
    item_ids: &[String],
    map: &HashMap<String, Option<String>>,
) -> bool {
    item_ids.iter().all(|id| match map.get(id) {
        Some(top_parent_id) => crate::db::user_can_access_item(user, top_parent_id.as_deref()),
        None => false,
    })
}

/// `Group.HasAccessToQueue` for ONE user against ONE queue. An empty queue or an
/// all-folders user short-circuits to `true` with no DB hit; otherwise the owning
/// libraries are resolved in a single batched query.
async fn queue_accessible(state: &AppState, user: &User, item_ids: &[String]) -> bool {
    if item_ids.is_empty() || user.enable_all_folders() {
        return true;
    }
    let map = crate::db::top_parent_ids_for(&state.db, item_ids)
        .await
        .unwrap_or_default();
    all_items_accessible(user, item_ids, &map)
}

/// `Group.AllUsersHaveAccessToQueue` — true iff EVERY current participant of the
/// caller's group can see all of `item_ids`. Refusing a set/queue that any member
/// can't fully access is faithful to `SetPlayQueue`/`AddToPlayQueue` returning
/// false (a silent no-op). Empty `item_ids` ⇒ true (the state machine handles the
/// empty/bad-position refusal itself, matching C#). A participant whose user row
/// can't be loaded fails closed (deny) — access decisions never fall open.
async fn participants_can_access(state: &AppState, session_id: &str, item_ids: &[String]) -> bool {
    if item_ids.is_empty() {
        return true;
    }
    let Some(user_ids) = state.syncplay.group_participant_user_ids(session_id) else {
        // Caller isn't in a group → the dispatched request no-ops anyway.
        return true;
    };
    let map = crate::db::top_parent_ids_for(&state.db, item_ids)
        .await
        .unwrap_or_default();
    for uid in user_ids {
        match crate::db::find_user_by_id(&state.db, &uid).await {
            Ok(Some(user)) => {
                if !user.enable_all_folders() && !all_items_accessible(&user, item_ids, &map) {
                    return false;
                }
            }
            // Unresolvable participant (deleted mid-session / DB error) ⇒ deny.
            Ok(None) | Err(_) => return false,
        }
    }
    true
}

// ── /GetUtcTime (TimeSyncController — unauthenticated NTP probe) ──────────────

/// `GET /GetUtcTime` — the client clock-sync probe. Anonymous, matching
/// Jellyfin's `TimeSyncController.GetUtcTime` (no `[Authorize]`).
pub async fn get_utc_time() -> Json<Value> {
    let now = jellyfin_datetime(Utc::now());
    Json(json!({ "RequestReceptionTime": now, "ResponseTransmissionTime": now }))
}

// ── New / Join / Leave / List / Get ──────────────────────────────────────────

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct NewGroupRequestDto {
    group_name: String,
}

/// `POST /SyncPlay/New` → 200 `GroupInfoDto`.
pub async fn new_group(
    State(state): State<AppState>,
    auth: AuthUser,
    body: Option<Json<NewGroupRequestDto>>,
) -> Result<Json<syncplay::GroupInfoDto>, AppError> {
    require_access(&state, &auth)?;
    forbid_unless(syncplay::policy_create_group(&auth.user))?;
    let name = body.map(|Json(b)| b.group_name).unwrap_or_default();
    let session = caller(&state, &auth);
    state
        .syncplay
        .new_group(&session, name.trim().to_string())
        .map(Json)
        .ok_or_else(|| AppError::ServiceUnavailable("SyncPlay group limit reached".into()))
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct JoinGroupRequestDto {
    group_id: String,
}

/// `POST /SyncPlay/Join` → 204.
pub async fn join_group(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(body): Json<JoinGroupRequestDto>,
) -> Result<StatusCode, AppError> {
    require_access(&state, &auth)?;
    forbid_unless(syncplay::policy_join_group(&auth.user))?;
    let session = caller(&state, &auth);
    let group_id = normalize_id(&body.group_id);
    // `Group.HasAccessToPlayQueue` — resolve whether the caller can see the target
    // group's whole queue before the (sync) join. A missing group ⇒ irrelevant: the
    // join emits GroupDoesNotExist. A no-access join is refused (LibraryAccessDenied).
    let accessible = match state.syncplay.group_queue_item_ids(&group_id) {
        Some(queue) => queue_accessible(&state, &auth.user, &queue).await,
        None => true,
    };
    state.syncplay.join_group(&session, &group_id, accessible);
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /SyncPlay/Leave` → 204.
pub async fn leave_group(
    State(state): State<AppState>,
    auth: AuthUser,
) -> Result<StatusCode, AppError> {
    require_access(&state, &auth)?;
    forbid_unless(syncplay::policy_is_in_group(&state.syncplay, &auth.user))?;
    let session = caller(&state, &auth);
    state.syncplay.leave_group(&session);
    Ok(StatusCode::NO_CONTENT)
}

/// `GET /SyncPlay/List` → 200 `[GroupInfoDto]`. Filtered to groups whose entire
/// play queue the caller can access (`Group.HasAccessToPlayQueue`).
pub async fn list_groups(
    State(state): State<AppState>,
    auth: AuthUser,
) -> Result<Json<Vec<syncplay::GroupInfoDto>>, AppError> {
    require_access(&state, &auth)?;
    forbid_unless(syncplay::policy_join_group(&auth.user))?;
    let groups = state.syncplay.list_groups_with_queues();
    // All-folders users can access every queue → no DB work, return all groups.
    if auth.user.enable_all_folders() {
        return Ok(Json(groups.into_iter().map(|(info, _)| info).collect()));
    }
    // Resolve every queued item's owning library in ONE batched query, then keep
    // only groups whose entire queue the caller can see.
    let union: Vec<String> = groups.iter().flat_map(|(_, q)| q.iter().cloned()).collect();
    let map = crate::db::top_parent_ids_for(&state.db, &union)
        .await
        .unwrap_or_default();
    let out = groups
        .into_iter()
        .filter(|(_, q)| all_items_accessible(&auth.user, q, &map))
        .map(|(info, _)| info)
        .collect();
    Ok(Json(out))
}

/// `GET /SyncPlay/{groupId}` → 200 `GroupInfoDto` / 404. Returns 404 both when the
/// group is missing AND when the caller can't access its queue, matching C#
/// `GetGroup` returning null in both (existence isn't leaked to a no-access user).
pub async fn get_group(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(group_id): Path<String>,
) -> Result<Json<syncplay::GroupInfoDto>, AppError> {
    require_access(&state, &auth)?;
    forbid_unless(syncplay::policy_join_group(&auth.user))?;
    let Some((info, queue)) = state
        .syncplay
        .get_group_with_queue(&normalize_id(&group_id))
    else {
        return Err(AppError::NotFound);
    };
    if queue_accessible(&state, &auth.user, &queue).await {
        Ok(Json(info))
    } else {
        Err(AppError::NotFound)
    }
}

// ── HandleRequest endpoints (all require SyncPlayIsInGroup) ───────────────────

/// Enforce access + IsInGroup, returning the resolved caller.
fn in_group_caller(state: &AppState, auth: &AuthUser) -> Result<SyncSession, AppError> {
    require_access(state, auth)?;
    forbid_unless(syncplay::policy_is_in_group(&state.syncplay, &auth.user))?;
    Ok(caller(state, auth))
}

/// Max queue length accepted from a client. DoS guard: SyncPlay queues are small
/// in practice, and an uncapped array would amplify into a huge batched query +
/// allocation under a single request. Excess entries are dropped.
const MAX_QUEUE_ITEMS: usize = 500;

/// Resolve a client item id list into queue items (fresh `PlaylistItemId`s +
/// eager runtimes). Capped, and resolves every runtime in ONE batched DB query
/// rather than one round-trip per item.
async fn build_queue(state: &AppState, item_ids: &[String]) -> Vec<QueueItem> {
    let item_ids = &item_ids[..item_ids.len().min(MAX_QUEUE_ITEMS)];
    let ids: Vec<String> = item_ids.iter().map(|s| normalize_id(s)).collect();
    let runtimes = crate::db::run_time_ticks_for(&state.db, &ids)
        .await
        .unwrap_or_default();
    ids.into_iter()
        .map(|id| {
            let run_time_ticks = runtimes.get(&id).copied().unwrap_or(0);
            QueueItem {
                playlist_item_id: crate::db::new_id(),
                item_id: id,
                run_time_ticks,
            }
        })
        .collect()
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct PlayRequestDto {
    playing_queue: Vec<String>,
    playing_item_position: i32,
    start_position_ticks: i64,
}

/// `POST /SyncPlay/SetNewQueue` → 204.
pub async fn set_new_queue(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(body): Json<PlayRequestDto>,
) -> Result<StatusCode, AppError> {
    let session = in_group_caller(&state, &auth)?;
    let queue = build_queue(&state, &body.playing_queue).await;
    // `AllUsersHaveAccessToQueue` — if any current group member can't see every item
    // of the new queue, the set is a silent no-op (SetPlayQueue returns false).
    let item_ids: Vec<String> = queue.iter().map(|q| q.item_id.clone()).collect();
    if !participants_can_access(&state, &session.id, &item_ids).await {
        return Ok(StatusCode::NO_CONTENT);
    }
    state.syncplay.handle_request(
        &session,
        Req::Play {
            queue,
            playing_item_position: body.playing_item_position,
            start_position_ticks: body.start_position_ticks,
        },
    );
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct PlaylistItemDto {
    playlist_item_id: String,
}

/// `POST /SyncPlay/SetPlaylistItem` → 204.
pub async fn set_playlist_item(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(body): Json<PlaylistItemDto>,
) -> Result<StatusCode, AppError> {
    let session = in_group_caller(&state, &auth)?;
    state.syncplay.handle_request(
        &session,
        Req::SetPlaylistItem {
            playlist_item_id: normalize_id(&body.playlist_item_id),
        },
    );
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct RemoveFromPlaylistDto {
    playlist_item_ids: Vec<String>,
    clear_playlist: bool,
    clear_playing_item: bool,
}

/// `POST /SyncPlay/RemoveFromPlaylist` → 204.
pub async fn remove_from_playlist(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(body): Json<RemoveFromPlaylistDto>,
) -> Result<StatusCode, AppError> {
    let session = in_group_caller(&state, &auth)?;
    state.syncplay.handle_request(
        &session,
        Req::RemoveFromPlaylist {
            // Capped (DoS guard) — same ceiling as the queue.
            playlist_item_ids: body
                .playlist_item_ids
                .iter()
                .take(MAX_QUEUE_ITEMS)
                .map(|s| normalize_id(s))
                .collect(),
            clear_playlist: body.clear_playlist,
            clear_playing_item: body.clear_playing_item,
        },
    );
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct MovePlaylistItemDto {
    playlist_item_id: String,
    new_index: i32,
}

/// `POST /SyncPlay/MovePlaylistItem` → 204.
pub async fn move_playlist_item(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(body): Json<MovePlaylistItemDto>,
) -> Result<StatusCode, AppError> {
    let session = in_group_caller(&state, &auth)?;
    state.syncplay.handle_request(
        &session,
        Req::MovePlaylistItem {
            playlist_item_id: normalize_id(&body.playlist_item_id),
            new_index: body.new_index,
        },
    );
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct QueueRequestDto {
    item_ids: Vec<String>,
    mode: String,
}

/// `POST /SyncPlay/Queue` → 204.
pub async fn queue(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(body): Json<QueueRequestDto>,
) -> Result<StatusCode, AppError> {
    let session = in_group_caller(&state, &auth)?;
    let items = build_queue(&state, &body.item_ids).await;
    // `AllUsersHaveAccessToQueue` on the added items (AddToPlayQueue returns false
    // → no-op when any member can't access them).
    let item_ids: Vec<String> = items.iter().map(|q| q.item_id.clone()).collect();
    if !participants_can_access(&state, &session.id, &item_ids).await {
        return Ok(StatusCode::NO_CONTENT);
    }
    state.syncplay.handle_request(
        &session,
        Req::Queue {
            items,
            mode: parse_queue_mode(&body.mode),
        },
    );
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /SyncPlay/Unpause` → 204.
pub async fn unpause(
    State(state): State<AppState>,
    auth: AuthUser,
) -> Result<StatusCode, AppError> {
    let session = in_group_caller(&state, &auth)?;
    state.syncplay.handle_request(&session, Req::Unpause);
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /SyncPlay/Pause` → 204.
pub async fn pause(State(state): State<AppState>, auth: AuthUser) -> Result<StatusCode, AppError> {
    let session = in_group_caller(&state, &auth)?;
    state.syncplay.handle_request(&session, Req::Pause);
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /SyncPlay/Stop` → 204.
pub async fn stop(State(state): State<AppState>, auth: AuthUser) -> Result<StatusCode, AppError> {
    let session = in_group_caller(&state, &auth)?;
    state.syncplay.handle_request(&session, Req::Stop);
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct SeekRequestDto {
    position_ticks: i64,
}

/// `POST /SyncPlay/Seek` → 204.
pub async fn seek(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(body): Json<SeekRequestDto>,
) -> Result<StatusCode, AppError> {
    let session = in_group_caller(&state, &auth)?;
    state.syncplay.handle_request(
        &session,
        Req::Seek {
            position_ticks: body.position_ticks,
        },
    );
    Ok(StatusCode::NO_CONTENT)
}

/// Shared body for Buffering + Ready (the player-status report).
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct PlayerStatusDto {
    /// ISO-8601; parsed leniently (falls back to "now" if absent/unparseable).
    when: Option<String>,
    position_ticks: i64,
    is_playing: bool,
    playlist_item_id: String,
}

impl PlayerStatusDto {
    fn when(&self) -> DateTime<Utc> {
        self.when
            .as_deref()
            .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
            .map(|d| d.with_timezone(&Utc))
            .unwrap_or_else(Utc::now)
    }
}

/// `POST /SyncPlay/Buffering` → 204.
pub async fn buffering(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(body): Json<PlayerStatusDto>,
) -> Result<StatusCode, AppError> {
    let session = in_group_caller(&state, &auth)?;
    state.syncplay.handle_request(
        &session,
        Req::Buffer {
            playlist_item_id: normalize_id(&body.playlist_item_id),
        },
    );
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /SyncPlay/Ready` → 204.
pub async fn ready(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(body): Json<PlayerStatusDto>,
) -> Result<StatusCode, AppError> {
    let session = in_group_caller(&state, &auth)?;
    state.syncplay.handle_request(
        &session,
        Req::Ready {
            when: body.when(),
            position_ticks: body.position_ticks,
            is_playing: body.is_playing,
            playlist_item_id: normalize_id(&body.playlist_item_id),
        },
    );
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct IgnoreWaitDto {
    ignore_wait: bool,
}

/// `POST /SyncPlay/SetIgnoreWait` → 204.
pub async fn set_ignore_wait(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(body): Json<IgnoreWaitDto>,
) -> Result<StatusCode, AppError> {
    let session = in_group_caller(&state, &auth)?;
    state.syncplay.handle_request(
        &session,
        Req::IgnoreWait {
            ignore_wait: body.ignore_wait,
        },
    );
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct ItemPositionDto {
    playlist_item_id: String,
}

/// `POST /SyncPlay/NextItem` → 204.
pub async fn next_item(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(body): Json<ItemPositionDto>,
) -> Result<StatusCode, AppError> {
    let session = in_group_caller(&state, &auth)?;
    state.syncplay.handle_request(
        &session,
        Req::NextItem {
            playlist_item_id: normalize_id(&body.playlist_item_id),
        },
    );
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /SyncPlay/PreviousItem` → 204.
pub async fn previous_item(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(body): Json<ItemPositionDto>,
) -> Result<StatusCode, AppError> {
    let session = in_group_caller(&state, &auth)?;
    state.syncplay.handle_request(
        &session,
        Req::PreviousItem {
            playlist_item_id: normalize_id(&body.playlist_item_id),
        },
    );
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct ModeDto {
    mode: String,
}

/// `POST /SyncPlay/SetRepeatMode` → 204.
pub async fn set_repeat_mode(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(body): Json<ModeDto>,
) -> Result<StatusCode, AppError> {
    let session = in_group_caller(&state, &auth)?;
    state.syncplay.handle_request(
        &session,
        Req::SetRepeatMode {
            mode: parse_repeat_mode(&body.mode),
        },
    );
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /SyncPlay/SetShuffleMode` → 204.
pub async fn set_shuffle_mode(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(body): Json<ModeDto>,
) -> Result<StatusCode, AppError> {
    let session = in_group_caller(&state, &auth)?;
    state.syncplay.handle_request(
        &session,
        Req::SetShuffleMode {
            mode: parse_shuffle_mode(&body.mode),
        },
    );
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct PingDto {
    ping: i64,
}

/// `POST /SyncPlay/Ping` → 204. Note: only `SyncPlayHasAccess` (no IsInGroup) —
/// a client pings to update its latency estimate even before settling.
pub async fn ping(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(body): Json<PingDto>,
) -> Result<StatusCode, AppError> {
    require_access(&state, &auth)?;
    let session = caller(&state, &auth);
    state
        .syncplay
        .handle_request(&session, Req::Ping { ping: body.ping });
    Ok(StatusCode::NO_CONTENT)
}

// ── Inbound mode parsing (case-insensitive; C# defaults on mismatch) ──────────

fn parse_queue_mode(s: &str) -> GroupQueueMode {
    if s.eq_ignore_ascii_case("QueueNext") {
        GroupQueueMode::QueueNext
    } else {
        GroupQueueMode::Queue
    }
}

fn parse_repeat_mode(s: &str) -> GroupRepeatMode {
    if s.eq_ignore_ascii_case("RepeatOne") {
        GroupRepeatMode::RepeatOne
    } else if s.eq_ignore_ascii_case("RepeatAll") {
        GroupRepeatMode::RepeatAll
    } else {
        GroupRepeatMode::RepeatNone
    }
}

fn parse_shuffle_mode(s: &str) -> GroupShuffleMode {
    if s.eq_ignore_ascii_case("Shuffle") {
        GroupShuffleMode::Shuffle
    } else {
        GroupShuffleMode::Sorted
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn user(all_folders: bool, folders: &[&str]) -> User {
        User {
            id: "u".into(),
            username: "x".into(),
            password_hash: None,
            is_admin: 0,
            is_disabled: 0,
            created_at: String::new(),
            last_login_at: None,
            last_activity_at: None,
            sync_play_access: "CreateAndJoinGroups".into(),
            enable_all_folders: i64::from(all_folders),
            enabled_folders: (!folders.is_empty()).then(|| serde_json::to_string(folders).unwrap()),
            enable_remote_control_of_other_users: 0,
        }
    }

    #[test]
    fn all_items_accessible_honours_per_user_library_acl() {
        let map = HashMap::from([
            ("a".to_string(), Some("movies".to_string())),
            ("b".to_string(), Some("shows".to_string())),
            // "c" intentionally absent (an unknown item id).
        ]);
        // All-folders user: every resolvable item is accessible.
        let admin = user(true, &[]);
        assert!(all_items_accessible(
            &admin,
            &["a".into(), "b".into()],
            &map
        ));
        // Restricted to "movies": the movies item passes; a shows item fails.
        let movies_only = user(false, &["movies"]);
        assert!(all_items_accessible(&movies_only, &["a".into()], &map));
        assert!(!all_items_accessible(
            &movies_only,
            &["a".into(), "b".into()],
            &map
        ));
        // An unknown item id (no row) is never accessible.
        assert!(!all_items_accessible(&movies_only, &["c".into()], &map));
        // An empty queue is accessible to anyone.
        assert!(all_items_accessible(&movies_only, &[], &map));
    }
}
