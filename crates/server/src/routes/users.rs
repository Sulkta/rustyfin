//! `/Users/*` routes — login, the self/by-id getters, and the admin
//! user-management surface (create / list / policy / password / delete), a
//! faithful port of Jellyfin's `UserController`.

use axum::extract::{Path, RawQuery, State};
use axum::http::StatusCode;
use axum::Json;
use serde::Deserialize;

use crate::auth::{AuthInfo, AuthUser};
use crate::crypto::PasswordHash;
use crate::db;
use crate::error::AppError;
use crate::models::{AuthenticateUserByName, AuthenticationResult, UserDto};
use crate::query::Query;
use crate::routes::apptokens::APP_TOKEN_PREFIX;
use crate::session::build_session_dto;
use crate::state::AppState;

/// The three valid `SyncPlayAccess` levels (the enum's string names — Jellyfin
/// serializes the enum as its name). A policy update with any other value is
/// rejected so a typo can't silently store an unparseable level.
const SYNC_PLAY_ACCESS_LEVELS: &[&str] = &["CreateAndJoinGroups", "JoinGroups", "None"];

/// `403 Forbidden` with a message (Jellyfin returns the explanatory text in the
/// body for the last-admin / disable guards; we mirror the status).
fn forbid() -> AppError {
    AppError::Forbidden
}

/// `POST /Users/AuthenticateByName` — username/password login. On success mints
/// an access token and returns the Jellyfin `AuthenticationResult`.
pub async fn authenticate_by_name(
    State(state): State<AppState>,
    info: AuthInfo,
    Json(body): Json<AuthenticateUserByName>,
) -> Result<Json<AuthenticationResult>, AppError> {
    let username = body.username.unwrap_or_default();
    if username.is_empty() {
        return Err(AppError::Unauthorized);
    }
    let pw = body.pw.unwrap_or_default();

    let user = db::find_user_by_username(&state.db, &username)
        .await?
        .ok_or(AppError::Unauthorized)?;
    if user.is_disabled() {
        return Err(AppError::Unauthorized);
    }

    let authenticated = match &user.password_hash {
        // No stored hash = no password set: authenticates only with an empty pw.
        None => pw.is_empty(),
        Some(stored) => match PasswordHash::parse(stored) {
            Ok(hash) => hash.verify(&pw).unwrap_or(false),
            Err(e) => {
                tracing::error!(error = %e, user = %user.username, "stored password hash is malformed");
                false
            }
        },
    };
    // App-token fallback: a native client pastes a per-device app-token as the
    // password so the real Authentik/Sulkta password never lands on a device.
    // Only checked when the password didn't already authenticate, and only for a
    // token-shaped value (the `rfat_` prefix) so an ordinary password never hits
    // the lookup. A matched token flows through the SAME session-minting path
    // below, so the client gets a normal session token and never knows it logged
    // in with a token rather than the password.
    let authenticated = authenticated
        || (pw.starts_with(APP_TOKEN_PREFIX)
            && db::verify_app_token(&state.db, &user.id, &pw).await?);
    if !authenticated {
        return Err(AppError::Unauthorized);
    }

    let token = db::create_access_token(
        &state.db,
        &user.id,
        info.client.as_deref(),
        info.device.as_deref(),
        info.device_id.as_deref(),
        info.version.as_deref(),
    )
    .await?;
    db::touch_login(&state.db, &user.id).await?;

    // Reload so the DTO carries the freshly-written login timestamps.
    let user = db::find_user_by_id(&state.db, &user.id)
        .await?
        .ok_or(AppError::Unauthorized)?;

    // Register the live session (id = MD5(client+deviceId)) so the login
    // response, the later `/socket` bind, and `GET /Sessions` all carry the same
    // id — which is what makes the session remote-controllable.
    let session = state.sessions.ensure_session(
        &user.id,
        &user.username,
        info.client.as_deref(),
        info.device.as_deref(),
        info.device_id.as_deref(),
        info.version.as_deref(),
        None,
    );
    let session_info = build_session_dto(&state, &session).await;

    Ok(Json(AuthenticationResult {
        user: UserDto::from_user(&user, &state.server_id),
        session_info,
        access_token: token,
        server_id: state.server_id.clone(),
    }))
}

/// `GET /Users/Me` — the authenticated user.
pub async fn me(State(state): State<AppState>, auth: AuthUser) -> Result<Json<UserDto>, AppError> {
    Ok(Json(UserDto::from_user(&auth.user, &state.server_id)))
}

/// `GET /Users/Public` — unauthenticated; the list of users shown on the
/// server-add screen for one-tap login. rustyfin doesn't expose public users
/// (login is always username + password), so this is always empty — matching a
/// Jellyfin server with no public-profile users.
pub async fn public_users() -> Json<Vec<UserDto>> {
    Json(Vec::new())
}

/// `GET /Users/{userId}` — a single user by id. Findroid and the official
/// clients fetch this (`/Users/Me` is the self-shortcut). House-first v1 returns
/// the user if it exists — there is a single trusted user set, so no per-user /
/// admin gating beyond requiring a valid token.
pub async fn user_by_id(
    State(state): State<AppState>,
    _auth: AuthUser,
    Path(user_id): Path<String>,
) -> Result<Json<UserDto>, AppError> {
    let user = db::find_user_by_id(&state.db, &user_id)
        .await?
        .ok_or(AppError::NotFound)?;
    Ok(Json(UserDto::from_user(&user, &state.server_id)))
}

// ── Admin user management (Jellyfin UserController) ──────────────────────────

/// `CreateUserByName` request body (`POST /Users/New`).
#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct CreateUserByName {
    pub name: String,
    pub password: Option<String>,
}

/// `POST /Users/New` — create a user with the default (permissive) policy.
/// Admin only. The password (if supplied) is PBKDF2-hashed; absent ⇒ a
/// no-password account. Returns the new user's full `UserDto`.
pub async fn create_user(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(body): Json<CreateUserByName>,
) -> Result<Json<UserDto>, AppError> {
    if !auth.user.is_admin() {
        return Err(forbid());
    }
    let name = body.name.trim();
    if name.is_empty() {
        return Err(AppError::BadRequest("user name is required".into()));
    }
    if db::find_user_by_username(&state.db, name).await?.is_some() {
        return Err(AppError::BadRequest(
            "a user with that name already exists".into(),
        ));
    }
    let hash = body
        .password
        .as_deref()
        .map(db::hash_password)
        .unwrap_or(None);
    let user = db::create_user(&state.db, name, hash, false).await?;
    Ok(Json(UserDto::from_user(&user, &state.server_id)))
}

/// `GET /Users` — the admin user list. `?isDisabled` / `?isHidden` filter
/// loosely (we never hide users, so `isHidden=true` yields an empty list).
pub async fn list_users(
    State(state): State<AppState>,
    auth: AuthUser,
    RawQuery(raw): RawQuery,
) -> Result<Json<Vec<UserDto>>, AppError> {
    if !auth.user.is_admin() {
        return Err(forbid());
    }
    let q = Query::parse(raw.as_deref());
    let want_disabled = q.bool("isDisabled");
    let want_hidden = q.bool("isHidden");
    let users = db::list_users(&state.db).await?;
    let dtos = users
        .iter()
        .filter(|u| want_disabled.is_none_or(|d| u.is_disabled() == d))
        // No user is ever hidden in this model, so isHidden=true ⇒ none.
        .filter(|_| want_hidden != Some(true))
        .map(|u| UserDto::from_user(u, &state.server_id))
        .collect();
    Ok(Json(dtos))
}

fn default_true() -> bool {
    true
}

/// `UserPolicy` request body for `POST /Users/{id}/Policy`. Only the enforced
/// subset is read; every other Jellyfin policy field is accepted-and-ignored
/// (`#[serde(default)]` swallows them, so a full policy round-trips without a
/// 400). `enable_all_folders` defaults to `true` (Jellyfin's `UserPolicy`
/// default) so a partial policy POST that omits it can't silently lock a user
/// out of every library.
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct UserPolicyBody {
    pub is_administrator: bool,
    pub is_disabled: bool,
    #[serde(default = "default_true")]
    pub enable_all_folders: bool,
    pub enabled_folders: Vec<String>,
    pub enable_remote_control_of_other_users: bool,
    pub sync_play_access: Option<String>,
}

/// `POST /Users/{userId}/Policy` — persist the enforced subset of a user's
/// policy. Admin only. Guards (403, matching Jellyfin): can't clear admin on the
/// last admin; can't disable an admin; can't disable the last enabled user.
pub async fn update_policy(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(user_id): Path<String>,
    Json(body): Json<UserPolicyBody>,
) -> Result<StatusCode, AppError> {
    if !auth.user.is_admin() {
        return Err(forbid());
    }
    let target = db::find_user_by_id(&state.db, &user_id)
        .await?
        .ok_or(AppError::NotFound)?;

    // Removing admin from the system's only admin is refused.
    if !body.is_administrator && target.is_admin() && db::count_admins(&state.db).await? == 1 {
        return Err(forbid());
    }
    // Jellyfin refuses to disable an administrator outright.
    if body.is_disabled && target.is_admin() {
        return Err(forbid());
    }
    // Disabling the last enabled user is refused.
    if body.is_disabled && !target.is_disabled() && db::count_enabled_users(&state.db).await? == 1 {
        return Err(forbid());
    }

    // Validate the SyncPlay level; absent ⇒ keep the user's current setting.
    let sync_play_access = match body.sync_play_access.as_deref() {
        Some(level) if SYNC_PLAY_ACCESS_LEVELS.contains(&level) => level.to_string(),
        Some(_) => return Err(AppError::BadRequest("invalid SyncPlayAccess".into())),
        None => target.sync_play_access.clone(),
    };
    // Normalize the allow-list ids to our storage form (dash-free lowercase hex).
    let enabled_folders: Vec<String> = body
        .enabled_folders
        .iter()
        .map(|id| crate::routes::normalize_id(id))
        .collect();

    db::set_user_policy(
        &state.db,
        &target.id,
        body.is_administrator,
        body.is_disabled,
        body.enable_all_folders,
        Some(enabled_folders),
        &sync_play_access,
        body.enable_remote_control_of_other_users,
    )
    .await?;

    // Disabling a user revokes its credentials: sessions (except the admin caller's
    // own) AND every app-token, so a disabled account has nothing live to log in
    // with even if the `is_disabled` login gate were ever bypassed.
    if body.is_disabled && !target.is_disabled() {
        let keep = auth.info.token.as_deref().unwrap_or("");
        db::revoke_other_tokens(&state.db, &target.id, keep).await?;
        db::revoke_all_app_tokens(&state.db, &target.id).await?;
    }

    Ok(StatusCode::NO_CONTENT)
}

/// `UserDto`-shaped update body for `POST /Users` (display-name change). We only
/// read `Id` + `Name`; the rest of the (large) DTO is accepted-and-ignored.
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct UpdateUserBody {
    pub id: Option<String>,
    pub name: String,
}

/// `POST /Users?userId=` — update a user's display name. Self-or-admin (a
/// non-admin may only update itself). Other config is not stored (no column).
pub async fn update_user(
    State(state): State<AppState>,
    auth: AuthUser,
    RawQuery(raw): RawQuery,
    Json(body): Json<UpdateUserBody>,
) -> Result<StatusCode, AppError> {
    let q = Query::parse(raw.as_deref());
    // Target id from `?userId=`, else the body's `Id`, else the caller.
    let target_id = q
        .get("userId")
        .map(str::to_string)
        .or_else(|| body.id.clone())
        .map(|id| crate::routes::normalize_id(&id))
        .unwrap_or_else(|| auth.user.id.clone());

    if !auth.user.is_admin() && target_id != auth.user.id {
        return Err(forbid());
    }
    let target = db::find_user_by_id(&state.db, &target_id)
        .await?
        .ok_or(AppError::NotFound)?;

    let new_name = body.name.trim();
    if new_name.is_empty() {
        return Err(AppError::BadRequest("user name is required".into()));
    }
    if new_name != target.username {
        // Reject a rename that would collide with another user.
        if let Some(existing) = db::find_user_by_username(&state.db, new_name).await? {
            if existing.id != target.id {
                return Err(AppError::BadRequest(
                    "a user with that name already exists".into(),
                ));
            }
        }
        db::rename_user(&state.db, &target.id, new_name).await?;
    }
    Ok(StatusCode::NO_CONTENT)
}

/// `UpdateUserPassword` request body (`POST /Users/Password`).
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct UpdateUserPasswordBody {
    pub current_pw: Option<String>,
    pub new_pw: Option<String>,
    pub reset_password: bool,
}

/// `POST /Users/Password?userId=` — change (or reset) a password. An admin may
/// reset any user without the current password; a user changing its OWN password
/// must supply the correct `CurrentPw`. On a successful change the user's other
/// tokens are revoked (the caller's own is kept).
pub async fn update_password(
    State(state): State<AppState>,
    auth: AuthUser,
    RawQuery(raw): RawQuery,
    Json(body): Json<UpdateUserPasswordBody>,
) -> Result<StatusCode, AppError> {
    let q = Query::parse(raw.as_deref());
    let target_id = q
        .get("userId")
        .map(crate::routes::normalize_id)
        .unwrap_or_else(|| auth.user.id.clone());

    // A non-admin may only touch its own password.
    let is_self = target_id == auth.user.id;
    if !auth.user.is_admin() && !is_self {
        return Err(forbid());
    }
    let target = db::find_user_by_id(&state.db, &target_id)
        .await?
        .ok_or(AppError::NotFound)?;

    if body.reset_password {
        // Reset = clear the password (Jellyfin's local reset path). Admin-only;
        // a self-service reset would let an authenticated session blank its own
        // credential, so require elevation.
        if !auth.user.is_admin() {
            return Err(forbid());
        }
        db::set_password(&state.db, &target.id, None).await?;
    } else {
        // A user changing its own password (or any non-admin) must prove the
        // current one. An admin changing someone else's may skip the check.
        let must_verify = !auth.user.is_admin() || is_self;
        if must_verify {
            let current = body.current_pw.clone().unwrap_or_default();
            let ok = match &target.password_hash {
                None => current.is_empty(),
                Some(stored) => PasswordHash::parse(stored)
                    .map(|h| h.verify(&current).unwrap_or(false))
                    .unwrap_or(false),
            };
            if !ok {
                return Err(forbid());
            }
        }
        let hash = db::hash_password(&body.new_pw.clone().unwrap_or_default());
        db::set_password(&state.db, &target.id, hash).await?;
    }

    // Invalidate the user's other sessions, keeping the caller's own token.
    let keep = auth.info.token.as_deref().unwrap_or("");
    db::revoke_other_tokens(&state.db, &target.id, keep).await?;
    // A password change is a credential-reset event, so also revoke the user's
    // app-tokens (the disable path does too). An attacker who phished the password
    // could have minted a persistent device token; the user re-pairs devices after
    // a reset. This preserves the "token-not-password-on-device" model — it just
    // rotates the token set — and matches what every major service does on a
    // password change. (Previously app-tokens survived a password change.)
    db::revoke_all_app_tokens(&state.db, &target.id).await?;

    Ok(StatusCode::NO_CONTENT)
}

/// `DELETE /Users/{userId}` — delete a user (cascading its tokens + user_data).
/// Admin only. Guard: the last admin can't be deleted.
pub async fn delete_user(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(user_id): Path<String>,
) -> Result<StatusCode, AppError> {
    if !auth.user.is_admin() {
        return Err(forbid());
    }
    let target = db::find_user_by_id(&state.db, &user_id)
        .await?
        .ok_or(AppError::NotFound)?;
    if target.is_admin() && db::count_admins(&state.db).await? == 1 {
        return Err(forbid());
    }
    db::delete_user(&state.db, &target.id).await?;
    Ok(StatusCode::NO_CONTENT)
}
