//! Database access: pool setup, migrations, and the core queries.

use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use sqlx::SqlitePool;

use crate::config::Config;
use crate::crypto::PasswordHash;
use crate::probe::ProbeStream;

/// A row from the `users` table. Timestamps are stored as RFC3339 TEXT.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct User {
    pub id: String,
    pub username: String,
    pub password_hash: Option<String>,
    pub is_admin: i64,
    pub is_disabled: i64,
    // Surfaced in the user DTO as accounts/management routes land.
    #[allow(dead_code)]
    pub created_at: String,
    pub last_login_at: Option<String>,
    pub last_activity_at: Option<String>,
    /// SyncPlay access level: `CreateAndJoinGroups` | `JoinGroups` | `None`.
    pub sync_play_access: String,
    pub enable_all_folders: i64,
    /// JSON array of accessible library ids; only meaningful when
    /// `enable_all_folders = 0`. NULL ⇒ empty list.
    pub enabled_folders: Option<String>,
    pub enable_remote_control_of_other_users: i64,
}

impl User {
    pub fn is_admin(&self) -> bool {
        self.is_admin != 0
    }

    pub fn is_disabled(&self) -> bool {
        self.is_disabled != 0
    }

    pub fn has_password(&self) -> bool {
        self.password_hash.is_some()
    }

    pub fn enable_all_folders(&self) -> bool {
        self.enable_all_folders != 0
    }

    pub fn enable_remote_control_of_other_users(&self) -> bool {
        self.enable_remote_control_of_other_users != 0
    }

    /// The accessible-library allow-list, parsed from the JSON column. Empty when
    /// `enable_all_folders` is set (the list is then irrelevant) or when the
    /// column is NULL/malformed. Ids are normalized (dashless lowercase hex) so
    /// they compare apples-to-apples with `items.top_parent_id` (the dashless
    /// scan id).
    pub fn enabled_folder_ids(&self) -> Vec<String> {
        parse_json_strings(self.enabled_folders.as_deref())
            .iter()
            .map(|id| crate::routes::normalize_id(id))
            .collect()
    }
}

// ── Library access control ──────────────────────────────────────────────────
//
// Faithful to Jellyfin's `BaseItem.IsVisible(user)` / `Folder.IsVisible`: a user
// sees an item iff they can access the top-level collection folder (library) it
// lives under. `EnableAllFolders` grants everything; otherwise only libraries in
// the `EnabledFolders` allow-list are visible. The allow-list and `top_parent_id`
// are both dashless ids, so the comparison is direct.

/// True if the user may see/browse the given library (CollectionFolder) id.
/// `library_id` is normalized before comparison so a dashed caller-supplied id
/// still matches the dashless allow-list.
pub fn user_can_access_library(user: &User, library_id: &str) -> bool {
    user.enable_all_folders()
        || user
            .enabled_folder_ids()
            .contains(&crate::routes::normalize_id(library_id))
}

/// True if the user may see/play an item, given the item's owning library
/// (`top_parent_id`). An item with NULL `top_parent_id` (a top-level library row
/// itself, or an orphan) is visible only to an all-folders user — conservative,
/// since it has no owning library to check against the allow-list.
pub fn user_can_access_item(user: &User, top_parent_id: Option<&str>) -> bool {
    if user.enable_all_folders() {
        return true;
    }
    match top_parent_id {
        Some(tp) => user
            .enabled_folder_ids()
            .contains(&crate::routes::normalize_id(tp)),
        None => false,
    }
}

/// The `allowed_libraries` value for a list query: `None` for an all-folders
/// user (no restriction), else the (possibly empty) allow-list. `Some(empty)`
/// correctly matches zero items.
pub fn allowed_libraries_for(user: &User) -> Option<Vec<String>> {
    if user.enable_all_folders() {
        None
    } else {
        Some(user.enabled_folder_ids())
    }
}

/// A 32-hex GUID with no dashes (Jellyfin's id shape).
pub fn new_id() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}

/// Open the SQLite pool (creating the file if needed), run migrations, and
/// return the pool plus the stable per-install server id.
pub async fn init(config: &Config) -> anyhow::Result<(SqlitePool, String)> {
    let opts = SqliteConnectOptions::new()
        .filename(&config.db_path)
        .create_if_missing(true)
        .foreign_keys(true)
        .journal_mode(sqlx::sqlite::SqliteJournalMode::Wal);

    let pool = SqlitePoolOptions::new()
        .max_connections(8)
        .connect_with(opts)
        .await?;

    sqlx::migrate!("./migrations").run(&pool).await?;

    let server_id = ensure_server_id(&pool).await?;
    Ok((pool, server_id))
}

async fn ensure_server_id(pool: &SqlitePool) -> anyhow::Result<String> {
    let existing: Option<String> =
        sqlx::query_scalar("SELECT server_id FROM system_config WHERE id = 1")
            .fetch_optional(pool)
            .await?;
    if let Some(id) = existing {
        return Ok(id);
    }
    let id = new_id();
    sqlx::query("INSERT INTO system_config (id, server_id) VALUES (1, ?1)")
        .bind(&id)
        .execute(pool)
        .await?;
    Ok(id)
}

pub async fn user_count(pool: &SqlitePool) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar("SELECT COUNT(*) FROM users")
        .fetch_one(pool)
        .await
}

pub async fn find_user_by_username(
    pool: &SqlitePool,
    username: &str,
) -> Result<Option<User>, sqlx::Error> {
    sqlx::query_as::<_, User>("SELECT * FROM users WHERE username = ?1 COLLATE NOCASE")
        .bind(username)
        .fetch_optional(pool)
        .await
}

pub async fn find_user_by_id(pool: &SqlitePool, id: &str) -> Result<Option<User>, sqlx::Error> {
    sqlx::query_as::<_, User>("SELECT * FROM users WHERE id = ?1")
        .bind(id)
        .fetch_optional(pool)
        .await
}

/// Resolve an access token to its (active, non-disabled) user.
pub async fn find_user_by_token(
    pool: &SqlitePool,
    token: &str,
) -> Result<Option<User>, sqlx::Error> {
    sqlx::query_as::<_, User>(
        "SELECT u.* FROM users u \
         JOIN access_tokens t ON t.user_id = u.id \
         WHERE t.token = ?1 AND t.is_active = 1 AND u.is_disabled = 0",
    )
    .bind(token)
    .fetch_optional(pool)
    .await
}

/// The device identity persisted for an access token at login. Used to fill in
/// client/device when a request omits them from header + query — Jellyfin
/// resolves a session's client/deviceId from the token's device, so a `/socket`
/// upgrade that drops `client=` still binds to the same session id as login.
#[derive(Debug, Default, sqlx::FromRow)]
pub struct TokenIdentity {
    pub client: Option<String>,
    pub device_name: Option<String>,
    pub device_id: Option<String>,
    pub app_version: Option<String>,
}

pub async fn token_identity(
    pool: &SqlitePool,
    token: &str,
) -> Result<Option<TokenIdentity>, sqlx::Error> {
    sqlx::query_as::<_, TokenIdentity>(
        "SELECT client, device_name, device_id, app_version FROM access_tokens \
         WHERE token = ?1 AND is_active = 1",
    )
    .bind(token)
    .fetch_optional(pool)
    .await
}

/// SyncPlay access level a new user gets. Matches Jellyfin's `UserPolicy`
/// default (`CreateAndJoinGroups`) so a single-admin server is unchanged.
pub const DEFAULT_SYNC_PLAY_ACCESS: &str = "CreateAndJoinGroups";

/// Create a user from an already-hashed password (or none). A `None` hash stores
/// no password (Jellyfin semantics: such a user authenticates with an empty
/// password). New users default to the permissive policy — all folders,
/// `CreateAndJoinGroups` SyncPlay — and inherit Jellyfin's rule that admins may
/// remote-control other users while non-admins may not.
pub async fn create_user(
    pool: &SqlitePool,
    username: &str,
    password_hash: Option<String>,
    is_admin: bool,
) -> Result<User, sqlx::Error> {
    let id = new_id();
    let now = crate::models::jellyfin_now();
    let remote_control = i64::from(is_admin);
    sqlx::query(
        "INSERT INTO users \
           (id, username, password_hash, is_admin, created_at, \
            sync_play_access, enable_all_folders, enable_remote_control_of_other_users) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, 1, ?7)",
    )
    .bind(&id)
    .bind(username)
    .bind(&password_hash)
    .bind(i64::from(is_admin))
    .bind(&now)
    .bind(DEFAULT_SYNC_PLAY_ACCESS)
    .bind(remote_control)
    .execute(pool)
    .await?;

    Ok(User {
        id,
        username: username.to_string(),
        password_hash,
        is_admin: i64::from(is_admin),
        is_disabled: 0,
        created_at: now,
        last_login_at: None,
        last_activity_at: None,
        sync_play_access: DEFAULT_SYNC_PLAY_ACCESS.to_string(),
        enable_all_folders: 1,
        enabled_folders: None,
        enable_remote_control_of_other_users: remote_control,
    })
}

/// Hash a plaintext password to the Jellyfin PHC string, or `None` for an empty
/// password (a no-password account that authenticates on an empty `Pw`). The
/// admin user-management routes call this before `create_user` / `set_password`.
pub fn hash_password(password: &str) -> Option<String> {
    if password.is_empty() {
        None
    } else {
        Some(PasswordHash::create(password).to_string())
    }
}

/// All users, ordered by username (admin list).
pub async fn list_users(pool: &SqlitePool) -> Result<Vec<User>, sqlx::Error> {
    sqlx::query_as::<_, User>("SELECT * FROM users ORDER BY username COLLATE NOCASE ASC")
        .fetch_all(pool)
        .await
}

/// Count of users with administrative access (last-admin guard).
pub async fn count_admins(pool: &SqlitePool) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE is_admin = 1")
        .fetch_one(pool)
        .await
}

/// Count of non-disabled users (last-enabled-user guard).
pub async fn count_enabled_users(pool: &SqlitePool) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE is_disabled = 0")
        .fetch_one(pool)
        .await
}

/// Persist the enforced subset of a user's policy. The non-enforced Jellyfin
/// policy fields are accepted-and-ignored by the route, so they aren't stored.
#[allow(clippy::too_many_arguments)]
pub async fn set_user_policy(
    pool: &SqlitePool,
    id: &str,
    is_admin: bool,
    is_disabled: bool,
    enable_all_folders: bool,
    enabled_folders: Option<Vec<String>>,
    sync_play_access: &str,
    enable_remote_control: bool,
) -> Result<(), sqlx::Error> {
    // Serialize the allow-list to JSON; an empty/None list stores NULL.
    let folders_json = enabled_folders
        .filter(|v| !v.is_empty())
        .map(|v| serde_json::to_string(&v).unwrap_or_else(|_| "[]".to_string()));
    sqlx::query(
        "UPDATE users SET \
           is_admin = ?2, is_disabled = ?3, enable_all_folders = ?4, \
           enabled_folders = ?5, sync_play_access = ?6, \
           enable_remote_control_of_other_users = ?7 \
         WHERE id = ?1",
    )
    .bind(id)
    .bind(i64::from(is_admin))
    .bind(i64::from(is_disabled))
    .bind(i64::from(enable_all_folders))
    .bind(&folders_json)
    .bind(sync_play_access)
    .bind(i64::from(enable_remote_control))
    .execute(pool)
    .await?;
    Ok(())
}

/// Set (or clear) a user's password hash. `None` clears it (no-password account).
pub async fn set_password(
    pool: &SqlitePool,
    id: &str,
    hash: Option<String>,
) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE users SET password_hash = ?2 WHERE id = ?1")
        .bind(id)
        .bind(&hash)
        .execute(pool)
        .await?;
    Ok(())
}

/// Rename a user (display name = username in our store).
pub async fn rename_user(pool: &SqlitePool, id: &str, new_name: &str) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE users SET username = ?2 WHERE id = ?1")
        .bind(id)
        .bind(new_name)
        .execute(pool)
        .await?;
    Ok(())
}

/// Delete a user and its dependent rows. `access_tokens` cascade via FK; the
/// `user_data` table has no FK to `users` (its FK is to `items`), so its rows are
/// removed explicitly here.
pub async fn delete_user(pool: &SqlitePool, id: &str) -> Result<(), sqlx::Error> {
    // Atomically remove the user and EVERY per-user child row, in one transaction
    // so a mid-delete failure can't leave a half-deleted user. The token/SSO
    // tables have `ON DELETE CASCADE` (fk enforcement is on for the pool), but
    // `display_preferences` / `custom_display_preferences` have no FK and would
    // otherwise orphan forever — so delete all of them explicitly. Children first,
    // then the user row, so this is correct whether or not FK enforcement is on.
    let mut tx = pool.begin().await?;
    for stmt in [
        "DELETE FROM user_data WHERE user_id = ?1",
        "DELETE FROM display_preferences WHERE user_id = ?1",
        "DELETE FROM custom_display_preferences WHERE user_id = ?1",
        "DELETE FROM app_tokens WHERE user_id = ?1",
        "DELETE FROM access_tokens WHERE user_id = ?1",
        "DELETE FROM external_identities WHERE user_id = ?1",
        "DELETE FROM web_sessions WHERE user_id = ?1",
        "DELETE FROM users WHERE id = ?1",
    ] {
        sqlx::query(stmt).bind(id).execute(&mut *tx).await?;
    }
    tx.commit().await?;
    Ok(())
}

/// Revoke all of a user's access tokens except `keep_token` (the caller's own).
/// Used after a password change or on disable, mirroring Jellyfin's
/// `RevokeUserTokens(userId, currentToken)`.
pub async fn revoke_other_tokens(
    pool: &SqlitePool,
    user_id: &str,
    keep_token: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE access_tokens SET is_active = 0 WHERE user_id = ?1 AND token != ?2")
        .bind(user_id)
        .bind(keep_token)
        .execute(pool)
        .await?;
    Ok(())
}

/// Mint and persist a new access token for a successful login.
#[allow(clippy::too_many_arguments)]
pub async fn create_access_token(
    pool: &SqlitePool,
    user_id: &str,
    client: Option<&str>,
    device_name: Option<&str>,
    device_id: Option<&str>,
    app_version: Option<&str>,
) -> Result<String, sqlx::Error> {
    let token = new_id();
    let now = crate::models::jellyfin_now();
    sqlx::query(
        "INSERT INTO access_tokens \
         (token, user_id, client, device_name, device_id, app_version, is_active, created_at, last_activity_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, 1, ?7, ?7)",
    )
    .bind(&token)
    .bind(user_id)
    .bind(client)
    .bind(device_name)
    .bind(device_id)
    .bind(app_version)
    .bind(&now)
    .execute(pool)
    .await?;
    Ok(token)
}

/// Record a login on the user row.
pub async fn touch_login(pool: &SqlitePool, user_id: &str) -> Result<(), sqlx::Error> {
    let now = crate::models::jellyfin_now();
    sqlx::query("UPDATE users SET last_login_at = ?1, last_activity_at = ?1 WHERE id = ?2")
        .bind(&now)
        .bind(user_id)
        .execute(pool)
        .await?;
    Ok(())
}

// ── App-tokens ─────────────────────────────────────────────────────────────
//
// This server's own auth (NOT a Jellyfin port — Jellyfin has no per-device token a user can
// mint). A user creates a revocable app-token and pastes it into a native
// client's password field, so the real Authentik/Sulkta password never lands on
// a device. Only the SHA-256 hash is stored; the plaintext is shown once at mint.

/// Lowercase-hex SHA-256 of a string. App-tokens are stored and looked up by this
/// digest (never the plaintext).
pub fn sha256_hex(s: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(s.as_bytes());
    hex::encode(h.finalize())
}

/// The LIST projection of an `app_tokens` row — never includes the hash or
/// plaintext, so it is safe to serialize back to the owner.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct AppTokenRow {
    pub id: String,
    pub name: String,
    pub created_at: String,
    pub last_used_at: Option<String>,
    // Selected so the projection mirrors the table; the list query already
    // filters `revoked = 0`, so the value is never read in Rust.
    #[allow(dead_code)]
    pub revoked: i64,
}

/// Insert a new app-token (its hash already computed by the caller).
pub async fn create_app_token(
    pool: &SqlitePool,
    id: &str,
    user_id: &str,
    token_hash: &str,
    name: &str,
    created_at: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO app_tokens (id, user_id, token_hash, name, created_at) \
         VALUES (?1, ?2, ?3, ?4, ?5)",
    )
    .bind(id)
    .bind(user_id)
    .bind(token_hash)
    .bind(name)
    .bind(created_at)
    .execute(pool)
    .await?;
    Ok(())
}

/// Verify a presented app-token for a specific user. Scoped to `user_id` so a
/// token only ever authenticates its own owner (and two users can't collide).
/// On a live (non-revoked) match, stamps `last_used_at` and returns true.
pub async fn verify_app_token(
    pool: &SqlitePool,
    user_id: &str,
    presented: &str,
) -> Result<bool, sqlx::Error> {
    let hash = sha256_hex(presented);
    let id: Option<String> = sqlx::query_scalar(
        "SELECT id FROM app_tokens WHERE user_id = ?1 AND token_hash = ?2 AND revoked = 0",
    )
    .bind(user_id)
    .bind(&hash)
    .fetch_optional(pool)
    .await?;
    match id {
        Some(id) => {
            let now = crate::models::jellyfin_now();
            sqlx::query("UPDATE app_tokens SET last_used_at = ?1 WHERE id = ?2")
                .bind(&now)
                .bind(&id)
                .execute(pool)
                .await?;
            Ok(true)
        }
        None => Ok(false),
    }
}

/// The caller's live (non-revoked) app-tokens, oldest first.
pub async fn list_app_tokens(
    pool: &SqlitePool,
    user_id: &str,
) -> Result<Vec<AppTokenRow>, sqlx::Error> {
    sqlx::query_as::<_, AppTokenRow>(
        "SELECT id, name, created_at, last_used_at, revoked FROM app_tokens \
         WHERE user_id = ?1 AND revoked = 0 ORDER BY created_at ASC",
    )
    .bind(user_id)
    .fetch_all(pool)
    .await
}

/// Revoke one of a user's app-tokens. Scoped to `user_id` so a user can only
/// revoke its OWN tokens; `true` iff a live token with that id was revoked
/// (a foreign or missing/already-revoked id → false → the route 404s).
pub async fn revoke_app_token(
    pool: &SqlitePool,
    user_id: &str,
    id: &str,
) -> Result<bool, sqlx::Error> {
    let res = sqlx::query(
        "UPDATE app_tokens SET revoked = 1 WHERE id = ?1 AND user_id = ?2 AND revoked = 0",
    )
    .bind(id)
    .bind(user_id)
    .execute(pool)
    .await?;
    Ok(res.rows_affected() > 0)
}

/// Revoke ALL of a user's app-tokens at once. Called when a user is disabled so
/// every credential is cut loose together — the same posture as revoking their
/// sessions (`revoke_other_tokens`). A disabled user is already blocked at login
/// by the `is_disabled` check, so this is defense-in-depth, not the primary gate.
pub async fn revoke_all_app_tokens(pool: &SqlitePool, user_id: &str) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE app_tokens SET revoked = 1 WHERE user_id = ?1 AND revoked = 0")
        .bind(user_id)
        .execute(pool)
        .await?;
    Ok(())
}

// ── OIDC SSO: external identities + web sessions ─────────────────────────────
//
// This server's own auth (NOT a Jellyfin port). `external_identities` maps an IdP (iss, sub)
// to a local user; `web_sessions` are revocable server-side browser sessions for
// the OIDC-gated Devices page. See migration 0007.

/// 32 bytes of CSPRNG entropy, hex-encoded — used as the throwaway password for
/// an SSO-provisioned account (see `provision_or_get_sso_user`). It is never
/// stored or shown anywhere; its only job is to ensure the account's
/// `password_hash` is a real, unguessable hash so the account can NEVER be
/// logged into with a password (a `None` hash authenticates on an empty `Pw`).
fn random_secret() -> String {
    use rand::RngCore;
    let mut b = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut b);
    hex::encode(b)
}

fn is_unique_violation(e: &sqlx::Error) -> bool {
    matches!(e, sqlx::Error::Database(db) if db.is_unique_violation())
}

/// The local user id linked to an IdP `(iss, sub)`, if any.
pub async fn find_external_identity(
    pool: &SqlitePool,
    iss: &str,
    sub: &str,
) -> Result<Option<String>, sqlx::Error> {
    sqlx::query_scalar("SELECT user_id FROM external_identities WHERE iss = ?1 AND sub = ?2")
        .bind(iss)
        .bind(sub)
        .fetch_optional(pool)
        .await
}

/// Link an IdP identity to a local user. Fails with a unique-violation if the
/// `(iss, sub)` is already linked (the PK) — the caller treats that as a lost
/// provisioning race.
async fn link_external_identity(
    pool: &SqlitePool,
    iss: &str,
    sub: &str,
    user_id: &str,
    created_at: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO external_identities (iss, sub, user_id, created_at) VALUES (?1, ?2, ?3, ?4)",
    )
    .bind(iss)
    .bind(sub)
    .bind(user_id)
    .bind(created_at)
    .execute(pool)
    .await?;
    Ok(())
}

async fn unlink_external_identity(
    pool: &SqlitePool,
    iss: &str,
    sub: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM external_identities WHERE iss = ?1 AND sub = ?2")
        .bind(iss)
        .bind(sub)
        .execute(pool)
        .await?;
    Ok(())
}

/// Set a user's admin flag (and the coupled remote-control bit, mirroring
/// `create_user`). Used to re-sync an SSO user's admin status from current IdP
/// group membership on each login.
pub async fn set_user_admin(
    pool: &SqlitePool,
    id: &str,
    is_admin: bool,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE users SET is_admin = ?2, enable_remote_control_of_other_users = ?2 WHERE id = ?1",
    )
    .bind(id)
    .bind(i64::from(is_admin))
    .execute(pool)
    .await?;
    Ok(())
}

/// Pick a free username derived from the IdP's `preferred_username` (or a
/// fallback), suffixing `-2`, `-3`, … on collision. Sub-fresh provisioning never
/// *links* to an existing same-named local account — it allocates a fresh one.
async fn allocate_unique_username(
    pool: &SqlitePool,
    preferred: Option<&str>,
) -> Result<String, sqlx::Error> {
    let base: String = preferred
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("sulkta-user")
        .chars()
        .take(64)
        .collect();
    if find_user_by_username(pool, &base).await?.is_none() {
        return Ok(base);
    }
    for n in 2..=1000 {
        let cand = format!("{base}-{n}");
        if find_user_by_username(pool, &cand).await?.is_none() {
            return Ok(cand);
        }
    }
    // Astronomically unlikely (1000 same-named users); a random suffix is unique.
    Ok(format!("{base}-{}", &new_id()[..8]))
}

/// Resolve an SSO login to a local user: return the user already linked to
/// `(iss, sub)` (re-syncing its admin flag from current group membership), or
/// provision a fresh sub-keyed local account (no email, no usable password — the
/// navidrome pattern).
///
/// Concurrency-safe under WAL + a multi-connection pool. Two simultaneous
/// first-logins for the SAME new `(iss, sub)` would otherwise both allocate the
/// same username and both try to `create_user` (a `users.username` UNIQUE
/// violation) AND both try to `link_external_identity` (the `(iss, sub)` PK).
/// Either violation just retries: the next loop re-reads the identity and returns
/// the winner, so the loser never gets a 500 or a duplicate account.
pub async fn provision_or_get_sso_user(
    pool: &SqlitePool,
    iss: &str,
    sub: &str,
    preferred_username: Option<&str>,
    is_admin: bool,
) -> Result<User, sqlx::Error> {
    // A handful of attempts absorbs any realistic contention; the bound stops a
    // pathological loop. Each iteration first checks for an already-linked user.
    for _attempt in 0..8 {
        if let Some(uid) = find_external_identity(pool, iss, sub).await? {
            match find_user_by_id(pool, &uid).await? {
                Some(user) => {
                    // Re-sync admin from current IdP group membership each login.
                    if user.is_admin() != is_admin {
                        set_user_admin(pool, &user.id, is_admin).await?;
                        return find_user_by_id(pool, &uid)
                            .await?
                            .ok_or(sqlx::Error::RowNotFound);
                    }
                    return Ok(user);
                }
                // Identity row points at a since-deleted user (shouldn't happen
                // with ON DELETE CASCADE + foreign_keys=ON). Drop the stale link
                // and re-provision on the next iteration.
                None => {
                    unlink_external_identity(pool, iss, sub).await?;
                    continue;
                }
            }
        }

        // No identity yet — provision a fresh sub-keyed account.
        let username = allocate_unique_username(pool, preferred_username).await?;
        let hash = PasswordHash::create(&random_secret()).to_string();
        let user = match create_user(pool, &username, Some(hash), is_admin).await {
            Ok(user) => user,
            // Lost a race on the username UNIQUE index — retry (next loop re-reads
            // the identity / re-allocates a free username).
            Err(e) if is_unique_violation(&e) => continue,
            Err(e) => return Err(e),
        };
        let now = crate::models::jellyfin_now();
        match link_external_identity(pool, iss, sub, &user.id, &now).await {
            Ok(()) => return Ok(user),
            // Another callback linked this (iss, sub) first; discard our orphan
            // user and let the next loop return the winner.
            Err(e) if is_unique_violation(&e) => {
                if let Err(del) = delete_user(pool, &user.id).await {
                    tracing::warn!(error = %del, "failed to clean up orphan SSO user after a provisioning race");
                }
                continue;
            }
            Err(e) => return Err(e),
        }
    }
    // Exhausted the retry budget (pathological contention): make one last attempt
    // to return whoever won the link race rather than erroring.
    match find_external_identity(pool, iss, sub).await? {
        Some(uid) => find_user_by_id(pool, &uid)
            .await?
            .ok_or(sqlx::Error::RowNotFound),
        None => Err(sqlx::Error::RowNotFound),
    }
}

/// The resolved owner of a live web session.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct WebSession {
    pub user_id: String,
    pub csrf: String,
}

/// Mint a server-side web session. `token_hash` is the SHA-256 of the opaque
/// cookie value (never the value itself); `expires_at` is an ISO-8601 `Z`
/// timestamp compared lexically.
#[allow(clippy::too_many_arguments)]
pub async fn create_web_session(
    pool: &SqlitePool,
    id: &str,
    token_hash: &str,
    user_id: &str,
    csrf: &str,
    created_at: &str,
    expires_at: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO web_sessions (id, token_hash, user_id, csrf, created_at, expires_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
    )
    .bind(id)
    .bind(token_hash)
    .bind(user_id)
    .bind(csrf)
    .bind(created_at)
    .bind(expires_at)
    .execute(pool)
    .await?;
    Ok(())
}

/// Resolve a live (unexpired) web session by the SHA-256 of its cookie value.
/// `now` is an ISO-8601 `Z` timestamp; the comparison is lexical (the format is
/// zero-padded, so lexical order == chronological order).
pub async fn find_web_session(
    pool: &SqlitePool,
    token_hash: &str,
    now: &str,
) -> Result<Option<WebSession>, sqlx::Error> {
    sqlx::query_as::<_, WebSession>(
        "SELECT user_id, csrf FROM web_sessions WHERE token_hash = ?1 AND expires_at > ?2",
    )
    .bind(token_hash)
    .bind(now)
    .fetch_optional(pool)
    .await
}

/// Revoke a single web session (logout) by cookie-value hash.
pub async fn delete_web_session(pool: &SqlitePool, token_hash: &str) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM web_sessions WHERE token_hash = ?1")
        .bind(token_hash)
        .execute(pool)
        .await?;
    Ok(())
}

/// Sweep expired web sessions (called opportunistically on login).
pub async fn prune_expired_web_sessions(pool: &SqlitePool, now: &str) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM web_sessions WHERE expires_at <= ?1")
        .bind(now)
        .execute(pool)
        .await?;
    Ok(())
}

// ── Library / media ─────────────────────────────────────────────────────────

/// A row destined for the `items` table. Built by the scanner; most fields are
/// optional since a Series row fills a different subset than an Episode row.
#[derive(Debug, Clone, Default)]
pub struct ItemRow {
    pub id: String,
    pub kind: String,
    pub media_type: Option<String>,
    pub path: Option<String>,
    pub name: Option<String>,
    pub sort_name: Option<String>,
    pub clean_name: Option<String>,
    pub original_title: Option<String>,
    pub overview: Option<String>,
    pub index_number: Option<i32>,
    pub parent_index_number: Option<i32>,
    pub production_year: Option<i32>,
    pub premiere_date: Option<String>,
    pub run_time_ticks: Option<i64>,
    pub container: Option<String>,
    pub size: Option<i64>,
    pub width: Option<i64>,
    pub height: Option<i64>,
    pub is_folder: bool,
    pub is_virtual_item: bool,
    pub parent_id: Option<String>,
    pub top_parent_id: Option<String>,
    pub series_id: Option<String>,
    pub season_id: Option<String>,
    pub series_name: Option<String>,
    pub season_name: Option<String>,
    pub presentation_unique_key: Option<String>,
    pub date_created: String,
    pub date_modified: Option<String>,
}

/// Insert or update an item by id. Uses `ON CONFLICT … DO UPDATE` (NOT
/// `INSERT OR REPLACE`, which would delete-then-insert and cascade away the
/// item's children). `date_created` is preserved on update.
pub async fn upsert_item(pool: &SqlitePool, r: &ItemRow) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO items (\
           id, type, media_type, path, name, sort_name, clean_name, original_title, overview, \
           index_number, parent_index_number, production_year, premiere_date, run_time_ticks, \
           container, size, width, height, is_folder, is_virtual_item, parent_id, top_parent_id, \
           series_id, season_id, series_name, season_name, presentation_unique_key, \
           date_created, date_modified) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, \
                 ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27, ?28, ?29) \
         ON CONFLICT(id) DO UPDATE SET \
           type=excluded.type, media_type=excluded.media_type, path=excluded.path, \
           name=excluded.name, sort_name=excluded.sort_name, clean_name=excluded.clean_name, \
           original_title=excluded.original_title, overview=excluded.overview, \
           index_number=excluded.index_number, parent_index_number=excluded.parent_index_number, \
           production_year=excluded.production_year, premiere_date=excluded.premiere_date, \
           run_time_ticks=excluded.run_time_ticks, container=excluded.container, \
           size=excluded.size, width=excluded.width, height=excluded.height, \
           is_folder=excluded.is_folder, is_virtual_item=excluded.is_virtual_item, \
           parent_id=excluded.parent_id, top_parent_id=excluded.top_parent_id, \
           series_id=excluded.series_id, season_id=excluded.season_id, \
           series_name=excluded.series_name, season_name=excluded.season_name, \
           presentation_unique_key=excluded.presentation_unique_key, \
           date_modified=excluded.date_modified",
    )
    .bind(&r.id)
    .bind(&r.kind)
    .bind(&r.media_type)
    .bind(&r.path)
    .bind(&r.name)
    .bind(&r.sort_name)
    .bind(&r.clean_name)
    .bind(&r.original_title)
    .bind(&r.overview)
    .bind(r.index_number)
    .bind(r.parent_index_number)
    .bind(r.production_year)
    .bind(&r.premiere_date)
    .bind(r.run_time_ticks)
    .bind(&r.container)
    .bind(r.size)
    .bind(r.width)
    .bind(r.height)
    .bind(i64::from(r.is_folder))
    .bind(i64::from(r.is_virtual_item))
    .bind(&r.parent_id)
    .bind(&r.top_parent_id)
    .bind(&r.series_id)
    .bind(&r.season_id)
    .bind(&r.series_name)
    .bind(&r.season_name)
    .bind(&r.presentation_unique_key)
    .bind(&r.date_created)
    .bind(&r.date_modified)
    .execute(pool)
    .await?;
    Ok(())
}

/// Replace an item's media streams (delete-then-insert).
pub async fn replace_streams(
    pool: &SqlitePool,
    item_id: &str,
    streams: &[ProbeStream],
) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM media_streams WHERE item_id = ?1")
        .bind(item_id)
        .execute(pool)
        .await?;
    for s in streams {
        // ON CONFLICT keeps a single anomalous file (e.g. two streams that both
        // report index 0) from aborting the whole library scan — last write wins
        // on a genuine collision; the common case has unique indexes.
        sqlx::query(
            "INSERT INTO media_streams (\
               item_id, stream_index, stream_type, codec, language, title, channel_layout, \
               profile, channels, sample_rate, bit_rate, width, height, average_frame_rate, \
               real_frame_rate, level, pixel_format, bit_depth, is_default, is_forced, \
               color_space, color_transfer, color_primaries) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, \
                     ?18, ?19, ?20, ?21, ?22, ?23) \
             ON CONFLICT(item_id, stream_index) DO UPDATE SET \
               stream_type=excluded.stream_type, codec=excluded.codec, language=excluded.language, \
               title=excluded.title, channel_layout=excluded.channel_layout, \
               profile=excluded.profile, channels=excluded.channels, \
               sample_rate=excluded.sample_rate, bit_rate=excluded.bit_rate, \
               width=excluded.width, height=excluded.height, \
               average_frame_rate=excluded.average_frame_rate, \
               real_frame_rate=excluded.real_frame_rate, level=excluded.level, \
               pixel_format=excluded.pixel_format, bit_depth=excluded.bit_depth, \
               is_default=excluded.is_default, is_forced=excluded.is_forced, \
               color_space=excluded.color_space, color_transfer=excluded.color_transfer, \
               color_primaries=excluded.color_primaries",
        )
        .bind(item_id)
        .bind(s.index)
        .bind(&s.stream_type)
        .bind(&s.codec)
        .bind(&s.language)
        .bind(&s.title)
        .bind(&s.channel_layout)
        .bind(&s.profile)
        .bind(s.channels)
        .bind(s.sample_rate)
        .bind(s.bit_rate)
        .bind(s.width)
        .bind(s.height)
        .bind(s.average_frame_rate)
        .bind(s.real_frame_rate)
        .bind(s.level)
        .bind(&s.pixel_format)
        .bind(s.bit_depth)
        .bind(i64::from(s.is_default))
        .bind(i64::from(s.is_forced))
        .bind(&s.color_space)
        .bind(&s.color_transfer)
        .bind(&s.color_primaries)
        .execute(pool)
        .await?;
    }
    Ok(())
}

/// Replace an item's external provider ids (delete-then-insert).
pub async fn replace_providers(
    pool: &SqlitePool,
    item_id: &str,
    providers: &[(String, String)],
) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM item_providers WHERE item_id = ?1")
        .bind(item_id)
        .execute(pool)
        .await?;
    for (provider, value) in providers {
        sqlx::query(
            "INSERT INTO item_providers (item_id, provider_id, provider_value) \
             VALUES (?1, ?2, ?3) ON CONFLICT(item_id, provider_id) DO UPDATE SET \
             provider_value = excluded.provider_value",
        )
        .bind(item_id)
        .bind(provider)
        .bind(value)
        .execute(pool)
        .await?;
    }
    Ok(())
}

/// Replace an item's ancestor-closure rows (delete-then-insert).
pub async fn replace_ancestors(
    pool: &SqlitePool,
    item_id: &str,
    ancestors: &[String],
) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM ancestor_ids WHERE item_id = ?1")
        .bind(item_id)
        .execute(pool)
        .await?;
    for ancestor in ancestors {
        sqlx::query(
            "INSERT INTO ancestor_ids (item_id, ancestor_id) VALUES (?1, ?2) \
             ON CONFLICT(item_id, ancestor_id) DO NOTHING",
        )
        .bind(item_id)
        .bind(ancestor)
        .execute(pool)
        .await?;
    }
    Ok(())
}

/// Upsert a configured library and (re)write its path list.
pub async fn ensure_library(
    pool: &SqlitePool,
    id: &str,
    name: &str,
    collection_type: &str,
    paths: &[String],
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO libraries (id, name, collection_type) VALUES (?1, ?2, ?3) \
         ON CONFLICT(id) DO UPDATE SET name=excluded.name, collection_type=excluded.collection_type",
    )
    .bind(id)
    .bind(name)
    .bind(collection_type)
    .execute(pool)
    .await?;
    sqlx::query("DELETE FROM library_paths WHERE library_id = ?1")
        .bind(id)
        .execute(pool)
        .await?;
    for p in paths {
        sqlx::query("INSERT INTO library_paths (library_id, path) VALUES (?1, ?2)")
            .bind(id)
            .bind(p)
            .execute(pool)
            .await?;
    }
    Ok(())
}

/// All item ids whose `top_parent_id` is the given library (used by prune).
pub async fn item_ids_under(
    pool: &SqlitePool,
    top_parent_id: &str,
) -> Result<Vec<String>, sqlx::Error> {
    sqlx::query_scalar("SELECT id FROM items WHERE top_parent_id = ?1")
        .bind(top_parent_id)
        .fetch_all(pool)
        .await
}

/// Delete an item by id (cascades to its children + streams + ancestors).
pub async fn delete_item(pool: &SqlitePool, id: &str) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM items WHERE id = ?1")
        .bind(id)
        .execute(pool)
        .await?;
    Ok(())
}

/// Count items of a given `type` under a library (test/diagnostic helper).
#[cfg(test)]
pub async fn count_items_of_kind(
    pool: &SqlitePool,
    top_parent_id: &str,
    kind: &str,
) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar("SELECT COUNT(*) FROM items WHERE top_parent_id = ?1 AND type = ?2")
        .bind(top_parent_id)
        .bind(kind)
        .fetch_one(pool)
        .await
}

// ── Browse / playback read path ───────────────────────────────────────────────

/// A read-side projection of an `items` row for the browse/playback DTOs. Joins
/// `libraries` for `collection_type` (set only on CollectionFolder rows) and
/// computes `child_count` for folders.
#[derive(Debug, Clone, Default, sqlx::FromRow)]
pub struct ItemRecord {
    pub id: String,
    pub item_type: String,
    pub media_type: Option<String>,
    pub path: Option<String>,
    pub name: Option<String>,
    pub sort_name: Option<String>,
    pub overview: Option<String>,
    pub index_number: Option<i32>,
    pub parent_index_number: Option<i32>,
    pub production_year: Option<i32>,
    pub premiere_date: Option<String>,
    pub run_time_ticks: Option<i64>,
    pub container: Option<String>,
    pub size: Option<i64>,
    #[allow(dead_code)]
    pub width: Option<i64>,
    #[allow(dead_code)]
    pub height: Option<i64>,
    pub official_rating: Option<String>,
    pub community_rating: Option<f64>,
    pub original_title: Option<String>,
    /// JSON array text (enriched metadata); parsed lazily via `genre_list`/`studio_list`.
    pub genres: Option<String>,
    pub studios: Option<String>,
    pub is_folder: i64,
    pub parent_id: Option<String>,
    /// Owning top-level library (CollectionFolder) id — the per-user library ACL
    /// key. NULL for a library row itself or an orphan.
    pub top_parent_id: Option<String>,
    pub series_id: Option<String>,
    pub season_id: Option<String>,
    pub series_name: Option<String>,
    pub season_name: Option<String>,
    pub date_created: Option<String>,
    pub collection_type: Option<String>,
    pub child_count: Option<i32>,
}

impl ItemRecord {
    /// Overall stream bitrate (bits/sec), derived from file size + runtime — the
    /// items table has no stored bitrate column. i128 math avoids overflow on
    /// large files; `None` if size/runtime are absent or zero.
    pub fn bitrate(&self) -> Option<i64> {
        match (self.size, self.run_time_ticks) {
            (Some(size), Some(ticks)) if ticks > 0 && size > 0 => {
                let bits = (size as i128) * 8 * 10_000_000 / (ticks as i128);
                Some(bits.min(i64::MAX as i128) as i64)
            }
            _ => None,
        }
    }

    /// Genres as a list (the column holds a JSON array; absent/garbage → empty).
    pub fn genre_list(&self) -> Vec<String> {
        parse_json_strings(self.genres.as_deref())
    }

    /// Studio names as a list (JSON array column).
    pub fn studio_list(&self) -> Vec<String> {
        parse_json_strings(self.studios.as_deref())
    }
}

/// Parse a JSON `["a","b"]` string column into a `Vec<String>`; tolerant of
/// NULL/empty/malformed (returns empty) so a bad row never breaks a browse.
fn parse_json_strings(raw: Option<&str>) -> Vec<String> {
    raw.and_then(|s| serde_json::from_str::<Vec<String>>(s).ok())
        .unwrap_or_default()
}

/// A per-item image row for the read path (browse posters + the image route).
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct ImageRecord {
    pub item_id: String,
    pub image_type: String,
    // `image_index` is selected (for SQL ordering/filtering) but not read in Rust,
    // so it's not a struct field — FromRow ignores the extra column.
    pub path: String,
    pub width: Option<i64>,
    pub height: Option<i64>,
    pub blurhash: Option<String>,
    pub date_modified: Option<String>,
}

impl ImageRecord {
    /// Opaque cache tag the client echoes back in `?tag=`. Jellyfin uses an MD5
    /// of (path + datemod); ours is a sha256 prefix of the same — clients treat
    /// it as opaque, so only stability + hex-shape matter. Shared by `ImageTags`
    /// and the `ImageBlurHashes` keys so the two always agree.
    pub fn tag(&self) -> String {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(self.path.as_bytes());
        h.update(b"|");
        h.update(self.date_modified.as_deref().unwrap_or("").as_bytes());
        hex::encode(h.finalize())[..32].to_string()
    }

    /// `PrimaryImageAspectRatio` (width / height) when this is the Primary image.
    pub fn aspect_ratio(&self) -> Option<f64> {
        match (self.width, self.height) {
            (Some(w), Some(h)) if w > 0 && h > 0 => Some(w as f64 / h as f64),
            _ => None,
        }
    }
}

/// A cast/crew member resolved for an item (read path → `People` DTO).
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct PersonRecord {
    #[sqlx(rename = "people_id")]
    pub id: String,
    pub name: String,
    pub role: String,
    pub person_type: Option<String>,
}

/// A read-side projection of a `media_streams` row. (FromRow ignores the extra
/// columns a `SELECT *` returns — only the named fields are pulled.)
#[derive(Debug, Clone, Default, sqlx::FromRow)]
pub struct StreamRecord {
    pub stream_index: i64,
    pub stream_type: String,
    pub codec: Option<String>,
    pub codec_tag: Option<String>,
    pub language: Option<String>,
    pub title: Option<String>,
    pub channel_layout: Option<String>,
    pub profile: Option<String>,
    pub aspect_ratio: Option<String>,
    pub is_interlaced: i64,
    pub bit_rate: Option<i64>,
    pub channels: Option<i64>,
    pub sample_rate: Option<i64>,
    pub is_default: i64,
    pub is_forced: i64,
    pub is_external: i64,
    pub height: Option<i64>,
    pub width: Option<i64>,
    pub average_frame_rate: Option<f64>,
    pub real_frame_rate: Option<f64>,
    pub level: Option<f64>,
    pub pixel_format: Option<String>,
    pub bit_depth: Option<i64>,
    pub ref_frames: Option<i64>,
    pub color_space: Option<String>,
    pub color_transfer: Option<String>,
    pub color_primaries: Option<String>,
}

impl StreamRecord {
    /// A best-effort human DisplayTitle (Jellyfin's full logic is richer — its
    /// faithful port lands with the metadata/transcode work). Clients fall back to
    /// building their own label, so an approximate one here is safe.
    pub fn display_title(&self) -> Option<String> {
        match self.stream_type.as_str() {
            "Video" => {
                let mut parts = Vec::new();
                if let Some(h) = self.height {
                    parts.push(format!("{h}p"));
                }
                if let Some(c) = &self.codec {
                    parts.push(c.to_uppercase());
                }
                (!parts.is_empty()).then(|| parts.join(" "))
            }
            "Audio" => {
                let mut parts = Vec::new();
                if let Some(c) = &self.codec {
                    parts.push(c.to_uppercase());
                }
                if let Some(layout) = &self.channel_layout {
                    parts.push(title_case(layout));
                } else if let Some(ch) = self.channels {
                    parts.push(format!("{ch} ch"));
                }
                if self.is_default != 0 {
                    parts.push("Default".to_string());
                }
                (!parts.is_empty()).then(|| parts.join(" - "))
            }
            "Subtitle" => self.language.clone().or_else(|| self.codec.clone()),
            _ => self.codec.clone(),
        }
    }

    /// `(VideoRange, VideoRangeType)` for a video stream, derived from the
    /// transfer characteristics. SDR by default; HDR detection from `color_transfer`
    /// (full per-format HDR/DoVi classification comes with the transcode work). Real
    /// Jellyfin emits these on every video stream, so we mirror that.
    pub fn video_range(&self) -> (String, String) {
        match self.color_transfer.as_deref() {
            Some(t) if t.eq_ignore_ascii_case("smpte2084") => ("HDR".into(), "HDR10".into()),
            Some(t) if t.eq_ignore_ascii_case("arib-std-b67") => ("HDR".into(), "HLG".into()),
            _ => ("SDR".into(), "SDR".into()),
        }
    }
}

fn title_case(s: &str) -> String {
    let mut chars = s.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().collect::<String>() + chars.as_str(),
        None => String::new(),
    }
}

/// The BaseItemKind discriminator strings the scanner produces. Any
/// `IncludeItemTypes`/`ExcludeItemTypes` value not in this set is dropped before
/// it reaches SQL (defense-in-depth on top of bound params).
const KNOWN_KINDS: &[&str] = &[
    "Movie",
    "Series",
    "Season",
    "Episode",
    "CollectionFolder",
    "Folder",
    "Video",
];

fn valid_kinds(requested: &[String]) -> Vec<String> {
    requested
        .iter()
        .filter(|t| KNOWN_KINDS.iter().any(|k| k.eq_ignore_ascii_case(t)))
        // Normalize to the canonical casing so the IN clause matches stored rows.
        .map(|t| {
            KNOWN_KINDS
                .iter()
                .find(|k| k.eq_ignore_ascii_case(t))
                .unwrap()
                .to_string()
        })
        .collect()
}

/// Hard ceiling on items returned from one `/Items` query (safety bound on
/// memory for a no-`Limit` query against a huge library; clients paginate).
const MAX_PAGE: i64 = 10_000;

/// The columns selected into `ItemRecord`. `child_count` is only computed for
/// folders (NULL otherwise) to keep leaf-item listing cheap.
const ITEM_COLS: &str = "i.id, i.type AS item_type, i.media_type, i.path, i.name, \
     i.sort_name, i.overview, i.index_number, i.parent_index_number, i.production_year, \
     i.premiere_date, i.run_time_ticks, i.container, i.size, i.width, i.height, \
     i.official_rating, i.community_rating, i.original_title, i.genres, i.studios, \
     i.is_folder, i.parent_id, i.top_parent_id, i.series_id, \
     i.season_id, i.series_name, i.season_name, i.date_created, l.collection_type, \
     CASE WHEN i.is_folder = 1 \
       THEN (SELECT COUNT(*) FROM items c WHERE c.parent_id = i.id) ELSE NULL END AS child_count";

/// Filter for an `/Items` query.
#[derive(Debug, Default)]
pub struct ListFilter {
    pub parent_id: Option<String>,
    pub recursive: bool,
    pub include_types: Vec<String>,
    pub exclude_types: Vec<String>,
    pub search_term: Option<String>,
    pub sort_by: Option<String>,
    pub sort_descending: bool,
    pub start_index: i64,
    pub limit: Option<i64>,
    /// Per-user library ACL. `None` ⇒ no restriction (all-folders user).
    /// `Some(list)` ⇒ only items whose `top_parent_id` is in `list`; `Some(empty)`
    /// matches nothing (a user with zero enabled libraries sees no items).
    pub allowed_libraries: Option<Vec<String>>,
}

/// Append a per-user library ACL clause (`AND i.top_parent_id IN (...)`) to a
/// query that already has a WHERE. `None` adds nothing (all-folders user);
/// `Some(empty)` adds `AND 1 = 0` so the user with zero enabled libraries sees
/// nothing. Mirrors the `push_filter` ACL clause for the bespoke list queries
/// (latest / resume / next-up) that don't go through `ListFilter`.
fn push_allowed_libraries<'a>(
    qb: &mut sqlx::QueryBuilder<'a, sqlx::Sqlite>,
    allowed: Option<&'a [String]>,
) {
    if let Some(libs) = allowed {
        if libs.is_empty() {
            qb.push(" AND 1 = 0");
        } else {
            qb.push(" AND i.top_parent_id IN (");
            let mut sep = qb.separated(", ");
            for lib in libs {
                sep.push_bind(lib);
            }
            sep.push_unseparated(")");
        }
    }
}

/// Map a Jellyfin `SortBy` token to a safe ORDER BY fragment. Anything unknown
/// falls back to SortName, so user input never reaches the SQL string verbatim.
fn sort_order_clause(sort_by: Option<&str>, descending: bool) -> String {
    let dir = if descending { "DESC" } else { "ASC" };
    let col = match sort_by.map(|s| s.trim()) {
        Some(s) if s.eq_ignore_ascii_case("Random") => {
            return " ORDER BY RANDOM()".to_string();
        }
        Some(s) if s.eq_ignore_ascii_case("PremiereDate") => "i.premiere_date",
        Some(s) if s.eq_ignore_ascii_case("ProductionYear") => "i.production_year",
        Some(s) if s.eq_ignore_ascii_case("DateCreated") => "i.date_created",
        Some(s) if s.eq_ignore_ascii_case("CommunityRating") => "i.community_rating",
        Some(s) if s.eq_ignore_ascii_case("IndexNumber") => "i.index_number",
        // SortName, Name, or unknown → sort name.
        _ => "i.sort_name",
    };
    format!(" ORDER BY {col} COLLATE NOCASE {dir}, i.name COLLATE NOCASE ASC")
}

/// Append the JOIN (for recursive) + WHERE conditions shared by the data and
/// count queries. All values are bound; only allowlisted identifiers are pushed
/// as raw SQL.
fn push_filter<'a>(
    qb: &mut sqlx::QueryBuilder<'a, sqlx::Sqlite>,
    filter: &'a ListFilter,
    inc: &'a [String],
    exc: &'a [String],
) {
    if filter.recursive {
        if let Some(pid) = &filter.parent_id {
            qb.push(" JOIN ancestor_ids anc ON anc.item_id = i.id AND anc.ancestor_id = ");
            qb.push_bind(pid);
        }
    }
    qb.push(" WHERE 1 = 1");
    if !filter.recursive {
        match &filter.parent_id {
            Some(pid) => {
                qb.push(" AND i.parent_id = ");
                qb.push_bind(pid);
            }
            // No ParentId + non-recursive ⇒ the user's top-level items (the
            // library views / CollectionFolders, which scan gives parent_id NULL).
            // Jellyfin scopes to the root folder's children here; without this we
            // leak the whole flat item table, so clients that list "top level"
            // via bare /Items (e.g. Findroid's My media) show every movie/season
            // as a card instead of just the libraries.
            None => {
                qb.push(" AND i.parent_id IS NULL");
            }
        }
    }
    if !inc.is_empty() {
        qb.push(" AND i.type IN (");
        let mut sep = qb.separated(", ");
        for t in inc {
            sep.push_bind(t);
        }
        sep.push_unseparated(")");
    }
    if !exc.is_empty() {
        qb.push(" AND i.type NOT IN (");
        let mut sep = qb.separated(", ");
        for t in exc {
            sep.push_bind(t);
        }
        sep.push_unseparated(")");
    }
    if let Some(term) = &filter.search_term {
        // Escape LIKE metacharacters so a search for "50%" doesn't match
        // everything (and "_" doesn't act as a wildcard). The value is bound, so
        // this is about LIKE semantics, not injection.
        let escaped = term
            .replace('\\', "\\\\")
            .replace('%', "\\%")
            .replace('_', "\\_");
        qb.push(" AND i.name LIKE ");
        qb.push_bind(format!("%{escaped}%"));
        qb.push(" ESCAPE '\\'");
    }
    // Per-user library ACL (Jellyfin's IsVisible folder gate, in SQL). A
    // restricted user only sees items whose owning library is in the allow-list;
    // an empty allow-list matches nothing (`top_parent_id IN ()` is always false,
    // expressed here as a `1 = 0` guard so we never emit empty parens).
    if let Some(libs) = &filter.allowed_libraries {
        if libs.is_empty() {
            qb.push(" AND 1 = 0");
        } else {
            qb.push(" AND i.top_parent_id IN (");
            let mut sep = qb.separated(", ");
            for lib in libs {
                sep.push_bind(lib);
            }
            sep.push_unseparated(")");
        }
    }
}

/// `/Items` query: returns the matching item rows (paged) plus the total count
/// before paging.
pub async fn list_items(
    pool: &SqlitePool,
    filter: &ListFilter,
) -> Result<(Vec<ItemRecord>, i64), sqlx::Error> {
    let inc = valid_kinds(&filter.include_types);
    // The client asked for item types but every one was unknown — return empty
    // rather than dropping the filter (which would leak the whole library).
    if !filter.include_types.is_empty() && inc.is_empty() {
        return Ok((Vec::new(), 0));
    }
    let exc = valid_kinds(&filter.exclude_types);

    let mut count_qb = sqlx::QueryBuilder::<sqlx::Sqlite>::new("SELECT COUNT(*) FROM items i");
    push_filter(&mut count_qb, filter, &inc, &exc);
    let total: i64 = count_qb.build_query_scalar().fetch_one(pool).await?;

    let mut qb = sqlx::QueryBuilder::<sqlx::Sqlite>::new("SELECT ");
    qb.push(ITEM_COLS);
    qb.push(" FROM items i LEFT JOIN libraries l ON l.id = i.id");
    push_filter(&mut qb, filter, &inc, &exc);
    qb.push(sort_order_clause(
        filter.sort_by.as_deref(),
        filter.sort_descending,
    ));
    // Cap the page so a no-`Limit` query on a huge library can't load the whole
    // table into memory at once. `TotalRecordCount` still reports the true total,
    // so clients paginate with StartIndex for the rest.
    let effective_limit = filter.limit.map_or(MAX_PAGE, |n| n.clamp(0, MAX_PAGE));
    qb.push(" LIMIT ");
    qb.push_bind(effective_limit);
    qb.push(" OFFSET ");
    qb.push_bind(filter.start_index.max(0));

    let rows = qb.build_query_as::<ItemRecord>().fetch_all(pool).await?;
    Ok((rows, total))
}

/// The top-level library views (`/UserViews`): the CollectionFolder rows.
pub async fn library_views(pool: &SqlitePool) -> Result<Vec<ItemRecord>, sqlx::Error> {
    let sql = format!(
        "SELECT {ITEM_COLS} FROM items i LEFT JOIN libraries l ON l.id = i.id \
         WHERE i.type = 'CollectionFolder' ORDER BY i.sort_name COLLATE NOCASE ASC"
    );
    sqlx::query_as::<_, ItemRecord>(&sql).fetch_all(pool).await
}

/// Recently-added playable items (`/Users/{}/Items/Latest`). Non-folder items
/// (Movies + Episodes), newest first by `date_created`, optionally scoped to one
/// library via `top_parent_id`. Backs the Home screen's "Latest …" rows.
pub async fn latest_items(
    pool: &SqlitePool,
    parent_id: Option<&str>,
    allowed_libraries: Option<&[String]>,
    limit: i64,
) -> Result<Vec<ItemRecord>, sqlx::Error> {
    let mut qb = sqlx::QueryBuilder::<sqlx::Sqlite>::new("SELECT ");
    qb.push(ITEM_COLS);
    qb.push(" FROM items i LEFT JOIN libraries l ON l.id = i.id WHERE i.is_folder = 0");
    if let Some(pid) = parent_id {
        qb.push(" AND i.top_parent_id = ");
        qb.push_bind(pid);
    }
    push_allowed_libraries(&mut qb, allowed_libraries);
    qb.push(" ORDER BY i.date_created DESC, i.sort_name COLLATE NOCASE ASC LIMIT ");
    qb.push_bind(limit.clamp(0, MAX_PAGE));
    qb.build_query_as::<ItemRecord>().fetch_all(pool).await
}

/// A single item by id.
pub async fn get_item(pool: &SqlitePool, id: &str) -> Result<Option<ItemRecord>, sqlx::Error> {
    let sql = format!(
        "SELECT {ITEM_COLS} FROM items i LEFT JOIN libraries l ON l.id = i.id WHERE i.id = ?1"
    );
    sqlx::query_as::<_, ItemRecord>(&sql)
        .bind(id)
        .fetch_optional(pool)
        .await
}

/// Resolve `run_time_ticks` for a set of item ids in ONE query (used by SyncPlay
/// queue building, which must not fan out into one DB round-trip per item). Ids
/// with no row or a null runtime are simply absent from the map. The id list is
/// capped by the caller, so the `IN (…)` placeholder count stays well under the
/// SQLite host-parameter limit.
pub async fn run_time_ticks_for(
    pool: &SqlitePool,
    ids: &[String],
) -> Result<std::collections::HashMap<String, i64>, sqlx::Error> {
    if ids.is_empty() {
        return Ok(std::collections::HashMap::new());
    }
    let placeholders = std::iter::repeat_n("?", ids.len())
        .collect::<Vec<_>>()
        .join(",");
    let sql = format!("SELECT id, run_time_ticks FROM items WHERE id IN ({placeholders})");
    let mut q = sqlx::query_as::<_, (String, Option<i64>)>(&sql);
    for id in ids {
        q = q.bind(id);
    }
    let rows = q.fetch_all(pool).await?;
    Ok(rows
        .into_iter()
        .filter_map(|(id, rt)| rt.map(|v| (id, v)))
        .collect())
}

/// Resolve each item id to its owning library (`top_parent_id`) in ONE query.
/// Backs the SyncPlay per-user queue ACL (`Group.HasAccessToQueue`). An id absent
/// from the returned map is an unknown item — the caller treats that as no access,
/// matching Jellyfin's `GetItemById` returning null. A present key whose value is
/// `None` is a row with a NULL `top_parent_id` (a library row / orphan); the caller
/// resolves that via [`user_can_access_item`] (visible only to an all-folders user).
pub async fn top_parent_ids_for(
    pool: &SqlitePool,
    ids: &[String],
) -> Result<std::collections::HashMap<String, Option<String>>, sqlx::Error> {
    let mut map = std::collections::HashMap::new();
    if ids.is_empty() {
        return Ok(map);
    }
    // Dedup (the same item can be queued in many SyncPlay groups, so a `List`
    // union repeats ids) then query in chunks well under SQLite's 32766
    // host-parameter limit. Without this a large union would error mid-query and
    // the callers' fail-closed `unwrap_or_default()` would hide every group/item
    // from a restricted user — a silent ACL over-denial that scales with usage.
    let unique: std::collections::HashSet<&str> = ids.iter().map(String::as_str).collect();
    let unique: Vec<&str> = unique.into_iter().collect();
    const CHUNK: usize = 1000;
    for chunk in unique.chunks(CHUNK) {
        let placeholders = std::iter::repeat_n("?", chunk.len())
            .collect::<Vec<_>>()
            .join(",");
        let sql = format!("SELECT id, top_parent_id FROM items WHERE id IN ({placeholders})");
        let mut q = sqlx::query_as::<_, (String, Option<String>)>(&sql);
        for id in chunk {
            q = q.bind(*id);
        }
        for (id, top) in q.fetch_all(pool).await? {
            map.insert(id, top);
        }
    }
    Ok(map)
}

/// Seasons of a series, ordered by season number. `allowed_libraries` adds the
/// per-user ACL clause for defense-in-depth (the caller has already verified the
/// series itself is accessible).
pub async fn seasons(
    pool: &SqlitePool,
    series_id: &str,
    allowed_libraries: Option<&[String]>,
) -> Result<Vec<ItemRecord>, sqlx::Error> {
    let mut qb = sqlx::QueryBuilder::<sqlx::Sqlite>::new("SELECT ");
    qb.push(ITEM_COLS);
    qb.push(" FROM items i LEFT JOIN libraries l ON l.id = i.id WHERE i.series_id = ");
    qb.push_bind(series_id);
    qb.push(" AND i.type = 'Season'");
    push_allowed_libraries(&mut qb, allowed_libraries);
    qb.push(" ORDER BY i.index_number ASC, i.sort_name COLLATE NOCASE ASC");
    qb.build_query_as::<ItemRecord>().fetch_all(pool).await
}

/// Episodes of a series (optionally scoped to one season), in airing order.
/// `allowed_libraries` adds the per-user ACL clause for defense-in-depth.
pub async fn episodes(
    pool: &SqlitePool,
    series_id: &str,
    season_id: Option<&str>,
    allowed_libraries: Option<&[String]>,
) -> Result<Vec<ItemRecord>, sqlx::Error> {
    let mut qb = sqlx::QueryBuilder::<sqlx::Sqlite>::new("SELECT ");
    qb.push(ITEM_COLS);
    qb.push(" FROM items i LEFT JOIN libraries l ON l.id = i.id WHERE i.series_id = ");
    qb.push_bind(series_id);
    qb.push(" AND i.type = 'Episode'");
    if let Some(sid) = season_id {
        qb.push(" AND i.season_id = ");
        qb.push_bind(sid);
    }
    push_allowed_libraries(&mut qb, allowed_libraries);
    qb.push(
        " ORDER BY i.parent_index_number ASC, i.index_number ASC, i.sort_name COLLATE NOCASE ASC",
    );
    qb.build_query_as::<ItemRecord>().fetch_all(pool).await
}

/// Media streams for an item, ordered by stream index.
pub async fn streams(pool: &SqlitePool, item_id: &str) -> Result<Vec<StreamRecord>, sqlx::Error> {
    sqlx::query_as::<_, StreamRecord>(
        "SELECT * FROM media_streams WHERE item_id = ?1 ORDER BY stream_index ASC",
    )
    .bind(item_id)
    .fetch_all(pool)
    .await
}

/// A `media_streams` row carrying its owning `item_id` for batched grouping.
#[derive(sqlx::FromRow)]
struct StreamWithItem {
    item_id: String,
    #[sqlx(flatten)]
    rec: StreamRecord,
}

/// Batch-load media streams for a set of items (one query, grouped by item id) so
/// a browse page with `Fields=MediaSources` doesn't issue a stream query per row
/// (the N+1 that let one authed request fan out to thousands of serial queries).
/// Mirrors `images_for_items`. The id set is page-bounded (≤ `MAX_PAGE`), so it
/// stays under SQLite's host-parameter limit.
pub async fn streams_for_items(
    pool: &SqlitePool,
    ids: &[String],
) -> Result<std::collections::HashMap<String, Vec<StreamRecord>>, sqlx::Error> {
    let mut map: std::collections::HashMap<String, Vec<StreamRecord>> =
        std::collections::HashMap::new();
    if ids.is_empty() {
        return Ok(map);
    }
    let mut qb =
        sqlx::QueryBuilder::<sqlx::Sqlite>::new("SELECT * FROM media_streams WHERE item_id IN (");
    let mut sep = qb.separated(", ");
    for id in ids {
        sep.push_bind(id);
    }
    sep.push_unseparated(") ORDER BY item_id ASC, stream_index ASC");
    let rows = qb
        .build_query_as::<StreamWithItem>()
        .fetch_all(pool)
        .await?;
    for r in rows {
        map.entry(r.item_id).or_default().push(r.rec);
    }
    Ok(map)
}

// ── UserData / play state ───────────────────────────────────────────────────

/// One `user_data` row. A missing row is equivalent to `unplayed(item_id)`, so
/// callers can treat "no row" and "zeroed row" identically.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct UserDataRow {
    pub item_id: String,
    pub playback_position_ticks: i64,
    pub play_count: i32,
    pub is_favorite: bool,
    pub played: bool,
    pub rating: Option<f64>,
    pub last_played_date: Option<String>,
    pub audio_stream_index: Option<i32>,
    pub subtitle_stream_index: Option<i32>,
}

impl UserDataRow {
    /// The default "never touched" state for an item.
    pub fn unplayed(item_id: &str) -> Self {
        UserDataRow {
            item_id: item_id.to_string(),
            playback_position_ticks: 0,
            play_count: 0,
            is_favorite: false,
            played: false,
            rating: None,
            last_played_date: None,
            audio_stream_index: None,
            subtitle_stream_index: None,
        }
    }
}

const USER_DATA_COLS: &str = "item_id, playback_position_ticks, play_count, is_favorite, \
     played, rating, last_played_date, audio_stream_index, subtitle_stream_index";

/// One item's play state for a user (None ⇒ unplayed).
pub async fn get_user_data(
    pool: &SqlitePool,
    user_id: &str,
    item_id: &str,
) -> Result<Option<UserDataRow>, sqlx::Error> {
    let sql = format!("SELECT {USER_DATA_COLS} FROM user_data WHERE user_id = ?1 AND item_id = ?2");
    sqlx::query_as::<_, UserDataRow>(&sql)
        .bind(user_id)
        .bind(item_id)
        .fetch_optional(pool)
        .await
}

/// Play state for a batch of items (browse lists), keyed by item id. Items with
/// no row are simply absent from the map (caller fills `unplayed`).
pub async fn user_data_for_items(
    pool: &SqlitePool,
    user_id: &str,
    ids: &[String],
) -> Result<std::collections::HashMap<String, UserDataRow>, sqlx::Error> {
    if ids.is_empty() {
        return Ok(std::collections::HashMap::new());
    }
    let mut qb = sqlx::QueryBuilder::<sqlx::Sqlite>::new("SELECT ");
    qb.push(USER_DATA_COLS);
    qb.push(" FROM user_data WHERE user_id = ");
    qb.push_bind(user_id);
    qb.push(" AND item_id IN (");
    let mut sep = qb.separated(", ");
    for id in ids {
        sep.push_bind(id);
    }
    sep.push_unseparated(")");
    let rows = qb.build_query_as::<UserDataRow>().fetch_all(pool).await?;
    Ok(rows.into_iter().map(|r| (r.item_id.clone(), r)).collect())
}

/// Insert or replace a user's play state for an item (full-row write). The
/// playback-report path reads, applies `playstate::update_play_state`, then
/// writes back here, so favorite/rating survive a progress report.
pub async fn put_user_data(
    pool: &SqlitePool,
    user_id: &str,
    row: &UserDataRow,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO user_data \
         (user_id, item_id, playback_position_ticks, play_count, is_favorite, played, \
          rating, last_played_date, audio_stream_index, subtitle_stream_index) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10) \
         ON CONFLICT(user_id, item_id) DO UPDATE SET \
           playback_position_ticks = excluded.playback_position_ticks, \
           play_count = excluded.play_count, \
           is_favorite = excluded.is_favorite, \
           played = excluded.played, \
           rating = excluded.rating, \
           last_played_date = excluded.last_played_date, \
           audio_stream_index = excluded.audio_stream_index, \
           subtitle_stream_index = excluded.subtitle_stream_index",
    )
    .bind(user_id)
    .bind(&row.item_id)
    .bind(row.playback_position_ticks)
    .bind(row.play_count)
    .bind(row.is_favorite)
    .bind(row.played)
    .bind(row.rating)
    .bind(&row.last_played_date)
    .bind(row.audio_stream_index)
    .bind(row.subtitle_stream_index)
    .execute(pool)
    .await
    .map(|_| ())
}

/// Continue-watching / Resume row: a user's in-progress leaf items
/// (`playback_position_ticks > 0 AND played = 0`), newest first, optionally
/// scoped to one library by `top_parent_id`.
pub async fn resume_items(
    pool: &SqlitePool,
    user_id: &str,
    parent_id: Option<&str>,
    allowed_libraries: Option<&[String]>,
    limit: i64,
) -> Result<Vec<ItemRecord>, sqlx::Error> {
    let mut qb = sqlx::QueryBuilder::<sqlx::Sqlite>::new("SELECT ");
    qb.push(ITEM_COLS);
    qb.push(
        " FROM items i LEFT JOIN libraries l ON l.id = i.id \
         JOIN user_data ud ON ud.item_id = i.id AND ud.user_id = ",
    );
    qb.push_bind(user_id);
    qb.push(" WHERE ud.played = 0 AND ud.playback_position_ticks > 0 AND i.is_folder = 0");
    if let Some(pid) = parent_id {
        qb.push(" AND i.top_parent_id = ");
        qb.push_bind(pid);
    }
    push_allowed_libraries(&mut qb, allowed_libraries);
    qb.push(" ORDER BY ud.last_played_date DESC, i.sort_name COLLATE NOCASE ASC LIMIT ");
    qb.push_bind(limit.clamp(0, MAX_PAGE));
    qb.build_query_as::<ItemRecord>().fetch_all(pool).await
}

/// Next Up (`/Shows/NextUp`): for each series the user has watch history in
/// (most-recently-active first), the next episode to play — a faithful take on
/// Jellyfin's `GetNextUp`. Per series: an in-progress episode (resume it) wins;
/// otherwise the first unwatched episode after the last fully-played one. Series
/// the user has never started are excluded (Jellyfin's default).
pub async fn next_up_episodes(
    pool: &SqlitePool,
    user_id: &str,
    parent_id: Option<&str>,
    allowed_libraries: Option<&[String]>,
    limit: i64,
) -> Result<Vec<ItemRecord>, sqlx::Error> {
    // Series with watch history, ordered by most-recent activity. The per-user
    // library ACL is applied here on the episode rows that drive series
    // selection, so a restricted user never surfaces Next Up from a library they
    // can't see.
    let mut sq = sqlx::QueryBuilder::<sqlx::Sqlite>::new(
        "SELECT i.series_id FROM user_data ud JOIN items i ON i.id = ud.item_id \
         WHERE ud.user_id = ",
    );
    sq.push_bind(user_id);
    sq.push(
        " AND i.type = 'Episode' AND i.series_id IS NOT NULL \
         AND (ud.played = 1 OR ud.playback_position_ticks > 0)",
    );
    if let Some(pid) = parent_id {
        sq.push(" AND i.top_parent_id = ");
        sq.push_bind(pid);
    }
    push_allowed_libraries(&mut sq, allowed_libraries);
    sq.push(" GROUP BY i.series_id ORDER BY MAX(ud.last_played_date) DESC");
    let series: Vec<(String,)> = sq.build_query_as().fetch_all(pool).await?;

    let cap = limit.clamp(0, MAX_PAGE) as usize;
    let mut out = Vec::new();
    for (series_id,) in series {
        if out.len() >= cap {
            break;
        }
        // Episodes in air order with this user's play state. Not re-ACL'd: this
        // runs only for series the ACL-filtered outer query already cleared, and
        // the scanner pins every episode's `top_parent_id` to its series' library,
        // so an episode here is always in a library the user can see.
        let eps: Vec<(String, i64, i64)> = sqlx::query_as(
            "SELECT i.id, COALESCE(ud.played, 0), COALESCE(ud.playback_position_ticks, 0) \
             FROM items i LEFT JOIN user_data ud ON ud.item_id = i.id AND ud.user_id = ?1 \
             WHERE i.series_id = ?2 AND i.type = 'Episode' \
             ORDER BY i.parent_index_number ASC, i.index_number ASC, i.sort_name COLLATE NOCASE ASC",
        )
        .bind(user_id)
        .bind(&series_id)
        .fetch_all(pool)
        .await?;

        // Jellyfin `DetermineNextEpisode` (TVSeriesManager.cs:174): the episode
        // after the last *fully-played* one. `enableResumable` defaults true, so
        // an in-progress next episode is included (it also appears in the Resume
        // row — matching Jellyfin's default overlap). If nothing is fully played
        // yet but an episode is in progress, that started episode is the next-up
        // (you resume it). Keying off the last *played* (not the first
        // in-progress) avoids surfacing a stale early resume after a later
        // episode was finished.
        let next_id = if let Some(idx) = eps.iter().rposition(|(_, played, _)| *played != 0) {
            eps.get(idx + 1)
                .filter(|(_, played, _)| *played == 0)
                .map(|(id, _, _)| id.clone())
        } else {
            eps.iter()
                .find(|(_, played, pos)| *played == 0 && *pos > 0)
                .map(|(id, _, _)| id.clone())
        };

        if let Some(id) = next_id {
            if let Some(rec) = get_item(pool, &id).await? {
                out.push(rec);
            }
        }
    }
    Ok(out)
}

// ── Metadata + artwork write path ─────────────────────────────────────────────

/// Fields the metadata enricher writes back onto an item. Each `Some` overwrites
/// the column; `None` leaves the scanner's value intact (COALESCE semantics), so
/// a partial provider response never wipes structural data.
#[derive(Debug, Default)]
pub struct MetaUpdate {
    pub name: Option<String>,
    pub sort_name: Option<String>,
    pub clean_name: Option<String>,
    pub original_title: Option<String>,
    pub overview: Option<String>,
    pub premiere_date: Option<String>,
    pub production_year: Option<i32>,
    pub community_rating: Option<f64>,
    pub official_rating: Option<String>,
    /// Pre-serialized JSON arrays (the columns store JSON text).
    pub genres_json: Option<String>,
    pub studios_json: Option<String>,
}

/// Write enriched metadata onto an item (COALESCE so absent fields keep their
/// scanned value).
pub async fn update_item_metadata(
    pool: &SqlitePool,
    item_id: &str,
    m: &MetaUpdate,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE items SET \
           name = COALESCE(?2, name), sort_name = COALESCE(?3, sort_name), \
           clean_name = COALESCE(?4, clean_name), original_title = COALESCE(?5, original_title), \
           overview = COALESCE(?6, overview), premiere_date = COALESCE(?7, premiere_date), \
           production_year = COALESCE(?8, production_year), \
           community_rating = COALESCE(?9, community_rating), \
           official_rating = COALESCE(?10, official_rating), \
           genres = COALESCE(?11, genres), studios = COALESCE(?12, studios) \
         WHERE id = ?1",
    )
    .bind(item_id)
    .bind(&m.name)
    .bind(&m.sort_name)
    .bind(&m.clean_name)
    .bind(&m.original_title)
    .bind(&m.overview)
    .bind(&m.premiere_date)
    .bind(m.production_year)
    .bind(m.community_rating)
    .bind(&m.official_rating)
    .bind(&m.genres_json)
    .bind(&m.studios_json)
    .execute(pool)
    .await?;
    Ok(())
}

/// A person to attach to an item. `clean_name` keys the dedup (one `people` row
/// per distinct person, shared across items).
#[derive(Debug, Clone)]
pub struct PersonInsert {
    pub name: String,
    pub clean_name: String,
    pub role: String,
    pub person_type: String,
    pub sort_order: i64,
}

/// A stable 32-hex id derived from a kind-prefixed name. Used for person /
/// genre / studio ids that Jellyfin emits as opaque hashed GUIDs (clients only
/// use them to request `/Items/{id}/...`, so stability + hex-shape are all that
/// matter). Same name+kind always yields the same id (dedup + idempotency).
pub fn name_id(kind: &str, name: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(kind.as_bytes());
    h.update(b":");
    h.update(name.as_bytes());
    hex::encode(h.finalize())[..32].to_string()
}

/// Person id derived from the dedup key, so the same person across items
/// resolves to one `people` row (id ↔ clean_name is bijective, which also keeps
/// the `clean_name` unique index satisfied without a RETURNING round-trip).
fn person_id(clean_name: &str) -> String {
    name_id("person", clean_name)
}

/// Replace an item's cast/crew (delete map rows, upsert people, re-link).
pub async fn replace_people(
    pool: &SqlitePool,
    item_id: &str,
    people: &[PersonInsert],
) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM people_item_map WHERE item_id = ?1")
        .bind(item_id)
        .execute(pool)
        .await?;
    for p in people {
        if p.clean_name.is_empty() {
            continue;
        }
        let pid = person_id(&p.clean_name);
        sqlx::query(
            "INSERT INTO people (id, name, clean_name, person_type) VALUES (?1, ?2, ?3, ?4) \
             ON CONFLICT(id) DO UPDATE SET name = excluded.name, person_type = excluded.person_type",
        )
        .bind(&pid)
        .bind(&p.name)
        .bind(&p.clean_name)
        .bind(&p.person_type)
        .execute(pool)
        .await?;
        sqlx::query(
            "INSERT INTO people_item_map (item_id, people_id, role, person_type, sort_order) \
             VALUES (?1, ?2, ?3, ?4, ?5) \
             ON CONFLICT(item_id, people_id, role) DO UPDATE SET \
               person_type = excluded.person_type, sort_order = excluded.sort_order",
        )
        .bind(item_id)
        .bind(&pid)
        .bind(&p.role)
        .bind(&p.person_type)
        .bind(p.sort_order)
        .execute(pool)
        .await?;
    }
    Ok(())
}

/// An image row to store for an item.
#[derive(Debug, Clone)]
pub struct ImageInsert {
    pub image_type: String,
    pub image_index: i64,
    pub path: String,
    pub width: Option<i64>,
    pub height: Option<i64>,
    pub blurhash: Option<String>,
    pub date_modified: Option<String>,
}

/// Replace an item's images (delete-then-insert).
pub async fn replace_images(
    pool: &SqlitePool,
    item_id: &str,
    images: &[ImageInsert],
) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM item_images WHERE item_id = ?1")
        .bind(item_id)
        .execute(pool)
        .await?;
    for img in images {
        sqlx::query(
            "INSERT INTO item_images \
               (id, item_id, image_type, image_index, path, width, height, blurhash, date_modified) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        )
        .bind(new_id())
        .bind(item_id)
        .bind(&img.image_type)
        .bind(img.image_index)
        .bind(&img.path)
        .bind(img.width)
        .bind(img.height)
        .bind(&img.blurhash)
        .bind(&img.date_modified)
        .execute(pool)
        .await?;
    }
    Ok(())
}

/// All provider ids for an item as a `{provider -> value}` map (for `ProviderIds`).
pub async fn providers_for_item(
    pool: &SqlitePool,
    item_id: &str,
) -> Result<std::collections::BTreeMap<String, String>, sqlx::Error> {
    let rows: Vec<(String, String)> =
        sqlx::query_as("SELECT provider_id, provider_value FROM item_providers WHERE item_id = ?1")
            .bind(item_id)
            .fetch_all(pool)
            .await?;
    Ok(rows.into_iter().collect())
}

/// Batch-load external provider ids for a set of items (one query, grouped by
/// item id). Mirrors `images_for_items`; avoids the per-row N+1 on
/// `Fields=ProviderIds`. Page-bounded id set, so under the host-parameter limit.
pub async fn providers_for_items(
    pool: &SqlitePool,
    ids: &[String],
) -> Result<
    std::collections::HashMap<String, std::collections::BTreeMap<String, String>>,
    sqlx::Error,
> {
    let mut map: std::collections::HashMap<String, std::collections::BTreeMap<String, String>> =
        std::collections::HashMap::new();
    if ids.is_empty() {
        return Ok(map);
    }
    let mut qb = sqlx::QueryBuilder::<sqlx::Sqlite>::new(
        "SELECT item_id, provider_id, provider_value FROM item_providers WHERE item_id IN (",
    );
    let mut sep = qb.separated(", ");
    for id in ids {
        sep.push_bind(id);
    }
    sep.push_unseparated(")");
    let rows: Vec<(String, String, String)> = qb.build_query_as().fetch_all(pool).await?;
    for (item_id, pid, pval) in rows {
        map.entry(item_id).or_default().insert(pid, pval);
    }
    Ok(map)
}

/// Whether an item has been metadata-enriched, as a cheap idempotency signal:
/// it has an overview OR a Primary image. Both are written only by the enricher
/// (the structural scanner sets neither), so this stays true across refreshes even for a
/// matched item whose poster download failed — without re-hitting TMDB forever.
/// (A `Tmdb` provider alone is NOT a safe signal: the scanner writes one for
/// `[tmdbid-…]` path tags before any enrichment.)
pub async fn is_enriched(pool: &SqlitePool, item_id: &str) -> Result<bool, sqlx::Error> {
    let v: Option<i64> = sqlx::query_scalar(
        "SELECT CASE \
           WHEN i.overview IS NOT NULL AND i.overview != '' THEN 1 \
           WHEN EXISTS (SELECT 1 FROM item_images im \
                        WHERE im.item_id = i.id AND im.image_type = 'Primary' COLLATE NOCASE) THEN 1 \
           ELSE 0 END \
         FROM items i WHERE i.id = ?1",
    )
    .bind(item_id)
    .fetch_optional(pool)
    .await?;
    Ok(v == Some(1))
}

/// Look up a single provider id for an item (e.g. existing `Tmdb` from a path tag).
pub async fn get_provider(
    pool: &SqlitePool,
    item_id: &str,
    provider_id: &str,
) -> Result<Option<String>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT provider_value FROM item_providers WHERE item_id = ?1 AND provider_id = ?2",
    )
    .bind(item_id)
    .bind(provider_id)
    .fetch_optional(pool)
    .await
}

// ── Image read path ───────────────────────────────────────────────────────────

const IMAGE_COLS: &str =
    "item_id, image_type, image_index, path, width, height, blurhash, date_modified";

/// All images for one item, ordered for stable DTO output.
pub async fn images_for_item(
    pool: &SqlitePool,
    item_id: &str,
) -> Result<Vec<ImageRecord>, sqlx::Error> {
    let sql = format!(
        "SELECT {IMAGE_COLS} FROM item_images WHERE item_id = ?1 \
         ORDER BY image_type ASC, image_index ASC"
    );
    sqlx::query_as::<_, ImageRecord>(&sql)
        .bind(item_id)
        .fetch_all(pool)
        .await
}

/// Batch-load images for a set of items (one query, grouped by item id) so a
/// browse list doesn't issue an image query per row.
pub async fn images_for_items(
    pool: &SqlitePool,
    ids: &[String],
) -> Result<std::collections::HashMap<String, Vec<ImageRecord>>, sqlx::Error> {
    let mut map: std::collections::HashMap<String, Vec<ImageRecord>> =
        std::collections::HashMap::new();
    if ids.is_empty() {
        return Ok(map);
    }
    let mut qb = sqlx::QueryBuilder::<sqlx::Sqlite>::new("SELECT ");
    qb.push(IMAGE_COLS);
    qb.push(" FROM item_images WHERE item_id IN (");
    let mut sep = qb.separated(", ");
    for id in ids {
        sep.push_bind(id);
    }
    sep.push_unseparated(") ORDER BY image_type ASC, image_index ASC");
    let rows = qb.build_query_as::<ImageRecord>().fetch_all(pool).await?;
    for r in rows {
        map.entry(r.item_id.clone()).or_default().push(r);
    }
    Ok(map)
}

/// One specific stored image (item, type, index) for the serving route.
pub async fn find_image(
    pool: &SqlitePool,
    item_id: &str,
    image_type: &str,
    image_index: i64,
) -> Result<Option<ImageRecord>, sqlx::Error> {
    let sql = format!(
        "SELECT {IMAGE_COLS} FROM item_images \
         WHERE item_id = ?1 AND image_type = ?2 COLLATE NOCASE AND image_index = ?3"
    );
    sqlx::query_as::<_, ImageRecord>(&sql)
        .bind(item_id)
        .bind(image_type)
        .bind(image_index)
        .fetch_optional(pool)
        .await
}

/// Cast/crew for an item, in billing order.
pub async fn people_for_item(
    pool: &SqlitePool,
    item_id: &str,
) -> Result<Vec<PersonRecord>, sqlx::Error> {
    sqlx::query_as::<_, PersonRecord>(
        "SELECT m.people_id, p.name, m.role, m.person_type FROM people_item_map m \
         JOIN people p ON p.id = m.people_id WHERE m.item_id = ?1 \
         ORDER BY m.sort_order ASC, p.name COLLATE NOCASE ASC",
    )
    .bind(item_id)
    .fetch_all(pool)
    .await
}

/// A `PersonRecord` carrying its owning `item_id` for batched grouping.
#[derive(sqlx::FromRow)]
struct PersonWithItem {
    item_id: String,
    #[sqlx(flatten)]
    rec: PersonRecord,
}

/// Batch-load cast/crew for a set of items (one query, grouped by item id),
/// preserving each item's billing order. Mirrors `images_for_items`; avoids the
/// per-row N+1 on `Fields=People`. Page-bounded id set.
pub async fn people_for_items(
    pool: &SqlitePool,
    ids: &[String],
) -> Result<std::collections::HashMap<String, Vec<PersonRecord>>, sqlx::Error> {
    let mut map: std::collections::HashMap<String, Vec<PersonRecord>> =
        std::collections::HashMap::new();
    if ids.is_empty() {
        return Ok(map);
    }
    let mut qb = sqlx::QueryBuilder::<sqlx::Sqlite>::new(
        "SELECT m.item_id, m.people_id, p.name, m.role, m.person_type \
         FROM people_item_map m JOIN people p ON p.id = m.people_id WHERE m.item_id IN (",
    );
    let mut sep = qb.separated(", ");
    for id in ids {
        sep.push_bind(id);
    }
    sep.push_unseparated(") ORDER BY m.item_id ASC, m.sort_order ASC, p.name COLLATE NOCASE ASC");
    let rows = qb
        .build_query_as::<PersonWithItem>()
        .fetch_all(pool)
        .await?;
    for r in rows {
        map.entry(r.item_id).or_default().push(r.rec);
    }
    Ok(map)
}

// ── Display preferences (per-user, per-item, per-client) ──────────────────────

/// The non-key columns of `display_preferences`. Merges Jellyfin's
/// `DisplayPreferences` + `ItemDisplayPreferences` entities into one row. The
/// caller supplies the (user_id, item_id, client) key; this carries the values.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct DisplayPrefRow {
    pub index_by: Option<String>,
    pub show_backdrop: i64,
    pub show_sidebar: i64,
    pub scroll_direction: String,
    pub chromecast_version: String,
    pub enable_next_video_info_overlay: i64,
    pub skip_forward_length: i64,
    pub skip_backward_length: i64,
    pub dashboard_theme: Option<String>,
    pub tv_home: Option<String>,
    pub sort_by: String,
    pub sort_order: String,
    pub remember_indexing: i64,
    pub remember_sorting: i64,
    /// JSON array of `{Order,Type}` home sections.
    pub home_sections: String,
}

impl Default for DisplayPrefRow {
    /// The Jellyfin entity-constructor defaults (`DisplayPreferences.cs` +
    /// `ItemDisplayPreferences.cs`): the row returned when no preference has been
    /// stored yet for a (user,item,client).
    fn default() -> Self {
        Self {
            index_by: None,
            show_backdrop: 1,
            show_sidebar: 0,
            scroll_direction: "Horizontal".into(),
            chromecast_version: "Stable".into(),
            enable_next_video_info_overlay: 0,
            skip_forward_length: 30000,
            skip_backward_length: 10000,
            dashboard_theme: None,
            tv_home: None,
            sort_by: "SortName".into(),
            sort_order: "Ascending".into(),
            remember_indexing: 0,
            remember_sorting: 0,
            home_sections: "[]".into(),
        }
    }
}

const DISPLAY_PREF_COLS: &str = "index_by, show_backdrop, show_sidebar, scroll_direction, \
     chromecast_version, enable_next_video_info_overlay, skip_forward_length, \
     skip_backward_length, dashboard_theme, tv_home, sort_by, sort_order, \
     remember_indexing, remember_sorting, home_sections";

/// The stored display-preference row for one (user,item,client), or `None` when
/// nothing has been written yet (the caller then uses `DisplayPrefRow::default`).
pub async fn get_display_pref(
    pool: &SqlitePool,
    user_id: &str,
    item_id: &str,
    client: &str,
) -> Result<Option<DisplayPrefRow>, sqlx::Error> {
    let sql = format!(
        "SELECT {DISPLAY_PREF_COLS} FROM display_preferences \
         WHERE user_id = ?1 AND item_id = ?2 AND client = ?3"
    );
    sqlx::query_as::<_, DisplayPrefRow>(&sql)
        .bind(user_id)
        .bind(item_id)
        .bind(client)
        .fetch_optional(pool)
        .await
}

/// Insert or replace the display-preference row for one (user,item,client).
pub async fn upsert_display_pref(
    pool: &SqlitePool,
    user_id: &str,
    item_id: &str,
    client: &str,
    row: &DisplayPrefRow,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO display_preferences \
         (user_id, item_id, client, index_by, show_backdrop, show_sidebar, scroll_direction, \
          chromecast_version, enable_next_video_info_overlay, skip_forward_length, \
          skip_backward_length, dashboard_theme, tv_home, sort_by, sort_order, \
          remember_indexing, remember_sorting, home_sections) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18) \
         ON CONFLICT(user_id, item_id, client) DO UPDATE SET \
           index_by = excluded.index_by, \
           show_backdrop = excluded.show_backdrop, \
           show_sidebar = excluded.show_sidebar, \
           scroll_direction = excluded.scroll_direction, \
           chromecast_version = excluded.chromecast_version, \
           enable_next_video_info_overlay = excluded.enable_next_video_info_overlay, \
           skip_forward_length = excluded.skip_forward_length, \
           skip_backward_length = excluded.skip_backward_length, \
           dashboard_theme = excluded.dashboard_theme, \
           tv_home = excluded.tv_home, \
           sort_by = excluded.sort_by, \
           sort_order = excluded.sort_order, \
           remember_indexing = excluded.remember_indexing, \
           remember_sorting = excluded.remember_sorting, \
           home_sections = excluded.home_sections",
    )
    .bind(user_id)
    .bind(item_id)
    .bind(client)
    .bind(&row.index_by)
    .bind(row.show_backdrop)
    .bind(row.show_sidebar)
    .bind(&row.scroll_direction)
    .bind(&row.chromecast_version)
    .bind(row.enable_next_video_info_overlay)
    .bind(row.skip_forward_length)
    .bind(row.skip_backward_length)
    .bind(&row.dashboard_theme)
    .bind(&row.tv_home)
    .bind(&row.sort_by)
    .bind(&row.sort_order)
    .bind(row.remember_indexing)
    .bind(row.remember_sorting)
    .bind(&row.home_sections)
    .execute(pool)
    .await
    .map(|_| ())
}

/// All arbitrary custom prefs for a (user,item,client) as (key, value) pairs.
/// Values are nullable (Jellyfin's `Dictionary<string,string?>`).
pub async fn list_custom_display_prefs(
    pool: &SqlitePool,
    user_id: &str,
    item_id: &str,
    client: &str,
) -> Result<Vec<(String, Option<String>)>, sqlx::Error> {
    let rows: Vec<(String, Option<String>)> = sqlx::query_as(
        "SELECT pref_key, pref_value FROM custom_display_preferences \
         WHERE user_id = ?1 AND item_id = ?2 AND client = ?3 \
         ORDER BY pref_key ASC",
    )
    .bind(user_id)
    .bind(item_id)
    .bind(client)
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

/// Replace the custom prefs for a (user,item,client): delete-all-then-insert,
/// faithful to `DisplayPreferencesManager.SetCustomItemDisplayPreferences`. Done
/// in one transaction so a partial write can't leave a half-updated set.
pub async fn set_custom_display_prefs(
    pool: &SqlitePool,
    user_id: &str,
    item_id: &str,
    client: &str,
    prefs: &[(String, Option<String>)],
) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin().await?;
    sqlx::query(
        "DELETE FROM custom_display_preferences \
         WHERE user_id = ?1 AND item_id = ?2 AND client = ?3",
    )
    .bind(user_id)
    .bind(item_id)
    .bind(client)
    .execute(&mut *tx)
    .await?;
    for (key, value) in prefs {
        sqlx::query(
            "INSERT INTO custom_display_preferences \
             (user_id, item_id, client, pref_key, pref_value) VALUES (?1, ?2, ?3, ?4, ?5)",
        )
        .bind(user_id)
        .bind(item_id)
        .bind(client)
        .bind(key)
        .bind(value)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn video_range_sdr_default_and_hdr_detection() {
        let sdr = StreamRecord {
            stream_type: "Video".into(),
            color_transfer: Some("bt709".into()),
            ..Default::default()
        };
        assert_eq!(sdr.video_range(), ("SDR".into(), "SDR".into()));

        let none = StreamRecord {
            stream_type: "Video".into(),
            color_transfer: None,
            ..Default::default()
        };
        assert_eq!(none.video_range(), ("SDR".into(), "SDR".into()));

        let hdr10 = StreamRecord {
            stream_type: "Video".into(),
            color_transfer: Some("smpte2084".into()),
            ..Default::default()
        };
        assert_eq!(hdr10.video_range(), ("HDR".into(), "HDR10".into()));

        let hlg = StreamRecord {
            stream_type: "Video".into(),
            color_transfer: Some("arib-std-b67".into()),
            ..Default::default()
        };
        assert_eq!(hlg.video_range(), ("HDR".into(), "HLG".into()));
    }

    #[test]
    fn bitrate_derives_from_size_and_runtime() {
        // 78_577 bytes over 3.0s (30_000_000 ticks) ≈ 209.5 kbps.
        let rec = ItemRecord {
            size: Some(78_577),
            run_time_ticks: Some(30_000_000),
            ..Default::default()
        };
        assert_eq!(rec.bitrate(), Some(78_577 * 8 / 3));

        // Missing size/runtime → no bitrate; zero runtime → no div-by-zero.
        assert_eq!(ItemRecord::default().bitrate(), None);
        let zero = ItemRecord {
            size: Some(100),
            run_time_ticks: Some(0),
            ..Default::default()
        };
        assert_eq!(zero.bitrate(), None);
    }

    #[tokio::test]
    async fn top_parent_ids_for_maps_known_items_and_omits_unknown() {
        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        sqlx::migrate!("./migrations").run(&pool).await.unwrap();
        let now = "2026-01-01T00:00:00Z";
        for (id, tp) in [
            ("itemmovie", Some("libmovies")),
            ("itemorphan", None::<&str>),
        ] {
            sqlx::query(
                "INSERT INTO items (id, type, top_parent_id, date_created) \
                 VALUES (?1, 'Movie', ?2, ?3)",
            )
            .bind(id)
            .bind(tp)
            .bind(now)
            .execute(&pool)
            .await
            .unwrap();
        }
        let map = top_parent_ids_for(
            &pool,
            &[
                "itemmovie".into(),
                "itemorphan".into(),
                "itemmissing".into(),
            ],
        )
        .await
        .unwrap();
        // Known item → its owning library; a NULL top_parent → Some(None); an
        // unknown id is omitted (the SyncPlay ACL then treats it as no access).
        assert_eq!(map.get("itemmovie"), Some(&Some("libmovies".to_string())));
        assert_eq!(map.get("itemorphan"), Some(&None));
        assert!(!map.contains_key("itemmissing"));
        // Empty input short-circuits to an empty map (no query issued).
        assert!(top_parent_ids_for(&pool, &[]).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn top_parent_ids_for_chunks_large_union_and_dedups() {
        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        sqlx::migrate!("./migrations").run(&pool).await.unwrap();
        let now = "2026-01-01T00:00:00Z";
        // More items than the per-query CHUNK (1000) so resolution must span
        // multiple chunks — the L7 fix, so a large SyncPlay-`List` union can't
        // exceed SQLite's 32766 host-parameter limit and silently resolve to {}.
        let n = 2500usize;
        for i in 0..n {
            sqlx::query(
                "INSERT INTO items (id, type, top_parent_id, date_created) \
                 VALUES (?1, 'Movie', 'lib1', ?2)",
            )
            .bind(format!("itm{i}"))
            .bind(now)
            .execute(&pool)
            .await
            .unwrap();
        }
        // Pass each id twice to also exercise dedup (a shared queued item).
        let mut ids: Vec<String> = (0..n).map(|i| format!("itm{i}")).collect();
        ids.extend((0..n).map(|i| format!("itm{i}")));
        let map = top_parent_ids_for(&pool, &ids).await.unwrap();
        assert_eq!(
            map.len(),
            n,
            "every distinct id resolves across chunk boundaries"
        );
        assert_eq!(map.get("itm0"), Some(&Some("lib1".to_string())));
        assert_eq!(map.get("itm2499"), Some(&Some("lib1".to_string())));
    }

    #[tokio::test]
    async fn display_prefs_roundtrip_and_custom_delete_then_insert() {
        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        sqlx::migrate!("./migrations").run(&pool).await.unwrap();

        // No row yet → None (caller falls back to entity defaults).
        assert!(get_display_pref(&pool, "u1", "i1", "emby")
            .await
            .unwrap()
            .is_none());

        // Upsert then read back: the non-default fields survive a round-trip, and
        // a second upsert (ON CONFLICT) overwrites in place.
        let mut row = DisplayPrefRow {
            show_backdrop: 0,
            sort_by: "DateCreated".into(),
            sort_order: "Descending".into(),
            skip_forward_length: 20000,
            home_sections: r#"[{"Order":0,"Type":"resume"}]"#.into(),
            ..DisplayPrefRow::default()
        };
        upsert_display_pref(&pool, "u1", "i1", "emby", &row)
            .await
            .unwrap();
        let got = get_display_pref(&pool, "u1", "i1", "emby")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got.show_backdrop, 0);
        assert_eq!(got.sort_by, "DateCreated");
        assert_eq!(got.sort_order, "Descending");
        assert_eq!(got.skip_forward_length, 20000);
        assert_eq!(got.home_sections, r#"[{"Order":0,"Type":"resume"}]"#);

        row.sort_by = "SortName".into();
        upsert_display_pref(&pool, "u1", "i1", "emby", &row)
            .await
            .unwrap();
        let got = get_display_pref(&pool, "u1", "i1", "emby")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got.sort_by, "SortName");

        // set_custom is delete-then-insert: {a,b} → {b,c} leaves exactly {b,c}.
        set_custom_display_prefs(
            &pool,
            "u1",
            "i1",
            "emby",
            &[
                ("a".into(), Some("1".into())),
                ("b".into(), Some("2".into())),
            ],
        )
        .await
        .unwrap();
        set_custom_display_prefs(
            &pool,
            "u1",
            "i1",
            "emby",
            &[("b".into(), Some("20".into())), ("c".into(), None)],
        )
        .await
        .unwrap();
        let custom = list_custom_display_prefs(&pool, "u1", "i1", "emby")
            .await
            .unwrap();
        assert_eq!(
            custom,
            vec![
                ("b".to_string(), Some("20".to_string())),
                ("c".to_string(), None),
            ]
        );

        // A different (user,item,client) is isolated.
        assert!(list_custom_display_prefs(&pool, "u2", "i1", "emby")
            .await
            .unwrap()
            .is_empty());
    }

    #[tokio::test]
    async fn app_token_create_verify_scope_and_revoke() {
        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        // foreign_keys is ON by default for the connect-string pool only when set;
        // app_tokens has an FK to users, so make sure the two users exist first.
        sqlx::query("PRAGMA foreign_keys = ON")
            .execute(&pool)
            .await
            .unwrap();
        sqlx::migrate!("./migrations").run(&pool).await.unwrap();
        let u1 = create_user(&pool, "u1", hash_password("pw1"), false)
            .await
            .unwrap();
        let u2 = create_user(&pool, "u2", hash_password("pw2"), false)
            .await
            .unwrap();

        // Mint a token for u1.
        let token = "rfat_deadbeefcafef00d";
        let id = new_id();
        create_app_token(
            &pool,
            &id,
            &u1.id,
            &sha256_hex(token),
            "Living room TV",
            "2026-06-24T00:00:00.0000000Z",
        )
        .await
        .unwrap();

        // The right token for the right user verifies and stamps last_used_at.
        assert!(verify_app_token(&pool, &u1.id, token).await.unwrap());
        let listed = list_app_tokens(&pool, &u1.id).await.unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].name, "Living room TV");
        assert!(
            listed[0].last_used_at.is_some(),
            "verify should stamp last_used_at"
        );

        // A wrong token (right prefix-shape but not minted) does NOT verify.
        assert!(!verify_app_token(&pool, &u1.id, "rfat_not-a-real-token")
            .await
            .unwrap());

        // The token is scoped to its owner: u1's token does NOT verify for u2.
        assert!(!verify_app_token(&pool, &u2.id, token).await.unwrap());
        // u2 has no tokens.
        assert!(list_app_tokens(&pool, &u2.id).await.unwrap().is_empty());

        // u2 can't revoke u1's token (foreign id → false, token stays live).
        assert!(!revoke_app_token(&pool, &u2.id, &id).await.unwrap());
        assert!(verify_app_token(&pool, &u1.id, token).await.unwrap());

        // The owner revokes it: verify now fails, and the list drops it.
        assert!(revoke_app_token(&pool, &u1.id, &id).await.unwrap());
        assert!(!verify_app_token(&pool, &u1.id, token).await.unwrap());
        assert!(list_app_tokens(&pool, &u1.id).await.unwrap().is_empty());

        // Revoke is idempotent: a second revoke (already-revoked) → false.
        assert!(!revoke_app_token(&pool, &u1.id, &id).await.unwrap());
        // Revoking a missing id → false.
        assert!(!revoke_app_token(&pool, &u1.id, "nosuchid").await.unwrap());

        // revoke_all_app_tokens (the on-disable path): mint two fresh tokens for u1
        // + one for u2, revoke ALL of u1's at once → both u1 tokens die, u2's lives.
        for (i, t) in ["rfat_one", "rfat_two"].iter().enumerate() {
            create_app_token(
                &pool,
                &new_id(),
                &u1.id,
                &sha256_hex(t),
                &format!("dev{i}"),
                "2026-06-24T00:00:00.0000000Z",
            )
            .await
            .unwrap();
        }
        create_app_token(
            &pool,
            &new_id(),
            &u2.id,
            &sha256_hex("rfat_u2tok"),
            "u2 dev",
            "2026-06-24T00:00:00.0000000Z",
        )
        .await
        .unwrap();
        assert_eq!(list_app_tokens(&pool, &u1.id).await.unwrap().len(), 2);
        revoke_all_app_tokens(&pool, &u1.id).await.unwrap();
        assert!(list_app_tokens(&pool, &u1.id).await.unwrap().is_empty());
        assert!(!verify_app_token(&pool, &u1.id, "rfat_one").await.unwrap());
        assert!(!verify_app_token(&pool, &u1.id, "rfat_two").await.unwrap());
        // Scoped: u2's token is untouched.
        assert!(verify_app_token(&pool, &u2.id, "rfat_u2tok").await.unwrap());
    }
}
