//! Wire DTOs, serialized in PascalCase to match the Jellyfin/Emby API exactly.
//!
//! Field names and shapes are taken from the Jellyfin 10.11.11 OpenAPI spec
//! (vendored at `spec/`). Nullable fields are emitted as `null` (not omitted) to
//! mirror Jellyfin's serializer, since some clients distinguish absent vs null.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::config::Config;
use crate::db::User;
use crate::state::AppState;

/// .NET `DateTime.MinValue` in round-trip ("O") format — what Jellyfin emits for
/// an unset but non-nullable date-time (e.g. `SessionInfoDto.LastPlaybackCheckIn`).
pub const JELLYFIN_MIN_DATE: &str = "0001-01-01T00:00:00.0000000Z";

/// Format a `DateTime<Utc>` exactly as Jellyfin's System.Text.Json serializer
/// does: ISO-8601 UTC with 7 fractional-second digits (.NET tick resolution) and
/// a `Z` suffix — e.g. `2026-06-22T15:40:14.3393512Z`. chrono's `to_rfc3339()`
/// instead emits a `+00:00` offset with 9 fractional digits; the strict ktor +
/// kotlinx-serialization client in the jellyfin SDK (Findroid) is pickier than
/// curl, so we mirror the canonical shape on every wire-facing timestamp.
pub fn jellyfin_datetime(dt: DateTime<Utc>) -> String {
    // 1 .NET tick = 100 ns ⇒ 7 fractional digits. subsec nanos is 0..=999_999_999
    // in normal time (a leap second can push it past that; clamp to keep 7 digits).
    let ticks = (dt.timestamp_subsec_nanos() / 100).min(9_999_999);
    format!("{}.{:07}Z", dt.format("%Y-%m-%dT%H:%M:%S"), ticks)
}

/// `jellyfin_datetime(Utc::now())`.
pub fn jellyfin_now() -> String {
    jellyfin_datetime(Utc::now())
}

/// `GET /System/Info/Public` — unauthenticated.
#[derive(Debug, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct PublicSystemInfo {
    pub local_address: Option<String>,
    pub server_name: String,
    pub version: String,
    pub product_name: String,
    pub operating_system: String,
    pub id: String,
    pub startup_wizard_completed: bool,
}

impl PublicSystemInfo {
    pub fn new(state: &AppState) -> Self {
        let c: &Config = &state.config;
        PublicSystemInfo {
            local_address: None,
            server_name: c.server_name.clone(),
            version: c.reported_version.clone(),
            product_name: c.product_name.clone(),
            operating_system: String::new(),
            id: state.server_id.clone(),
            startup_wizard_completed: true,
        }
    }
}

/// `GET /System/Info` — authenticated. Superset of `PublicSystemInfo`.
#[derive(Debug, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct SystemInfo {
    pub local_address: Option<String>,
    pub server_name: String,
    pub version: String,
    pub product_name: String,
    pub operating_system: String,
    pub id: String,
    pub startup_wizard_completed: bool,
    pub operating_system_display_name: String,
    pub package_name: Option<String>,
    pub has_pending_restart: bool,
    pub is_shutting_down: bool,
    pub supports_library_monitor: bool,
    pub web_socket_port_number: i32,
    pub completed_installations: Vec<serde_json::Value>,
    pub can_self_restart: bool,
    pub can_launch_web_browser: bool,
    pub program_data_path: Option<String>,
    pub web_path: Option<String>,
    pub items_by_name_path: Option<String>,
    pub cache_path: Option<String>,
    pub log_path: Option<String>,
    pub internal_metadata_path: Option<String>,
    pub transcoding_temp_path: Option<String>,
    pub cast_receiver_applications: Vec<serde_json::Value>,
    pub has_update_available: bool,
    pub encoder_location: Option<String>,
    pub system_architecture: String,
}

impl SystemInfo {
    pub fn new(state: &AppState) -> Self {
        let c: &Config = &state.config;
        SystemInfo {
            local_address: None,
            server_name: c.server_name.clone(),
            version: c.reported_version.clone(),
            product_name: c.product_name.clone(),
            operating_system: String::new(),
            id: state.server_id.clone(),
            startup_wizard_completed: true,
            operating_system_display_name: std::env::consts::OS.to_string(),
            package_name: None,
            has_pending_restart: false,
            is_shutting_down: false,
            supports_library_monitor: true,
            web_socket_port_number: i32::from(c.port),
            completed_installations: Vec::new(),
            can_self_restart: false,
            can_launch_web_browser: false,
            program_data_path: None,
            web_path: None,
            items_by_name_path: None,
            cache_path: None,
            log_path: None,
            internal_metadata_path: None,
            transcoding_temp_path: None,
            cast_receiver_applications: Vec::new(),
            has_update_available: false,
            encoder_location: None,
            system_architecture: std::env::consts::ARCH.to_string(),
        }
    }
}

/// Request body for `POST /Users/AuthenticateByName`.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct AuthenticateUserByName {
    pub username: Option<String>,
    #[serde(alias = "Password")]
    pub pw: Option<String>,
}

/// `AuthenticationResult` — returned by AuthenticateByName. The `session_info`
/// is the full [`crate::session::SessionInfoDto`]; a strict client (the
/// kotlinx-serialization jellyfin SDK that Findroid uses) throws on any missing
/// non-nullable field, so the same DTO that `GET /Sessions` returns is reused.
#[derive(Debug, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct AuthenticationResult {
    pub user: UserDto,
    pub session_info: crate::session::SessionInfoDto,
    pub access_token: String,
    pub server_id: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct UserDto {
    pub name: String,
    pub server_id: String,
    pub id: String,
    pub has_password: bool,
    pub has_configured_password: bool,
    pub has_configured_easy_password: bool,
    pub enable_auto_login: bool,
    pub last_login_date: Option<String>,
    pub last_activity_date: Option<String>,
    pub configuration: UserConfiguration,
    pub policy: UserPolicy,
}

impl UserDto {
    pub fn from_user(user: &User, server_id: &str) -> Self {
        UserDto {
            name: user.username.clone(),
            server_id: server_id.to_string(),
            id: user.id.clone(),
            has_password: user.has_password(),
            has_configured_password: user.has_password(),
            has_configured_easy_password: false,
            enable_auto_login: false,
            last_login_date: user.last_login_at.clone(),
            last_activity_date: user.last_activity_at.clone(),
            configuration: UserConfiguration::default(),
            policy: UserPolicy::from_user(user),
        }
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct UserConfiguration {
    pub audio_language_preference: Option<String>,
    pub play_default_audio_track: bool,
    pub subtitle_language_preference: String,
    pub display_missing_episodes: bool,
    pub grouped_folders: Vec<String>,
    pub subtitle_mode: String,
    pub display_collections_view: bool,
    pub enable_local_password: bool,
    pub ordered_views: Vec<String>,
    pub latest_items_excludes: Vec<String>,
    pub my_media_excludes: Vec<String>,
    pub hide_played_in_latest: bool,
    pub remember_audio_selections: bool,
    pub remember_subtitle_selections: bool,
    pub enable_next_episode_auto_play: bool,
    pub cast_receiver_id: Option<String>,
}

impl Default for UserConfiguration {
    fn default() -> Self {
        UserConfiguration {
            audio_language_preference: None,
            play_default_audio_track: true,
            subtitle_language_preference: String::new(),
            display_missing_episodes: false,
            grouped_folders: Vec::new(),
            subtitle_mode: "Default".to_string(),
            display_collections_view: false,
            enable_local_password: false,
            ordered_views: Vec::new(),
            latest_items_excludes: Vec::new(),
            my_media_excludes: Vec::new(),
            hide_played_in_latest: true,
            remember_audio_selections: true,
            remember_subtitle_selections: true,
            enable_next_episode_auto_play: true,
            cast_receiver_id: None,
        }
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct UserPolicy {
    pub is_administrator: bool,
    pub is_hidden: bool,
    pub enable_collection_management: bool,
    pub enable_subtitle_management: bool,
    pub enable_lyric_management: bool,
    pub is_disabled: bool,
    pub blocked_tags: Vec<String>,
    pub allowed_tags: Vec<String>,
    pub enable_user_preference_access: bool,
    pub access_schedules: Vec<serde_json::Value>,
    pub block_unrated_items: Vec<String>,
    pub enable_remote_control_of_other_users: bool,
    pub enable_shared_device_control: bool,
    pub enable_remote_access: bool,
    pub enable_live_tv_management: bool,
    pub enable_live_tv_access: bool,
    pub enable_media_playback: bool,
    pub enable_audio_playback_transcoding: bool,
    pub enable_video_playback_transcoding: bool,
    pub enable_playback_remuxing: bool,
    pub force_remote_source_transcoding: bool,
    pub enable_content_deletion: bool,
    pub enable_content_deletion_from_folders: Vec<String>,
    pub enable_content_downloading: bool,
    pub enable_sync_transcoding: bool,
    pub enable_media_conversion: bool,
    pub enabled_devices: Vec<String>,
    pub enable_all_devices: bool,
    pub enabled_channels: Vec<String>,
    pub enable_all_channels: bool,
    pub enabled_folders: Vec<String>,
    pub enable_all_folders: bool,
    pub invalid_login_attempt_count: i32,
    pub login_attempts_before_lockout: i32,
    pub max_active_sessions: i32,
    pub enable_public_sharing: bool,
    pub blocked_media_folders: Vec<String>,
    pub blocked_channels: Vec<String>,
    pub remote_client_bitrate_limit: i32,
    pub authentication_provider_id: String,
    pub password_reset_provider_id: String,
    pub sync_play_access: String,
}

impl UserPolicy {
    /// Build the wire `UserPolicy` from a stored user row. The enforced subset
    /// (`is_administrator`, `is_disabled`, `enable_all_folders`, `enabled_folders`,
    /// `sync_play_access`, `enable_remote_control_of_other_users`) is read from the
    /// DB; the rest of Jellyfin's `UserPolicy` is emitted as the same faithful
    /// defaults the client expects (admins gain management/deletion bits, the
    /// playback bits are on for everyone), so clients round-trip cleanly.
    pub fn from_user(user: &User) -> Self {
        let is_admin = user.is_admin();
        UserPolicy {
            is_administrator: is_admin,
            is_hidden: false,
            enable_collection_management: is_admin,
            enable_subtitle_management: is_admin,
            enable_lyric_management: is_admin,
            is_disabled: user.is_disabled(),
            blocked_tags: Vec::new(),
            allowed_tags: Vec::new(),
            enable_user_preference_access: true,
            access_schedules: Vec::new(),
            block_unrated_items: Vec::new(),
            enable_remote_control_of_other_users: user.enable_remote_control_of_other_users(),
            enable_shared_device_control: true,
            enable_remote_access: true,
            enable_live_tv_management: false,
            enable_live_tv_access: false,
            enable_media_playback: true,
            enable_audio_playback_transcoding: true,
            enable_video_playback_transcoding: true,
            enable_playback_remuxing: true,
            force_remote_source_transcoding: false,
            enable_content_deletion: is_admin,
            enable_content_deletion_from_folders: Vec::new(),
            enable_content_downloading: true,
            enable_sync_transcoding: true,
            enable_media_conversion: is_admin,
            enabled_devices: Vec::new(),
            enable_all_devices: true,
            enabled_channels: Vec::new(),
            enable_all_channels: true,
            enabled_folders: user.enabled_folder_ids(),
            enable_all_folders: user.enable_all_folders(),
            invalid_login_attempt_count: 0,
            login_attempts_before_lockout: -1,
            max_active_sessions: 0,
            enable_public_sharing: true,
            blocked_media_folders: Vec::new(),
            blocked_channels: Vec::new(),
            remote_client_bitrate_limit: 0,
            // Match Jellyfin's default provider ids so clients that echo them back
            // (e.g. on user-update) round-trip cleanly.
            authentication_provider_id:
                "Jellyfin.Server.Implementations.Users.DefaultAuthenticationProvider".to_string(),
            password_reset_provider_id:
                "Jellyfin.Server.Implementations.Users.DefaultPasswordResetProvider".to_string(),
            // Emitted as the STRING enum name (Jellyfin's global
            // JsonStringEnumConverter), e.g. "CreateAndJoinGroups".
            sync_play_access: user.sync_play_access.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    #[test]
    fn jellyfin_datetime_matches_dotnet_round_trip_format() {
        // A fixed UTC instant with a sub-second component.
        let dt = Utc.with_ymd_and_hms(2026, 6, 22, 15, 40, 14).unwrap()
            + chrono::Duration::nanoseconds(339_351_200);
        let s = jellyfin_datetime(dt);
        // Exactly the shape Jellyfin's System.Text.Json serializer emits:
        // 7 fractional digits (.NET tick resolution) + 'Z', NO numeric offset.
        assert_eq!(s, "2026-06-22T15:40:14.3393512Z");
        assert!(s.ends_with('Z'));
        assert!(!s.contains('+'));
        // Fractional part is always 7 digits.
        let frac = s.split('.').nth(1).unwrap().trim_end_matches('Z');
        assert_eq!(frac.len(), 7);
    }

    #[test]
    fn jellyfin_datetime_zero_subsecond_still_seven_digits() {
        let dt = Utc.with_ymd_and_hms(2001, 1, 1, 0, 0, 0).unwrap();
        assert_eq!(jellyfin_datetime(dt), "2001-01-01T00:00:00.0000000Z");
    }

    #[test]
    fn min_date_constant_is_dotnet_min_value() {
        assert_eq!(JELLYFIN_MIN_DATE, "0001-01-01T00:00:00.0000000Z");
    }
}
