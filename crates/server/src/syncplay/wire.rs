//! SyncPlay wire DTOs — faithful to Jellyfin's `MediaBrowser.Model/SyncPlay`.
//!
//! Two server→client WebSocket message types ride the WebSocket envelope
//! (`{MessageType, Data, MessageId}`, PascalCase): `SyncPlayCommand` (`Data` =
//! [`SendCommand`]) and `SyncPlayGroupUpdate` (`Data` = `GroupUpdate{GroupId,
//! Type, Data}` — the inner `Data` is *nested*). The wire traps, all honoured
//! here:
//! - every enum serializes as its **string name** (Jellyfin's
//!   `JsonStringEnumConverter`), never an int → the Rust enums carry exact
//!   PascalCase variant names and derive `Serialize`;
//! - `Guid`-typed fields are **dashless 32-hex** (Jellyfin's `JsonGuidConverter`
//!   "N" format, same shape as our item ids) — EXCEPT the two `GroupUpdate`
//!   payloads that C# builds from `Guid.ToString()` (a `string`, so the converter
//!   doesn't touch it), which are **dashed**;
//! - `SendCommand.PositionTicks` is omitted when null (`WhenWritingNull`);
//! - all `DateTime`s use [`jellyfin_datetime`] (ISO-8601, 7-digit fraction, `Z`).

use chrono::{DateTime, Utc};
use serde::{Serialize, Serializer};
use serde_json::{json, Value};

use crate::models::jellyfin_datetime;
use crate::session::message::envelope;

/// `SessionMessageType` names for the two SyncPlay frames.
pub const SYNC_PLAY_COMMAND: &str = "SyncPlayCommand";
pub const SYNC_PLAY_GROUP_UPDATE: &str = "SyncPlayGroupUpdate";

/// `Guid.Empty` in the dashless "N" form Jellyfin emits for an empty group id
/// (used by the `NotInGroup` / `GroupDoesNotExist` errors).
pub const EMPTY_GUID: &str = "00000000000000000000000000000000";

// ── Enums — serialize as their PascalCase name (JsonStringEnumConverter) ──────

/// `GroupStateType` (Idle=0, Waiting=1, Paused=2, Playing=3 — ordinal kept for
/// the in-engine state machine; only the *name* goes over the wire).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum GroupStateType {
    Idle,
    Waiting,
    Paused,
    Playing,
}

/// `SendCommandType` — the playback command carried by `SyncPlayCommand`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum SendCommandType {
    Unpause,
    Pause,
    Stop,
    Seek,
}

/// `PlaybackRequestType` — the `Reason` field of a `GroupStateUpdate` (the action
/// that triggered the state change). The full ordinal-faithful enum is kept for
/// the wire contract even though the state machine only ever emits a handful of
/// these as a `StateUpdate` reason (Unpause/Pause/Seek/Buffer/Ready).
#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum PlaybackRequestType {
    Play,
    SetPlaylistItem,
    RemoveFromPlaylist,
    MovePlaylistItem,
    Queue,
    Unpause,
    Pause,
    Stop,
    Seek,
    Buffer,
    Ready,
    NextItem,
    PreviousItem,
    SetRepeatMode,
    SetShuffleMode,
    Ping,
    IgnoreWait,
}

/// `PlayQueueUpdateReason` — why a `PlayQueueUpdate` was emitted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum PlayQueueUpdateReason {
    NewPlaylist,
    SetCurrentItem,
    RemoveItems,
    MoveItem,
    Queue,
    QueueNext,
    NextItem,
    PreviousItem,
    RepeatMode,
    ShuffleMode,
}

/// `GroupRepeatMode`. The `Repeat*` names are the on-the-wire enum values, so
/// the shared prefix is required (not a naming smell).
#[allow(clippy::enum_variant_names)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum GroupRepeatMode {
    RepeatOne,
    RepeatAll,
    RepeatNone,
}

/// `GroupShuffleMode` — whether the play queue is served in its sorted order or
/// a shuffled order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum GroupShuffleMode {
    Sorted,
    Shuffle,
}

// ── DTOs ─────────────────────────────────────────────────────────────────────

/// `SyncPlayQueueItem` — `{ItemId, PlaylistItemId}` (both dashless guids).
/// `PlaylistItemId` is server-assigned per queue entry, distinct from the library
/// `ItemId`; every client item-targeting request keys on `PlaylistItemId`.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct SyncPlayQueueItem {
    pub item_id: String,
    pub playlist_item_id: String,
}

/// `GroupInfoDto` — the `GroupJoined` payload + `New`/`List`/`Get` HTTP response.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct GroupInfoDto {
    pub group_id: String,
    pub group_name: String,
    pub state: GroupStateType,
    pub participants: Vec<String>,
    /// Pre-formatted via [`jellyfin_datetime`].
    pub last_updated_at: String,
}

/// `GroupStateUpdate` — the `StateUpdate` payload.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct GroupStateUpdate {
    pub state: GroupStateType,
    pub reason: PlaybackRequestType,
}

/// `PlayQueueUpdate` — the `PlayQueue` payload. Clients learn `PlaylistItemId`s
/// from here and echo them back in Buffer/Ready.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct PlayQueueUpdate {
    pub reason: PlayQueueUpdateReason,
    /// Pre-formatted via [`jellyfin_datetime`].
    pub last_update: String,
    pub playlist: Vec<SyncPlayQueueItem>,
    pub playing_item_index: i32,
    pub start_position_ticks: i64,
    pub is_playing: bool,
    pub shuffle_mode: GroupShuffleMode,
    pub repeat_mode: GroupRepeatMode,
}

/// `SendCommand` — the `SyncPlayCommand` payload. `When` is mutable (the Waiting
/// gate overrides it post-build), so it's a live `DateTime` formatted at
/// serialize time; `PositionTicks` is omitted when null.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct SendCommand {
    pub group_id: String,
    pub playlist_item_id: String,
    #[serde(serialize_with = "ser_dt")]
    pub when: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub position_ticks: Option<i64>,
    pub command: SendCommandType,
    #[serde(serialize_with = "ser_dt")]
    pub emitted_at: DateTime<Utc>,
}

fn ser_dt<S: Serializer>(dt: &DateTime<Utc>, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(&jellyfin_datetime(*dt))
}

// ── Envelope builders ────────────────────────────────────────────────────────

/// `SyncPlayCommand` — wraps a [`SendCommand`] in the WebSocket envelope.
pub fn sync_play_command(cmd: &SendCommand) -> String {
    envelope(
        SYNC_PLAY_COMMAND,
        serde_json::to_value(cmd).unwrap_or(Value::Null),
    )
}

/// `SyncPlayGroupUpdate` — wraps a `GroupUpdate{GroupId, Type, Data}` (note the
/// **nested** `Data`) in the WebSocket envelope.
pub fn sync_play_group_update(group_id: &str, update_type: &str, data: Value) -> String {
    let inner = json!({ "GroupId": group_id, "Type": update_type, "Data": data });
    envelope(SYNC_PLAY_GROUP_UPDATE, inner)
}

// `GroupUpdateType` names + typed constructors. The `Data` type per variant
// matches `GroupUpdate.cs`'s concrete subclasses exactly.

/// `GroupJoined` — `Data` = `GroupInfoDto`.
pub fn group_joined(group_id: &str, info: &GroupInfoDto) -> String {
    sync_play_group_update(
        group_id,
        "GroupJoined",
        serde_json::to_value(info).unwrap_or(Value::Null),
    )
}

/// `GroupLeft` — `Data` = the group id as a **dashed** string
/// (C# `GroupId.ToString()`), while the envelope's `GroupId` stays dashless.
pub fn group_left(group_id: &str) -> String {
    sync_play_group_update(group_id, "GroupLeft", json!(dashed(group_id)))
}

/// `UserJoined` — `Data` = username string.
pub fn user_joined(group_id: &str, user_name: &str) -> String {
    sync_play_group_update(group_id, "UserJoined", json!(user_name))
}

/// `UserLeft` — `Data` = username string.
pub fn user_left(group_id: &str, user_name: &str) -> String {
    sync_play_group_update(group_id, "UserLeft", json!(user_name))
}

/// `StateUpdate` — `Data` = `GroupStateUpdate`.
pub fn state_update(group_id: &str, update: &GroupStateUpdate) -> String {
    sync_play_group_update(
        group_id,
        "StateUpdate",
        serde_json::to_value(update).unwrap_or(Value::Null),
    )
}

/// `PlayQueue` — `Data` = `PlayQueueUpdate`.
pub fn play_queue(group_id: &str, update: &PlayQueueUpdate) -> String {
    sync_play_group_update(
        group_id,
        "PlayQueue",
        serde_json::to_value(update).unwrap_or(Value::Null),
    )
}

/// `NotInGroup` — error to a session that isn't in a group. `Guid.Empty` + `""`.
pub fn not_in_group() -> String {
    sync_play_group_update(EMPTY_GUID, "NotInGroup", json!(""))
}

/// `GroupDoesNotExist` — error on a join to a missing group. `Guid.Empty` + `""`.
pub fn group_does_not_exist() -> String {
    sync_play_group_update(EMPTY_GUID, "GroupDoesNotExist", json!(""))
}

/// `LibraryAccessDenied` — error when a user can't access the group's queue.
/// Wired but not emitted in v1 (per-item library-access is a permissive stub).
#[allow(dead_code)]
pub fn library_access_denied(group_id: &str) -> String {
    sync_play_group_update(group_id, "LibraryAccessDenied", json!(""))
}

/// Insert dashes into a 32-hex dashless guid → the 8-4-4-4-12 `Guid.ToString()`
/// form. Non-32-char input is returned verbatim (defensive).
pub fn dashed(hex: &str) -> String {
    if hex.len() != 32 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return hex.to_string();
    }
    format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enums_serialize_as_string_names() {
        assert_eq!(
            serde_json::to_value(GroupStateType::Waiting).unwrap(),
            json!("Waiting")
        );
        assert_eq!(
            serde_json::to_value(SendCommandType::Unpause).unwrap(),
            json!("Unpause")
        );
        assert_eq!(
            serde_json::to_value(PlaybackRequestType::IgnoreWait).unwrap(),
            json!("IgnoreWait")
        );
        assert_eq!(
            serde_json::to_value(PlayQueueUpdateReason::NewPlaylist).unwrap(),
            json!("NewPlaylist")
        );
        assert_eq!(
            serde_json::to_value(GroupShuffleMode::Sorted).unwrap(),
            json!("Sorted")
        );
        assert_eq!(
            serde_json::to_value(GroupRepeatMode::RepeatNone).unwrap(),
            json!("RepeatNone")
        );
    }

    #[test]
    fn command_envelope_is_pascalcase_nested_and_omits_null_ticks() {
        let now = DateTime::parse_from_rfc3339("2026-06-23T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let cmd = SendCommand {
            group_id: "g".into(),
            playlist_item_id: "p".into(),
            when: now,
            position_ticks: None,
            command: SendCommandType::Pause,
            emitted_at: now,
        };
        let v: Value = serde_json::from_str(&sync_play_command(&cmd)).unwrap();
        assert_eq!(v["MessageType"], "SyncPlayCommand");
        assert_eq!(v["Data"]["Command"], "Pause");
        assert_eq!(v["Data"]["GroupId"], "g");
        // When formats via jellyfin_datetime (…Z, 7-digit fraction).
        assert_eq!(v["Data"]["When"], "2026-06-23T00:00:00.0000000Z");
        // Null PositionTicks must be OMITTED, not serialized as null.
        assert!(
            v["Data"].get("PositionTicks").is_none(),
            "null PositionTicks omitted (WhenWritingNull)"
        );
        // ServerId is never on the wire.
        assert!(v.get("ServerId").is_none());
    }

    #[test]
    fn command_keeps_position_when_present() {
        let now = Utc::now();
        let cmd = SendCommand {
            group_id: "g".into(),
            playlist_item_id: "p".into(),
            when: now,
            position_ticks: Some(123),
            command: SendCommandType::Seek,
            emitted_at: now,
        };
        let v: Value = serde_json::from_str(&sync_play_command(&cmd)).unwrap();
        assert_eq!(v["Data"]["PositionTicks"], 123);
    }

    #[test]
    fn group_update_has_nested_data_and_string_type() {
        let info = GroupInfoDto {
            group_id: "abc".into(),
            group_name: "Movie Night".into(),
            state: GroupStateType::Idle,
            participants: vec!["kayos".into()],
            last_updated_at: "2026-06-23T00:00:00.0000000Z".into(),
        };
        let v: Value = serde_json::from_str(&group_joined("abc", &info)).unwrap();
        assert_eq!(v["MessageType"], "SyncPlayGroupUpdate");
        // The envelope Data IS the GroupUpdate; the GroupUpdate has its OWN Data.
        assert_eq!(v["Data"]["GroupId"], "abc");
        assert_eq!(v["Data"]["Type"], "GroupJoined");
        assert_eq!(v["Data"]["Data"]["GroupName"], "Movie Night");
        assert_eq!(v["Data"]["Data"]["State"], "Idle");
        assert_eq!(v["Data"]["Data"]["Participants"][0], "kayos");
    }

    #[test]
    fn errors_use_empty_guid_and_empty_string_data() {
        let v: Value = serde_json::from_str(&not_in_group()).unwrap();
        assert_eq!(v["Data"]["GroupId"], EMPTY_GUID);
        assert_eq!(v["Data"]["Type"], "NotInGroup");
        assert_eq!(v["Data"]["Data"], "");
        let v: Value = serde_json::from_str(&group_does_not_exist()).unwrap();
        assert_eq!(v["Data"]["Type"], "GroupDoesNotExist");
    }

    #[test]
    fn group_left_data_is_dashed_but_envelope_id_dashless() {
        let gid = "0f8fad5bd9cb469fa16570867728950e";
        let v: Value = serde_json::from_str(&group_left(gid)).unwrap();
        assert_eq!(v["Data"]["GroupId"], gid, "envelope GroupId stays dashless");
        assert_eq!(
            v["Data"]["Data"], "0f8fad5b-d9cb-469f-a165-70867728950e",
            "GroupLeft Data is the dashed Guid.ToString()"
        );
    }

    #[test]
    fn dashed_roundtrips_and_guards_bad_input() {
        assert_eq!(
            dashed("0f8fad5bd9cb469fa16570867728950e"),
            "0f8fad5b-d9cb-469f-a165-70867728950e"
        );
        assert_eq!(dashed("short"), "short");
        assert_eq!(dashed("zz8fad5bd9cb469fa16570867728950e").len(), 32);
    }
}
