//! WebSocket message envelope + remote-control command DTOs.
//!
//! Faithful to Jellyfin's `WebSocketMessage<T>` wire format: a PascalCase
//! `{ "MessageType": "<type>", "Data": <data>, "MessageId": "<guid>" }`. The
//! `ServerId` property is `[JsonIgnore]` in the C#, so it is never emitted.
//! `MessageType` values are the `SessionMessageType` enum names (PascalCase).

use serde::Serialize;
use serde_json::{json, Value};

use super::SessionInfoDto;
use crate::dto::UserItemDataDto;

// ── SessionMessageType values we emit / accept (the enum-name strings) ────────
pub const FORCE_KEEP_ALIVE: &str = "ForceKeepAlive";
pub const KEEP_ALIVE: &str = "KeepAlive";
pub const SESSIONS: &str = "Sessions";
pub const SESSIONS_START: &str = "SessionsStart";
pub const SESSIONS_STOP: &str = "SessionsStop";
pub const USER_DATA_CHANGED: &str = "UserDataChanged";
pub const PLAY: &str = "Play";
pub const PLAYSTATE: &str = "Playstate";
pub const GENERAL_COMMAND: &str = "GeneralCommand";

/// Valid `PlayCommand` enum names (the wire form is the string, via
/// `JsonStringEnumConverter`).
pub const PLAY_COMMANDS: &[&str] = &[
    "PlayNow",
    "PlayNext",
    "PlayLast",
    "PlayInstantMix",
    "PlayShuffle",
];

/// Valid `PlaystateCommand` enum names.
pub const PLAYSTATE_COMMANDS: &[&str] = &[
    "Stop",
    "Pause",
    "Unpause",
    "NextTrack",
    "PreviousTrack",
    "Seek",
    "Rewind",
    "FastForward",
    "PlayPause",
];

/// Valid `GeneralCommandType` enum names (MediaBrowser.Model/Session/
/// GeneralCommandType.cs, in ordinal order).
pub const GENERAL_COMMANDS: &[&str] = &[
    "MoveUp",
    "MoveDown",
    "MoveLeft",
    "MoveRight",
    "PageUp",
    "PageDown",
    "PreviousLetter",
    "NextLetter",
    "ToggleOsd",
    "ToggleContextMenu",
    "Select",
    "Back",
    "TakeScreenshot",
    "SendKey",
    "SendString",
    "GoHome",
    "GoToSettings",
    "VolumeUp",
    "VolumeDown",
    "Mute",
    "Unmute",
    "ToggleMute",
    "SetVolume",
    "SetAudioStreamIndex",
    "SetSubtitleStreamIndex",
    "ToggleFullscreen",
    "DisplayContent",
    "GoToSearch",
    "DisplayMessage",
    "SetRepeatMode",
    "ChannelUp",
    "ChannelDown",
    "Guide",
    "ToggleStats",
    "PlayMediaSource",
    "PlayTrailers",
    "SetShuffleQueue",
    "PlayState",
    "PlayNext",
    "ToggleOsdMenu",
    "Play",
    "SetMaxStreamingBitrate",
    "SetPlaybackOrder",
];

/// Canonicalize a command name to its known casing (clients/proxies may vary the
/// case; the wire value clients match on is the canonical enum name).
pub fn canon_command(table: &[&'static str], c: &str) -> Option<&'static str> {
    table.iter().find(|v| v.eq_ignore_ascii_case(c)).copied()
}

/// Serialize an outbound envelope. `MessageId` is a fresh GUID per message,
/// matching `OutboundWebSocketMessage`. `pub(crate)` so the `syncplay` module can
/// build its `SyncPlayCommand` / `SyncPlayGroupUpdate` frames on the same wire
/// envelope instead of re-deriving the shape.
pub(crate) fn envelope(message_type: &str, data: Value) -> String {
    let msg = json!({
        "MessageType": message_type,
        "Data": data,
        "MessageId": new_message_id(),
    });
    // Serialization of a plain `serde_json::Value` is infallible.
    serde_json::to_string(&msg).unwrap_or_default()
}

fn new_message_id() -> String {
    uuid::Uuid::new_v4().to_string()
}

/// `ForceKeepAlive` — `Data` is the timeout in seconds. The server sends this to
/// prompt the client to reply with a `KeepAlive`.
pub fn force_keep_alive(timeout_secs: i32) -> String {
    envelope(FORCE_KEEP_ALIVE, json!(timeout_secs))
}

/// `KeepAlive` — the server's echo in response to an inbound `KeepAlive`
/// (Jellyfin `WebSocketConnection.SendKeepAliveResponse`). No data.
pub fn keep_alive() -> String {
    envelope(KEEP_ALIVE, Value::Null)
}

/// `Sessions` — the (per-recipient filtered) session list.
pub fn sessions(dtos: &[SessionInfoDto]) -> String {
    envelope(SESSIONS, serde_json::to_value(dtos).unwrap_or(Value::Null))
}

/// `UserDataChanged` — `Data` is `{ UserId, UserDataList }`.
pub fn user_data_changed(user_id: &str, list: &[UserItemDataDto]) -> String {
    let data = json!({
        "UserId": user_id,
        "UserDataList": serde_json::to_value(list).unwrap_or(Value::Null),
    });
    envelope(USER_DATA_CHANGED, data)
}

/// `PlayRequest` — pushed to a target session to start playback (Jellyfin
/// `PlayMessage`).
#[derive(Debug, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct PlayRequest {
    pub item_ids: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub start_position_ticks: Option<i64>,
    pub play_command: String,
    pub controlling_user_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subtitle_stream_index: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub audio_stream_index: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub media_source_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub start_index: Option<i32>,
}

pub fn play(req: &PlayRequest) -> String {
    envelope(PLAY, serde_json::to_value(req).unwrap_or(Value::Null))
}

/// `PlaystateRequest` — pushed to a target session (Pause/Seek/…).
#[derive(Debug, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct PlaystateRequest {
    pub command: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seek_position_ticks: Option<i64>,
    pub controlling_user_id: String,
}

pub fn playstate(req: &PlaystateRequest) -> String {
    envelope(PLAYSTATE, serde_json::to_value(req).unwrap_or(Value::Null))
}

/// `GeneralCommand` — pushed to a target session (volume, navigation, display
/// message, …).
#[derive(Debug, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct GeneralCommand {
    pub name: String,
    pub controlling_user_id: String,
    pub arguments: std::collections::BTreeMap<String, String>,
}

pub fn general_command(cmd: &GeneralCommand) -> String {
    envelope(
        GENERAL_COMMAND,
        serde_json::to_value(cmd).unwrap_or(Value::Null),
    )
}

/// A parsed inbound frame. Jellyfin's inbound envelope is the same shape; `Data`
/// is left as raw JSON (it's a string for the subscription messages).
#[derive(Debug, serde::Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Inbound {
    #[serde(default)]
    pub message_type: String,
    #[serde(default)]
    pub data: Value,
}

impl Inbound {
    pub fn parse(text: &str) -> Option<Inbound> {
        serde_json::from_str(text).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn envelope_is_pascalcase_with_message_id_and_no_server_id() {
        let s = force_keep_alive(60);
        let v: Value = serde_json::from_str(&s).unwrap();
        assert_eq!(v["MessageType"], "ForceKeepAlive");
        assert_eq!(v["Data"], 60);
        // MessageId is a fresh GUID (36-char hyphenated).
        assert_eq!(v["MessageId"].as_str().unwrap().len(), 36);
        // ServerId is [JsonIgnore] in the C# — must never appear on the wire.
        assert!(v.get("ServerId").is_none());
    }

    #[test]
    fn canon_command_is_case_insensitive_and_canonicalizes() {
        assert_eq!(canon_command(PLAY_COMMANDS, "playnow"), Some("PlayNow"));
        assert_eq!(canon_command(PLAYSTATE_COMMANDS, "PAUSE"), Some("Pause"));
        assert_eq!(
            canon_command(GENERAL_COMMANDS, "displaymessage"),
            Some("DisplayMessage")
        );
        assert_eq!(canon_command(PLAY_COMMANDS, "bogus"), None);
    }

    #[test]
    fn play_message_serializes_camelless_pascalcase() {
        let req = PlayRequest {
            item_ids: vec!["abc".into()],
            start_position_ticks: Some(100),
            play_command: "PlayNow".into(),
            controlling_user_id: "u1".into(),
            subtitle_stream_index: None,
            audio_stream_index: None,
            media_source_id: None,
            start_index: None,
        };
        let v: Value = serde_json::from_str(&play(&req)).unwrap();
        assert_eq!(v["MessageType"], "Play");
        assert_eq!(v["Data"]["ItemIds"][0], "abc");
        assert_eq!(v["Data"]["PlayCommand"], "PlayNow");
        assert_eq!(v["Data"]["ControllingUserId"], "u1");
    }

    #[test]
    fn inbound_parses_subscription_data_string() {
        let m = Inbound::parse(r#"{"MessageType":"SessionsStart","Data":"0,1500"}"#).unwrap();
        assert_eq!(m.message_type, "SessionsStart");
        assert_eq!(m.data.as_str(), Some("0,1500"));
        assert!(Inbound::parse("not json").is_none());
    }
}
