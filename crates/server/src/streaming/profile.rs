//! Client `DeviceProfile` and its sub-profiles — the capability declaration a
//! client POSTs in the `/Items/{id}/PlaybackInfo` body. Faithful port of
//! `MediaBrowser.Model.Dlna.{DeviceProfile,DirectPlayProfile,TranscodingProfile,
//! CodecProfile,ContainerProfile,SubtitleProfile,ProfileCondition}` and the enums
//! they reference. DLNA-only fields (ResponseProfiles, album-art, etc.) are
//! dropped — we never speak UPnP.
//!
//! Everything deserializes permissively (PascalCase, `#[serde(default)]`,
//! `#[serde(other)]` fallbacks on client-controlled enums) so a rich/odd profile
//! from a real client degrades gracefully instead of 400-ing the whole request.

use serde::{Deserialize, Deserializer};

/// Jellyfin serializes many numeric profile fields as JSON *strings* (e.g.
/// `"MinSegments": "2"`) and tolerates either on read (`AllowReadingFromString`).
/// These helpers mirror that so a real client's profile parses.
#[derive(Deserialize)]
#[serde(untagged)]
enum NumOrStr {
    Num(i64),
    Str(String),
}

fn coerce(v: NumOrStr) -> Option<i64> {
    match v {
        NumOrStr::Num(n) => Some(n),
        NumOrStr::Str(s) => s.trim().parse().ok(),
    }
}

/// Lenient `i32` (string-or-number; unparseable ⇒ 0). For fields with a numeric default.
pub(crate) fn de_i32<'de, D: Deserializer<'de>>(d: D) -> Result<i32, D::Error> {
    Ok(NumOrStr::deserialize(d)?
        .pipe(coerce)
        .and_then(|n| i32::try_from(n).ok())
        .unwrap_or(0))
}

/// Lenient `Option<i64>` (string-or-number; null/unparseable ⇒ None).
pub(crate) fn de_opt_i64<'de, D: Deserializer<'de>>(d: D) -> Result<Option<i64>, D::Error> {
    Ok(Option::<NumOrStr>::deserialize(d)?.and_then(coerce))
}

/// Lenient `Option<i32>` (string-or-number; null/unparseable/out-of-range ⇒ None).
pub(crate) fn de_opt_i32<'de, D: Deserializer<'de>>(d: D) -> Result<Option<i32>, D::Error> {
    Ok(Option::<NumOrStr>::deserialize(d)?
        .and_then(coerce)
        .and_then(|n| i32::try_from(n).ok()))
}

trait Pipe: Sized {
    fn pipe<R>(self, f: impl FnOnce(Self) -> R) -> R {
        f(self)
    }
}
impl<T> Pipe for T {}

/// A client's declared playback capabilities. The 5 profile arrays + the bitrate
/// caps are all we consume; everything else in Jellyfin's `DeviceProfile` is DLNA.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct DeviceProfile {
    pub name: Option<String>,
    #[serde(default, deserialize_with = "de_opt_i64")]
    pub max_streaming_bitrate: Option<i64>,
    #[allow(dead_code)] // parsed for completeness; the static-context cap lands with the ffmpeg-arg generator
    #[serde(default, deserialize_with = "de_opt_i64")]
    pub max_static_bitrate: Option<i64>,
    pub direct_play_profiles: Vec<DirectPlayProfile>,
    pub transcoding_profiles: Vec<TranscodingProfile>,
    pub container_profiles: Vec<ContainerProfile>,
    pub codec_profiles: Vec<CodecProfile>,
    pub subtitle_profiles: Vec<SubtitleProfile>,
}

impl DeviceProfile {
    /// A profile with no direct-play AND no transcoding rules can't drive a
    /// meaningful decision — we fall back to the legacy direct-play offer. This is
    /// what keeps a bare/empty `PlaybackInfo` body behaving exactly as it does on
    /// the plain direct-play path (and matches real Jellyfin captured with no profile).
    pub fn is_usable(&self) -> bool {
        !self.direct_play_profiles.is_empty() || !self.transcoding_profiles.is_empty()
    }
}

/// What a client can play as-is (no remux/transcode).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct DirectPlayProfile {
    pub container: String,
    pub audio_codec: Option<String>,
    pub video_codec: Option<String>,
    #[serde(rename = "Type")]
    pub profile_type: DlnaProfileType,
}

/// What a client wants us to transcode *to* (the target container/codecs/protocol).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct TranscodingProfile {
    pub container: String,
    #[serde(rename = "Type")]
    pub profile_type: DlnaProfileType,
    pub video_codec: String,
    pub audio_codec: String,
    pub protocol: MediaStreamProtocol,
    pub estimate_content_length: bool,
    pub enable_mpegts_m2ts_mode: bool,
    pub copy_timestamps: bool,
    pub context: EncodingContext,
    pub enable_subtitles_in_manifest: bool,
    /// String in the wire schema (e.g. `"2"`); parse on demand via [`Self::max_audio_channels`].
    pub max_audio_channels: Option<String>,
    #[serde(default, deserialize_with = "de_i32")]
    pub min_segments: i32,
    #[serde(default, deserialize_with = "de_i32")]
    pub segment_length: i32,
    pub conditions: Vec<ProfileCondition>,
    #[serde(default = "default_true")]
    pub enable_audio_vbr_encoding: bool,
}

impl TranscodingProfile {
    pub fn max_audio_channels(&self) -> Option<i32> {
        self.max_audio_channels
            .as_deref()
            .and_then(|s| s.trim().parse().ok())
    }
}

fn default_true() -> bool {
    true
}

/// Codec-level constraints (the constraint table). `Conditions` must all be met or
/// the source transcodes; `ApplyConditions` gate whether this profile applies at all.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct CodecProfile {
    #[serde(rename = "Type")]
    pub codec_type: CodecType,
    pub codec: Option<String>,
    pub container: Option<String>,
    pub sub_container: Option<String>,
    pub conditions: Vec<ProfileCondition>,
    pub apply_conditions: Vec<ProfileCondition>,
}

/// Container-level constraints.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct ContainerProfile {
    #[serde(rename = "Type")]
    pub profile_type: DlnaProfileType,
    pub container: Option<String>,
    pub sub_container: Option<String>,
    pub conditions: Vec<ProfileCondition>,
}

/// Subtitle delivery rules. We honour only the force-transcode signal (a sub that
/// the client can't take externally/embedded forces the transcode path).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct SubtitleProfile {
    pub format: Option<String>,
    pub method: SubtitleDeliveryMethod,
    pub language: Option<String>,
    pub container: Option<String>,
}

/// One constraint: `Condition Property Value` (+ `IsRequired`). e.g.
/// `LessThanEqual VideoLevel "52"`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct ProfileCondition {
    pub condition: ProfileConditionType,
    pub property: ProfileConditionValue,
    pub value: String,
    /// Mirrors .NET JSON deserialization: absent ⇒ `default(bool)` = false (NOT
    /// the no-arg ctor's `true`). The `unknown ⇒ !IsRequired` rule leans on this.
    pub is_required: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
pub enum ProfileConditionType {
    #[default]
    Equals,
    NotEquals,
    LessThanEqual,
    GreaterThanEqual,
    EqualsAny,
    #[serde(other)]
    Unknown,
}

/// Every property a `ProfileCondition` can constrain. `15` is intentionally absent
/// in Jellyfin's enum (`(Is)Cabac` removed) — we just don't have that variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
pub enum ProfileConditionValue {
    AudioChannels,
    AudioBitrate,
    AudioProfile,
    Width,
    Height,
    Has64BitOffsets,
    PacketLength,
    VideoBitDepth,
    VideoBitrate,
    VideoFramerate,
    VideoLevel,
    VideoProfile,
    VideoTimestamp,
    IsAnamorphic,
    RefFrames,
    NumAudioStreams,
    NumVideoStreams,
    IsSecondaryAudio,
    VideoCodecTag,
    IsAvc,
    IsInterlaced,
    AudioSampleRate,
    AudioBitDepth,
    VideoRangeType,
    NumStreams,
    VideoRotation,
    #[default]
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
pub enum DlnaProfileType {
    #[default]
    Audio,
    Video,
    Photo,
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
pub enum CodecType {
    #[default]
    Video,
    VideoAudio,
    Audio,
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MediaStreamProtocol {
    #[default]
    Http,
    Hls,
    #[serde(other)]
    Unknown,
}

impl MediaStreamProtocol {
    /// The string form used in the `SubProtocol` wire field and to choose the URL
    /// suffix (`/master.m3u8` vs `/stream.{container}`).
    pub fn as_str(self) -> &'static str {
        match self {
            MediaStreamProtocol::Hls => "hls",
            _ => "http",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
pub enum EncodingContext {
    #[default]
    Streaming,
    Static,
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
pub enum SubtitleDeliveryMethod {
    #[default]
    Encode,
    Embed,
    External,
    Hls,
    Drop,
    #[serde(other)]
    Unknown,
}
