//! The transcode *decision* engine: given a media source and a client's
//! `DeviceProfile`, decide direct-play vs direct-stream vs transcode and produce
//! the playback `StreamInfo` (incl. the transcode URL). Faithful port of
//! Jellyfin's `MediaBrowser.Model.Dlna.StreamBuilder` subset we need (video only;
//! no DLNA / audio-only / photo). The ffmpeg-arg generator builds the ffmpeg
//! args; the transcode serving path serves them.

pub mod conditions;
pub mod profile;
pub mod stream_builder;
pub mod stream_info;

pub use profile::{DeviceProfile, EncodingContext};
pub use stream_builder::{build_video_stream, PlaybackOptions};
pub use stream_info::{PlayMethod, StreamInfo};

use crate::db::{ItemRecord, StreamRecord};

/// The decision engine's lean view of one media source (built from an item +
/// its probed streams). Decoupled from the DB rows so the builder stays pure.
pub struct MediaSourceView {
    pub id: String,
    pub container: Option<String>,
    pub bitrate: Option<i64>,
    #[allow(dead_code)] // consumed by the transcode serving path (StartTimeTicks / seek clamping)
    pub run_time_ticks: Option<i64>,
    pub video: Option<VideoStreamView>,
    pub audio: Vec<AudioStreamView>,
}

pub struct VideoStreamView {
    pub codec: Option<String>,
    pub profile: Option<String>,
    pub level: Option<f64>,
    pub width: Option<i64>,
    pub height: Option<i64>,
    pub bit_depth: Option<i64>,
    pub ref_frames: Option<i64>,
    pub framerate: Option<f64>,
    pub is_interlaced: bool,
    /// Unknown for now (we don't compute PAR) — `None` satisfies `NotEquals true`.
    pub is_anamorphic: Option<bool>,
    pub range_type: Option<String>,
    pub codec_tag: Option<String>,
    pub bitrate: Option<i64>,
}

pub struct AudioStreamView {
    pub index: i32,
    pub codec: Option<String>,
    pub channels: Option<i64>,
    pub bitrate: Option<i64>,
    pub sample_rate: Option<i64>,
    pub bit_depth: Option<i64>,
    pub profile: Option<String>,
}

impl MediaSourceView {
    pub fn from_records(item: &ItemRecord, streams: &[StreamRecord]) -> Self {
        let video = streams
            .iter()
            .find(|s| s.stream_type == "Video")
            .map(|s| VideoStreamView {
                codec: s.codec.clone(),
                profile: s.profile.clone(),
                level: s.level,
                width: s.width,
                height: s.height,
                bit_depth: s.bit_depth,
                ref_frames: s.ref_frames,
                // Jellyfin's ReferenceFrameRate = AverageFrameRate ?? RealFrameRate.
                framerate: s.average_frame_rate.or(s.real_frame_rate),
                is_interlaced: s.is_interlaced != 0,
                is_anamorphic: None,
                range_type: Some(s.video_range().1),
                codec_tag: s.codec_tag.clone(),
                bitrate: s.bit_rate,
            });
        let audio = streams
            .iter()
            .filter(|s| s.stream_type == "Audio")
            .map(|s| AudioStreamView {
                index: s.stream_index as i32,
                codec: s.codec.clone(),
                channels: s.channels,
                bitrate: s.bit_rate,
                sample_rate: s.sample_rate,
                bit_depth: s.bit_depth,
                profile: s.profile.clone(),
            })
            .collect();
        MediaSourceView {
            id: item.id.clone(),
            container: item.container.clone(),
            bitrate: item.bitrate(),
            run_time_ticks: item.run_time_ticks,
            video,
            audio,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::conditions::{contains_container, is_condition_satisfied, PropVal, TranscodeReason};
    use super::profile::{DeviceProfile, EncodingContext, ProfileConditionType};
    use super::stream_builder::{build_video_stream, PlaybackOptions};
    use super::stream_info::PlayMethod;
    use super::*;

    // ---- ContainerHelper.ContainsContainer ----

    #[test]
    fn container_helper_semantics() {
        // empty/None profile supports everything
        assert!(contains_container(None, "mp4"));
        assert!(contains_container(Some(""), "mp4"));
        // comma list, case-insensitive
        assert!(contains_container(Some("mkv,mp4,webm"), "MP4"));
        assert!(!contains_container(Some("mkv,webm"), "mp4"));
        // negative list: "-mp3" means everything EXCEPT mp3
        assert!(!contains_container(Some("-mp3"), "mp3"));
        assert!(contains_container(Some("-mp3"), "aac"));
        // empty input ⇒ the negative-list answer
        assert!(contains_container(Some("-mp3"), ""));
        assert!(!contains_container(Some("mp4"), ""));
    }

    // ---- ConditionProcessor typed comparators ----

    #[test]
    fn condition_unknown_satisfies_unless_required() {
        use ProfileConditionType::LessThanEqual;
        // unknown (None) current value: satisfied when not required, failed when required
        assert!(is_condition_satisfied(
            LessThanEqual,
            "52",
            false,
            &PropVal::Float(None)
        ));
        assert!(!is_condition_satisfied(
            LessThanEqual,
            "52",
            true,
            &PropVal::Float(None)
        ));
    }

    #[test]
    fn condition_int_and_float_compare() {
        use ProfileConditionType::*;
        assert!(is_condition_satisfied(
            LessThanEqual,
            "52",
            false,
            &PropVal::Float(Some(40.0))
        ));
        assert!(!is_condition_satisfied(
            LessThanEqual,
            "52",
            false,
            &PropVal::Float(Some(60.0))
        ));
        assert!(is_condition_satisfied(
            LessThanEqual,
            "1920",
            false,
            &PropVal::Int(Some(1280))
        ));
        assert!(!is_condition_satisfied(
            LessThanEqual,
            "1920",
            false,
            &PropVal::Int(Some(3840))
        ));
        // unparseable expected ⇒ false (non-EqualsAny)
        assert!(!is_condition_satisfied(
            Equals,
            "abc",
            false,
            &PropVal::Int(Some(1))
        ));
    }

    #[test]
    fn condition_string_equals_any_ignorecase() {
        use ProfileConditionType::EqualsAny;
        let cur = PropVal::Str(Some("High".into()));
        assert!(is_condition_satisfied(
            EqualsAny,
            "high|main|baseline",
            false,
            &cur
        ));
        let cur = PropVal::Str(Some("high 10".into()));
        assert!(!is_condition_satisfied(EqualsAny, "high|main", false, &cur));
    }

    #[test]
    fn condition_bool_not_equals() {
        use ProfileConditionType::NotEquals;
        // IsInterlaced NotEquals true: a progressive stream (false) satisfies it
        assert!(is_condition_satisfied(
            NotEquals,
            "true",
            false,
            &PropVal::Bool(Some(false))
        ));
        assert!(!is_condition_satisfied(
            NotEquals,
            "true",
            false,
            &PropVal::Bool(Some(true))
        ));
    }

    #[test]
    fn condition_range_hdr10plus_satisfies_hdr10() {
        use ProfileConditionType::EqualsAny;
        let cur = PropVal::Range(Some("HDR10Plus".into()));
        assert!(is_condition_satisfied(
            EqualsAny,
            "SDR|HDR10|HLG",
            false,
            &cur
        ));
        let sdr = PropVal::Range(Some("SDR".into()));
        assert!(is_condition_satisfied(EqualsAny, "SDR", false, &sdr));
        let dovi = PropVal::Range(Some("DOVI".into()));
        assert!(!is_condition_satisfied(
            EqualsAny,
            "SDR|HDR10|HLG",
            false,
            &dovi
        ));
    }

    #[test]
    fn condition_range_notequals_hdr10_with_hdr10plus() {
        use ProfileConditionType::{Equals, NotEquals};
        // HDR10Plus vs `NotEquals HDR10`: Jellyfin degrades HDR10Plus→HDR10 but the
        // NotEquals still evaluates HDR10Plus != HDR10 = satisfied (no transcode).
        // (Regression guard for the inverted-degrade bug.)
        let cur = PropVal::Range(Some("HDR10Plus".into()));
        assert!(is_condition_satisfied(NotEquals, "HDR10", false, &cur));
        // Equals HDR10 against HDR10Plus IS satisfied (the degrade).
        let cur = PropVal::Range(Some("HDR10Plus".into()));
        assert!(is_condition_satisfied(Equals, "HDR10", false, &cur));
        // NotEquals SDR against HDR10Plus: HDR10Plus != SDR = satisfied.
        let cur = PropVal::Range(Some("HDR10Plus".into()));
        assert!(is_condition_satisfied(NotEquals, "SDR", false, &cur));
    }

    #[test]
    fn transcode_reason_names_round_trip() {
        let r =
            TranscodeReason::VIDEO_CODEC_NOT_SUPPORTED | TranscodeReason::CONTAINER_NOT_SUPPORTED;
        // bit order: Container(0) before VideoCodec(1)
        assert_eq!(r.names(), "ContainerNotSupported,VideoCodecNotSupported");
        assert_eq!(TranscodeReason::EMPTY.names(), "");
    }

    // ---- end-to-end decision against a Chrome-like profile ----

    fn chrome_profile() -> DeviceProfile {
        serde_json::from_str(
            r#"{
              "MaxStreamingBitrate": 120000000,
              "DirectPlayProfiles": [
                { "Container": "mp4,m4v", "Type": "Video", "VideoCodec": "h264,hevc,vp9,av1", "AudioCodec": "aac,mp3,opus,flac" },
                { "Container": "mkv", "Type": "Video", "VideoCodec": "h264,hevc,vp9,av1", "AudioCodec": "aac,mp3,opus,flac,ac3" }
              ],
              "TranscodingProfiles": [
                { "Container": "ts", "Type": "Video", "AudioCodec": "aac,mp3,mp2", "VideoCodec": "h264", "Context": "Streaming", "Protocol": "hls", "MaxAudioChannels": "2", "MinSegments": "2" }
              ],
              "CodecProfiles": [
                { "Type": "Video", "Codec": "h264", "Conditions": [
                  { "Condition": "NotEquals", "Property": "IsAnamorphic", "Value": "true", "IsRequired": false },
                  { "Condition": "EqualsAny", "Property": "VideoProfile", "Value": "high|main|baseline|constrained baseline", "IsRequired": false },
                  { "Condition": "EqualsAny", "Property": "VideoRangeType", "Value": "SDR", "IsRequired": false },
                  { "Condition": "LessThanEqual", "Property": "VideoLevel", "Value": "52", "IsRequired": false },
                  { "Condition": "NotEquals", "Property": "IsInterlaced", "Value": "true", "IsRequired": false }
                ] }
              ]
            }"#,
        )
        .unwrap()
    }

    fn opts() -> PlaybackOptions {
        PlaybackOptions {
            max_streaming_bitrate: None,
            audio_stream_index: None,
            subtitle_stream_index: None,
            context: EncodingContext::Streaming,
            play_session_id: "sess123".into(),
        }
    }

    fn h264_source(codec: &str, level: f64, vprofile: &str) -> MediaSourceView {
        MediaSourceView {
            id: "abc123".into(),
            container: Some("mp4".into()),
            bitrate: Some(5_000_000),
            run_time_ticks: Some(600_000_000),
            video: Some(VideoStreamView {
                codec: Some(codec.into()),
                profile: Some(vprofile.into()),
                level: Some(level),
                width: Some(1920),
                height: Some(1080),
                bit_depth: Some(8),
                ref_frames: Some(4),
                framerate: Some(23.976),
                is_interlaced: false,
                is_anamorphic: None,
                range_type: Some("SDR".into()),
                codec_tag: None,
                bitrate: Some(4_800_000),
            }),
            audio: vec![AudioStreamView {
                index: 1,
                codec: Some("aac".into()),
                channels: Some(2),
                bitrate: Some(160_000),
                sample_rate: Some(48_000),
                bit_depth: None,
                profile: Some("LC".into()),
            }],
        }
    }

    #[test]
    fn decide_direct_play_for_supported_h264() {
        let src = h264_source("h264", 40.0, "high");
        let info = build_video_stream(&src, &chrome_profile(), &opts());
        assert_eq!(info.play_method, PlayMethod::DirectPlay);
        assert!(info.is_direct_stream());
        // direct play → /videos/{id}/stream.mp4?...Static=true, no transcode reasons
        let url = info.to_url(Some("tok"), Some("dev"));
        assert!(url.starts_with("/videos/abc123/stream.mp4?"), "{url}");
        assert!(url.contains("Static=true"));
        assert!(url.contains("MediaSourceId=abc123"));
        assert!(url.contains("api_key=tok"));
        assert!(!url.contains("TranscodeReasons"));
        assert!(info.transcode_reasons.is_empty());
    }

    #[test]
    fn decide_transcode_for_unsupported_codec() {
        let src = h264_source("mpeg2video", 40.0, "main");
        let info = build_video_stream(&src, &chrome_profile(), &opts());
        assert_eq!(info.play_method, PlayMethod::Transcode);
        assert!(!info.is_direct_stream());
        // mpeg2video is not in any DirectPlayProfile VideoCodec list
        assert!(info
            .transcode_reasons
            .contains(TranscodeReason::VIDEO_CODEC_NOT_SUPPORTED));
        // HLS target → master.m3u8 + VideoCodec=h264
        let url = info.to_url(Some("tok"), Some("dev"));
        assert!(url.starts_with("/videos/abc123/master.m3u8?"), "{url}");
        assert!(url.contains("VideoCodec=h264"));
        assert!(url.contains("SegmentContainer=ts"));
        assert!(url.contains("TranscodeReasons=VideoCodecNotSupported"));
        assert!(url.contains("PlaySessionId=sess123"));
    }

    #[test]
    fn decide_transcode_for_level_too_high() {
        // h264 high but level 60 (> 52 cap) → transcode with VideoLevelNotSupported
        let src = h264_source("h264", 60.0, "high");
        let info = build_video_stream(&src, &chrome_profile(), &opts());
        assert_eq!(info.play_method, PlayMethod::Transcode);
        assert!(info
            .transcode_reasons
            .contains(TranscodeReason::VIDEO_LEVEL_NOT_SUPPORTED));
        // applied cap: h264-level=52 stream option emitted
        assert_eq!(
            info.stream_options.get("h264-level").map(String::as_str),
            Some("52")
        );
    }

    #[test]
    fn decide_transcode_for_bitrate_over_limit() {
        let mut src = h264_source("h264", 40.0, "high");
        src.bitrate = Some(200_000_000); // over the 120 Mbps cap
        let info = build_video_stream(&src, &chrome_profile(), &opts());
        assert_eq!(info.play_method, PlayMethod::Transcode);
        assert!(info
            .transcode_reasons
            .contains(TranscodeReason::CONTAINER_BITRATE_EXCEEDS_LIMIT));
    }

    #[test]
    fn negative_max_bitrate_does_not_panic() {
        // A hostile/garbage MaxStreamingBitrate (incl. i64::MIN) must not underflow
        // the video_bitrate math — it's treated as "no cap".
        let src = h264_source("mpeg2video", 40.0, "main");
        let mut o = opts();
        o.max_streaming_bitrate = Some(i64::MIN);
        let info = build_video_stream(&src, &chrome_profile(), &o);
        assert_eq!(info.play_method, PlayMethod::Transcode);
        assert!(info.video_bitrate.unwrap() >= 64_000);
    }

    #[test]
    fn to_url_percent_encodes_client_injection() {
        // A hostile TranscodingProfile VideoCodec (http ⇒ not HLS-filtered) and a
        // hostile DeviceId must not inject query separators into the TranscodingUrl.
        let profile: DeviceProfile = serde_json::from_str(
            r#"{ "DirectPlayProfiles": [],
                 "TranscodingProfiles": [ { "Container": "mp4", "Type": "Video", "VideoCodec": "h264&MaxHeight=1", "AudioCodec": "aac", "Context": "Streaming", "Protocol": "http" } ] }"#,
        )
        .unwrap();
        let src = h264_source("h264", 40.0, "high");
        let info = build_video_stream(&src, &profile, &opts());
        assert_eq!(info.play_method, PlayMethod::Transcode);
        let url = info.to_url(Some("tok"), Some("dev&x=1"));
        assert!(
            !url.contains("h264&MaxHeight=1"),
            "raw injection leaked: {url}"
        );
        assert!(!url.contains("dev&x=1"), "raw device_id leaked: {url}");
        assert!(url.contains("VideoCodec=h264%26MaxHeight%3D1"), "{url}");
        assert!(url.contains("DeviceId=dev%26x%3D1"), "{url}");
    }

    #[test]
    fn empty_profile_is_not_usable() {
        let p = DeviceProfile::default();
        assert!(!p.is_usable());
        assert!(chrome_profile().is_usable());
    }

    #[test]
    fn unusable_profile_parses_without_error() {
        // a rich/odd body with unknown enum values must not fail to deserialize
        let p: DeviceProfile = serde_json::from_str(
            r#"{ "Name": "Weird", "DirectPlayProfiles": [ { "Container": "mp4", "Type": "Frobnicate" } ],
                 "CodecProfiles": [ { "Type": "Quux", "Conditions": [ { "Condition": "Wat", "Property": "Glorp", "Value": "x" } ] } ] }"#,
        )
        .unwrap();
        assert_eq!(p.name.as_deref(), Some("Weird"));
    }
}
