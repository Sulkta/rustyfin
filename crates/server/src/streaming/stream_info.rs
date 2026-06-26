//! The decision result (`StreamInfo`) and its `ToUrl` query builder — the URL a
//! client calls back to actually fetch the (transcoded) stream. Port of
//! `MediaBrowser.Model.Dlna.StreamInfo` (the subset we emit). The query-key set,
//! casing, and order follow `StreamInfo.ToUrl` so the serving path can parse it back.

use std::collections::BTreeMap;

use super::conditions::TranscodeReason;
use super::profile::MediaStreamProtocol;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlayMethod {
    DirectPlay,
    DirectStream,
    Transcode,
}

/// Everything the decision produced for one chosen media source.
#[derive(Debug, Clone)]
pub struct StreamInfo {
    pub item_id: String,
    pub media_source_id: String,
    pub play_method: PlayMethod,
    pub sub_protocol: MediaStreamProtocol,
    pub container: String,
    pub video_codecs: Vec<String>,
    pub audio_codecs: Vec<String>,
    pub audio_stream_index: Option<i32>,
    pub subtitle_stream_index: Option<i32>,
    pub video_bitrate: Option<i64>,
    pub audio_bitrate: Option<i64>,
    pub audio_sample_rate: Option<i32>,
    pub max_width: Option<i32>,
    pub max_height: Option<i32>,
    pub max_framerate: Option<f64>,
    pub segment_container: Option<String>,
    pub segment_length: Option<i32>,
    pub min_segments: Option<i32>,
    pub transcoding_max_audio_channels: Option<i32>,
    pub require_avc: bool,
    pub require_non_anamorphic: bool,
    pub copy_timestamps: bool,
    pub enable_subtitles_in_manifest: bool,
    pub enable_mpegts_m2ts_mode: bool,
    pub estimate_content_length: bool,
    pub enable_audio_vbr_encoding: bool,
    /// Qualified `{codec}-{name}` options (e.g. `h264-level`, `h264-profile`).
    pub stream_options: BTreeMap<String, String>,
    pub transcode_reasons: TranscodeReason,
    pub play_session_id: String,
    pub start_position_ticks: i64,
}

impl StreamInfo {
    pub fn is_direct_stream(&self) -> bool {
        matches!(
            self.play_method,
            PlayMethod::DirectPlay | PlayMethod::DirectStream
        )
    }

    /// Build the playback URL the client calls back. HLS ⇒ `/videos/{id}/master.m3u8`;
    /// progressive ⇒ `/videos/{id}/stream.{container}`. Query keys/order follow
    /// Jellyfin's `StreamInfo.ToUrl`; `api_key` matches our query-token reader.
    pub fn to_url(&self, token: Option<&str>, device_id: Option<&str>) -> String {
        let is_hls = self.sub_protocol == MediaStreamProtocol::Hls;
        let path = if is_hls {
            format!("/videos/{}/master.m3u8", self.item_id)
        } else {
            format!("/videos/{}/stream.{}", self.item_id, self.container)
        };

        let mut q: Vec<(String, String)> = Vec::new();
        // Scope the borrow of `q` so it releases at the block's end (no explicit drop).
        {
            let mut push = |k: &str, v: String| q.push((k.to_string(), v));

            if let Some(d) = device_id {
                if !d.is_empty() {
                    push("DeviceId", d.to_string());
                }
            }
            push("MediaSourceId", self.media_source_id.clone());
            if self.is_direct_stream() {
                push("Static", "true".into());
            }
            if !self.video_codecs.is_empty() {
                push("VideoCodec", self.video_codecs.join(","));
            }
            if !self.audio_codecs.is_empty() {
                push("AudioCodec", self.audio_codecs.join(","));
            }
            if let Some(i) = self.audio_stream_index {
                push("AudioStreamIndex", i.to_string());
            }
            if let Some(i) = self.subtitle_stream_index {
                if i != -1 {
                    push("SubtitleStreamIndex", i.to_string());
                }
            }
            if let Some(v) = self.video_bitrate {
                push("VideoBitrate", v.to_string());
            }
            if let Some(v) = self.audio_bitrate {
                push("AudioBitrate", v.to_string());
            }
            if let Some(v) = self.audio_sample_rate {
                push("AudioSampleRate", v.to_string());
            }
            if let Some(v) = self.max_framerate {
                push("MaxFramerate", fmt_f64(v));
            }
            if let Some(v) = self.max_width {
                push("MaxWidth", v.to_string());
            }
            if let Some(v) = self.max_height {
                push("MaxHeight", v.to_string());
            }
            if is_hls {
                if let Some(c) = &self.segment_container {
                    push("SegmentContainer", c.clone());
                }
                if let Some(v) = self.segment_length {
                    push("SegmentLength", v.to_string());
                }
                if let Some(v) = self.min_segments {
                    push("MinSegments", v.to_string());
                }
            } else if self.start_position_ticks > 0 {
                push("StartTimeTicks", self.start_position_ticks.to_string());
            }
            if !self.play_session_id.is_empty() {
                push("PlaySessionId", self.play_session_id.clone());
            }
            if let Some(t) = token {
                if !t.is_empty() {
                    push("api_key", t.to_string());
                }
            }

            // Transcode-only params (Jellyfin gates these on !IsDirectStream).
            if !self.is_direct_stream() {
                if self.require_non_anamorphic {
                    push("RequireNonAnamorphic", "true".into());
                }
                if let Some(v) = self.transcoding_max_audio_channels {
                    push("TranscodingMaxAudioChannels", v.to_string());
                }
                if self.enable_subtitles_in_manifest {
                    push("EnableSubtitlesInManifest", "true".into());
                }
                if self.enable_mpegts_m2ts_mode {
                    push("EnableMpegtsM2TsMode", "true".into());
                }
                if self.estimate_content_length {
                    push("EstimateContentLength", "true".into());
                }
                if self.copy_timestamps {
                    push("CopyTimestamps", "true".into());
                }
                push("RequireAvc", bool_lower(self.require_avc).into());
                push(
                    "EnableAudioVbrEncoding",
                    bool_lower(self.enable_audio_vbr_encoding).into(),
                );
                // Qualified stream options (e.g. h264-level=41, h264-profile=high).
                // The option VALUES (and the target-codec in the keys) are the client's
                // own CodecProfile.Value strings — percent-encoding below neutralizes any
                // `&`/`#`/CRLF a hostile profile could use to smuggle extra query params.
                for (k, v) in &self.stream_options {
                    push(k, v.clone());
                }
                if !self.transcode_reasons.is_empty() {
                    push("TranscodeReasons", self.transcode_reasons.names());
                }
            }
        }

        // Percent-encode every key and value: most are server-generated and ASCII-safe
        // (so this is a no-op for them), but device_id, codec names, and stream-option
        // values flow from the client's DeviceProfile and must not be able to inject
        // query separators into the URL the serving path will parse back.
        let query = q
            .iter()
            .map(|(k, v)| format!("{}={}", enc(k), enc(v)))
            .collect::<Vec<_>>()
            .join("&");
        if query.is_empty() {
            path
        } else {
            format!("{path}?{query}")
        }
    }
}

/// Percent-encode a query key/value: pass through RFC 3986 unreserved chars
/// (`A-Z a-z 0-9 - _ . ~`), percent-escape everything else. No external dep —
/// the value set is small and this keeps the URL builder self-contained.
fn enc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// Format a framerate like .NET invariant culture: integral values keep no
/// decimals, fractional ones trim trailing zeros (23.976 stays, 24.0 → "24").
fn fmt_f64(v: f64) -> String {
    if v.fract() == 0.0 {
        format!("{}", v as i64)
    } else {
        let s = format!("{v:.3}");
        s.trim_end_matches('0').trim_end_matches('.').to_string()
    }
}

fn bool_lower(b: bool) -> &'static str {
    if b {
        "true"
    } else {
        "false"
    }
}
