//! The pure serving logic that sits between the transcode *URL* (which
//! `StreamInfo::to_url` produced) and the ffmpeg *command* (`build_video_command`).
//! No I/O lives here: it parses the playback query back
//! into a resolved request, assembles the [`EncodingJob`], derives the on-disk
//! output paths, and renders the HLS master + variant playlists. The lifecycle
//! (spawn / kill / segment-wait) is in [`super::manager`]; the axum glue is in
//! `routes::videos`.
//!
//! Faithful to Jellyfin's `DynamicHlsController` / `DynamicHlsPlaylistGenerator`
//! / `StreamingHelpers.GetOutputFilePath` for the wire-facing bits clients parse
//! (playlist text, segment URLs, the equal-length segment math).

use std::collections::HashMap;

use md5::{Digest, Md5};

use super::ffmpeg::{EncoderPreset, EncodingJob, HwAccel, Protocol};
use crate::db::{ItemRecord, StreamRecord};

const TICKS_PER_SECOND: i64 = 10_000_000;

/// HLS endpoint prefix the variant playlist points its segment URLs at, relative
/// to `/Videos/{id}/main.m3u8` ⇒ resolves to `/Videos/{id}/hls1/main/{n}.{ext}`.
pub const HLS_ENDPOINT_PREFIX: &str = "hls1/main/";

/// Whether a request is the HLS or the progressive serving path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JobType {
    Hls,
    Progressive,
}

/// A transcode request parsed from the playback URL query (the `to_url` contract).
/// All client-controlled; numeric fields drop silently when unparseable and the
/// codec fields are allow-listed, so a hostile query can't smuggle ffmpeg args.
#[derive(Debug, Clone)]
pub struct TranscodeParams {
    /// Allow-listed target codecs (first comma token of the query value).
    pub video_codec: String,
    pub audio_codec: String,
    pub audio_stream_index: Option<i32>,
    pub video_bitrate: Option<i64>,
    pub audio_bitrate: Option<i64>,
    pub audio_sample_rate: Option<i32>,
    pub max_audio_channels: Option<i32>,
    pub max_width: Option<i32>,
    pub max_height: Option<i32>,
    pub max_framerate: Option<f64>,
    pub segment_container: String,
    pub segment_length: i32,
    pub start_time_ticks: i64,
    pub play_session_id: Option<String>,
    /// `{codec}-level` stream option (e.g. `h264-level=41`).
    pub level: Option<f64>,
    /// `{codec}-profile` stream option (e.g. `h264-profile=high`).
    pub profile: Option<String>,
}

/// Case-insensitive query lookup (clients vary the casing; our own `to_url`
/// emits PascalCase but be lenient).
fn q<'a>(params: &'a HashMap<String, String>, key: &str) -> Option<&'a str> {
    params
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(key))
        .map(|(_, v)| v.as_str())
        .filter(|v| !v.is_empty())
}

fn q_i64(params: &HashMap<String, String>, key: &str) -> Option<i64> {
    q(params, key).and_then(|v| v.parse().ok())
}
fn q_i32(params: &HashMap<String, String>, key: &str) -> Option<i32> {
    q(params, key).and_then(|v| v.parse().ok())
}
fn q_f64(params: &HashMap<String, String>, key: &str) -> Option<f64> {
    q(params, key).and_then(|v| v.parse().ok())
}

/// Allow-list the client's target video codec to a known encoder family. Unknown
/// (incl. anything a hostile profile injected) falls back to h264 — never reaches
/// ffmpeg verbatim.
fn norm_video_codec(raw: Option<&str>) -> String {
    let first = raw
        .and_then(|s| s.split(',').next())
        .unwrap_or("h264")
        .trim();
    match first.to_ascii_lowercase().as_str() {
        "h264" | "avc" => "h264",
        "hevc" | "h265" => "hevc",
        "av1" => "av1",
        "vp9" => "vp9",
        "copy" => "copy",
        _ => "h264",
    }
    .to_string()
}

fn norm_audio_codec(raw: Option<&str>) -> String {
    let first = raw
        .and_then(|s| s.split(',').next())
        .unwrap_or("aac")
        .trim();
    match first.to_ascii_lowercase().as_str() {
        "aac" => "aac",
        "ac3" => "ac3",
        "eac3" => "eac3",
        "mp3" => "mp3",
        "opus" => "opus",
        "flac" => "flac",
        "dts" => "dts",
        "vorbis" => "vorbis",
        "copy" => "copy",
        _ => "aac",
    }
    .to_string()
}

/// Allow-list the segment container to `ts`/`mp4` (the two HLS forms we emit).
fn norm_segment_container(raw: Option<&str>) -> String {
    match raw.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        Some("mp4") | Some("fmp4") => "mp4",
        _ => "ts",
    }
    .to_string()
}

impl TranscodeParams {
    /// Parse from the decoded query map. `video_codec`/`audio_codec` are
    /// allow-listed; numbers that don't parse are dropped (treated as "unset").
    pub fn parse(params: &HashMap<String, String>) -> Self {
        let video_codec = norm_video_codec(q(params, "VideoCodec"));
        let audio_codec = norm_audio_codec(q(params, "AudioCodec"));
        // `{codec}-level` / `{codec}-profile` stream options (StreamInfo emits the
        // *target* codec in the key). Look them up by the resolved target codec.
        let level = q(params, &format!("{video_codec}-level")).and_then(|v| v.parse().ok());
        let profile = q(params, &format!("{video_codec}-profile")).map(|s| s.to_string());
        // SegmentLength clamps to a sane floor; jellyfin's transcode default is 3s.
        // (MediaSourceId / MinSegments are in the query but the VOD serving path
        // doesn't consume them — the item is resolved from the URL path, and VOD
        // playlists list every segment up front.)
        // Clamp to a sane window (jellyfin transcodes at 3–6s); the upper bound
        // caps segment size + memory and keeps seek/segment-count math bounded.
        let segment_length = q_i32(params, "SegmentLength")
            .filter(|v| *v > 0)
            .unwrap_or(3)
            .clamp(1, 30);
        TranscodeParams {
            video_codec,
            audio_codec,
            audio_stream_index: q_i32(params, "AudioStreamIndex"),
            // Clamp to a sane ceiling (200 Mbps) so a hostile client can't drive
            // `-bufsize (bitrate*2)` toward i64 overflow or hand ffmpeg an absurd
            // rate. Matches the `StreamInfo` cap; ffmpeg.rs also saturates.
            video_bitrate: q_i64(params, "VideoBitrate").filter(|v| *v > 0 && *v <= 200_000_000),
            // Same defensive ceiling as VideoBitrate (2 Mbps is well above any
            // real audio rate) so a hostile value can't reach ffmpeg unbounded.
            audio_bitrate: q_i64(params, "AudioBitrate").filter(|v| *v > 0 && *v <= 2_000_000),
            audio_sample_rate: q_i32(params, "AudioSampleRate").filter(|v| *v > 0),
            max_audio_channels: q_i32(params, "TranscodingMaxAudioChannels").filter(|v| *v > 0),
            max_width: q_i32(params, "MaxWidth").filter(|v| *v > 0),
            max_height: q_i32(params, "MaxHeight").filter(|v| *v > 0),
            max_framerate: q_f64(params, "MaxFramerate").filter(|v| *v > 0.0),
            segment_container: norm_segment_container(q(params, "SegmentContainer")),
            segment_length,
            start_time_ticks: q_i64(params, "StartTimeTicks")
                .filter(|v| *v > 0)
                .unwrap_or(0),
            play_session_id: q(params, "PlaySessionId").map(|s| s.to_string()),
            level,
            profile,
        }
    }
}

/// Is this a transcode request (vs a direct-play / static file request)?
///
/// Preserves the direct-play behaviour exactly: a `static=true` request, or a
/// bare `/Videos/{id}/stream[.x]` with no transcode indicators, is direct play.
/// We only transcode when the client did NOT ask for static AND the query carries
/// a transcode codec target — which our own `to_url` always emits for a
/// transcode offer. (Belt and suspenders against regressing existing clients.)
pub fn is_transcode_request(params: &HashMap<String, String>) -> bool {
    let static_true = q(params, "Static")
        .map(|v| v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    if static_true {
        return false;
    }
    q(params, "VideoCodec").is_some() || q(params, "AudioCodec").is_some()
}

/// The resolved on-disk paths for a job, derived from a stable key so every
/// segment request in a session maps to the same files (`StreamingHelpers
/// .GetOutputFilePath`: MD5(`{MediaPath}-{UserAgent}-{DeviceId}-{PlaySessionId}`)).
#[derive(Debug, Clone)]
pub struct OutputPaths {
    pub key: String,
    /// The playlist (HLS) or output file (progressive) full path.
    pub output_path: String,
    /// The `%d` segment-filename pattern passed to ffmpeg (HLS only).
    pub segment_pattern: String,
    /// Segment file extension without the dot (`ts` / `mp4`).
    pub segment_ext: String,
}

/// MD5 of the job-identity tuple — internal only (an on-disk filename), never sent
/// to the client, so the algorithm choice has no wire effect; MD5 matches
/// Jellyfin's `GetOutputFilePath` for parity.
pub fn output_key(
    media_path: &str,
    user_agent: &str,
    device_id: &str,
    play_session: &str,
) -> String {
    let mut h = Md5::new();
    h.update(format!("{media_path}-{user_agent}-{device_id}-{play_session}").as_bytes());
    hex::encode(h.finalize())
}

impl OutputPaths {
    /// HLS paths under `dir`: `{key}.m3u8` playlist + `{key}%d.{ext}` segments.
    pub fn hls(dir: &str, key: &str, segment_container: &str) -> Self {
        let ext = if segment_container.eq_ignore_ascii_case("mp4") {
            "mp4"
        } else {
            "ts"
        };
        OutputPaths {
            key: key.to_string(),
            output_path: format!("{dir}/{key}.m3u8"),
            segment_pattern: format!("{dir}/{key}%d.{ext}"),
            segment_ext: ext.to_string(),
        }
    }

    /// Progressive output: a single `{key}.{ext}` file ffmpeg grows.
    pub fn progressive(dir: &str, key: &str, container: &str) -> Self {
        let ext = container
            .trim()
            .trim_start_matches('.')
            .to_ascii_lowercase();
        let ext = if ext.is_empty() {
            "mp4".to_string()
        } else {
            ext
        };
        OutputPaths {
            key: key.to_string(),
            output_path: format!("{dir}/{key}.{ext}"),
            segment_pattern: String::new(),
            segment_ext: ext,
        }
    }

    /// Concrete file for segment index `n` (`-1` = the fMP4 init segment).
    pub fn segment_file(&self, dir: &str, n: i64) -> String {
        if n < 0 {
            // fMP4 init segment name jellyfin/ffmpeg derive: `{stem}-1.mp4`.
            format!("{dir}/{}-1.mp4", self.key)
        } else {
            format!("{dir}/{}{}.{}", self.key, n, self.segment_ext)
        }
    }
}

/// Inputs needed to assemble an [`EncodingJob`] beyond the parsed query: the DB
/// item + its streams, the resolved hw path, and the output paths.
pub struct JobBuild<'a> {
    pub params: &'a TranscodeParams,
    pub item: &'a ItemRecord,
    pub streams: &'a [StreamRecord],
    pub job_type: JobType,
    pub hwaccel: HwAccel,
    pub paths: &'a OutputPaths,
    /// HLS only: the URL segment index this ffmpeg invocation starts at. Becomes
    /// `-start_number`, so ffmpeg names its output files `{key}{N}.ts` with N ==
    /// the URL segment index (jellyfin parity — no offset math on serve).
    pub start_segment: i64,
    /// HLS only: the seek point (in ticks) for `-ss`, taken from the URL's
    /// per-segment cumulative `runtimeTicks` (jellyfin's `CurrentRuntimeTicks`).
    pub seek_ticks: i64,
}

/// Assemble the resolved [`EncodingJob`] from a parsed request + the source media.
pub fn build_encoding_job(b: &JobBuild) -> EncodingJob {
    let p = b.params;
    let video = b.streams.iter().find(|s| s.stream_type == "Video");
    // Chosen audio: the requested index, else the source default / first audio.
    let audio = p
        .audio_stream_index
        .and_then(|idx| {
            b.streams
                .iter()
                .find(|s| s.stream_type == "Audio" && s.stream_index as i32 == idx)
        })
        .or_else(|| {
            b.streams
                .iter()
                .find(|s| s.stream_type == "Audio" && s.is_default != 0)
        })
        .or_else(|| b.streams.iter().find(|s| s.stream_type == "Audio"));

    let video_index = video.map(|s| s.stream_index as usize).unwrap_or(0);
    let audio_index = audio.map(|s| s.stream_index as usize).unwrap_or(1);

    // Output audio channels: cap the source count by the client's max (default to
    // the source, else stereo).
    let src_channels = audio.and_then(|s| s.channels).map(|c| c as i32);
    let audio_channels = match (src_channels, p.max_audio_channels) {
        (Some(src), Some(max)) => Some(src.min(max)),
        (Some(src), None) => Some(src),
        (None, Some(max)) => Some(max),
        (None, None) => Some(2),
    };

    let (protocol, container, segment_length, preset) = match b.job_type {
        JobType::Hls => (
            Protocol::Hls,
            p.segment_container.clone(),
            p.segment_length,
            EncoderPreset::Veryfast, // HLS default (DynamicHlsController)
        ),
        JobType::Progressive => (
            Protocol::Progressive,
            b.paths.segment_ext.clone(),
            p.segment_length,
            EncoderPreset::Superfast, // GetProgressiveVideoFullCommandLine
        ),
    };

    // HLS seeks to the requested segment's cumulative runtime ticks (jellyfin's
    // CurrentRuntimeTicks, carried on the segment URL); progressive uses the
    // client's StartTimeTicks. `start_number` makes ffmpeg name its output files
    // by the URL segment index (HLS only).
    let start_time_ticks = match b.job_type {
        JobType::Hls => b.seek_ticks.max(0),
        JobType::Progressive => p.start_time_ticks,
    };
    let start_number = match b.job_type {
        JobType::Hls => b.start_segment.max(0),
        JobType::Progressive => 0,
    };

    EncodingJob {
        input_path: b.item.path.clone().unwrap_or_default(),
        video_index,
        audio_index,
        source_container: b.item.container.clone().unwrap_or_default(),
        source_video_codec: video.and_then(|s| s.codec.clone()).unwrap_or_default(),
        source_pixel_format: video.and_then(|s| s.pixel_format.clone()),
        source_is_interlaced: video.map(|s| s.is_interlaced != 0).unwrap_or(false),
        source_width: video.and_then(|s| s.width).map(|w| w as i32),
        source_height: video.and_then(|s| s.height).map(|h| h as i32),
        source_framerate: video.and_then(|s| s.average_frame_rate.or(s.real_frame_rate)),
        video_codec: p.video_codec.clone(),
        audio_codec: p.audio_codec.clone(),
        hwaccel: b.hwaccel,
        protocol,
        container,
        video_bitrate: p.video_bitrate,
        audio_bitrate: p.audio_bitrate,
        audio_channels,
        audio_sample_rate: p.audio_sample_rate,
        max_width: p.max_width,
        max_height: p.max_height,
        max_framerate: p.max_framerate,
        profile: p.profile.clone(),
        level: p.level,
        preset,
        h264_crf: 23,
        h265_crf: 28,
        segment_length,
        start_time_ticks,
        start_number,
        threads: 0,
        output_path: b.paths.output_path.clone(),
        hls_segment_filename: b.paths.segment_pattern.clone(),
    }
}

/// Pick the hw path for a target codec: NVENC for the codecs the 2070 encodes
/// (when enabled), software otherwise. `copy` is a remux — `build_video_command`
/// treats it as software regardless.
pub fn resolve_hwaccel(video_codec: &str, enable_nvenc: bool) -> HwAccel {
    if !enable_nvenc {
        return HwAccel::Software;
    }
    match video_codec.to_ascii_lowercase().as_str() {
        "h264" | "hevc" | "h265" | "av1" => HwAccel::Nvenc,
        _ => HwAccel::Software,
    }
}

// ── HLS playlist generation (DynamicHlsPlaylistGenerator + DynamicHlsHelper) ──

/// `ComputeEqualLengthSegments` — equal `seg_len`-second segments with a final
/// remainder. Returns segment lengths in seconds. Empty when the runtime is
/// unknown (caller can't build a VOD playlist without it).
pub fn compute_equal_length_segments(segment_length_secs: i32, runtime_ticks: i64) -> Vec<f64> {
    if segment_length_secs <= 0 || runtime_ticks <= 0 {
        return Vec::new();
    }
    let seg_ticks = segment_length_secs as i64 * TICKS_PER_SECOND;
    let whole = runtime_ticks / seg_ticks;
    let remainder = runtime_ticks % seg_ticks;
    let mut out = vec![segment_length_secs as f64; whole.max(0) as usize];
    if remainder != 0 {
        out.push(remainder as f64 / TICKS_PER_SECOND as f64);
    }
    out
}

/// Render the variant (media) playlist — faithful to
/// `DynamicHlsPlaylistGenerator.CreateMainPlaylist`. `query` is the request query
/// string WITHOUT a leading `?` (we re-add it per segment URL). Uses `\n` line
/// endings (HLS is line-ending agnostic; ffmpeg/clients accept LF).
pub fn variant_playlist(segment_lengths: &[f64], segment_ext: &str, query: &str) -> String {
    let is_fmp4 = segment_ext.eq_ignore_ascii_case("mp4");
    let hls_version = if is_fmp4 { "7" } else { "3" };
    let target = segment_lengths
        .iter()
        .cloned()
        .fold(0.0_f64, f64::max)
        .max(0.0)
        .ceil() as i64;
    let qs = query_with_qmark(query);

    let mut s = String::with_capacity(256 + segment_lengths.len() * 80);
    s.push_str("#EXTM3U\n");
    s.push_str("#EXT-X-PLAYLIST-TYPE:VOD\n");
    s.push_str(&format!("#EXT-X-VERSION:{hls_version}\n"));
    s.push_str(&format!("#EXT-X-TARGETDURATION:{target}\n"));
    s.push_str("#EXT-X-MEDIA-SEQUENCE:0\n");

    if is_fmp4 {
        s.push_str(&format!(
            "#EXT-X-MAP:URI=\"{HLS_ENDPOINT_PREFIX}-1.{segment_ext}{qs}&runtimeTicks=0&actualSegmentLengthTicks=0\"\n"
        ));
    }

    let mut cum_ticks: i64 = 0;
    for (i, len) in segment_lengths.iter().enumerate() {
        let len_ticks = (len * TICKS_PER_SECOND as f64).round() as i64;
        s.push_str(&format!("#EXTINF:{len:.6}, nodesc\n"));
        s.push_str(&format!(
            "{HLS_ENDPOINT_PREFIX}{i}.{segment_ext}{qs}&runtimeTicks={cum_ticks}&actualSegmentLengthTicks={len_ticks}\n"
        ));
        cum_ticks += len_ticks;
    }
    s.push_str("#EXT-X-ENDLIST\n");
    s
}

/// Render the master playlist — one variant (no ABR ladder), faithful to the
/// essential `DynamicHlsHelper.AppendPlaylist` fields. CODECS strings (avc1/mp4a
/// fourccs) are deferred (optional in HLS; players probe the segments).
pub fn master_playlist(
    query: &str,
    total_bitrate: i64,
    width: Option<i32>,
    height: Option<i32>,
    framerate: Option<f64>,
) -> String {
    let qs = query_with_qmark(query);
    let bw = total_bitrate.max(1);
    let mut inf =
        format!("#EXT-X-STREAM-INF:BANDWIDTH={bw},AVERAGE-BANDWIDTH={bw},VIDEO-RANGE=SDR");
    if let (Some(w), Some(h)) = (width, height) {
        if w > 0 && h > 0 {
            inf.push_str(&format!(",RESOLUTION={w}x{h}"));
        }
    }
    if let Some(fr) = framerate {
        if fr > 0.0 {
            inf.push_str(&format!(",FRAME-RATE={}", fmt_framerate(fr)));
        }
    }
    format!("#EXTM3U\n{inf}\nmain.m3u8{qs}\n")
}

fn query_with_qmark(query: &str) -> String {
    if query.is_empty() {
        String::new()
    } else if query.starts_with('?') {
        query.to_string()
    } else {
        format!("?{query}")
    }
}

fn fmt_framerate(v: f64) -> String {
    if v.fract() == 0.0 {
        format!("{}", v as i64)
    } else {
        let s = format!("{v:.3}");
        s.trim_end_matches('0').trim_end_matches('.').to_string()
    }
}

/// Restart decision for an existing HLS job when segment `requested` is asked for.
/// Faithful to `GetDynamicSegment`: restart on a backward seek (the requested
/// segment is before where this ffmpeg started) or a far-forward gap. `highest`
/// is the highest URL segment index *requested* so far (the caller's in-memory
/// `highest_requested`, seeded to `start_segment`) — a cheap proxy for the
/// playback frontier, NOT a count of produced files (clients request roughly in
/// order, so the highest request approximates how far the transcode has reached).
pub fn needs_restart(
    requested: i64,
    start_segment: i64,
    highest: i64,
    segment_length: i32,
) -> bool {
    if requested < start_segment {
        return true; // backward seek
    }
    // Forward gap vs the highest segment requested so far. With `-start_number`
    // naming files by their URL index, `highest` is an absolute URL index, so the
    // gap is `requested - highest`; restart rather than wait through a long
    // transcode to reach a far-ahead request (jellyfin: ceil(24/segmentLength)).
    let threshold = (24.0 / segment_length.max(1) as f64).ceil() as i64;
    requested > highest + threshold
}

/// Map a segment file extension to its HLS content type.
pub fn segment_content_type(ext: &str) -> &'static str {
    if ext.eq_ignore_ascii_case("mp4") {
        "video/mp4"
    } else {
        "video/mp2t"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn params(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn parse_transcode_query() {
        let p = TranscodeParams::parse(&params(&[
            ("MediaSourceId", "abc"),
            ("VideoCodec", "h264"),
            ("AudioCodec", "aac"),
            ("VideoBitrate", "3000000"),
            ("AudioBitrate", "128000"),
            ("MaxWidth", "1280"),
            ("MaxHeight", "720"),
            ("SegmentContainer", "ts"),
            ("SegmentLength", "6"),
            ("MinSegments", "2"),
            ("TranscodingMaxAudioChannels", "2"),
            ("PlaySessionId", "sess"),
            ("h264-level", "41"),
            ("h264-profile", "high"),
        ]));
        assert_eq!(p.video_codec, "h264");
        assert_eq!(p.audio_codec, "aac");
        assert_eq!(p.video_bitrate, Some(3_000_000));
        assert_eq!(p.max_width, Some(1280));
        assert_eq!(p.segment_length, 6);
        assert_eq!(p.max_audio_channels, Some(2));
        assert_eq!(p.level, Some(41.0));
        assert_eq!(p.profile.as_deref(), Some("high"));
        assert_eq!(p.play_session_id.as_deref(), Some("sess"));
    }

    #[test]
    fn defaults_and_garbage_are_safe() {
        // Empty query: safe defaults, no panic.
        let p = TranscodeParams::parse(&params(&[]));
        assert_eq!(p.video_codec, "h264");
        assert_eq!(p.audio_codec, "aac");
        assert_eq!(p.segment_length, 3);
        // Garbage / injected codec → allow-listed fallback, never raw.
        let p = TranscodeParams::parse(&params(&[
            ("VideoCodec", "h264&MaxHeight=1"),
            ("AudioCodec", "rm -rf"),
            ("VideoBitrate", "not-a-number"),
            ("MaxWidth", "-5"),
        ]));
        assert_eq!(p.video_codec, "h264", "injected codec normalized");
        assert_eq!(p.audio_codec, "aac");
        assert_eq!(p.video_bitrate, None, "unparseable bitrate dropped");
        assert_eq!(p.max_width, None, "non-positive width dropped");
    }

    #[test]
    fn comma_codec_takes_first_token() {
        let p = TranscodeParams::parse(&params(&[
            ("VideoCodec", "hevc,h264"),
            ("AudioCodec", "ac3,aac"),
        ]));
        assert_eq!(p.video_codec, "hevc");
        assert_eq!(p.audio_codec, "ac3");
    }

    #[test]
    fn is_transcode_request_preserves_direct_play() {
        // static=true ⇒ direct play
        assert!(!is_transcode_request(&params(&[
            ("Static", "true"),
            ("VideoCodec", "h264")
        ])));
        // bare stream (no codec, no static) ⇒ direct play (direct-play behaviour preserved)
        assert!(!is_transcode_request(&params(&[("api_key", "t")])));
        // codec target + no static ⇒ transcode
        assert!(is_transcode_request(&params(&[("VideoCodec", "h264")])));
        assert!(is_transcode_request(&params(&[("AudioCodec", "aac")])));
    }

    #[test]
    fn equal_length_segments_math() {
        // 10s runtime, 3s segments → [3,3,3,1]
        let segs = compute_equal_length_segments(3, 10 * TICKS_PER_SECOND);
        assert_eq!(segs.len(), 4);
        assert_eq!(segs[0], 3.0);
        assert!((segs[3] - 1.0).abs() < 1e-9);
        // exact multiple: 9s / 3s → [3,3,3], no remainder
        let segs = compute_equal_length_segments(3, 9 * TICKS_PER_SECOND);
        assert_eq!(segs, vec![3.0, 3.0, 3.0]);
        // unknown runtime → empty
        assert!(compute_equal_length_segments(3, 0).is_empty());
    }

    #[test]
    fn variant_playlist_ts() {
        let segs = compute_equal_length_segments(3, 7 * TICKS_PER_SECOND); // [3,3,1]
        let pl = variant_playlist(&segs, "ts", "VideoCodec=h264&api_key=t&PlaySessionId=s");
        assert!(pl.starts_with("#EXTM3U\n#EXT-X-PLAYLIST-TYPE:VOD\n#EXT-X-VERSION:3\n"));
        assert!(pl.contains("#EXT-X-TARGETDURATION:3\n"));
        assert!(pl.contains("#EXT-X-MEDIA-SEQUENCE:0\n"));
        assert!(!pl.contains("#EXT-X-MAP"), "ts has no init segment");
        // segment 0 URL carries the forwarded query + runtime/length ticks
        assert!(pl.contains(
            "hls1/main/0.ts?VideoCodec=h264&api_key=t&PlaySessionId=s&runtimeTicks=0&actualSegmentLengthTicks=30000000\n"
        ));
        assert!(pl.contains("#EXTINF:3.000000, nodesc\n"));
        // last segment (1s) length ticks
        assert!(pl.contains("&actualSegmentLengthTicks=10000000\n"));
        assert!(pl.trim_end().ends_with("#EXT-X-ENDLIST"));
    }

    #[test]
    fn variant_playlist_fmp4_has_init() {
        let segs = compute_equal_length_segments(3, 3 * TICKS_PER_SECOND); // [3]
        let pl = variant_playlist(&segs, "mp4", "VideoCodec=h264");
        assert!(pl.contains("#EXT-X-VERSION:7\n"));
        assert!(pl.contains(
            "#EXT-X-MAP:URI=\"hls1/main/-1.mp4?VideoCodec=h264&runtimeTicks=0&actualSegmentLengthTicks=0\"\n"
        ));
        assert!(pl.contains(
            "hls1/main/0.mp4?VideoCodec=h264&runtimeTicks=0&actualSegmentLengthTicks=30000000\n"
        ));
    }

    #[test]
    fn master_playlist_minimal_valid() {
        let m = master_playlist(
            "VideoCodec=h264&api_key=t",
            3_128_000,
            Some(1280),
            Some(720),
            Some(23.976),
        );
        assert!(m.starts_with("#EXTM3U\n"));
        assert!(m.contains(
            "#EXT-X-STREAM-INF:BANDWIDTH=3128000,AVERAGE-BANDWIDTH=3128000,VIDEO-RANGE=SDR"
        ));
        assert!(m.contains(",RESOLUTION=1280x720"));
        assert!(m.contains(",FRAME-RATE=23.976"));
        assert!(m
            .trim_end()
            .ends_with("main.m3u8?VideoCodec=h264&api_key=t"));
    }

    #[test]
    fn output_key_is_stable_and_paths_derive() {
        let k1 = output_key("/m/a.mkv", "Findroid", "dev1", "sess1");
        let k2 = output_key("/m/a.mkv", "Findroid", "dev1", "sess1");
        assert_eq!(k1, k2, "deterministic for the same identity");
        assert_ne!(k1, output_key("/m/a.mkv", "Findroid", "dev1", "sess2"));
        assert_eq!(k1.len(), 32, "md5 hex");

        let hls = OutputPaths::hls("/t", &k1, "ts");
        assert_eq!(hls.output_path, format!("/t/{k1}.m3u8"));
        assert_eq!(hls.segment_pattern, format!("/t/{k1}%d.ts"));
        assert_eq!(hls.segment_file("/t", 0), format!("/t/{k1}0.ts"));
        assert_eq!(hls.segment_file("/t", 5), format!("/t/{k1}5.ts"));
        // init segment (-1)
        assert_eq!(hls.segment_file("/t", -1), format!("/t/{k1}-1.mp4"));

        let prog = OutputPaths::progressive("/t", &k1, "mp4");
        assert_eq!(prog.output_path, format!("/t/{k1}.mp4"));
    }

    #[test]
    fn restart_decision() {
        // sequential from a job started at 0, nothing produced yet → no restart for seg 0
        assert!(!needs_restart(0, 0, -1, 3));
        // backward seek → restart
        assert!(needs_restart(2, 5, 10, 3));
        // small forward (within threshold) → no restart
        assert!(!needs_restart(3, 0, 2, 3)); // file_index 3, highest 2, threshold ceil(24/3)=8
                                             // far forward gap → restart
        assert!(needs_restart(50, 0, 2, 3)); // file_index 50 > 2 + 8
    }

    #[test]
    fn resolve_hwaccel_picks_nvenc_for_gpu_codecs() {
        assert_eq!(resolve_hwaccel("h264", true), HwAccel::Nvenc);
        assert_eq!(resolve_hwaccel("hevc", true), HwAccel::Nvenc);
        assert_eq!(resolve_hwaccel("vp9", true), HwAccel::Software); // no nvenc vp9 encode
        assert_eq!(resolve_hwaccel("h264", false), HwAccel::Software); // disabled
    }

    fn movie_record() -> (ItemRecord, Vec<StreamRecord>) {
        let item = ItemRecord {
            id: "item1".into(),
            path: Some("/media/movie.mkv".into()),
            container: Some("mkv".into()),
            run_time_ticks: Some(600 * TICKS_PER_SECOND),
            ..ItemRecord::default()
        };
        let video = StreamRecord {
            stream_index: 0,
            stream_type: "Video".into(),
            codec: Some("hevc".into()),
            pixel_format: Some("yuv420p".into()),
            width: Some(1920),
            height: Some(1080),
            average_frame_rate: Some(23.976),
            is_interlaced: 0,
            ..StreamRecord::default()
        };
        let audio = StreamRecord {
            stream_index: 1,
            stream_type: "Audio".into(),
            codec: Some("ac3".into()),
            channels: Some(6),
            is_default: 1,
            ..StreamRecord::default()
        };
        (item, vec![video, audio])
    }

    #[test]
    fn build_encoding_job_from_request() {
        let (item, streams) = movie_record();
        let p = TranscodeParams::parse(&params(&[
            ("VideoCodec", "h264"),
            ("AudioCodec", "aac"),
            ("VideoBitrate", "3000000"),
            ("AudioBitrate", "128000"),
            ("MaxWidth", "1280"),
            ("MaxHeight", "720"),
            ("SegmentContainer", "ts"),
            ("SegmentLength", "3"),
            ("TranscodingMaxAudioChannels", "2"),
            ("h264-level", "41"),
            ("h264-profile", "high"),
        ]));
        let paths = OutputPaths::hls("/t", "deadbeef", "ts");
        let job = build_encoding_job(&JobBuild {
            params: &p,
            item: &item,
            streams: &streams,
            job_type: JobType::Hls,
            hwaccel: HwAccel::Nvenc,
            paths: &paths,
            start_segment: 0,
            seek_ticks: 0,
        });
        assert_eq!(job.input_path, "/media/movie.mkv");
        assert_eq!(job.source_container, "mkv");
        assert_eq!(job.source_video_codec, "hevc");
        assert_eq!(job.video_index, 0);
        assert_eq!(job.audio_index, 1);
        assert_eq!(job.video_codec, "h264");
        assert_eq!(job.audio_codec, "aac");
        assert_eq!(job.container, "ts");
        assert_eq!(job.audio_channels, Some(2), "6ch source capped to 2");
        assert_eq!(job.max_width, Some(1280));
        assert_eq!(job.level, Some(41.0));
        assert_eq!(job.profile.as_deref(), Some("high"));
        assert_eq!(job.start_time_ticks, 0);
        assert_eq!(job.start_number, 0);
        assert_eq!(job.output_path, "/t/deadbeef.m3u8");

        // A restart at URL segment 4 with the segment's cumulative runtime ticks:
        // -ss seeks to those ticks and ffmpeg names files from `-start_number 4`.
        let job = build_encoding_job(&JobBuild {
            params: &p,
            item: &item,
            streams: &streams,
            job_type: JobType::Hls,
            hwaccel: HwAccel::Nvenc,
            paths: &paths,
            start_segment: 4,
            seek_ticks: 12 * TICKS_PER_SECOND,
        });
        assert_eq!(job.start_time_ticks, 12 * TICKS_PER_SECOND);
        assert_eq!(job.start_number, 4);
    }
}
