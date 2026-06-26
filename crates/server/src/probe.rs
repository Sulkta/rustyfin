//! `ffprobe` wrapper: read a media file's container + per-stream metadata.
//!
//! We orchestrate the system `ffprobe` (configurable via `RUSTYFIN_FFPROBE`) and
//! parse its JSON, rather than decoding containers in-process. The parse step is
//! a pure function so it's unit-tested without ffprobe installed; the scan path
//! is fail-soft — a missing or unhappy ffprobe yields `None` and the item is
//! still recorded (just without stream detail).

use serde_json::Value;
use tokio::process::Command;

/// One media stream (video / audio / subtitle / …).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ProbeStream {
    pub index: i32,
    pub stream_type: String,
    pub codec: Option<String>,
    pub language: Option<String>,
    pub title: Option<String>,
    pub channel_layout: Option<String>,
    pub profile: Option<String>,
    pub channels: Option<i64>,
    pub sample_rate: Option<i64>,
    pub bit_rate: Option<i64>,
    pub width: Option<i64>,
    pub height: Option<i64>,
    pub average_frame_rate: Option<f64>,
    pub real_frame_rate: Option<f64>,
    pub level: Option<f64>,
    pub pixel_format: Option<String>,
    pub bit_depth: Option<i64>,
    pub is_default: bool,
    pub is_forced: bool,
    pub color_space: Option<String>,
    pub color_transfer: Option<String>,
    pub color_primaries: Option<String>,
}

/// File-level probe result.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ProbeResult {
    pub container: Option<String>,
    pub run_time_ticks: Option<i64>,
    pub size: Option<i64>,
    pub bitrate: Option<i64>,
    /// Primary (first) video stream dimensions, surfaced on the item row.
    pub width: Option<i64>,
    pub height: Option<i64>,
    pub streams: Vec<ProbeStream>,
}

/// Run ffprobe on a file. Returns `None` (logged) on any failure so the scan
/// continues. `ffprobe` is the binary name/path.
pub async fn probe_file(ffprobe: &str, path: &str) -> Option<ProbeResult> {
    let output = Command::new(ffprobe)
        .args([
            "-v",
            "quiet",
            "-print_format",
            "json",
            "-show_format",
            "-show_streams",
            // `-i` so a filename that starts with a dash is taken as the input,
            // not parsed as an ffprobe option.
            "-i",
        ])
        .arg(path)
        .output()
        .await;

    let output = match output {
        Ok(o) => o,
        Err(e) => {
            tracing::debug!(error = %e, %path, "ffprobe not runnable; skipping stream metadata");
            return None;
        }
    };
    if !output.status.success() {
        tracing::debug!(%path, code = ?output.status.code(), "ffprobe exited non-zero");
        return None;
    }
    let json = String::from_utf8_lossy(&output.stdout);
    parse_ffprobe_json(&json)
}

/// Pure parse of ffprobe's `-show_format -show_streams` JSON. Separated out so
/// it can be unit-tested without ffprobe present.
pub fn parse_ffprobe_json(json: &str) -> Option<ProbeResult> {
    let v: Value = serde_json::from_str(json).ok()?;
    let mut result = ProbeResult::default();

    if let Some(format) = v.get("format") {
        result.container = format
            .get("format_name")
            .and_then(Value::as_str)
            .map(|s| s.to_string());
        if let Some(secs) = str_or_num_f64(format.get("duration")) {
            // 1 tick = 100ns → seconds × 10_000_000.
            result.run_time_ticks = Some((secs * 10_000_000.0).round() as i64);
        }
        result.size = str_or_num_i64(format.get("size"));
        result.bitrate = str_or_num_i64(format.get("bit_rate"));
    }

    if let Some(streams) = v.get("streams").and_then(Value::as_array) {
        for s in streams {
            let stream = parse_stream(s);
            if result.width.is_none() && stream.stream_type == "Video" {
                result.width = stream.width;
                result.height = stream.height;
            }
            result.streams.push(stream);
        }
    }

    Some(result)
}

fn parse_stream(s: &Value) -> ProbeStream {
    let tags = s.get("tags");
    let disposition = s.get("disposition");
    ProbeStream {
        index: str_or_num_i64(s.get("index")).unwrap_or(0) as i32,
        stream_type: map_codec_type(s.get("codec_type").and_then(Value::as_str)),
        codec: get_str(s, "codec_name"),
        language: tags.and_then(|t| get_str(t, "language")),
        title: tags.and_then(|t| get_str(t, "title")),
        channel_layout: get_str(s, "channel_layout"),
        profile: get_str(s, "profile"),
        channels: str_or_num_i64(s.get("channels")),
        sample_rate: str_or_num_i64(s.get("sample_rate")),
        bit_rate: str_or_num_i64(s.get("bit_rate")),
        width: str_or_num_i64(s.get("width")),
        height: str_or_num_i64(s.get("height")),
        average_frame_rate: parse_rational(s.get("avg_frame_rate").and_then(Value::as_str)),
        real_frame_rate: parse_rational(s.get("r_frame_rate").and_then(Value::as_str)),
        level: str_or_num_f64(s.get("level")),
        pixel_format: get_str(s, "pix_fmt"),
        bit_depth: str_or_num_i64(s.get("bits_per_raw_sample")),
        is_default: disposition
            .and_then(|d| d.get("default"))
            .and_then(Value::as_i64)
            == Some(1),
        is_forced: disposition
            .and_then(|d| d.get("forced"))
            .and_then(Value::as_i64)
            == Some(1),
        color_space: get_str(s, "color_space"),
        color_transfer: get_str(s, "color_transfer"),
        color_primaries: get_str(s, "color_primaries"),
    }
}

fn map_codec_type(t: Option<&str>) -> String {
    match t {
        Some("video") => "Video",
        Some("audio") => "Audio",
        Some("subtitle") => "Subtitle",
        Some("attachment") => "Attachment",
        Some("data") => "Data",
        _ => "Data",
    }
    .to_string()
}

/// Some ffprobe fields are absent or the literal string "N/A"; treat those as
/// missing.
fn get_str(v: &Value, key: &str) -> Option<String> {
    let s = v.get(key)?.as_str()?;
    if s.is_empty() || s == "N/A" {
        None
    } else {
        Some(s.to_string())
    }
}

/// ffprobe emits numbers inconsistently — some as JSON numbers, some as quoted
/// strings (duration, size, sample_rate, bit_rate). Accept either.
fn str_or_num_i64(v: Option<&Value>) -> Option<i64> {
    match v? {
        Value::Number(n) => n.as_i64().or_else(|| n.as_f64().map(|f| f as i64)),
        Value::String(s) => s.parse::<i64>().ok(),
        _ => None,
    }
}

fn str_or_num_f64(v: Option<&Value>) -> Option<f64> {
    match v? {
        Value::Number(n) => n.as_f64(),
        Value::String(s) => s.parse::<f64>().ok(),
        _ => None,
    }
}

/// Parse a `num/den` rational (frame rates) into a float; `0/0` → `None`.
fn parse_rational(s: Option<&str>) -> Option<f64> {
    let s = s?;
    let (num, den) = s.split_once('/')?;
    let num: f64 = num.trim().parse().ok()?;
    let den: f64 = den.trim().parse().ok()?;
    if den == 0.0 {
        None
    } else {
        Some(num / den)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"{
        "streams": [
            {
                "index": 0, "codec_type": "video", "codec_name": "h264",
                "profile": "High", "width": 1920, "height": 1080,
                "pix_fmt": "yuv420p", "level": 41, "bits_per_raw_sample": "8",
                "avg_frame_rate": "24000/1001", "r_frame_rate": "24000/1001",
                "color_space": "bt709", "color_transfer": "bt709", "color_primaries": "bt709",
                "disposition": { "default": 1, "forced": 0 },
                "tags": { "language": "eng", "title": "Main" }
            },
            {
                "index": 1, "codec_type": "audio", "codec_name": "aac",
                "channels": 6, "channel_layout": "5.1", "sample_rate": "48000",
                "bit_rate": "384000",
                "disposition": { "default": 1, "forced": 0 },
                "tags": { "language": "eng" }
            },
            {
                "index": 2, "codec_type": "subtitle", "codec_name": "subrip",
                "disposition": { "default": 0, "forced": 1 },
                "tags": { "language": "spa" }
            }
        ],
        "format": {
            "format_name": "matroska,webm",
            "duration": "1380.500000",
            "size": "734003200",
            "bit_rate": "4254901"
        }
    }"#;

    #[test]
    fn parses_format_and_streams() {
        let r = parse_ffprobe_json(SAMPLE).expect("parses");
        assert_eq!(r.container.as_deref(), Some("matroska,webm"));
        assert_eq!(r.run_time_ticks, Some(13_805_000_000));
        assert_eq!(r.size, Some(734_003_200));
        assert_eq!(r.bitrate, Some(4_254_901));
        assert_eq!(r.width, Some(1920));
        assert_eq!(r.height, Some(1080));
        assert_eq!(r.streams.len(), 3);

        let v = &r.streams[0];
        assert_eq!(v.stream_type, "Video");
        assert_eq!(v.codec.as_deref(), Some("h264"));
        assert_eq!(v.bit_depth, Some(8));
        assert_eq!(v.level, Some(41.0));
        assert!((v.average_frame_rate.unwrap() - 23.976).abs() < 0.01);
        assert!(v.is_default);
        assert_eq!(v.language.as_deref(), Some("eng"));

        let a = &r.streams[1];
        assert_eq!(a.stream_type, "Audio");
        assert_eq!(a.channels, Some(6));
        assert_eq!(a.sample_rate, Some(48000));
        assert_eq!(a.bit_rate, Some(384000));

        let sub = &r.streams[2];
        assert_eq!(sub.stream_type, "Subtitle");
        assert!(sub.is_forced);
        assert!(!sub.is_default);
    }

    #[test]
    fn bad_json_is_none() {
        assert!(parse_ffprobe_json("not json").is_none());
        assert!(parse_ffprobe_json("").is_none());
    }
}
