//! The ffmpeg argument generator (EncodingHelper-equiv). Builds the exact
//! ffmpeg command line for a transcode job: NVENC (RTX 2070) or software
//! libx264/libx265, HLS or progressive, AAC/AC3 audio. We ORCHESTRATE
//! jellyfin-ffmpeg — we don't rewrite codecs. Faithful port of the subset of
//! `MediaBrowser.Controller.MediaEncoding.EncodingHelper` we need; the two NVENC
//! traps are honoured: NVENC is bitrate-only (no `-rc`/`-cq`) and emits no `-level`.
//!
//! This is the generator + golden tests; the transcode serving path spawns the
//! process and serves output.

/// Which hardware path. We support only NVENC + software (the recon explicitly
/// scopes out VAAPI/QSV/AMF/VideoToolbox/RKMPP/V4L2/Vulkan).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HwAccel {
    Nvenc,
    Software,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    Hls,
    Progressive,
}

/// ffmpeg `-preset` choice. NVENC maps these to `p1..p7`; software passes the
/// name through (`Auto` → `veryfast`). The full ladder is modelled for parity
/// with ffmpeg even though the current call sites (HLS `Veryfast`, progressive
/// `Superfast`, plus the device-profile-derived presets) select only a subset.
#[allow(dead_code)] // complete preset ladder; not every rung is selected yet
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EncoderPreset {
    Veryslow,
    Slower,
    Slow,
    Medium,
    Fast,
    Faster,
    Veryfast,
    Superfast,
    Ultrafast,
    Auto,
}

impl EncoderPreset {
    /// libx264/libx265 preset name (`GetEncoderParam`; auto ⇒ veryfast).
    fn sw_name(self) -> &'static str {
        match self {
            EncoderPreset::Veryslow => "veryslow",
            EncoderPreset::Slower => "slower",
            EncoderPreset::Slow => "slow",
            EncoderPreset::Medium => "medium",
            EncoderPreset::Fast => "fast",
            EncoderPreset::Faster => "faster",
            EncoderPreset::Superfast => "superfast",
            EncoderPreset::Ultrafast => "ultrafast",
            EncoderPreset::Veryfast | EncoderPreset::Auto => "veryfast",
        }
    }

    /// NVENC preset number (`GetEncoderParam`: veryslow→p7 … default→p1).
    fn nvenc_name(self) -> &'static str {
        match self {
            EncoderPreset::Veryslow => "p7",
            EncoderPreset::Slower => "p6",
            EncoderPreset::Slow => "p5",
            EncoderPreset::Medium => "p4",
            EncoderPreset::Fast => "p3",
            EncoderPreset::Faster => "p2",
            _ => "p1",
        }
    }
}

/// The resolved transcode job — the state the serving path fills from the parsed
/// transcode URL (which `StreamInfo::to_url` produced). This is the EncodingHelper input.
#[derive(Debug, Clone)]
pub struct EncodingJob {
    pub input_path: String,
    pub video_index: usize,
    pub audio_index: usize,
    /// Source container (e.g. "mp4") — picks the input `-f` demuxer.
    pub source_container: String,
    /// Source video codec (e.g. "h264"). Resolved source state; HW-decode gating
    /// currently keys on the pixel format, so this is carried for future
    /// codec-specific decode refinement (e.g. H.264 Hi10/Hi422 → software).
    #[allow(dead_code)]
    pub source_video_codec: String,
    pub source_pixel_format: Option<String>,
    pub source_is_interlaced: bool,
    pub source_width: Option<i32>,
    pub source_height: Option<i32>,
    pub source_framerate: Option<f64>,

    pub video_codec: String, // target: "h264"/"hevc"/"av1"/"copy"
    pub audio_codec: String, // target: "aac"/"ac3"/"mp3"/"copy"
    pub hwaccel: HwAccel,
    pub protocol: Protocol,
    pub container: String, // output container ("ts"/"mp4"/"mkv")

    pub video_bitrate: Option<i64>,
    pub audio_bitrate: Option<i64>,
    pub audio_channels: Option<i32>,
    pub audio_sample_rate: Option<i32>,
    pub max_width: Option<i32>,
    pub max_height: Option<i32>,
    /// Output framerate cap. Carried from the request; the `-r` framerate-cap
    /// emission is deferred until we can golden-verify its exact arg position
    /// against real Jellyfin (the same discipline that gated the rest of the generator).
    #[allow(dead_code)]
    pub max_framerate: Option<f64>,

    pub profile: Option<String>, // h264-profile stream option
    pub level: Option<f64>,      // h264-level stream option (software only emits it)
    pub preset: EncoderPreset,
    pub h264_crf: i32,
    pub h265_crf: i32,

    pub segment_length: i32,
    pub start_time_ticks: i64,
    /// HLS `-start_number`: the URL segment index this ffmpeg invocation begins
    /// at, so its output files are named `{key}{N}.ts` with N == the URL segment
    /// index (jellyfin parity — on-disk index equals URL index, no offset math).
    pub start_number: i64,
    pub threads: i32, // 0 = auto

    /// Output target. HLS: the `.m3u8` playlist path + the `%d`-segment pattern.
    /// Progressive: the single output file. Set by the serving path.
    pub output_path: String,
    pub hls_segment_filename: String,
}

/// `100ns` ticks → seconds (jellyfin time unit).
const TICKS_PER_SECOND: i64 = 10_000_000;

/// Source container → the ffmpeg input demuxer name jellyfin passes to `-f`.
fn input_demuxer(container: &str) -> &'static str {
    match container.to_ascii_lowercase().as_str() {
        "mp4" | "m4v" | "mov" | "m4a" | "m4b" => "mov,mp4,m4a,3gp,3g2,mj2",
        "mkv" | "webm" => "matroska,webm",
        "ts" | "mpegts" | "m2ts" | "mts" => "mpegts",
        "avi" => "avi",
        "flv" => "flv",
        "wmv" | "asf" => "asf",
        "mpg" | "mpeg" => "mpeg",
        // Sensible default — the bulk of our library is mp4/mkv.
        _ => "mov,mp4,m4a,3gp,3g2,mj2",
    }
}

/// Build the full ffmpeg argument vector (excludes the binary path; the serving
/// path prepends `EncoderPath` + spawns). Mirrors `GetCommandLineArguments` (HLS) /
/// `GetProgressiveVideoFullCommandLine`.
pub fn build_video_command(job: &EncodingJob) -> Vec<String> {
    let mut a: Vec<String> = Vec::new();
    let is_copy = job.video_codec.eq_ignore_ascii_case("copy");
    let nvenc = job.hwaccel == HwAccel::Nvenc && !is_copy && hw_decode_ok(job);

    // --- input modifier (verified byte-for-byte against live jellyfin-ffmpeg
    // 7.1.4: it DOES emit analyzeduration + probesize + the input -f demuxer).
    push(&mut a, "-analyzeduration");
    push(&mut a, "200M");
    push(&mut a, "-probesize");
    push(&mut a, "1G");
    push(&mut a, "-f");
    push(&mut a, input_demuxer(&job.source_container));
    // Seek (-ss) before -i = fast seek, hh:mm:ss.fff form.
    if job.start_time_ticks > 0 {
        push(&mut a, "-ss");
        push(&mut a, &fmt_timestamp(job.start_time_ticks));
    }

    // --- hwaccel init + decode (NVENC full-GPU) ---
    if nvenc {
        for f in [
            "-init_hw_device",
            "cuda=cu:0",
            "-filter_hw_device",
            "cu",
            "-hwaccel",
            "cuda",
            "-hwaccel_output_format",
            "cuda",
            "-noautorotate",
            "-hwaccel_flags",
            "+unsafe_output",
            "-threads",
            "1",
        ] {
            push(&mut a, f);
        }
    }

    // --- input ---
    push(&mut a, "-i");
    push(&mut a, &format!("file:{}", job.input_path));
    if nvenc {
        push(&mut a, "-noautoscale");
    }
    for f in ["-map_metadata", "-1", "-map_chapters", "-1"] {
        push(&mut a, f);
    }
    push(&mut a, "-threads");
    push(&mut a, &job.threads.to_string());

    // --- stream mapping (video + audio, exclude subtitles like jellyfin) ---
    push(&mut a, "-map");
    push(&mut a, &format!("0:{}", job.video_index));
    push(&mut a, "-map");
    push(&mut a, &format!("0:{}", job.audio_index));
    push(&mut a, "-map");
    push(&mut a, "-0:s");

    // --- video ---
    push(&mut a, "-codec:v:0");
    push(&mut a, &video_encoder(&job.video_codec, job.hwaccel, nvenc));
    if !is_copy {
        // Order matches real Jellyfin: quality → keyframe → filter (-vf last).
        a.extend(video_quality_args(job, nvenc));
        a.extend(keyframe_args(job, nvenc));
        if let Some(vf) = video_filter(job, nvenc) {
            push(&mut a, "-vf");
            push(&mut a, &vf);
        }
    }

    // --- audio ---
    a.extend(audio_args(job));

    // --- output / format ---
    a.extend(output_args(job));

    a
}

/// HW decode is only taken for 8-bit `yuv420p`/`yuvj420p` sources (`GetNvdecVidDecoder`);
/// H.264 Hi422/Hi444/10-bit fall back to software decode → NVENC encode (which still
/// works, just without the cuda decode/filter chain). We model the common 8-bit path.
fn hw_decode_ok(job: &EncodingJob) -> bool {
    if job.hwaccel != HwAccel::Nvenc {
        return false;
    }
    match job.source_pixel_format.as_deref() {
        Some(p) => {
            let p = p.to_ascii_lowercase();
            p == "yuv420p" || p == "yuvj420p"
        }
        // Unknown pixfmt: assume the common 8-bit case so we still use the GPU path.
        None => true,
    }
}

/// `GetVideoEncoder` — the encoder name. `nvenc_path` = NVENC chosen AND the HW
/// decode/filter chain is active; a software-decode→nvenc-encode hybrid still uses
/// the nvenc encoder name but no cuda input flags.
fn video_encoder(codec: &str, hwaccel: HwAccel, _nvenc_path: bool) -> String {
    if codec.eq_ignore_ascii_case("copy") {
        return "copy".to_string();
    }
    let c = codec.to_ascii_lowercase();
    match (c.as_str(), hwaccel) {
        ("h264", HwAccel::Nvenc) => "h264_nvenc",
        ("hevc", HwAccel::Nvenc) | ("h265", HwAccel::Nvenc) => "hevc_nvenc",
        ("av1", HwAccel::Nvenc) => "av1_nvenc",
        ("hevc", HwAccel::Software) | ("h265", HwAccel::Software) => "libx265",
        ("av1", HwAccel::Software) => "libsvtav1",
        // h264 software + any unknown codec → libx264.
        _ => "libx264",
    }
    .to_string()
}

/// The `-vf` filter chain. Full-GPU NVENC uses `scale_cuda`; software uses `scale`.
/// Returns `None` when no processing is needed (NVENC passthrough with no resize).
fn video_filter(job: &EncodingJob, nvenc: bool) -> Option<String> {
    // Jellyfin always prepends the SDR colour-params tag and always normalizes the
    // output pixel format to yuv420p in the encode chain (GetHwScaleFilter treats a
    // set output format as "fixed", so scale_cuda is emitted even without a resize).
    let sdr = "setparams=color_primaries=bt709:color_trc=bt709:colorspace=bt709";
    let mut chain = vec![sdr.to_string()];
    if job.source_is_interlaced {
        chain.push(if nvenc {
            "yadif_cuda".into()
        } else {
            "yadif".into()
        });
    }

    if nvenc {
        // Full-GPU: scale_cuda is always present (format normalize); dims only when resizing.
        match output_size(job) {
            Some((w, h)) => chain.push(format!("scale_cuda=w={w}:h={h}:format=yuv420p")),
            None => chain.push("scale_cuda=format=yuv420p".into()),
        }
    } else {
        // Software: jellyfin's DAR-aware max-fit expression (squares non-1:1 pixels,
        // never upscales) when a cap is set, then format=yuv420p.
        if let Some(scale) = sw_scale_filter(job.max_width, job.max_height) {
            chain.push(scale);
        }
        chain.push("format=yuv420p".into());
    }
    Some(chain.join(","))
}

/// `GetSwScaleFilter` (max-dims form): a DAR-aware, no-upscale, even-rounded scale
/// expression. `\,` escapes commas inside the filter args for ffmpeg's -vf parser.
/// `None` when no max is set (no scaling needed).
fn sw_scale_filter(max_w: Option<i32>, max_h: Option<i32>) -> Option<String> {
    match (max_w.filter(|w| *w > 0), max_h.filter(|h| *h > 0)) {
        (Some(mw), Some(mh)) => Some(format!(
            "scale=trunc(min(max(iw\\,ih*a)\\,min({mw}\\,{mh}*a))/2)*2:\
             trunc(min(max(iw/a\\,ih)\\,min({mw}/a\\,{mh}))/2)*2"
        )),
        // Single-dim caps: bound that dimension, let ffmpeg derive the other (even,
        // aspect-preserving) via -2, clamped to the source so we never upscale.
        (Some(mw), None) => Some(format!("scale=min({mw}\\,iw):-2")),
        (None, Some(mh)) => Some(format!("scale=-2:min({mh}\\,ih)")),
        (None, None) => None,
    }
}

/// `GetFixedOutputSize` — scale to fit within max dims preserving aspect, clamp to
/// 4096, round to even. `None` when no downscale is required.
fn output_size(job: &EncodingJob) -> Option<(i32, i32)> {
    let (iw, ih) = (job.source_width?, job.source_height?);
    if iw <= 0 || ih <= 0 {
        return None;
    }
    let mut scale = 1.0_f64;
    if let Some(mw) = job.max_width {
        if mw > 0 {
            scale = scale.min(mw as f64 / iw as f64);
        }
    }
    if let Some(mh) = job.max_height {
        if mh > 0 {
            scale = scale.min(mh as f64 / ih as f64);
        }
    }
    if scale >= 1.0 {
        return None; // no downscale needed
    }
    let w = even_clamp((iw as f64 * scale).round() as i32);
    let h = even_clamp((ih as f64 * scale).round() as i32);
    Some((w, h))
}

fn even_clamp(v: i32) -> i32 {
    let v = v.clamp(2, 4096);
    v / 2 * 2
}

/// `GetVideoQualityParam` + `GetEncoderParam` + `GetVideoBitrateParam`.
fn video_quality_args(job: &EncodingJob, nvenc: bool) -> Vec<String> {
    let mut a = Vec::new();
    let enc = video_encoder(&job.video_codec, job.hwaccel, nvenc);
    let bitrate = job.video_bitrate;

    if nvenc {
        // NVENC: preset p1..p7, bitrate-only (NO -rc/-cq), NO -level.
        a.push("-preset".into());
        a.push(job.preset.nvenc_name().into());
        if let Some(b) = bitrate {
            a.push("-b:v".into());
            a.push(b.to_string());
            a.push("-maxrate".into());
            a.push(b.to_string());
            a.push("-bufsize".into());
            a.push(b.saturating_mul(2).to_string());
        }
    } else {
        // libx264/libx265: preset name + CRF, maxrate as a cap.
        a.push("-preset".into());
        a.push(job.preset.sw_name().into());
        a.push("-crf".into());
        a.push(crf_for(job).to_string());
        if let Some(b) = bitrate {
            a.push("-maxrate".into());
            a.push(b.to_string());
            a.push("-bufsize".into());
            a.push(b.saturating_mul(2).to_string());
        }
    }

    // Profile (skip for av1_nvenc, which rejects -profile:v).
    if let Some(p) = &job.profile {
        if !p.is_empty() && enc != "av1_nvenc" {
            a.push("-profile:v:0".into());
            a.push(normalize_profile(p, &job.video_codec));
        }
    }

    // Level: software only — NVENC emits no -level (EncodingHelper.cs:2335).
    if !nvenc {
        if let Some(l) = job.level {
            a.push("-level".into());
            a.push(fmt_level(normalize_level(l, &job.video_codec)));
        }
    }

    // Encoder-specific extras.
    if enc == "libx264" {
        a.push("-x264opts:0".into());
        a.push("subme=0:me_range=16:rc_lookahead=10:me=hex:open_gop=0".into());
    } else if enc == "libx265" {
        a.push("-x265-params:0".into());
        a.push("no-scenecut=1:no-open-gop=1:no-info=1".into());
    }
    a
}

fn crf_for(job: &EncodingJob) -> i32 {
    let c = job.video_codec.to_ascii_lowercase();
    if c == "hevc" || c == "h265" {
        job.h265_crf
    } else {
        job.h264_crf
    }
}

/// Force the profile to an 8-bit variant + lowercase (we don't do 10-bit output).
fn normalize_profile(profile: &str, codec: &str) -> String {
    let p = profile
        .split(',')
        .next()
        .unwrap_or(profile)
        .trim()
        .to_ascii_lowercase();
    let c = codec.to_ascii_lowercase();
    match (c.as_str(), p.as_str()) {
        ("hevc" | "h265", "main 10") => "main".into(),
        ("h264", "high 10") => "high".into(),
        _ => p,
    }
}

/// Format a video level for `-level` (e.g. 4.1 → "41", 5.2 → "52"; integral → as-is).
fn fmt_level(l: f64) -> String {
    if l >= 10.0 {
        // Already in the "41"/"51" integer form.
        format!("{}", l.round() as i64)
    } else {
        // Decimal form "4.1" → "41".
        format!("{}", (l * 10.0).round() as i64)
    }
}

/// `NormalizeTranscodingLevel` — cap the requested level to what the encoder
/// supports. Works in the x10 form ("41"=4.1). H.264 caps at 5.1 (libx264 max);
/// HEVC/AV1 level encodings differ in units, so they pass through pending a
/// diff against real Jellyfin.
fn normalize_level(l: f64, codec: &str) -> f64 {
    let x10 = if l < 10.0 { l * 10.0 } else { l };
    match codec.to_ascii_lowercase().as_str() {
        "h264" => x10.min(51.0),
        _ => x10,
    }
}

/// `GetHlsVideoKeyFrameArguments` (HLS) / progressive force-keyframes.
fn keyframe_args(job: &EncodingJob, nvenc: bool) -> Vec<String> {
    let mut a = Vec::new();
    match job.protocol {
        Protocol::Hls => {
            let seg = if job.segment_length > 0 {
                job.segment_length
            } else {
                3
            };
            let fps = job.source_framerate.unwrap_or(25.0).max(1.0);
            if nvenc {
                // NVENC can't force keyframes by expr → fixed GOP at the segment boundary.
                let g = (seg as f64 * fps).ceil() as i64;
                a.push("-g:v:0".into());
                a.push(g.to_string());
                a.push("-keyint_min:v:0".into());
                a.push(g.to_string());
            } else {
                a.push("-force_key_frames:0".into());
                a.push(format!("expr:gte(t,n_forced*{seg})"));
                if video_encoder(&job.video_codec, job.hwaccel, nvenc) == "libx264" {
                    a.push("-sc_threshold:v:0".into());
                    a.push("0".into());
                }
            }
        }
        Protocol::Progressive => {
            a.push("-force_key_frames".into());
            a.push("expr:gte(t,n_forced*5)".into());
        }
    }
    a
}

/// `GetAudioEncoder` + audio args. aac/ac3 are native ffmpeg encoders.
fn audio_args(job: &EncodingJob) -> Vec<String> {
    let mut a = Vec::new();
    let enc = match job.audio_codec.to_ascii_lowercase().as_str() {
        "copy" => "copy",
        "aac" => "aac",
        "ac3" => "ac3",
        "eac3" => "eac3",
        "mp3" => "libmp3lame",
        "opus" => "libopus",
        "flac" => "flac",
        "dts" => "dca",
        "vorbis" => "libvorbis",
        _ => "aac",
    };
    a.push("-codec:a:0".into());
    a.push(enc.into());
    if enc != "copy" {
        if let Some(c) = job.audio_channels {
            a.push("-ac".into());
            a.push(c.to_string());
        }
        if let Some(b) = job.audio_bitrate {
            a.push("-ab".into());
            a.push(b.to_string());
        }
        if let Some(r) = job.audio_sample_rate {
            a.push("-ar".into());
            a.push(r.to_string());
        }
    }
    a
}

/// Output muxer/format args.
fn output_args(job: &EncodingJob) -> Vec<String> {
    let mut a = Vec::new();
    match job.protocol {
        Protocol::Hls => {
            let seg = if job.segment_length > 0 {
                job.segment_length
            } else {
                3
            };
            let fmp4 = job.container.eq_ignore_ascii_case("mp4");
            for f in [
                "-copyts",
                "-avoid_negative_ts",
                "disabled",
                "-max_muxing_queue_size",
                "2048",
            ] {
                a.push(f.into());
            }
            a.push("-f".into());
            a.push("hls".into());
            a.push("-max_delay".into());
            a.push("5000000".into());
            a.push("-hls_time".into());
            a.push(seg.to_string());
            a.push("-hls_segment_type".into());
            if fmp4 {
                a.push("fmp4".into());
                a.push("-hls_fmp4_init_filename".into());
                a.push(fmp4_init_name(&job.output_path));
            } else {
                a.push("mpegts".into());
            }
            a.push("-start_number".into());
            a.push(job.start_number.max(0).to_string());
            a.push("-hls_segment_filename".into());
            a.push(job.hls_segment_filename.clone());
            for f in ["-hls_playlist_type", "vod", "-hls_list_size", "0", "-y"] {
                a.push(f.into());
            }
            a.push(job.output_path.clone());
        }
        Protocol::Progressive => {
            if job.container.eq_ignore_ascii_case("mp4") {
                a.push("-f".into());
                a.push("mp4".into());
                a.push("-movflags".into());
                a.push("frag_keyframe+empty_moov+delay_moov".into());
            }
            a.push("-y".into());
            a.push(job.output_path.clone());
        }
    }
    a
}

/// fMP4 init-segment name: jellyfin derives `<playlist-stem>-1.mp4`.
fn fmp4_init_name(playlist: &str) -> String {
    let stem = playlist
        .rsplit_once('.')
        .map(|(s, _)| s)
        .unwrap_or(playlist);
    format!("{stem}-1.mp4")
}

/// Seek timestamp as `hh:mm:ss.fff` (jellyfin's `GetTimeParameter` form).
fn fmt_timestamp(ticks: i64) -> String {
    let total = ticks.max(0) as f64 / TICKS_PER_SECOND as f64;
    let h = (total / 3600.0).floor() as i64;
    let m = ((total % 3600.0) / 60.0).floor() as i64;
    let s = total % 60.0;
    format!("{h:02}:{m:02}:{s:06.3}")
}

fn push(v: &mut Vec<String>, s: &str) {
    v.push(s.to_string());
}
