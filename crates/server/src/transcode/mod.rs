//! Transcode arg generation. Turns a resolved [`EncodingJob`] into the
//! ffmpeg command line (NVENC or software, HLS or progressive). The generator is
//! standalone + golden-tested here; the transcode serving path spawns the process
//! and serves the output.

pub mod ffmpeg;
pub mod manager;
pub mod serving;

#[allow(unused_imports)]
pub use ffmpeg::{build_video_command, EncoderPreset, EncodingJob, HwAccel, Protocol};
pub use manager::{
    wait_for_segment, GrowingFileReader, TranscodeManager, TranscodingJob, SEGMENT_TIMEOUT,
};
pub use serving::{
    build_encoding_job, compute_equal_length_segments, is_transcode_request, master_playlist,
    output_key, resolve_hwaccel, segment_content_type, variant_playlist, JobBuild, JobType,
    OutputPaths, TranscodeParams,
};

#[cfg(test)]
mod tests {
    use super::ffmpeg::*;

    fn base_job() -> EncodingJob {
        EncodingJob {
            input_path: "/media/movie.mkv".into(),
            video_index: 0,
            audio_index: 1,
            source_container: "mkv".into(),
            source_video_codec: "h264".into(),
            source_pixel_format: Some("yuv420p".into()),
            source_is_interlaced: false,
            source_width: Some(1920),
            source_height: Some(1080),
            source_framerate: Some(24.0),
            video_codec: "h264".into(),
            audio_codec: "aac".into(),
            hwaccel: HwAccel::Nvenc,
            protocol: Protocol::Hls,
            container: "ts".into(),
            video_bitrate: Some(3_000_000),
            audio_bitrate: Some(128_000),
            audio_channels: Some(2),
            audio_sample_rate: Some(48_000),
            max_width: Some(1280),
            max_height: Some(720),
            max_framerate: None,
            profile: Some("high".into()),
            level: Some(4.1),
            preset: EncoderPreset::Medium,
            h264_crf: 23,
            h265_crf: 28,
            segment_length: 3,
            start_time_ticks: 0,
            start_number: 0,
            threads: 0,
            output_path: "/cache/abc.m3u8".into(),
            hls_segment_filename: "/cache/abc%d.ts".into(),
        }
    }

    /// Helper: index of an arg in the vector (for ordering assertions).
    fn idx(v: &[String], needle: &str) -> Option<usize> {
        v.iter().position(|s| s == needle)
    }
    fn has(v: &[String], needle: &str) -> bool {
        v.iter().any(|s| s == needle)
    }
    /// Find the value following a flag.
    fn val_after<'a>(v: &'a [String], flag: &str) -> Option<&'a str> {
        idx(v, flag).and_then(|i| v.get(i + 1)).map(String::as_str)
    }

    #[test]
    fn nvenc_h264_hls_downscale_command() {
        let cmd = build_video_command(&base_job());
        // hwaccel init + decode block, before -i
        assert!(has(&cmd, "-init_hw_device"));
        assert_eq!(val_after(&cmd, "-init_hw_device"), Some("cuda=cu:0"));
        assert!(has(&cmd, "-hwaccel") && val_after(&cmd, "-hwaccel") == Some("cuda"));
        assert_eq!(val_after(&cmd, "-hwaccel_output_format"), Some("cuda"));
        assert!(idx(&cmd, "-init_hw_device") < idx(&cmd, "-i"));
        // input + noautoscale (HW decode active)
        assert_eq!(val_after(&cmd, "-i"), Some("file:/media/movie.mkv"));
        assert!(has(&cmd, "-noautoscale"));
        // encoder = h264_nvenc
        assert_eq!(val_after(&cmd, "-codec:v:0"), Some("h264_nvenc"));
        // NVENC preset p4 (medium), bitrate-only
        assert_eq!(val_after(&cmd, "-preset"), Some("p4"));
        assert_eq!(val_after(&cmd, "-b:v"), Some("3000000"));
        assert_eq!(val_after(&cmd, "-maxrate"), Some("3000000"));
        assert_eq!(val_after(&cmd, "-bufsize"), Some("6000000"));
        // TRAP 1: NVENC bitrate-only — no -rc / -cq
        assert!(!has(&cmd, "-rc"), "nvenc must not emit -rc");
        assert!(!has(&cmd, "-cq"), "nvenc must not emit -cq");
        // TRAP 2: no -level for nvenc
        assert!(!has(&cmd, "-level"), "nvenc must not emit -level");
        // profile present
        assert_eq!(val_after(&cmd, "-profile:v:0"), Some("high"));
        // cuda scale filter to 1280x720
        let vf = val_after(&cmd, "-vf").unwrap();
        assert!(
            vf.contains("scale_cuda=w=1280:h=720:format=yuv420p"),
            "{vf}"
        );
        assert!(vf.starts_with("setparams=color_primaries=bt709"), "{vf}");
        // HLS keyframe: fixed GOP (nvenc can't force-keyframe) = ceil(3 * 24) = 72
        assert_eq!(val_after(&cmd, "-g:v:0"), Some("72"));
        assert_eq!(val_after(&cmd, "-keyint_min:v:0"), Some("72"));
        assert!(
            !has(&cmd, "-force_key_frames:0"),
            "nvenc HLS uses fixed GOP, not force_key_frames"
        );
        // audio
        assert_eq!(val_after(&cmd, "-codec:a:0"), Some("aac"));
        assert_eq!(val_after(&cmd, "-ac"), Some("2"));
        assert_eq!(val_after(&cmd, "-ab"), Some("128000"));
        assert_eq!(val_after(&cmd, "-ar"), Some("48000"));
        // HLS output
        // two -f flags now (input demuxer + output muxer); check the output muxer
        assert!(cmd.windows(2).any(|w| w[0] == "-f" && w[1] == "hls"));
        assert_eq!(val_after(&cmd, "-hls_segment_type"), Some("mpegts"));
        assert_eq!(val_after(&cmd, "-hls_time"), Some("3"));
        assert_eq!(
            val_after(&cmd, "-hls_segment_filename"),
            Some("/cache/abc%d.ts")
        );
        assert_eq!(cmd.last().map(String::as_str), Some("/cache/abc.m3u8"));
    }

    #[test]
    fn software_libx264_hls_command() {
        let mut job = base_job();
        job.hwaccel = HwAccel::Software;
        let cmd = build_video_command(&job);
        // no cuda init on the software path
        assert!(!has(&cmd, "-init_hw_device"));
        assert!(!has(&cmd, "-noautoscale"));
        assert_eq!(val_after(&cmd, "-codec:v:0"), Some("libx264"));
        // libx264 preset name + crf + maxrate cap
        assert_eq!(val_after(&cmd, "-preset"), Some("medium"));
        assert_eq!(val_after(&cmd, "-crf"), Some("23"));
        assert_eq!(val_after(&cmd, "-maxrate"), Some("3000000"));
        // software DOES emit -level
        assert_eq!(val_after(&cmd, "-level"), Some("41"));
        assert_eq!(
            val_after(&cmd, "-x264opts:0"),
            Some("subme=0:me_range=16:rc_lookahead=10:me=hex:open_gop=0")
        );
        // software DAR-aware scale expression (not scale_cuda) + format
        let vf = val_after(&cmd, "-vf").unwrap();
        assert!(vf.contains("scale=trunc("), "{vf}");
        assert!(vf.contains("1280") && vf.contains("720"), "{vf}");
        assert!(vf.contains("format=yuv420p"), "{vf}");
        assert!(!vf.contains("scale_cuda"));
        // libx264 HLS keyframe = force_key_frames + sc_threshold
        assert_eq!(
            val_after(&cmd, "-force_key_frames:0"),
            Some("expr:gte(t,n_forced*3)")
        );
        assert_eq!(val_after(&cmd, "-sc_threshold:v:0"), Some("0"));
    }

    #[test]
    fn progressive_mp4_command() {
        let mut job = base_job();
        job.protocol = Protocol::Progressive;
        job.container = "mp4".into();
        job.output_path = "/cache/out.mp4".into();
        let cmd = build_video_command(&job);
        // two -f flags (input demuxer + output muxer); check the output muxer
        assert!(cmd.windows(2).any(|w| w[0] == "-f" && w[1] == "mp4"));
        assert_eq!(
            val_after(&cmd, "-movflags"),
            Some("frag_keyframe+empty_moov+delay_moov")
        );
        // progressive force-keyframes expr (every 5s)
        assert_eq!(
            val_after(&cmd, "-force_key_frames"),
            Some("expr:gte(t,n_forced*5)")
        );
        assert!(!has(&cmd, "-hls_time"));
        assert_eq!(cmd.last().map(String::as_str), Some("/cache/out.mp4"));
    }

    #[test]
    fn hevc_nvenc_encoder_and_no_resize() {
        let mut job = base_job();
        job.video_codec = "hevc".into();
        job.profile = Some("main".into());
        job.max_width = None; // no downscale
        job.max_height = None;
        let cmd = build_video_command(&job);
        assert_eq!(val_after(&cmd, "-codec:v:0"), Some("hevc_nvenc"));
        // nvenc no-resize still emits scale_cuda=format=yuv420p (format normalize), no dims
        let vf = val_after(&cmd, "-vf").unwrap();
        assert!(vf.contains("scale_cuda=format=yuv420p"), "{vf}");
        assert!(!vf.contains("w="), "no resize ⇒ no w=/h=: {vf}");
        assert!(!has(&cmd, "-level"));
    }

    #[test]
    fn copy_video_is_remux_no_encode_args() {
        let mut job = base_job();
        job.video_codec = "copy".into();
        let cmd = build_video_command(&job);
        assert_eq!(val_after(&cmd, "-codec:v:0"), Some("copy"));
        assert!(!has(&cmd, "-vf"));
        assert!(!has(&cmd, "-preset"));
        assert!(!has(&cmd, "-b:v"));
        // copy ⇒ software path (no cuda init)
        assert!(!has(&cmd, "-init_hw_device"));
    }

    #[test]
    fn software_decode_when_pixfmt_unsupported() {
        // 10-bit source ⇒ NVENC encode but software decode (no cuda input flags).
        let mut job = base_job();
        job.source_pixel_format = Some("yuv420p10le".into());
        let cmd = build_video_command(&job);
        assert_eq!(val_after(&cmd, "-codec:v:0"), Some("h264_nvenc"));
        assert!(
            !has(&cmd, "-init_hw_device"),
            "10-bit ⇒ software decode, no cuda init"
        );
        // software filter chain (DAR expression, not scale_cuda)
        let vf = val_after(&cmd, "-vf").unwrap();
        assert!(vf.contains("scale=trunc(") && vf.contains("1280"), "{vf}");
        assert!(!vf.contains("scale_cuda"), "{vf}");
    }

    #[test]
    fn nvenc_preset_mapping() {
        for (p, expect) in [
            (EncoderPreset::Veryslow, "p7"),
            (EncoderPreset::Slow, "p5"),
            (EncoderPreset::Medium, "p4"),
            (EncoderPreset::Faster, "p2"),
            (EncoderPreset::Veryfast, "p1"),
            (EncoderPreset::Auto, "p1"),
        ] {
            let mut job = base_job();
            job.preset = p;
            let cmd = build_video_command(&job);
            assert_eq!(val_after(&cmd, "-preset"), Some(expect), "{p:?}");
        }
    }

    #[test]
    fn fmp4_hls_emits_init_segment() {
        let mut job = base_job();
        job.container = "mp4".into();
        job.hls_segment_filename = "/cache/abc%d.mp4".into();
        let cmd = build_video_command(&job);
        assert_eq!(val_after(&cmd, "-hls_segment_type"), Some("fmp4"));
        assert_eq!(
            val_after(&cmd, "-hls_fmp4_init_filename"),
            Some("/cache/abc-1.mp4")
        );
    }

    #[test]
    fn output_size_clamps_and_preserves_aspect() {
        // 1080p source, cap 720p ⇒ 1280x720 (16:9 preserved). Verified via the
        // scale filter in the downscale test; here confirm no-upscale: a 480p
        // source with a 720 cap is NOT upscaled (no -vf scale).
        let mut job = base_job();
        job.source_width = Some(854);
        job.source_height = Some(480);
        // caps above source → no downscale (nvenc still emits scale_cuda=format only)
        job.max_width = Some(1920);
        job.max_height = Some(1080);
        let cmd = build_video_command(&job);
        let vf = val_after(&cmd, "-vf").unwrap();
        assert!(vf.contains("scale_cuda=format=yuv420p"), "no upscale: {vf}");
        assert!(!vf.contains("w="), "no upscale ⇒ no resize dims: {vf}");
    }

    #[test]
    fn h264_level_clamped_to_51() {
        // software h264, requested level 5.2 ("52") → clamped to libx264's max 5.1.
        let mut job = base_job();
        job.hwaccel = HwAccel::Software;
        job.level = Some(52.0);
        let cmd = build_video_command(&job);
        assert_eq!(val_after(&cmd, "-level"), Some("51"));
        // a legal level passes through unchanged
        let mut job = base_job();
        job.hwaccel = HwAccel::Software;
        job.level = Some(41.0);
        let cmd = build_video_command(&job);
        assert_eq!(val_after(&cmd, "-level"), Some("41"));
    }

    #[test]
    fn input_modifier_and_seek_match_oracle() {
        let mut job = base_job();
        job.start_time_ticks = 90 * 10_000_000; // 90s
        let cmd = build_video_command(&job);
        // verified against real Jellyfin: analyzeduration + probesize + input -f demuxer
        assert_eq!(val_after(&cmd, "-analyzeduration"), Some("200M"));
        assert_eq!(val_after(&cmd, "-probesize"), Some("1G"));
        assert_eq!(val_after(&cmd, "-f"), Some("matroska,webm")); // base_job source is mkv
        assert_eq!(val_after(&cmd, "-ss"), Some("00:01:30.000"));
        assert!(idx(&cmd, "-ss") < idx(&cmd, "-i"));
        // subtitle streams excluded
        assert!(cmd.windows(2).any(|w| w[0] == "-map" && w[1] == "-0:s"));
    }

    /// Byte-exact golden: the full command for an NVENC h264 HLS downscale must
    /// equal what live jellyfin-ffmpeg 7.1.4 emitted (captured from a live
    /// reference Jellyfin instance transcoding Big Buck Bunny 320x240 → cap 256x144 → 192x144).
    #[test]
    fn golden_nvenc_hls_matches_oracle_command() {
        let job = EncodingJob {
            input_path: "/media/in.mp4".into(),
            video_index: 0,
            audio_index: 1,
            source_container: "mp4".into(),
            source_video_codec: "h264".into(),
            source_pixel_format: Some("yuv420p".into()),
            source_is_interlaced: false,
            source_width: Some(320),
            source_height: Some(240),
            source_framerate: Some(24.0),
            video_codec: "h264".into(),
            audio_codec: "copy".into(), // real Jellyfin copied the compatible aac track
            hwaccel: HwAccel::Nvenc,
            protocol: Protocol::Hls,
            container: "ts".into(),
            video_bitrate: Some(800_000),
            audio_bitrate: None,
            audio_channels: None,
            audio_sample_rate: None,
            max_width: Some(256),
            max_height: Some(144),
            max_framerate: None,
            profile: None, // request specified none ⇒ real Jellyfin emitted no -profile:v:0
            level: None,
            preset: EncoderPreset::Veryfast, // HLS default ⇒ p1
            h264_crf: 23,
            h265_crf: 28,
            segment_length: 3,
            start_time_ticks: 0,
            start_number: 0,
            threads: 0,
            output_path: "/cache/out.m3u8".into(),
            hls_segment_filename: "/cache/out%d.ts".into(),
        };
        let got = build_video_command(&job).join(" ");
        let want = "-analyzeduration 200M -probesize 1G -f mov,mp4,m4a,3gp,3g2,mj2 \
-init_hw_device cuda=cu:0 -filter_hw_device cu -hwaccel cuda -hwaccel_output_format cuda \
-noautorotate -hwaccel_flags +unsafe_output -threads 1 -i file:/media/in.mp4 -noautoscale \
-map_metadata -1 -map_chapters -1 -threads 0 -map 0:0 -map 0:1 -map -0:s \
-codec:v:0 h264_nvenc -preset p1 -b:v 800000 -maxrate 800000 -bufsize 1600000 \
-g:v:0 72 -keyint_min:v:0 72 \
-vf setparams=color_primaries=bt709:color_trc=bt709:colorspace=bt709,scale_cuda=w=192:h=144:format=yuv420p \
-codec:a:0 copy -copyts -avoid_negative_ts disabled -max_muxing_queue_size 2048 \
-f hls -max_delay 5000000 -hls_time 3 -hls_segment_type mpegts -start_number 0 \
-hls_segment_filename /cache/out%d.ts -hls_playlist_type vod -hls_list_size 0 -y /cache/out.m3u8";
        assert_eq!(got, want, "\nGOT:  {got}\nWANT: {want}");
    }

    #[test]
    fn dts_and_vorbis_audio_encoders() {
        let mut job = base_job();
        job.audio_codec = "dts".into();
        assert_eq!(
            val_after(&build_video_command(&job), "-codec:a:0"),
            Some("dca")
        );
        job.audio_codec = "vorbis".into();
        assert_eq!(
            val_after(&build_video_command(&job), "-codec:a:0"),
            Some("libvorbis")
        );
    }
}
