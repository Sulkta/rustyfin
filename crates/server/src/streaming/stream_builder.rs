//! The decision: `(MediaSourceView, DeviceProfile, PlaybackOptions) → StreamInfo`.
//! Faithful port of the `StreamBuilder.GetVideoDirectPlayProfile` direct-play /
//! direct-stream / transcode decision (incl. the `DirectStreamReasons` mask and
//! profile ranking) + a focused `BuildStreamVideoItem`/`ApplyTranscodingConditions`
//! for the transcode-target shape. Audio-only / photo / DLNA paths are out of scope.

use std::collections::BTreeMap;

use super::conditions::{
    contains_container, is_condition_satisfied, transcode_reason_for, PropVal, TranscodeReason,
};
use super::profile::{
    CodecType, DeviceProfile, DlnaProfileType, EncodingContext, MediaStreamProtocol,
    ProfileCondition, ProfileConditionType, ProfileConditionValue, TranscodingProfile,
};
use super::stream_info::{PlayMethod, StreamInfo};
use super::{AudioStreamView, MediaSourceView, VideoStreamView};

// Reason-set aliases — verbatim from StreamBuilder.cs:22-27.
const CONTAINER_REASONS: TranscodeReason = TranscodeReason(
    TranscodeReason::CONTAINER_NOT_SUPPORTED.0 | TranscodeReason::CONTAINER_BITRATE_EXCEEDS_LIMIT.0,
);
const AUDIO_CODEC_REASONS: TranscodeReason = TranscodeReason(
    TranscodeReason::AUDIO_BITRATE_NOT_SUPPORTED.0
        | TranscodeReason::AUDIO_CHANNELS_NOT_SUPPORTED.0
        | TranscodeReason::AUDIO_PROFILE_NOT_SUPPORTED.0
        | TranscodeReason::AUDIO_SAMPLE_RATE_NOT_SUPPORTED.0
        | TranscodeReason::SECONDARY_AUDIO_NOT_SUPPORTED.0
        | TranscodeReason::AUDIO_BIT_DEPTH_NOT_SUPPORTED.0
        | TranscodeReason::AUDIO_IS_EXTERNAL.0,
);
const AUDIO_REASONS: TranscodeReason =
    TranscodeReason(TranscodeReason::AUDIO_CODEC_NOT_SUPPORTED.0 | AUDIO_CODEC_REASONS.0);
const VIDEO_CODEC_REASONS: TranscodeReason = TranscodeReason(
    TranscodeReason::VIDEO_RESOLUTION_NOT_SUPPORTED.0
        | TranscodeReason::ANAMORPHIC_VIDEO_NOT_SUPPORTED.0
        | TranscodeReason::INTERLACED_VIDEO_NOT_SUPPORTED.0
        | TranscodeReason::VIDEO_BIT_DEPTH_NOT_SUPPORTED.0
        | TranscodeReason::VIDEO_BITRATE_NOT_SUPPORTED.0
        | TranscodeReason::VIDEO_FRAMERATE_NOT_SUPPORTED.0
        | TranscodeReason::VIDEO_LEVEL_NOT_SUPPORTED.0
        | TranscodeReason::REF_FRAMES_NOT_SUPPORTED.0
        | TranscodeReason::VIDEO_RANGE_TYPE_NOT_SUPPORTED.0
        | TranscodeReason::VIDEO_PROFILE_NOT_SUPPORTED.0
        | TranscodeReason::VIDEO_ROTATION_NOT_SUPPORTED.0,
);
const DIRECT_STREAM_REASONS: TranscodeReason = TranscodeReason(
    AUDIO_REASONS.0
        | TranscodeReason::CONTAINER_NOT_SUPPORTED.0
        | TranscodeReason::VIDEO_CODEC_TAG_NOT_SUPPORTED.0,
);

// HLS codec allow-lists (StreamBuilder.cs:31-33).
const HLS_VIDEO_CODECS: &[&str] = &["h264", "hevc", "vp9", "av1"];
const HLS_AUDIO_CODECS_TS: &[&str] = &["aac", "ac3", "eac3", "mp3"];
const HLS_AUDIO_CODECS_MP4: &[&str] = &[
    "aac", "ac3", "eac3", "mp3", "alac", "flac", "opus", "dts", "truehd",
];

/// Per-request playback options (a lean `MediaOptions`).
pub struct PlaybackOptions {
    pub max_streaming_bitrate: Option<i64>,
    pub audio_stream_index: Option<i32>,
    pub subtitle_stream_index: Option<i32>,
    pub context: EncodingContext,
    pub play_session_id: String,
}

/// Run the decision for one source. Always returns a `StreamInfo` (DirectPlay if
/// nothing better fits, so the caller can always offer *something*).
pub fn build_video_stream(
    source: &MediaSourceView,
    profile: &DeviceProfile,
    options: &PlaybackOptions,
) -> StreamInfo {
    let max_bitrate = options
        .max_streaming_bitrate
        .or(profile.max_streaming_bitrate);

    // Bitrate gate (IsBitrateLimitExceeded). Unknown source bitrate is not forced
    // over the limit (our local-file bitrates are size/runtime-derived = known).
    let bitrate_exceeded = match (max_bitrate, source.bitrate) {
        (Some(max), Some(b)) => b > max,
        _ => false,
    };
    let eligible_direct = !bitrate_exceeded;

    // Candidate audio streams for the direct-play match. An explicit index narrows
    // to that one; otherwise all are candidates and the profile picks.
    let candidate_audio: Vec<&AudioStreamView> = match options.audio_stream_index {
        Some(idx) => source.audio.iter().filter(|a| a.index == idx).collect(),
        None => source.audio.iter().collect(),
    };

    let (play_method, selected_audio_index, reasons) = get_video_direct_play_profile(
        source,
        source.video.as_ref(),
        &candidate_audio,
        profile,
        eligible_direct,
    );

    let mut reasons = reasons;
    if bitrate_exceeded {
        reasons |= TranscodeReason::CONTAINER_BITRATE_EXCEEDS_LIMIT;
    }

    let audio_index = selected_audio_index.or_else(|| default_audio_index(source, options));

    // Only DirectPlay is offered as a direct source. A DirectStream (remux) decision
    // collapses into the transcode path: Jellyfin's default config disables http
    // direct-stream ("currently broken", MediaInfoHelper.cs:249-253), so the
    // end-to-end behaviour for anything-but-DirectPlay is a transcode URL.
    match play_method {
        Some(PlayMethod::DirectPlay) => direct_stream_info(
            source,
            options,
            PlayMethod::DirectPlay,
            audio_index,
            reasons,
        ),
        _ => build_transcode_info(source, profile, options, audio_index, reasons, max_bitrate),
    }
}

/// `StreamBuilder.GetVideoDirectPlayProfile` — the DirectPlay/DirectStream decision.
fn get_video_direct_play_profile(
    source: &MediaSourceView,
    video: Option<&VideoStreamView>,
    candidate_audio: &[&AudioStreamView],
    profile: &DeviceProfile,
    eligible: bool,
) -> (Option<PlayMethod>, Option<i32>, TranscodeReason) {
    let container = source.container.as_deref().unwrap_or("");

    let container_reasons = get_compatibility_container(profile, source);
    let video_codec_reasons = video.map_or(TranscodeReason::EMPTY, |v| {
        get_compatibility_video_codec(profile, source, v)
    });

    // rankings (StreamBuilder.cs:1328) — used by GetRank as the tie-break order.
    let rankings = [
        TranscodeReason::VIDEO_CODEC_NOT_SUPPORTED,
        VIDEO_CODEC_REASONS,
        TranscodeReason::AUDIO_CODEC_NOT_SUPPORTED,
        AUDIO_CODEC_REASONS,
        CONTAINER_REASONS,
    ];

    struct Analysis {
        play_method: Option<PlayMethod>,
        audio_index: Option<i32>,
        reasons: TranscodeReason,
        order: usize,
        rank: i32,
    }
    let mut container_supported = false;
    let mut analyzed: Vec<Analysis> = Vec::new();

    for (order, dpp) in profile
        .direct_play_profiles
        .iter()
        .filter(|p| p.profile_type == DlnaProfileType::Video)
        .enumerate()
    {
        let mut dpp_reasons = TranscodeReason::EMPTY;

        if !contains_container(Some(&dpp.container), container) {
            dpp_reasons |= TranscodeReason::CONTAINER_NOT_SUPPORTED;
        } else {
            container_supported = true;
        }

        let video_codec = video.and_then(|v| v.codec.as_deref()).unwrap_or("");
        if !contains_container(dpp.video_codec.as_deref(), video_codec) {
            dpp_reasons |= TranscodeReason::VIDEO_CODEC_NOT_SUPPORTED;
        }

        let mut audio_codec_profile_reasons = TranscodeReason::EMPTY;
        let mut selected_audio_index = None;
        if !candidate_audio.is_empty() {
            match candidate_audio.iter().find(|a| {
                contains_container(dpp.audio_codec.as_deref(), a.codec.as_deref().unwrap_or(""))
            }) {
                Some(a) => {
                    selected_audio_index = Some(a.index);
                    audio_codec_profile_reasons = get_compatibility_audio_codec(profile, source, a);
                }
                None => dpp_reasons |= TranscodeReason::AUDIO_CODEC_NOT_SUPPORTED,
            }
        }

        let mut failure = dpp_reasons | container_reasons;
        if !failure.contains(TranscodeReason::VIDEO_CODEC_NOT_SUPPORTED) {
            failure |= video_codec_reasons;
        }
        if !failure.contains(TranscodeReason::AUDIO_CODEC_NOT_SUPPORTED) {
            failure |= audio_codec_profile_reasons;
        }

        let direct_stream_failure = failure.without(DIRECT_STREAM_REASONS);
        let play_method = if failure.is_empty() && eligible {
            Some(PlayMethod::DirectPlay)
        } else if direct_stream_failure.is_empty() && eligible {
            Some(PlayMethod::DirectStream)
        } else {
            None
        };

        let rank = get_rank(failure, &rankings);
        analyzed.push(Analysis {
            play_method,
            audio_index: selected_audio_index,
            reasons: failure,
            order,
            rank,
        });
    }

    // OrderByDescending(PlayMethod) ThenByDescending(Rank) ThenBy(Order).
    analyzed.sort_by(|a, b| {
        play_method_ord(b.play_method)
            .cmp(&play_method_ord(a.play_method))
            .then(b.rank.cmp(&a.rank))
            .then(a.order.cmp(&b.order))
    });

    if let Some(best) = analyzed.iter().find(|a| a.play_method.is_some()) {
        return (best.play_method, best.audio_index, best.reasons);
    }

    // No match: first failure reason (preferring one that isn't a spurious
    // container miss when some profile did support the container), else DirectPlayError.
    let mut failure = analyzed
        .iter()
        .find(|a| {
            !container_supported || !a.reasons.contains(TranscodeReason::CONTAINER_NOT_SUPPORTED)
        })
        .map(|a| a.reasons)
        .unwrap_or(TranscodeReason::EMPTY);
    if failure.is_empty() {
        failure = TranscodeReason::DIRECT_PLAY_ERROR;
    }
    (None, None, failure)
}

fn play_method_ord(pm: Option<PlayMethod>) -> i32 {
    match pm {
        Some(PlayMethod::DirectPlay) => 2,
        Some(PlayMethod::DirectStream) => 1,
        _ => 0,
    }
}

/// `GetRank` — 1-based index of the first ranking bucket the failure hits.
fn get_rank(reasons: TranscodeReason, rankings: &[TranscodeReason]) -> i32 {
    let mut index = 1;
    for flag in rankings {
        if reasons.intersects(*flag) {
            return index;
        }
        index += 1;
    }
    index
}

/// ContainerProfiles (Type==Video) whose container matches → failed conditions → reasons.
fn get_compatibility_container(
    profile: &DeviceProfile,
    source: &MediaSourceView,
) -> TranscodeReason {
    let container = source.container.as_deref().unwrap_or("");
    let mut reasons = TranscodeReason::EMPTY;
    for cp in profile
        .container_profiles
        .iter()
        .filter(|c| c.profile_type == DlnaProfileType::Video)
    {
        if !contains_container(cp.container.as_deref(), container) {
            continue;
        }
        for cond in failed_video_conditions(&cp.conditions, source.video.as_ref()) {
            reasons |= transcode_reason_for(cond.property);
        }
    }
    reasons
}

/// CodecProfiles (Type==Video) matching the video codec + applyConditions →
/// failed conditions → reasons.
fn get_compatibility_video_codec(
    profile: &DeviceProfile,
    source: &MediaSourceView,
    video: &VideoStreamView,
) -> TranscodeReason {
    let codec = video.codec.as_deref().unwrap_or("");
    let mut reasons = TranscodeReason::EMPTY;
    for cp in profile.codec_profiles.iter().filter(|c| {
        c.codec_type == CodecType::Video
            && contains_container(c.codec.as_deref(), codec)
            && container_matches(c.container.as_deref(), source)
    }) {
        if !apply_conditions_met_video(&cp.apply_conditions, video) {
            continue;
        }
        for cond in failed_video_conditions(&cp.conditions, Some(video)) {
            reasons |= transcode_reason_for(cond.property);
        }
    }
    reasons
}

/// CodecProfiles (Type==VideoAudio or Audio) matching the audio codec → failed → reasons.
fn get_compatibility_audio_codec(
    profile: &DeviceProfile,
    source: &MediaSourceView,
    audio: &AudioStreamView,
) -> TranscodeReason {
    let codec = audio.codec.as_deref().unwrap_or("");
    let mut reasons = TranscodeReason::EMPTY;
    // Direct-play audio compat is the VideoAudio path (GetProfileConditionsForVideoAudio,
    // StreamBuilder.cs:1688): VideoAudio-typed profiles only, gated on the source container.
    for cp in profile.codec_profiles.iter().filter(|c| {
        c.codec_type == CodecType::VideoAudio
            && contains_container(c.codec.as_deref(), codec)
            && container_matches(c.container.as_deref(), source)
    }) {
        if !apply_conditions_met_audio(&cp.apply_conditions, audio, source) {
            continue;
        }
        for cond in failed_audio_conditions(&cp.conditions, audio, source) {
            reasons |= transcode_reason_for(cond.property);
        }
    }
    reasons
}

fn container_matches(cp_container: Option<&str>, source: &MediaSourceView) -> bool {
    match cp_container {
        None => true,
        Some(c) => contains_container(Some(c), source.container.as_deref().unwrap_or("")),
    }
}

/// `CheckVideoConditions` — return the conditions NOT satisfied by this video stream.
fn failed_video_conditions<'a>(
    conditions: &'a [ProfileCondition],
    video: Option<&VideoStreamView>,
) -> Vec<&'a ProfileCondition> {
    conditions
        .iter()
        .filter(|c| {
            !is_condition_satisfied(
                c.condition,
                &c.value,
                c.is_required,
                &video_prop(c.property, video),
            )
        })
        .collect()
}

fn apply_conditions_met_video(conditions: &[ProfileCondition], video: &VideoStreamView) -> bool {
    conditions.iter().all(|c| {
        is_condition_satisfied(
            c.condition,
            &c.value,
            c.is_required,
            &video_prop(c.property, Some(video)),
        )
    })
}

fn failed_audio_conditions<'a>(
    conditions: &'a [ProfileCondition],
    audio: &AudioStreamView,
    source: &MediaSourceView,
) -> Vec<&'a ProfileCondition> {
    conditions
        .iter()
        .filter(|c| {
            !is_condition_satisfied(
                c.condition,
                &c.value,
                c.is_required,
                &audio_prop(c.property, audio, source),
            )
        })
        .collect()
}

fn apply_conditions_met_audio(
    conditions: &[ProfileCondition],
    audio: &AudioStreamView,
    source: &MediaSourceView,
) -> bool {
    conditions.iter().all(|c| {
        is_condition_satisfied(
            c.condition,
            &c.value,
            c.is_required,
            &audio_prop(c.property, audio, source),
        )
    })
}

/// Current value of a video property (ConditionProcessor.IsVideoConditionSatisfied dispatch).
fn video_prop(property: ProfileConditionValue, video: Option<&VideoStreamView>) -> PropVal {
    use ProfileConditionValue as P;
    let v = video;
    match property {
        P::Width => PropVal::Int(v.and_then(|v| v.width)),
        P::Height => PropVal::Int(v.and_then(|v| v.height)),
        P::VideoBitDepth => PropVal::Int(v.and_then(|v| v.bit_depth)),
        P::VideoBitrate => PropVal::Int(v.and_then(|v| v.bitrate)),
        P::RefFrames => PropVal::Int(v.and_then(|v| v.ref_frames)),
        P::VideoLevel => PropVal::Float(v.and_then(|v| v.level)),
        P::VideoFramerate => PropVal::Float(v.and_then(|v| v.framerate)),
        P::VideoProfile => PropVal::Str(v.and_then(|v| v.profile.clone())),
        P::VideoCodecTag => PropVal::Str(v.and_then(|v| v.codec_tag.clone())),
        P::VideoRangeType => PropVal::Range(v.and_then(|v| v.range_type.clone())),
        P::IsAnamorphic => PropVal::Bool(v.and_then(|v| v.is_anamorphic)),
        P::IsInterlaced => PropVal::Bool(v.map(|v| v.is_interlaced)),
        // Properties we don't track (or that Jellyfin maps to no reason) read as unknown.
        _ => PropVal::Int(None),
    }
}

/// Current value of an audio property (Is{Audio,VideoAudio}ConditionSatisfied dispatch).
fn audio_prop(
    property: ProfileConditionValue,
    audio: &AudioStreamView,
    source: &MediaSourceView,
) -> PropVal {
    use ProfileConditionValue as P;
    match property {
        P::AudioChannels => PropVal::Int(audio.channels),
        P::AudioBitrate => PropVal::Int(audio.bitrate),
        P::AudioSampleRate => PropVal::Int(audio.sample_rate),
        P::AudioBitDepth => PropVal::Int(audio.bit_depth),
        P::AudioProfile => PropVal::Str(audio.profile.clone()),
        P::IsSecondaryAudio => PropVal::Bool(Some(is_secondary_audio(audio, source))),
        _ => PropVal::Int(None),
    }
}

/// The first audio stream is primary; any later one is "secondary".
fn is_secondary_audio(audio: &AudioStreamView, source: &MediaSourceView) -> bool {
    source
        .audio
        .first()
        .map(|first| first.index != audio.index)
        .unwrap_or(false)
}

fn default_audio_index(source: &MediaSourceView, options: &PlaybackOptions) -> Option<i32> {
    options
        .audio_stream_index
        .or_else(|| source.audio.first().map(|a| a.index))
}

/// DirectPlay / DirectStream result: serve the source as-is (no transcode params).
fn direct_stream_info(
    source: &MediaSourceView,
    options: &PlaybackOptions,
    play_method: PlayMethod,
    audio_index: Option<i32>,
    reasons: TranscodeReason,
) -> StreamInfo {
    let video_codecs = source
        .video
        .as_ref()
        .and_then(|v| v.codec.clone())
        .into_iter()
        .collect();
    let audio_codecs = audio_index
        .and_then(|i| source.audio.iter().find(|a| a.index == i))
        .and_then(|a| a.codec.clone())
        .into_iter()
        .collect();
    StreamInfo {
        item_id: source.id.clone(),
        media_source_id: source.id.clone(),
        play_method,
        sub_protocol: MediaStreamProtocol::Http,
        container: source.container.clone().unwrap_or_default(),
        video_codecs,
        audio_codecs,
        audio_stream_index: audio_index,
        subtitle_stream_index: options.subtitle_stream_index,
        video_bitrate: None,
        audio_bitrate: None,
        audio_sample_rate: None,
        max_width: None,
        max_height: None,
        max_framerate: None,
        segment_container: None,
        segment_length: None,
        min_segments: None,
        transcoding_max_audio_channels: None,
        require_avc: false,
        require_non_anamorphic: false,
        copy_timestamps: false,
        enable_subtitles_in_manifest: false,
        enable_mpegts_m2ts_mode: false,
        estimate_content_length: false,
        enable_audio_vbr_encoding: true,
        stream_options: BTreeMap::new(),
        transcode_reasons: if play_method == PlayMethod::DirectStream {
            reasons
        } else {
            TranscodeReason::EMPTY
        },
        play_session_id: options.play_session_id.clone(),
        start_position_ticks: 0,
    }
}

/// `BuildStreamVideoItem` — pick a transcoding profile + compute the target shape.
/// Falls back to a DirectPlay offer if the client declared no usable transcode profile.
fn build_transcode_info(
    source: &MediaSourceView,
    profile: &DeviceProfile,
    options: &PlaybackOptions,
    audio_index: Option<i32>,
    reasons: TranscodeReason,
    max_bitrate: Option<i64>,
) -> StreamInfo {
    let Some(tp) = profile
        .transcoding_profiles
        .iter()
        .find(|p| p.profile_type == DlnaProfileType::Video && p.context == options.context)
        .or_else(|| {
            profile
                .transcoding_profiles
                .iter()
                .find(|p| p.profile_type == DlnaProfileType::Video)
        })
    else {
        // Client can't direct-play AND offered no transcode profile — degrade to a
        // DirectPlay offer (never worse than the plain direct-play behaviour).
        return direct_stream_info(
            source,
            options,
            PlayMethod::DirectPlay,
            audio_index,
            TranscodeReason::EMPTY,
        );
    };

    let is_hls = tp.protocol == MediaStreamProtocol::Hls;
    let video_codecs = target_video_codecs(tp, is_hls);
    let audio_codecs = target_audio_codecs(tp, is_hls);

    let channels = audio_index
        .and_then(|i| source.audio.iter().find(|a| a.index == i))
        .and_then(|a| a.channels)
        .map(|c| c as i32);
    let max_channels = clamp_channels(channels, tp.max_audio_channels());
    let audio_bitrate = default_audio_bitrate(max_channels);
    // Client-controlled, unbounded i64: a non-positive cap means "no cap" (8 Mbps
    // default), and saturating_sub avoids the underflow panic/overflow a negative or
    // i64::MIN value would otherwise cause (release builds have no overflow-checks).
    let total = max_bitrate.filter(|b| *b > 0).unwrap_or(8_000_000);
    let video_bitrate = total.saturating_sub(audio_bitrate).max(64_000);
    let seg_len = if tp.segment_length > 0 {
        tp.segment_length
    } else {
        3
    };
    let min_seg = if tp.min_segments > 0 {
        tp.min_segments
    } else {
        2
    };

    let mut info = StreamInfo {
        item_id: source.id.clone(),
        media_source_id: source.id.clone(),
        play_method: PlayMethod::Transcode,
        sub_protocol: tp.protocol,
        container: tp.container.clone(),
        video_codecs,
        audio_codecs,
        audio_stream_index: audio_index,
        subtitle_stream_index: options.subtitle_stream_index,
        video_bitrate: Some(video_bitrate),
        audio_bitrate: Some(audio_bitrate),
        audio_sample_rate: None,
        max_width: None,
        max_height: None,
        max_framerate: None,
        segment_container: is_hls.then(|| tp.container.clone()),
        segment_length: is_hls.then_some(seg_len),
        min_segments: is_hls.then_some(min_seg),
        transcoding_max_audio_channels: max_channels,
        require_avc: false,
        require_non_anamorphic: false,
        copy_timestamps: tp.copy_timestamps,
        enable_subtitles_in_manifest: tp.enable_subtitles_in_manifest,
        enable_mpegts_m2ts_mode: tp.enable_mpegts_m2ts_mode,
        estimate_content_length: tp.estimate_content_length,
        enable_audio_vbr_encoding: tp.enable_audio_vbr_encoding,
        stream_options: BTreeMap::new(),
        transcode_reasons: reasons,
        play_session_id: options.play_session_id.clone(),
        start_position_ticks: 0,
    };

    // Apply the device's CodecProfile caps for the TARGET video codec.
    if let Some(target_codec) = info.video_codecs.first().cloned() {
        apply_transcoding_conditions(&mut info, profile, source, &target_codec);
    }
    info
}

/// `ApplyTranscodingConditions` — fold the device's satisfied LessThanEqual/Equals
/// caps for the target codec into the output (skips empty values and ALL
/// GreaterThanEqual, per StreamBuilder.cs:1743). Caps clamp against existing.
fn apply_transcoding_conditions(
    info: &mut StreamInfo,
    profile: &DeviceProfile,
    source: &MediaSourceView,
    target_codec: &str,
) {
    use ProfileConditionType as C;
    use ProfileConditionValue as P;
    for cp in profile.codec_profiles.iter().filter(|c| {
        c.codec_type == CodecType::Video && contains_container(c.codec.as_deref(), target_codec)
    }) {
        if !apply_conditions_met_video(
            &cp.apply_conditions,
            source.video.as_ref().unwrap_or(&EMPTY_VIDEO),
        ) {
            continue;
        }
        for cond in &cp.conditions {
            if cond.value.is_empty() || cond.condition == C::GreaterThanEqual {
                continue;
            }
            // Reject non-positive / non-finite values from a hostile client
            // CodecProfile at the source rather than emitting them into the
            // transcode URL (they're also defanged downstream, but a `-1`/`inf`
            // never belongs in a width/bitrate/framerate constraint).
            match cond.property {
                P::Width => {
                    info.max_width =
                        clamp_int(info.max_width, parse_i32(&cond.value).filter(|&v| v > 0))
                }
                P::Height => {
                    info.max_height =
                        clamp_int(info.max_height, parse_i32(&cond.value).filter(|&v| v > 0))
                }
                P::VideoFramerate => {
                    if let Ok(f) = cond.value.trim().parse::<f64>() {
                        if f.is_finite() && f > 0.0 {
                            info.max_framerate = Some(info.max_framerate.map_or(f, |e| e.min(f)));
                        }
                    }
                }
                P::VideoBitrate => {
                    if let Ok(b) = cond.value.trim().parse::<i64>() {
                        if b > 0 {
                            info.video_bitrate = Some(info.video_bitrate.map_or(b, |e| e.min(b)));
                        }
                    }
                }
                P::VideoLevel => set_opt(info, target_codec, "level", &cond.value),
                P::VideoProfile => {
                    set_opt(info, target_codec, "profile", &cond.value.replace('|', ","))
                }
                P::RefFrames => set_opt(info, target_codec, "maxrefframes", &cond.value),
                P::VideoBitDepth => {
                    info.stream_options
                        .insert("videobitdepth".into(), cond.value.clone());
                }
                P::VideoRangeType => {
                    info.stream_options
                        .insert("rangetype".into(), cond.value.clone());
                }
                P::IsInterlaced => {
                    info.stream_options
                        .insert("deinterlace".into(), "true".into());
                }
                P::IsAnamorphic => info.require_non_anamorphic = true,
                P::IsAvc => info.require_avc = true,
                _ => {}
            }
        }
    }
}

fn set_opt(info: &mut StreamInfo, codec: &str, name: &str, value: &str) {
    info.stream_options
        .insert(format!("{codec}-{name}"), value.to_string());
}

fn clamp_int(existing: Option<i32>, new: Option<i32>) -> Option<i32> {
    match (existing, new) {
        (Some(e), Some(n)) => Some(e.min(n)),
        (None, n) => n,
        (e, None) => e,
    }
}

fn parse_i32(s: &str) -> Option<i32> {
    s.trim().parse().ok()
}

fn target_video_codecs(tp: &TranscodingProfile, is_hls: bool) -> Vec<String> {
    split_codecs(&tp.video_codec, is_hls, HLS_VIDEO_CODECS)
}

fn target_audio_codecs(tp: &TranscodingProfile, is_hls: bool) -> Vec<String> {
    let allow = if tp.container.eq_ignore_ascii_case("ts") {
        HLS_AUDIO_CODECS_TS
    } else {
        HLS_AUDIO_CODECS_MP4
    };
    split_codecs(&tp.audio_codec, is_hls, allow)
}

fn split_codecs(field: &str, filter_hls: bool, allow: &[&str]) -> Vec<String> {
    field
        .split(',')
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .filter(|s| !filter_hls || allow.iter().any(|a| a.eq_ignore_ascii_case(s)))
        .map(|s| s.to_string())
        .collect()
}

fn clamp_channels(source_channels: Option<i32>, profile_max: Option<i32>) -> Option<i32> {
    match (source_channels, profile_max) {
        (Some(s), Some(m)) => Some(s.min(m)),
        (None, m) => m,
        (s, None) => s,
    }
}

/// A coarse audio-bitrate ladder (refined against a GPU reference Jellyfin instance).
fn default_audio_bitrate(channels: Option<i32>) -> i64 {
    match channels.unwrap_or(2) {
        c if c <= 2 => 192_000,
        c if c <= 6 => 320_000,
        _ => 768_000,
    }
}

static EMPTY_VIDEO: VideoStreamView = VideoStreamView {
    codec: None,
    profile: None,
    level: None,
    width: None,
    height: None,
    bit_depth: None,
    ref_frames: None,
    framerate: None,
    is_interlaced: false,
    is_anamorphic: None,
    range_type: None,
    codec_tag: None,
    bitrate: None,
};
