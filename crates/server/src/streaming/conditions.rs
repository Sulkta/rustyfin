//! The fiddly half of the decision engine: container/codec list matching
//! (`ContainerHelper`), the typed `ProfileCondition` comparators
//! (`ConditionProcessor`), and the `TranscodeReason` bitflags + the
//! property→reason map. Ported verbatim from Jellyfin so the exact "unknown
//! satisfies unless required" / `HDR10Plus⇒HDR10` / negative-list semantics hold.

use super::profile::{ProfileConditionType, ProfileConditionValue};

/// Why a source can't direct-play, as a bitset. Values match Jellyfin's
/// `[Flags] TranscodeReason` so [`TranscodeReason::names`] serializes the exact
/// `TranscodeReasons=` URL/DTO tokens a client expects.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TranscodeReason(pub u32);

impl TranscodeReason {
    pub const EMPTY: TranscodeReason = TranscodeReason(0);
    pub const CONTAINER_NOT_SUPPORTED: TranscodeReason = TranscodeReason(1 << 0);
    pub const VIDEO_CODEC_NOT_SUPPORTED: TranscodeReason = TranscodeReason(1 << 1);
    pub const AUDIO_CODEC_NOT_SUPPORTED: TranscodeReason = TranscodeReason(1 << 2);
    pub const SUBTITLE_CODEC_NOT_SUPPORTED: TranscodeReason = TranscodeReason(1 << 3);
    pub const AUDIO_IS_EXTERNAL: TranscodeReason = TranscodeReason(1 << 4);
    pub const SECONDARY_AUDIO_NOT_SUPPORTED: TranscodeReason = TranscodeReason(1 << 5);
    pub const VIDEO_PROFILE_NOT_SUPPORTED: TranscodeReason = TranscodeReason(1 << 6);
    pub const VIDEO_LEVEL_NOT_SUPPORTED: TranscodeReason = TranscodeReason(1 << 7);
    pub const VIDEO_RESOLUTION_NOT_SUPPORTED: TranscodeReason = TranscodeReason(1 << 8);
    pub const VIDEO_BIT_DEPTH_NOT_SUPPORTED: TranscodeReason = TranscodeReason(1 << 9);
    pub const VIDEO_FRAMERATE_NOT_SUPPORTED: TranscodeReason = TranscodeReason(1 << 10);
    pub const REF_FRAMES_NOT_SUPPORTED: TranscodeReason = TranscodeReason(1 << 11);
    pub const ANAMORPHIC_VIDEO_NOT_SUPPORTED: TranscodeReason = TranscodeReason(1 << 12);
    pub const INTERLACED_VIDEO_NOT_SUPPORTED: TranscodeReason = TranscodeReason(1 << 13);
    pub const AUDIO_CHANNELS_NOT_SUPPORTED: TranscodeReason = TranscodeReason(1 << 14);
    pub const AUDIO_PROFILE_NOT_SUPPORTED: TranscodeReason = TranscodeReason(1 << 15);
    pub const AUDIO_SAMPLE_RATE_NOT_SUPPORTED: TranscodeReason = TranscodeReason(1 << 16);
    pub const AUDIO_BIT_DEPTH_NOT_SUPPORTED: TranscodeReason = TranscodeReason(1 << 17);
    pub const CONTAINER_BITRATE_EXCEEDS_LIMIT: TranscodeReason = TranscodeReason(1 << 18);
    pub const VIDEO_BITRATE_NOT_SUPPORTED: TranscodeReason = TranscodeReason(1 << 19);
    pub const AUDIO_BITRATE_NOT_SUPPORTED: TranscodeReason = TranscodeReason(1 << 20);
    pub const UNKNOWN_VIDEO_STREAM_INFO: TranscodeReason = TranscodeReason(1 << 21);
    pub const UNKNOWN_AUDIO_STREAM_INFO: TranscodeReason = TranscodeReason(1 << 22);
    pub const DIRECT_PLAY_ERROR: TranscodeReason = TranscodeReason(1 << 23);
    pub const VIDEO_RANGE_TYPE_NOT_SUPPORTED: TranscodeReason = TranscodeReason(1 << 24);
    pub const VIDEO_CODEC_TAG_NOT_SUPPORTED: TranscodeReason = TranscodeReason(1 << 25);
    pub const STREAM_COUNT_EXCEEDS_LIMIT: TranscodeReason = TranscodeReason(1 << 26);
    pub const VIDEO_ROTATION_NOT_SUPPORTED: TranscodeReason = TranscodeReason(1 << 27);

    /// `(flag, PascalCase name)` in bit order — the only place the wire token
    /// strings live.
    const NAMED: &'static [(TranscodeReason, &'static str)] = &[
        (Self::CONTAINER_NOT_SUPPORTED, "ContainerNotSupported"),
        (Self::VIDEO_CODEC_NOT_SUPPORTED, "VideoCodecNotSupported"),
        (Self::AUDIO_CODEC_NOT_SUPPORTED, "AudioCodecNotSupported"),
        (
            Self::SUBTITLE_CODEC_NOT_SUPPORTED,
            "SubtitleCodecNotSupported",
        ),
        (Self::AUDIO_IS_EXTERNAL, "AudioIsExternal"),
        (
            Self::SECONDARY_AUDIO_NOT_SUPPORTED,
            "SecondaryAudioNotSupported",
        ),
        (
            Self::VIDEO_PROFILE_NOT_SUPPORTED,
            "VideoProfileNotSupported",
        ),
        (Self::VIDEO_LEVEL_NOT_SUPPORTED, "VideoLevelNotSupported"),
        (
            Self::VIDEO_RESOLUTION_NOT_SUPPORTED,
            "VideoResolutionNotSupported",
        ),
        (
            Self::VIDEO_BIT_DEPTH_NOT_SUPPORTED,
            "VideoBitDepthNotSupported",
        ),
        (
            Self::VIDEO_FRAMERATE_NOT_SUPPORTED,
            "VideoFramerateNotSupported",
        ),
        (Self::REF_FRAMES_NOT_SUPPORTED, "RefFramesNotSupported"),
        (
            Self::ANAMORPHIC_VIDEO_NOT_SUPPORTED,
            "AnamorphicVideoNotSupported",
        ),
        (
            Self::INTERLACED_VIDEO_NOT_SUPPORTED,
            "InterlacedVideoNotSupported",
        ),
        (
            Self::AUDIO_CHANNELS_NOT_SUPPORTED,
            "AudioChannelsNotSupported",
        ),
        (
            Self::AUDIO_PROFILE_NOT_SUPPORTED,
            "AudioProfileNotSupported",
        ),
        (
            Self::AUDIO_SAMPLE_RATE_NOT_SUPPORTED,
            "AudioSampleRateNotSupported",
        ),
        (
            Self::AUDIO_BIT_DEPTH_NOT_SUPPORTED,
            "AudioBitDepthNotSupported",
        ),
        (
            Self::CONTAINER_BITRATE_EXCEEDS_LIMIT,
            "ContainerBitrateExceedsLimit",
        ),
        (
            Self::VIDEO_BITRATE_NOT_SUPPORTED,
            "VideoBitrateNotSupported",
        ),
        (
            Self::AUDIO_BITRATE_NOT_SUPPORTED,
            "AudioBitrateNotSupported",
        ),
        (Self::UNKNOWN_VIDEO_STREAM_INFO, "UnknownVideoStreamInfo"),
        (Self::UNKNOWN_AUDIO_STREAM_INFO, "UnknownAudioStreamInfo"),
        (Self::DIRECT_PLAY_ERROR, "DirectPlayError"),
        (
            Self::VIDEO_RANGE_TYPE_NOT_SUPPORTED,
            "VideoRangeTypeNotSupported",
        ),
        (
            Self::VIDEO_CODEC_TAG_NOT_SUPPORTED,
            "VideoCodecTagNotSupported",
        ),
        (Self::STREAM_COUNT_EXCEEDS_LIMIT, "StreamCountExceedsLimit"),
        (
            Self::VIDEO_ROTATION_NOT_SUPPORTED,
            "VideoRotationNotSupported",
        ),
    ];

    pub fn is_empty(self) -> bool {
        self.0 == 0
    }

    pub fn contains(self, other: TranscodeReason) -> bool {
        (self.0 & other.0) == other.0
    }

    /// Any bit in common (`self & other != 0`).
    pub fn intersects(self, other: TranscodeReason) -> bool {
        (self.0 & other.0) != 0
    }

    /// `self & !mask` — used to compute the direct-stream failure set.
    pub fn without(self, mask: TranscodeReason) -> TranscodeReason {
        TranscodeReason(self.0 & !mask.0)
    }

    /// Comma-joined PascalCase names, bit order (the `TranscodeReasons=` wire form).
    pub fn names(self) -> String {
        Self::NAMED
            .iter()
            .filter(|(flag, _)| self.contains(*flag))
            .map(|(_, name)| *name)
            .collect::<Vec<_>>()
            .join(",")
    }
}

impl std::ops::BitOr for TranscodeReason {
    type Output = TranscodeReason;
    fn bitor(self, rhs: TranscodeReason) -> TranscodeReason {
        TranscodeReason(self.0 | rhs.0)
    }
}

impl std::ops::BitOrAssign for TranscodeReason {
    fn bitor_assign(&mut self, rhs: TranscodeReason) {
        self.0 |= rhs.0;
    }
}

/// `MediaBrowser.Model.Extensions.ContainerHelper.ContainsContainer`. Comma list
/// match, leading-`-` negation, empty profile ⇒ supports everything, empty input
/// ⇒ the negative-list answer. Used for both container and codec list fields
/// (DirectPlayProfile/CodecProfile codecs share this matcher in Jellyfin).
pub fn contains_container(profile: Option<&str>, input: &str) -> bool {
    let profile = match profile {
        Some(p) if !p.is_empty() => p,
        _ => return true,
    };
    let (is_negative, list) = match profile.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, profile),
    };
    if input.is_empty() {
        return is_negative;
    }
    for token in list.split(',') {
        let token = token.trim();
        if !token.is_empty() && token.eq_ignore_ascii_case(input) {
            return !is_negative;
        }
    }
    is_negative
}

/// The current value of the property a condition is testing, typed the way
/// Jellyfin's `ConditionProcessor` dispatches. `None` = unknown.
pub enum PropVal {
    Int(Option<i64>),
    Float(Option<f64>),
    Bool(Option<bool>),
    Str(Option<String>),
    /// `VideoRangeType` (SDR / HDR10 / HLG / HDR10Plus / DOVI…).
    Range(Option<String>),
}

/// Port of `ConditionProcessor.IsConditionSatisfied`. The cardinal rule: an
/// unknown current value satisfies the condition *unless* it's required.
pub fn is_condition_satisfied(
    condition: ProfileConditionType,
    expected: &str,
    is_required: bool,
    current: &PropVal,
) -> bool {
    use ProfileConditionType as C;
    match current {
        PropVal::Int(current) => {
            let Some(current) = current else {
                return !is_required;
            };
            let current = *current;
            match condition {
                C::EqualsAny => expected
                    .split('|')
                    .filter_map(|v| v.trim().parse::<i64>().ok())
                    .any(|v| v == current),
                _ => {
                    let Ok(expected) = expected.trim().parse::<i64>() else {
                        return false;
                    };
                    match condition {
                        C::Equals => current == expected,
                        C::GreaterThanEqual => current >= expected,
                        C::LessThanEqual => current <= expected,
                        C::NotEquals => current != expected,
                        _ => false,
                    }
                }
            }
        }
        PropVal::Float(current) => {
            let Some(current) = current else {
                return !is_required;
            };
            let current = *current;
            match condition {
                C::EqualsAny => expected
                    .split('|')
                    .filter_map(|v| v.trim().parse::<f64>().ok())
                    .any(|v| (v - current).abs() < f64::EPSILON),
                _ => {
                    let Ok(expected) = expected.trim().parse::<f64>() else {
                        return false;
                    };
                    match condition {
                        C::Equals => (current - expected).abs() < f64::EPSILON,
                        C::GreaterThanEqual => current >= expected,
                        C::LessThanEqual => current <= expected,
                        C::NotEquals => (current - expected).abs() >= f64::EPSILON,
                        _ => false,
                    }
                }
            }
        }
        PropVal::Bool(current) => {
            let Some(current) = current else {
                return !is_required;
            };
            let Ok(expected) = expected.trim().parse::<bool>() else {
                return false;
            };
            match condition {
                C::Equals => *current == expected,
                C::NotEquals => *current != expected,
                _ => false,
            }
        }
        PropVal::Str(current) => {
            let current = match current {
                Some(c) if !c.is_empty() => c.as_str(),
                _ => return !is_required,
            };
            match condition {
                C::EqualsAny => expected.split('|').any(|v| v.eq_ignore_ascii_case(current)),
                C::Equals => expected.eq_ignore_ascii_case(current),
                C::NotEquals => !expected.eq_ignore_ascii_case(current),
                _ => false,
            }
        }
        PropVal::Range(current) => {
            let current = match current {
                Some(c) if !c.is_empty() && !c.eq_ignore_ascii_case("Unknown") => c.as_str(),
                _ => return !is_required,
            };
            // Jellyfin's HDR10Plus degrade (ConditionProcessor.cs:353): if the SAME
            // condition holds against literal HDR10, it holds — applies to every
            // condition type (incl. NotEquals), then falls through to the literal
            // compare. Porting it as a plain equality-with-special-case inverts the
            // NotEquals case, so mirror the structure exactly.
            if current.eq_ignore_ascii_case("HDR10Plus")
                && range_condition(condition, expected, "HDR10")
            {
                return true;
            }
            range_condition(condition, expected, current)
        }
    }
}

/// The Equals/NotEquals/EqualsAny string compare for `VideoRangeType`, with no
/// special-casing (the HDR10Plus degrade is handled by the caller).
fn range_condition(condition: ProfileConditionType, expected: &str, current: &str) -> bool {
    use ProfileConditionType as C;
    match condition {
        C::EqualsAny => expected.split('|').any(|v| v.eq_ignore_ascii_case(current)),
        C::Equals => expected.eq_ignore_ascii_case(current),
        C::NotEquals => !expected.eq_ignore_ascii_case(current),
        _ => false,
    }
}

/// `StreamBuilder.GetTranscodeReasonForFailedCondition` — property→reason. The
/// properties Jellyfin maps to `0` (Has64BitOffsets/IsAvc/Num{Audio,Video}Streams/
/// PacketLength/VideoTimestamp) return [`TranscodeReason::EMPTY`].
pub fn transcode_reason_for(property: ProfileConditionValue) -> TranscodeReason {
    use ProfileConditionValue as P;
    match property {
        P::AudioBitrate => TranscodeReason::AUDIO_BITRATE_NOT_SUPPORTED,
        P::AudioChannels => TranscodeReason::AUDIO_CHANNELS_NOT_SUPPORTED,
        P::AudioProfile => TranscodeReason::AUDIO_PROFILE_NOT_SUPPORTED,
        P::AudioSampleRate => TranscodeReason::AUDIO_SAMPLE_RATE_NOT_SUPPORTED,
        P::AudioBitDepth => TranscodeReason::AUDIO_BIT_DEPTH_NOT_SUPPORTED,
        P::Height | P::Width => TranscodeReason::VIDEO_RESOLUTION_NOT_SUPPORTED,
        P::IsAnamorphic => TranscodeReason::ANAMORPHIC_VIDEO_NOT_SUPPORTED,
        P::IsInterlaced => TranscodeReason::INTERLACED_VIDEO_NOT_SUPPORTED,
        P::IsSecondaryAudio => TranscodeReason::SECONDARY_AUDIO_NOT_SUPPORTED,
        P::NumStreams => TranscodeReason::STREAM_COUNT_EXCEEDS_LIMIT,
        P::RefFrames => TranscodeReason::REF_FRAMES_NOT_SUPPORTED,
        P::VideoBitDepth => TranscodeReason::VIDEO_BIT_DEPTH_NOT_SUPPORTED,
        P::VideoBitrate => TranscodeReason::VIDEO_BITRATE_NOT_SUPPORTED,
        P::VideoCodecTag => TranscodeReason::VIDEO_CODEC_TAG_NOT_SUPPORTED,
        P::VideoFramerate => TranscodeReason::VIDEO_FRAMERATE_NOT_SUPPORTED,
        P::VideoLevel => TranscodeReason::VIDEO_LEVEL_NOT_SUPPORTED,
        P::VideoProfile => TranscodeReason::VIDEO_PROFILE_NOT_SUPPORTED,
        P::VideoRangeType => TranscodeReason::VIDEO_RANGE_TYPE_NOT_SUPPORTED,
        P::VideoRotation => TranscodeReason::VIDEO_ROTATION_NOT_SUPPORTED,
        _ => TranscodeReason::EMPTY,
    }
}
