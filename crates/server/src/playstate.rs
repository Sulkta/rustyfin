//! Pure play-state logic — a faithful port of Jellyfin's
//! `UserDataManager.UpdatePlayState` (Emby.Server.Implementations/Library/
//! UserDataManager.cs:313) plus the DTO's on-the-fly `PlayedPercentage`.
//!
//! Kept pure (no DB, no DTO) so the resume/watched rules — the load-bearing
//! correctness core — are exhaustively unit-testable against the C#
//! branches. The caller (db/route layer) feeds in the stored row + the
//! reported position and persists the outcome.

/// One tick = 100 nanoseconds; 1 second = 10,000,000 ticks.
pub const TICKS_PER_SECOND: i64 = 10_000_000;

/// Resume/played thresholds — defaults mirror Jellyfin's `ServerConfiguration`
/// (MediaBrowser.Model/Configuration/ServerConfiguration.cs): MinResumePct=5,
/// MaxResumePct=90, MinResumeDurationSeconds=300, Min/MaxAudiobookResume=5min.
#[derive(Debug, Clone, Copy)]
pub struct ResumeConfig {
    pub min_resume_pct: i64,
    pub max_resume_pct: i64,
    pub min_resume_duration_seconds: i64,
    pub min_audiobook_resume_minutes: i64,
    pub max_audiobook_resume_minutes: i64,
}

impl Default for ResumeConfig {
    fn default() -> Self {
        ResumeConfig {
            min_resume_pct: 5,
            max_resume_pct: 90,
            min_resume_duration_seconds: 300,
            min_audiobook_resume_minutes: 5,
            max_audiobook_resume_minutes: 5,
        }
    }
}

/// Result of applying a reported position to an item's play state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlayStateOutcome {
    /// The resume point to persist (0 = start over / fully played).
    pub position_ticks: i64,
    /// The played/watched flag to persist.
    pub played: bool,
    /// True iff *this* report pushed the item to completion (Jellyfin's
    /// `playedToCompletion` return — used to decide "mark fully watched" side
    /// effects like decrementing series unplayed counts).
    pub played_to_completion: bool,
}

/// Per-item capabilities, mirroring Jellyfin's `BaseItem.SupportsPlayedStatus`
/// / `SupportsPositionTicksResume` virtuals. For rustyfin's movie/TV scope:
/// playable leaf videos (Movie/Episode) support both; folders (Series/Season/
/// CollectionFolder) support played-status but not position resume.
pub fn supports_played_status(item_type: &str) -> bool {
    // Everything we track supports a played/unplayed state.
    !matches!(item_type, "UserView" | "Folder")
}

pub fn supports_position_ticks_resume(item_type: &str) -> bool {
    matches!(
        item_type,
        "Movie" | "Episode" | "Video" | "Audio" | "AudioBook"
    )
}

/// True for audiobook-style items, which use the minute-based resume rules.
/// rustyfin (movie/TV) never produces these today, but the branch is ported
/// faithfully so it's correct if the scope ever widens.
pub fn is_audiobook(item_type: &str) -> bool {
    matches!(item_type, "AudioBook")
}

/// Faithful port of `UserDataManager.UpdatePlayState`.
///
/// `current_played` is the item's existing `Played` flag — the algorithm only
/// ever *sets* it true (on completion) or forces it false when the item can't
/// carry played-status; it is otherwise preserved (so scrubbing backwards in an
/// already-watched item does not un-watch it).
pub fn update_play_state(
    item_type: &str,
    runtime_ticks: Option<i64>,
    reported_position_ticks: Option<i64>,
    current_played: bool,
    cfg: &ResumeConfig,
) -> PlayStateOutcome {
    let mut played = current_played;
    let mut played_to_completion = false;

    let runtime_ticks = runtime_ticks.unwrap_or(0);
    // C#: `reportedPositionTicks ?? runtimeTicks` — no position reported means
    // "played to the end" (assume full duration).
    let mut position_ticks = reported_position_ticks.unwrap_or(runtime_ticks);
    let has_runtime = runtime_ticks > 0;
    let audiobook = is_audiobook(item_type);

    if position_ticks > 0 && has_runtime && !audiobook {
        // pctIn = positionTicks / runtimeTicks * 100, compared via exact
        // cross-multiplication (i128) to match C#'s `decimal.Divide`.
        let pos = position_ticks as i128;
        let run = runtime_ticks as i128;
        let lhs = pos * 100;
        if lhs < cfg.min_resume_pct as i128 * run {
            // ignore progress during the beginning
            position_ticks = 0;
        } else if lhs > cfg.max_resume_pct as i128 * run
            || position_ticks >= runtime_ticks - TICKS_PER_SECOND
        {
            // mark as completed close to the end
            position_ticks = 0;
            played = true;
            played_to_completion = true;
        } else {
            // Enforce MinResumeDuration: items shorter than the floor never resume.
            let duration_seconds = runtime_ticks / TICKS_PER_SECOND;
            if duration_seconds < cfg.min_resume_duration_seconds {
                position_ticks = 0;
                played = true;
                played_to_completion = true;
            }
        }
    } else if position_ticks > 0 && has_runtime && audiobook {
        let position_minutes = position_ticks / TICKS_PER_SECOND / 60;
        let remaining_minutes = (runtime_ticks - position_ticks) / TICKS_PER_SECOND / 60;
        if position_minutes < cfg.min_audiobook_resume_minutes {
            position_ticks = 0;
        } else if remaining_minutes < cfg.max_audiobook_resume_minutes
            || position_ticks >= runtime_ticks
        {
            position_ticks = 0;
            played = true;
            played_to_completion = true;
        }
    } else if !has_runtime {
        // No known runtime → assume fully played.
        played = true;
        played_to_completion = true;
        position_ticks = 0;
    }

    if !supports_played_status(item_type) {
        position_ticks = 0;
        played = false;
    }
    if !supports_position_ticks_resume(item_type) {
        position_ticks = 0;
    }

    PlayStateOutcome {
        position_ticks,
        played,
        played_to_completion,
    }
}

/// `UserItemDataDto.PlayedPercentage` — computed on the fly from the stored
/// resume point and the item runtime. `None` when there's nothing to show
/// (no progress, or unknown runtime), matching Jellyfin's nullable double.
pub fn played_percentage(position_ticks: i64, runtime_ticks: Option<i64>) -> Option<f64> {
    match runtime_ticks {
        Some(rt) if rt > 0 && position_ticks > 0 => Some(position_ticks as f64 / rt as f64 * 100.0),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOUR: i64 = 3600 * TICKS_PER_SECOND; // 1h in ticks
    fn cfg() -> ResumeConfig {
        ResumeConfig::default()
    }

    #[test]
    fn below_min_pct_is_ignored_not_resumed() {
        // 2% into a 1h movie → reset to 0, not played.
        let pos = HOUR * 2 / 100;
        let o = update_play_state("Movie", Some(HOUR), Some(pos), false, &cfg());
        assert_eq!(o.position_ticks, 0);
        assert!(!o.played);
        assert!(!o.played_to_completion);
    }

    #[test]
    fn exactly_min_pct_resumes() {
        // pctIn == 5 is NOT < 5, so it resumes (mid branch, 1h > 300s).
        let pos = HOUR * 5 / 100;
        let o = update_play_state("Movie", Some(HOUR), Some(pos), false, &cfg());
        assert_eq!(o.position_ticks, pos);
        assert!(!o.played);
    }

    #[test]
    fn mid_long_item_keeps_resume_point() {
        // 50% into a 1h movie → resumes at the reported position.
        let pos = HOUR / 2;
        let o = update_play_state("Episode", Some(HOUR), Some(pos), false, &cfg());
        assert_eq!(o.position_ticks, pos);
        assert!(!o.played);
        assert!(!o.played_to_completion);
    }

    #[test]
    fn above_max_pct_marks_played() {
        // 95% → played, position cleared.
        let pos = HOUR * 95 / 100;
        let o = update_play_state("Movie", Some(HOUR), Some(pos), false, &cfg());
        assert_eq!(o.position_ticks, 0);
        assert!(o.played);
        assert!(o.played_to_completion);
    }

    #[test]
    fn exactly_max_pct_does_not_complete_via_pct() {
        // pctIn == 90 is NOT > 90; for a 1h item it stays resumable (mid branch).
        let pos = HOUR * 90 / 100;
        let o = update_play_state("Movie", Some(HOUR), Some(pos), false, &cfg());
        assert_eq!(o.position_ticks, pos);
        assert!(!o.played);
    }

    #[test]
    fn within_one_second_of_end_marks_played() {
        // 80% by pct (< 90) but within 1s of the end → completion branch.
        let short = 10 * TICKS_PER_SECOND; // 10s item (but see short-duration test)
                                           // Use a long item so the duration floor doesn't trigger first: 1h, pos = end-0.5s.
        let pos = HOUR - TICKS_PER_SECOND / 2;
        let o = update_play_state("Movie", Some(HOUR), Some(pos), false, &cfg());
        assert_eq!(o.position_ticks, 0);
        assert!(o.played && o.played_to_completion);
        let _ = short;
    }

    #[test]
    fn short_item_in_mid_range_marks_played() {
        // 200s item (< 300s floor), 50% in → mid branch hits the duration floor
        // and marks played.
        let dur = 200 * TICKS_PER_SECOND;
        let pos = dur / 2;
        let o = update_play_state("Movie", Some(dur), Some(pos), false, &cfg());
        assert_eq!(o.position_ticks, 0);
        assert!(o.played && o.played_to_completion);
    }

    #[test]
    fn no_runtime_assumes_fully_played() {
        let o = update_play_state("Movie", None, Some(123), false, &cfg());
        assert_eq!(o.position_ticks, 0);
        assert!(o.played && o.played_to_completion);
    }

    #[test]
    fn no_position_reported_assumes_completion() {
        // reported_position = None → position defaults to runtime → completion.
        let o = update_play_state("Movie", Some(HOUR), None, false, &cfg());
        assert_eq!(o.position_ticks, 0);
        assert!(o.played && o.played_to_completion);
    }

    #[test]
    fn scrub_back_does_not_unwatch() {
        // Already-played item, user scrubs to 50% → resume point updates but the
        // played flag is preserved (the mid branch never sets played=false).
        let pos = HOUR / 2;
        let o = update_play_state("Movie", Some(HOUR), Some(pos), true, &cfg());
        assert_eq!(o.position_ticks, pos);
        assert!(o.played, "prior watched status must persist");
        assert!(!o.played_to_completion);
    }

    #[test]
    fn folder_never_resumes_position() {
        // A Season supports played-status but not position resume → position 0.
        let pos = HOUR / 2;
        let o = update_play_state("Season", Some(HOUR), Some(pos), false, &cfg());
        assert_eq!(o.position_ticks, 0);
    }

    #[test]
    fn audiobook_uses_minute_thresholds() {
        // 2h audiobook, 1min in (< 5min floor) → ignored.
        let dur = 2 * HOUR;
        let o = update_play_state(
            "AudioBook",
            Some(dur),
            Some(60 * TICKS_PER_SECOND),
            false,
            &cfg(),
        );
        assert_eq!(o.position_ticks, 0);
        assert!(!o.played);
        // 10min in → resumes.
        let pos = 10 * 60 * TICKS_PER_SECOND;
        let o = update_play_state("AudioBook", Some(dur), Some(pos), false, &cfg());
        assert_eq!(o.position_ticks, pos);
        // within 2min of the end → played.
        let near_end = dur - 2 * 60 * TICKS_PER_SECOND;
        let o = update_play_state("AudioBook", Some(dur), Some(near_end), false, &cfg());
        assert_eq!(o.position_ticks, 0);
        assert!(o.played && o.played_to_completion);
    }

    #[test]
    fn played_percentage_basics() {
        assert_eq!(played_percentage(0, Some(HOUR)), None);
        assert_eq!(played_percentage(123, None), None);
        assert_eq!(played_percentage(123, Some(0)), None);
        let p = played_percentage(HOUR / 2, Some(HOUR)).unwrap();
        assert!((p - 50.0).abs() < 1e-9);
    }
}
