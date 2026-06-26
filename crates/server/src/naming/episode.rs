//! TV episode parsing, ported from `Emby.Naming.TV.EpisodePathParser` +
//! `EpisodeResolver`, using the verbatim `NamingOptions.EpisodeExpressions` +
//! `MultipleEpisodeExpressions` lists.
//!
//! The expression strings are pasted verbatim from `NamingOptions.cs`. Each is
//! compiled `(?i)` to match `RegexOptions.IgnoreCase`. Flags (`is_named`,
//! `is_optimistic`, `is_by_date`, `supports_absolute`) mirror the upstream
//! `EpisodeExpression` initializers — note the C# ctor defaults
//! `SupportsAbsoluteEpisodeNumbers = true`, so only expression #11 overrides it
//! to false.
//!
//! Tests are Jellyfin's `SimpleEpisodeTests` + `SeasonNumberTests` vectors.

use fancy_regex::{Captures, Regex, RegexBuilder};
use once_cell::sync::Lazy;

/// Cap on the backtracking engine's step budget per match. fancy_regex's default
/// is 1M steps; an adversarial filename can drive a non-matching expression to
/// the cap and cost real CPU during a (admin-triggered, serialized) library scan.
/// 50k is far below the default but still well above what any legitimate
/// episode/season name needs, so normal matching is unaffected.
const NAMING_BACKTRACK_LIMIT: usize = 50_000;

/// Longest path component we feed the expressions. A real episode marker always
/// sits near the end of the name, so for an absurdly long component we operate on
/// only its tail — bounding the regex input regardless of how long the attacker
/// makes the name. (`resolve` is the only caller path that can see hostile input.)
const MAX_NAMING_INPUT: usize = 512;

struct EpisodeExpr {
    regex: Regex,
    is_named: bool,
    is_optimistic: bool,
    is_by_date: bool,
    supports_absolute: bool,
}

fn e(pat: &str, named: bool, optimistic: bool, by_date: bool, abs: bool) -> EpisodeExpr {
    EpisodeExpr {
        regex: RegexBuilder::new(&format!("(?i){pat}"))
            .backtrack_limit(NAMING_BACKTRACK_LIMIT)
            .build()
            .unwrap_or_else(|err| panic!("episode expression failed to compile: {pat}\n{err}")),
        is_named: named,
        is_optimistic: optimistic,
        is_by_date: by_date,
        supports_absolute: abs,
    }
}

#[rustfmt::skip]
static EPISODE_EXPRESSIONS: Lazy<Vec<EpisodeExpr>> = Lazy::new(|| {
    vec![
        // foo.s01.e01, foo.s01_e01, S01E02 foo, S01 - E02
        // (`[][ ._-]` rewritten `[\[\] ._-]` — same set; the regex crate's class
        //  parser rejects POSIX leading-`]`, unlike .NET.)
        e(r".*(\\|\/)(?<seriesname>((?![Ss]([0-9]+)[\[\] ._-]*[Ee]([0-9]+))[^\\\/])*)?[Ss](?<seasonnumber>[0-9]+)[\[\] ._-]*[Ee](?<epnumber>[0-9]+)([^\\/]*)$", true, false, false, true),
        // foo.ep01, foo.EP_01
        e(r"[\._ -]()[Ee][Pp]_?([0-9]+)([^\\/]*)$", false, false, false, true),
        // foo.E01., foo.e01.
        e(r"[^\\/]*?()\.?[Ee]([0-9]+)\.([^\\/]*)$", false, false, false, true),
        // yyyy.MM.dd
        e(r"(?<year>[0-9]{4})[._ -](?<month>[0-9]{2})[._ -](?<day>[0-9]{2})", false, false, true, true),
        // dd.MM.yyyy
        e(r"(?<day>[0-9]{2})[._ -](?<month>[0-9]{2})[._ -](?<year>[0-9]{4})", false, false, true, true),
        // "Series Season X Episode X - Title", "Series S03 E09", "s3 e9 - Title"
        e(r".*[\\\/]((?<seriesname>[^\\/]+?)\s)?[Ss](?:eason)?\s*(?<seasonnumber>[0-9]+)\s+[Ee](?:pisode)?\s*(?<epnumber>[0-9]+).*$", true, false, false, true),
        // "Foo Bar 889"
        e(r".*[\\\/](?![Ee]pisode)(?<seriesname>[\w\s]+?)\s(?<epnumber>[0-9]{1,4})(-(?<endingepnumber>[0-9]{2,4}))*[^\\\/x]*$", true, false, false, true),
        // 2x03, 1x02
        e(r"[\\\/\._ \[\(-]([0-9]+)x([0-9]+(?:(?:[a-i]|\.[1-9])(?![0-9]))?)([^\\\/]*)$", false, false, false, true),
        // "[bar] Foo - 1 [baz]"
        e(r".*[\\\/]?.*?(\[.*?\])+.*?(?<seriesname>[-\w\s]+?)[\s_]*-[\s_]*(?<epnumber>[0-9]+).*$", true, false, false, true),
        // "Name - 101.mkv", "Name - 101 [720p].mkv"
        e(r".*[\\\/](?<seriesname>[^\\\/]+?)[\s_]+-[\s_]+(?<epnumber>[0-9]+)[\s_]*(?:\[.*?\]|\(.*?\))*[\s_]*(?:\.\w+)?$", true, false, false, true),
        // anything_102, james.corden.2017.04.20… (optimistic)
        e(r"[\\/._ -](?<seriesname>(?![0-9]+[0-9][0-9])([^\\\/_])*)[\\\/._ -](?<seasonnumber>[0-9]+)(?<epnumber>[0-9][0-9](?:(?:[a-i]|\.[1-9])(?![0-9]))?)([._ -][^\\\/]*)$", true, true, false, false),
        // part1, pt_2, part-III
        e(r"[\/._ -]p(?:ar)?t[_. -]()([ivx]+|[0-9]+)([._ -][^\/]*)$", false, false, false, true),
        // "Episode 16", "Episode 16 - Title"
        e(r"[Ee]pisode (?<epnumber>[0-9]+)(-(?<endingepnumber>[0-9]+))?[^\\\/]*$", true, false, false, true),
        // S02X03 / 1x05
        e(r".*(\\|\/)[sS]?(?<seasonnumber>[0-9]+)[xX](?<epnumber>[0-9]+)[^\\\/]*$", true, false, false, true),
        // s01e02, S03,E04
        e(r".*(\\|\/)[sS](?<seasonnumber>[0-9]+)[x,X]?[eE](?<epnumber>[0-9]+)[^\\\/]*$", true, false, false, true),
        // seriesname S01X02
        e(r".*(\\|\/)(?<seriesname>((?![sS]?[0-9]{1,4}[xX][0-9]{1,3})[^\\\/])*)?([sS]?(?<seasonnumber>[0-9]{1,4})[xX](?<epnumber>[0-9]+))[^\\\/]*$", true, false, false, true),
        // seriesname S01.E02
        e(r".*(\\|\/)(?<seriesname>[^\\\/]*)[sS](?<seasonnumber>[0-9]{1,4})[xX\.]?[eE](?<epnumber>[0-9]+)[^\\\/]*$", true, false, false, true),
        // "01.avi" (optimistic)
        e(r".*[\\\/](?<epnumber>[0-9]+)(-(?<endingepnumber>[0-9]+))*\.\w+$", true, true, false, true),
        // "1-12 episode title" (unnamed)
        e(r"([0-9]+)-([0-9]+)", false, false, false, true),
        // "01 - blah.avi", "01-blah.avi" (optimistic)
        e(r".*(\\|\/)(?<epnumber>[0-9]{1,3})(-(?<endingepnumber>[0-9]{2,3}))*\s?-\s?[^\\\/]*$", true, true, false, true),
        // "01.blah.avi" (optimistic)
        e(r".*(\\|\/)(?<epnumber>[0-9]{1,3})(-(?<endingepnumber>[0-9]{2,3}))*\.[^\\\/]+$", true, true, false, true),
        // "blah - 01.avi" (optimistic)
        e(r".*[\\\/][^\\\/]* - (?<epnumber>[0-9]{1,3})(-(?<endingepnumber>[0-9]{2,3}))*[^\\\/]*$", true, true, false, true),
        // "Season 1/01 episode title.avi" (optimistic)
        e(r"[Ss]eason[\._ ](?<seasonnumber>[0-9]+)[\\\/](?<epnumber>[0-9]{1,3})([^\\\/]*)$", true, true, false, true),
        // "the show/season 1", "the show/s01" (series + season only)
        e(r"(.*(\\|\/))*(?<seriesname>.+)\/[Ss](eason)?[\. _\-]*(?<seasonnumber>[0-9]+)", true, false, false, true),
        // "the show S01", "the show season 1" (series + season only)
        e(r"(.*(\\|\/))*(?<seriesname>.+)[\. _\-]+[sS](eason)?[\. _\-]*(?<seasonnumber>[0-9]+)", true, false, false, true),
        // "[Group][Series Name][21][1080p]"
        // (`[^[\]]` → `[^\[\]]`: the regex crate reads an unescaped `[` inside a
        //  class as a nested-class opener, unlike .NET — escape it.)
        e(r"(?:\[(?:[^\]]+)\]\s*)?(?<seriesname>\[[^\]]+\]|[^\[\]]+)\s*\[(?<epnumber>[0-9]+)\]", true, false, false, true),
    ]
});

#[rustfmt::skip]
static MULTI_EPISODE_EXPRESSIONS: Lazy<Vec<EpisodeExpr>> = Lazy::new(|| {
    vec![
        e(r".*(\\|\/)[sS]?(?<seasonnumber>[0-9]{1,4})[xX](?<epnumber>[0-9]{1,3})((-| - )[0-9]{1,4}[eExX](?<endingepnumber>[0-9]{1,3}))+[^\\\/]*$", true, false, false, true),
        e(r".*(\\|\/)[sS]?(?<seasonnumber>[0-9]{1,4})[xX](?<epnumber>[0-9]{1,3})((-| - )[0-9]{1,4}[xX][eE](?<endingepnumber>[0-9]{1,3}))+[^\\\/]*$", true, false, false, true),
        e(r".*(\\|\/)[sS]?(?<seasonnumber>[0-9]{1,4})[xX](?<epnumber>[0-9]{1,3})((-| - )?[xXeE](?<endingepnumber>[0-9]{1,3}))+[^\\\/]*$", true, false, false, true),
        e(r".*(\\|\/)[sS]?(?<seasonnumber>[0-9]{1,4})[xX](?<epnumber>[0-9]{1,3})(-[xE]?[eE]?(?<endingepnumber>[0-9]{1,3}))+[^\\\/]*$", true, false, false, true),
        e(r".*(\\|\/)(?<seriesname>((?![sS]?[0-9]{1,4}[xX][0-9]{1,3})[^\\\/])*)?([sS]?(?<seasonnumber>[0-9]{1,4})[xX](?<epnumber>[0-9]{1,3}))((-| - )[0-9]{1,4}[xXeE](?<endingepnumber>[0-9]{1,3}))+[^\\\/]*$", true, false, false, true),
        e(r".*(\\|\/)(?<seriesname>((?![sS]?[0-9]{1,4}[xX][0-9]{1,3})[^\\\/])*)?([sS]?(?<seasonnumber>[0-9]{1,4})[xX](?<epnumber>[0-9]{1,3}))((-| - )[0-9]{1,4}[xX][eE](?<endingepnumber>[0-9]{1,3}))+[^\\\/]*$", true, false, false, true),
        e(r".*(\\|\/)(?<seriesname>((?![sS]?[0-9]{1,4}[xX][0-9]{1,3})[^\\\/])*)?([sS]?(?<seasonnumber>[0-9]{1,4})[xX](?<epnumber>[0-9]{1,3}))((-| - )?[xXeE](?<endingepnumber>[0-9]{1,3}))+[^\\\/]*$", true, false, false, true),
        e(r".*(\\|\/)(?<seriesname>((?![sS]?[0-9]{1,4}[xX][0-9]{1,3})[^\\\/])*)?([sS]?(?<seasonnumber>[0-9]{1,4})[xX](?<epnumber>[0-9]{1,3}))(-[xX]?[eE]?(?<endingepnumber>[0-9]{1,3}))+[^\\\/]*$", true, false, false, true),
        e(r".*(\\|\/)(?<seriesname>[^\\\/]*)[sS](?<seasonnumber>[0-9]{1,4})[xX\.]?[eE](?<epnumber>[0-9]{1,3})((-| - )?[xXeE](?<endingepnumber>[0-9]{1,3}))+[^\\\/]*$", true, false, false, true),
        e(r".*(\\|\/)(?<seriesname>[^\\\/]*)[sS](?<seasonnumber>[0-9]{1,4})[xX\.]?[eE](?<epnumber>[0-9]{1,3})(-[xX]?[eE]?(?<endingepnumber>[0-9]{1,3}))+[^\\\/]*$", true, false, false, true),
    ]
});

/// Parsed episode info (mirrors `EpisodePathParserResult` + `EpisodeInfo`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EpisodeInfo {
    pub season_number: Option<i32>,
    pub episode_number: Option<i32>,
    pub ending_episode_number: Option<i32>,
    pub series_name: Option<String>,
    pub is_by_date: bool,
    pub year: Option<i32>,
    pub month: Option<i32>,
    pub day: Option<i32>,
    pub success: bool,
}

fn parse_group_i32(caps: &Captures, idx: usize) -> Option<i32> {
    caps.get(idx).and_then(|m| m.as_str().parse().ok())
}

fn parse_named_i32(caps: &Captures, name: &str) -> Option<i32> {
    caps.name(name).and_then(|m| m.as_str().parse().ok())
}

/// Port of the private `EpisodePathParser.Parse(name, expression)`.
fn parse_one(name: &str, expr: &EpisodeExpr) -> EpisodeInfo {
    let mut result = EpisodeInfo::default();

    // wmc-naming hack: by-date expressions see `_` rewritten to `-`.
    let search = if expr.is_by_date {
        name.replace('_', "-")
    } else {
        name.to_string()
    };

    let caps = match expr.regex.captures(&search) {
        Ok(Some(c)) => c,
        _ => return result,
    };

    // Upstream requires Groups.Count >= 3 (group 0 + ≥2 capture groups).
    if caps.len() < 3 {
        return result;
    }

    if expr.is_by_date {
        // Upstream uses DateTime.TryParseExact and only populates Year/Month/Day
        // when the captured text is a REAL calendar date (leaving them null
        // otherwise) — but always sets Success = true (the documented hack). Mirror
        // that: validate (y, m, d) via NaiveDate before assigning.
        if let (Some(y), Some(m), Some(d)) = (
            parse_named_i32(&caps, "year"),
            parse_named_i32(&caps, "month"),
            parse_named_i32(&caps, "day"),
        ) {
            if chrono::NaiveDate::from_ymd_opt(y, m as u32, d as u32).is_some() {
                result.year = Some(y);
                result.month = Some(m);
                result.day = Some(d);
            }
        }
        result.success = true;
    } else if expr.is_named {
        result.season_number = parse_named_i32(&caps, "seasonnumber");
        result.episode_number = parse_named_i32(&caps, "epnumber");

        if let Some(end_m) = caps.name("endingepnumber") {
            // Only accept the ending number if it is not immediately followed
            // by another digit or a resolution marker (p/i) — avoids reading
            // "s09e14-1080p" as E14→E108.
            let next = search.as_bytes().get(end_m.end());
            let blocked = matches!(next, Some(b) if b"0123456789iIpP".contains(b));
            if !blocked {
                result.ending_episode_number = end_m.as_str().parse().ok();
            }
        }

        result.series_name = caps.name("seriesname").map(|m| m.as_str().to_string());
        result.success = result.episode_number.is_some();
    } else {
        result.season_number = parse_group_i32(&caps, 1);
        result.episode_number = parse_group_i32(&caps, 2);
        result.success = result.episode_number.is_some();
    }

    // Invalidate implausible season numbers (200–1927 inclusive, or >2500) —
    // catches "Special (1920x1080)" being read as S1920E1080.
    if let Some(s) = result.season_number {
        if (200..1928).contains(&s) || s > 2500 {
            result.success = false;
        }
    }

    result.is_by_date = expr.is_by_date;
    result
}

/// Port of `EpisodePathParser.Parse(path, isDirectory, …)`.
fn parse(
    path: &str,
    is_directory: bool,
    is_named: Option<bool>,
    is_optimistic: Option<bool>,
    supports_absolute: Option<bool>,
    fill_extended: bool,
) -> EpisodeInfo {
    // Directories get a synthetic extension so extension-anchored expressions
    // can still match (mirrors the upstream hack).
    let local = if is_directory {
        format!("{path}.mp4")
    } else {
        path.to_string()
    };

    let mut matched: Option<EpisodeInfo> = None;
    for expr in EPISODE_EXPRESSIONS.iter() {
        if let Some(v) = supports_absolute {
            if expr.supports_absolute != v {
                continue;
            }
        }
        if let Some(v) = is_named {
            if expr.is_named != v {
                continue;
            }
        }
        if let Some(v) = is_optimistic {
            if expr.is_optimistic != v {
                continue;
            }
        }
        let r = parse_one(&local, expr);
        if r.success {
            matched = Some(r);
            break;
        }
    }

    let mut result = matched.unwrap_or_default();
    if result.success && fill_extended {
        fill_additional(&local, &mut result);
        if let Some(sn) = result.series_name.clone() {
            if !sn.is_empty() {
                let trimmed = sn.trim().trim_matches(['_', '.', '-']).trim().to_string();
                result.series_name = Some(trimmed);
            }
        }
    }
    result
}

/// Port of `EpisodePathParser.FillAdditional`: re-run named (and multi-episode)
/// expressions to backfill the series name and ending-episode number.
fn fill_additional(path: &str, info: &mut EpisodeInfo) {
    let series_empty = info.series_name.as_deref().is_none_or(str::is_empty);

    // Named single-episode expressions first (only when series name is missing),
    // then the named multi-episode expressions.
    let mut exprs: Vec<&EpisodeExpr> = Vec::new();
    if series_empty {
        exprs.extend(EPISODE_EXPRESSIONS.iter().filter(|x| x.is_named));
    }
    exprs.extend(MULTI_EPISODE_EXPRESSIONS.iter());

    for ex in exprs {
        let r = parse_one(path, ex);
        if !r.success {
            continue;
        }
        if info.series_name.as_deref().is_none_or(str::is_empty) {
            info.series_name = r.series_name.clone();
        }
        if info.ending_episode_number.is_none() && info.episode_number.is_some() {
            info.ending_episode_number = r.ending_episode_number;
        }
        let series_now = info.series_name.as_deref().is_some_and(|s| !s.is_empty());
        if series_now && (info.episode_number.is_none() || info.ending_episode_number.is_some()) {
            break;
        }
    }
}

/// Port of `EpisodeResolver.Resolve` (file path → episode, no stub/3D handling).
///
/// Returns `None` for non-video files or paths that don't parse as an episode.
pub fn resolve(path: &str, is_directory: bool) -> Option<EpisodeInfo> {
    if !is_directory && !super::is_video_file(path) {
        return None;
    }
    // Bound the regex input: an adversarial multi-KB filename can drive a
    // non-matching expression's backtracking toward its step cap, costing real
    // CPU during a scan. A genuine episode/season marker always sits near the
    // end of the name, so for an absurdly long path we feed only its tail — on a
    // char boundary so we never split a codepoint. (The backtrack_limit on each
    // expression is the second half of this defense.)
    let bounded = clamp_tail(path, MAX_NAMING_INPUT);
    let parsed = parse(bounded, is_directory, None, None, None, true);
    if !parsed.success {
        return None;
    }
    Some(parsed)
}

/// Return `s` if it's within `max_bytes`, otherwise its trailing portion (the
/// largest suffix that fits in `max_bytes`, never splitting a UTF-8 codepoint).
fn clamp_tail(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut start = s.len() - max_bytes;
    while start < s.len() && !s.is_char_boundary(start) {
        start += 1;
    }
    &s[start..]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r(path: &str) -> EpisodeInfo {
        resolve(path, false).unwrap_or_default()
    }

    // By-date episodes (daily shows). A valid calendar date populates Y/M/D; an
    // impossible date is still recognized as by-date (success) but leaves the
    // fields null — matching Jellyfin's TryParseExact behavior.
    #[test]
    fn by_date_validates_calendar() {
        let valid = r("/tv/The Show/2019.03.05.mkv");
        assert!(valid.is_by_date);
        assert_eq!(valid.year, Some(2019));
        assert_eq!(valid.month, Some(3));
        assert_eq!(valid.day, Some(5));

        let invalid = r("/tv/The Show/2019.13.45.mkv");
        assert!(invalid.is_by_date, "still recognized as by-date");
        assert_eq!(invalid.year, None);
        assert_eq!(invalid.month, None);
        assert_eq!(invalid.day, None);
    }

    // Ported from Jellyfin.Naming.Tests/TV/SimpleEpisodeTests.cs
    #[test]
    #[allow(clippy::type_complexity)]
    fn simple_episode_vectors() {
        // (path, series, season, episode, ending)
        let cases: &[(&str, &str, Option<i32>, Option<i32>, Option<i32>)] = &[
            ("/server/anything_s01e02.mp4", "anything", Some(1), Some(2), None),
            ("/server/anything_s1e2.mp4", "anything", Some(1), Some(2), None),
            ("/server/anything_s01.e02.mp4", "anything", Some(1), Some(2), None),
            ("/server/anything_102.mp4", "anything", Some(1), Some(2), None),
            ("/server/anything_1x02.mp4", "anything", Some(1), Some(2), None),
            ("/server/The Walking Dead 4x01.mp4", "The Walking Dead", Some(4), Some(1), None),
            ("/server/the_simpsons-s02e01_18536.mp4", "the_simpsons", Some(2), Some(1), None),
            ("/server/Temp/S01E02 foo.mp4", "", Some(1), Some(2), None),
            ("Series/4x12 - The Woman.mp4", "", Some(4), Some(12), None),
            ("Series/LA X, Pt. 1_s06e32.mp4", "LA X, Pt. 1", Some(6), Some(32), None),
            ("[Baz-Bar]Foo - [1080p][Multiple Subtitle]/[Baz-Bar] Foo - 05 [1080p][Multiple Subtitle].mkv", "Foo", None, Some(5), None),
            ("/Foo/The.Series.Name.S01E04.WEBRip.x264-Baz[Bar]/the.series.name.s01e04.webrip.x264-Baz[Bar].mkv", "The.Series.Name", Some(1), Some(4), None),
            ("Love.Death.and.Robots.S01.1080p.NF.WEB-DL.DDP5.1.x264-NTG/Love.Death.and.Robots.S01E01.Sonnies.Edge.1080p.NF.WEB-DL.DDP5.1.x264-NTG.mkv", "Love.Death.and.Robots", Some(1), Some(1), None),
            ("[YuiSubs] Tensura Nikki - Tensei Shitara Slime Datta Ken/[YuiSubs] Tensura Nikki - Tensei Shitara Slime Datta Ken - 12 (NVENC H.265 1080p).mkv", "Tensura Nikki - Tensei Shitara Slime Datta Ken", None, Some(12), None),
            ("[Baz-Bar]Foo - 01 - 12[1080p][Multiple Subtitle]/[Baz-Bar] Foo - 05 [1080p][Multiple Subtitle].mkv", "Foo", None, Some(5), None),
            ("Series/4-12 - The Woman.mp4", "", Some(4), Some(12), Some(12)),
        ];
        for (path, series, season, ep, end) in cases {
            let got = r(path);
            assert_eq!(got.season_number, *season, "season for {path:?}");
            assert_eq!(got.episode_number, *ep, "episode for {path:?}");
            assert_eq!(
                got.series_name.as_deref().unwrap_or("").to_lowercase(),
                series.to_lowercase(),
                "series for {path:?}"
            );
            assert_eq!(got.ending_episode_number, *end, "ending for {path:?}");
            assert!(!got.is_by_date, "by_date for {path:?}");
        }
    }

    // Ported from Jellyfin.Naming.Tests/TV/SeasonNumberTests.cs
    #[test]
    fn season_number_vectors() {
        let cases: &[(&str, Option<i32>)] = &[
            ("The Daily Show/The Daily Show 25x22 - [WEBDL-720p][AAC 2.0][x264] Noah Baumbach-TBS.mkv", Some(25)),
            ("/Show/Season 02/S02E03 blah.avi", Some(2)),
            ("Season 1/seriesname S01x02 blah.avi", Some(1)),
            ("Season 1/S01x02 blah.avi", Some(1)),
            ("Season 1/seriesname S01xE02 blah.avi", Some(1)),
            ("Season 1/01x02 blah.avi", Some(1)),
            ("Season 1/S01E02 blah.avi", Some(1)),
            ("Season 1/S01xE02 blah.avi", Some(1)),
            ("Season 1/seriesname 01x02 blah.avi", Some(1)),
            ("Season 1/seriesname S01E02 blah.avi", Some(1)),
            ("Season 2/Elementary - 02x03 - 02x04 - 02x15 - Ep Name.mp4", Some(2)),
            ("Season 2/02x03 - 02x04 - 02x15 - Ep Name.mp4", Some(2)),
            ("Season 2/02x03-04-15 - Ep Name.mp4", Some(2)),
            ("Season 2/Elementary - 02x03-04-15 - Ep Name.mp4", Some(2)),
            ("Season 02/02x03-E15 - Ep Name.mp4", Some(2)),
            ("Season 02/Elementary - 02x03-E15 - Ep Name.mp4", Some(2)),
            ("Season 02/02x03 - x04 - x15 - Ep Name.mp4", Some(2)),
            ("Season 02/Elementary - 02x03 - x04 - x15 - Ep Name.mp4", Some(2)),
            ("Season 02/02x03x04x15 - Ep Name.mp4", Some(2)),
            ("Season 02/Elementary - 02x03x04x15 - Ep Name.mp4", Some(2)),
            ("Season 1/Elementary - S01E23-E24-E26 - The Woman.mp4", Some(1)),
            ("Season 1/S01E23-E24-E26 - The Woman.mp4", Some(1)),
            ("Season 25/The Simpsons.S25E09.Steal this episode.mp4", Some(25)),
            ("The Simpsons/The Simpsons.S25E09.Steal this episode.mp4", Some(25)),
            ("2016/Season s2016e1.mp4", Some(2016)),
            ("2016/Season 2016x1.mp4", Some(2016)),
            ("Season 2009/2009x02 blah.avi", Some(2009)),
            ("Season 2009/S2009x02 blah.avi", Some(2009)),
            ("Season 2009/S2009E02 blah.avi", Some(2009)),
            ("Season 2009/S2009xE02 blah.avi", Some(2009)),
            ("Season 2009/seriesname 2009x02 blah.avi", Some(2009)),
            ("Season 2009/seriesname S2009x02 blah.avi", Some(2009)),
            ("Season 2009/seriesname S2009E02 blah.avi", Some(2009)),
            ("Season 2009/Elementary - 2009x03 - 2009x04 - 2009x15 - Ep Name.mp4", Some(2009)),
            ("Season 2009/2009x03 - 2009x04 - 2009x15 - Ep Name.mp4", Some(2009)),
            ("Season 2009/2009x03-04-15 - Ep Name.mp4", Some(2009)),
            ("Season 2009/Elementary - 2009x03 - x04 - x15 - Ep Name.mp4", Some(2009)),
            ("Season 2009/2009x03x04x15 - Ep Name.mp4", Some(2009)),
            ("Season 2009/Elementary - 2009x03x04x15 - Ep Name.mp4", Some(2009)),
            ("Season 2009/Elementary - S2009E23-E24-E26 - The Woman.mp4", Some(2009)),
            ("Season 2009/S2009E23-E24-E26 - The Woman.mp4", Some(2009)),
            ("Series/1-12 - The Woman.mp4", Some(1)),
            ("Running Man/Running Man S2017E368.mkv", Some(2017)),
            ("Case Closed (1996-2007)/Case Closed - 317.mkv", None),
        ];
        for (path, season) in cases {
            assert_eq!(r(path).season_number, *season, "season for {path:?}");
        }
    }

    // Adversarial regex-DoS guard: a multi-KB filename built to stress the
    // backtracking engine must return promptly (not hang/panic) — the tail-clamp
    // + per-expression backtrack_limit bound the work. We
    // only assert it RETURNS quickly (correctness of the parse on a hostile name
    // is unspecified — the point is it can't be used to burn CPU).
    #[test]
    fn adversarial_long_filename_returns_promptly() {
        let mut name = String::from("/tv/");
        name.push_str(&"a ".repeat(2048)); // ~4KB of regex-stressing filler
        name.push_str("s01e02.mkv");
        let start = std::time::Instant::now();
        let _ = resolve(&name, false);
        assert!(
            start.elapsed() < std::time::Duration::from_secs(2),
            "adversarial filename took too long: {:?}",
            start.elapsed()
        );

        // The clamp keeps the tail (which here still holds the path separator +
        // marker), so a long path whose episode marker is near the end still
        // parses — i.e. normal recognition isn't broken by the bound. The leading
        // 4KB of filler is dropped; the trailing `/Show/...s01e02.mkv` survives.
        let mut long_with_sep = "x".repeat(4096);
        long_with_sep.push_str("/Show/s01e02.mkv");
        let got = r(&long_with_sep);
        assert_eq!(got.season_number, Some(1));
        assert_eq!(got.episode_number, Some(2));
    }
}
