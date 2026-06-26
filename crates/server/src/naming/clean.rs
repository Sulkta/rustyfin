//! Movie name cleaning: year extraction (`CleanDateTimeParser`) and junk
//! stripping (`CleanStringParser`), ported from `Emby.Naming.Video`.
//!
//! Expression strings are verbatim from `NamingOptions.cs` (compiled
//! `RegexOptions.IgnoreCase` → `(?i)`). Tests are Jellyfin's own
//! `CleanDateTimeTests` / `CleanStringTests` vectors.

use fancy_regex::Regex;
use once_cell::sync::Lazy;

static CLEAN_DATETIME: Lazy<Vec<Regex>> = Lazy::new(|| {
    [
        r"(?i)(.+[^_\,\.\(\)\[\]\-])[_\.\(\)\[\]\-](19[0-9]{2}|20[0-9]{2})(?![0-9]+|\W[0-9]{2}\W[0-9]{2})([ _\,\.\(\)\[\]\-][^0-9]|).*(19[0-9]{2}|20[0-9]{2})*",
        r"(?i)(.+[^_\,\.\(\)\[\]\-])[ _\.\(\)\[\]\-]+(19[0-9]{2}|20[0-9]{2})(?![0-9]+|\W[0-9]{2}\W[0-9]{2})([ _\,\.\(\)\[\]\-][^0-9]|).*(19[0-9]{2}|20[0-9]{2})*",
    ]
    .iter()
    .map(|p| Regex::new(p).expect("clean-datetime regex"))
    .collect()
});

static CLEAN_STRING: Lazy<Vec<Regex>> = Lazy::new(|| {
    [
        r"(?i)^\s*(?<cleaned>.+?)[ _\,\.\(\)\[\]\-](3d|sbs|tab|hsbs|htab|mvc|HDR|HDC|UHD|UltraHD|4k|ac3|dts|custom|dc|divx|divx5|dsr|dsrip|dutch|dvd|dvdrip|dvdscr|dvdscreener|screener|dvdivx|cam|fragment|fs|hdtv|hdrip|hdtvrip|internal|limited|multi|subs|ntsc|ogg|ogm|pal|pdtv|proper|repack|rerip|retail|cd[1-9]|r5|bd5|bd|se|svcd|swedish|german|read.nfo|nfofix|unrated|ws|telesync|ts|telecine|tc|brrip|bdrip|480p|480i|576p|576i|720p|720i|1080p|1080i|2160p|hrhd|hrhdtv|hddvd|bluray|blu-ray|x264|x265|h264|h265|xvid|xvidvd|xxx|www.www|AAC|DTS)(?=[ _\,\.\(\)\[\]\-]|$)",
        r"(?i)^\s*(?<cleaned>.+?)((\s*\[[^\]]+\]\s*)+)(\.[^\s]+)?$",
        r"(?i)^\s*(?<cleaned>.+?)\WE[0-9]+(-|~)E?[0-9]+(\W|$)",
        r"(?i)^\s*\[[^\]]+\](?!\.\w+$)\s*(?<cleaned>.+)",
        r"(?i)^\s*(?<cleaned>.+?)\s+-\s+[0-9]+\s*$",
        r"(?i)^\s*(?<cleaned>.+?)(([-._ ](trailer|sample))|-(scene|clip|behindthescenes|deleted|deletedscene|featurette|short|interview|other|extra))$",
    ]
    .iter()
    .map(|p| Regex::new(p).expect("clean-string regex"))
    .collect()
});

/// Result of [`clean_datetime`]: the (possibly unchanged) name and an optional
/// extracted year.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CleanDateTime {
    pub name: String,
    pub year: Option<i32>,
}

/// Port of `CleanDateTimeParser.Clean`: try each datetime regex in order; the
/// first that yields a parseable 4-digit year wins. On no match the name is
/// returned unchanged with no year.
pub fn clean_datetime(name: &str) -> CleanDateTime {
    for re in CLEAN_DATETIME.iter() {
        if let Ok(Some(caps)) = re.captures(name) {
            // Upstream guards on Groups.Count == 5 (group 0 + the 4 capture
            // groups), then group 1 (title) + group 2 (year) present and the
            // year parses.
            if caps.len() == 5 {
                if let (Some(title), Some(year_m)) = (caps.get(1), caps.get(2)) {
                    if let Ok(year) = year_m.as_str().parse::<i32>() {
                        return CleanDateTime {
                            name: title.as_str().trim_end().to_string(),
                            year: Some(year),
                        };
                    }
                }
            }
        }
    }
    CleanDateTime {
        name: name.to_string(),
        year: None,
    }
}

/// Port of `CleanStringParser.TryClean`: iteratively apply each clean-string
/// regex; whenever one captures a `cleaned` group, replace the working name and
/// continue. Returns `Some(cleaned)` if any regex fired, else `None`.
pub fn try_clean_string(name: &str) -> Option<String> {
    if name.is_empty() {
        return None;
    }
    let mut current = name.to_string();
    let mut cleaned = false;
    for re in CLEAN_STRING.iter() {
        if let Ok(Some(caps)) = re.captures(&current) {
            if let Some(m) = caps.name("cleaned") {
                current = m.as_str().trim().to_string();
                cleaned = true;
            }
        }
    }
    if cleaned {
        Some(current)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Ported from Jellyfin.Naming.Tests/Video/CleanDateTimeTests.cs.
    // Note: upstream applies Path.GetFileName first; these are already bare names.
    #[test]
    fn clean_datetime_vectors() {
        let cases: &[(&str, &str, Option<i32>)] = &[
            (
                "The Wolf of Wall Street (2013).mkv",
                "The Wolf of Wall Street",
                Some(2013),
            ),
            (
                "The Wolf of Wall Street 2 (2013).mkv",
                "The Wolf of Wall Street 2",
                Some(2013),
            ),
            (
                "The Wolf of Wall Street - 2 (2013).mkv",
                "The Wolf of Wall Street - 2",
                Some(2013),
            ),
            (
                "The Wolf of Wall Street 2001 (2013).mkv",
                "The Wolf of Wall Street 2001",
                Some(2013),
            ),
            ("300 (2006).mkv", "300", Some(2006)),
            ("300 2 (2006).mkv", "300 2", Some(2006)),
            ("300 - 2 (2006).mkv", "300 - 2", Some(2006)),
            ("300 2001 (2006).mkv", "300 2001", Some(2006)),
            (
                "curse.of.chucky.2013.stv.unrated.multi.1080p.bluray.x264-rough",
                "curse.of.chucky",
                Some(2013),
            ),
            ("Arrival.2016.2160p.Blu-Ray.HEVC.mkv", "Arrival", Some(2016)),
            (
                "The Wolf of Wall Street (2013)",
                "The Wolf of Wall Street",
                Some(2013),
            ),
            ("300 (2006)", "300", Some(2006)),
            ("American.Psycho.mkv", "American.Psycho.mkv", None),
            ("American Psycho.mkv", "American Psycho.mkv", None),
            ("[rec].mkv", "[rec].mkv", None),
            ("St. Vincent (2014)", "St. Vincent", Some(2014)),
            ("Super movie(2009).mp4", "Super movie", Some(2009)),
            ("Drug War 2013.mp4", "Drug War", Some(2013)),
            (
                "My Movie (1997) - GreatestReleaseGroup 2019.mp4",
                "My Movie",
                Some(1997),
            ),
            ("First Man 2018 1080p.mkv", "First Man", Some(2018)),
            ("First Man (2018) 1080p.mkv", "First Man", Some(2018)),
            (
                "Maximum Ride - 2016 - WEBDL-1080p - x264 AC3.mkv",
                "Maximum Ride",
                Some(2016),
            ),
            ("3 days to kill (2005).mkv", "3 days to kill", Some(2005)),
            (
                "Rain Man 1988 REMASTERED 1080p BluRay x264 AAC - Ozlem.mp4",
                "Rain Man",
                Some(1988),
            ),
            ("My Movie 2013.12.09", "My Movie 2013.12.09", None),
            ("My Movie 2013-12-09", "My Movie 2013-12-09", None),
            ("My Movie 20131209", "My Movie 20131209", None),
            (
                "My Movie 2013-12-09 2013",
                "My Movie 2013-12-09",
                Some(2013),
            ),
            ("", "", None),
        ];
        for (input, name, year) in cases {
            let r = clean_datetime(input);
            assert_eq!(
                r.name.to_lowercase(),
                name.to_lowercase(),
                "name for {input:?}"
            );
            assert_eq!(r.year, *year, "year for {input:?}");
        }
    }

    // Ported from Jellyfin.Naming.Tests/Video/CleanStringTests.cs.
    #[test]
    fn clean_string_needs_cleaning() {
        let cases: &[(&str, &str)] = &[
            ("Super movie 480p.mp4", "Super movie"),
            ("Super movie Multi.mp4", "Super movie"),
            ("Super movie 480p 2001.mp4", "Super movie"),
            ("Super movie [480p].mp4", "Super movie"),
            ("480 Super movie [tmdbid=12345].mp4", "480 Super movie"),
            (
                "Crouching.Tiger.Hidden.Dragon.4k.mkv",
                "Crouching.Tiger.Hidden.Dragon",
            ),
            (
                "Crouching.Tiger.Hidden.Dragon.UltraHD.mkv",
                "Crouching.Tiger.Hidden.Dragon",
            ),
            (
                "Crouching.Tiger.Hidden.Dragon.HDR.mkv",
                "Crouching.Tiger.Hidden.Dragon",
            ),
            (
                "Crouching.Tiger.Hidden.Dragon-HDC.mkv",
                "Crouching.Tiger.Hidden.Dragon",
            ),
            (
                "Crouching.Tiger.Hidden.Dragon.BDrip-HDC.mkv",
                "Crouching.Tiger.Hidden.Dragon",
            ),
            (
                "Crouching.Tiger.Hidden.Dragon.4K.UltraHD.HDR.BDrip-HDC.mkv",
                "Crouching.Tiger.Hidden.Dragon",
            ),
            (
                "[HorribleSubs] Made in Abyss - 13 [720p].mkv",
                "Made in Abyss",
            ),
            (
                "[Erai-raws] Jujutsu Kaisen - 03 [720p][Multiple Subtitle].mkv",
                "Jujutsu Kaisen",
            ),
        ];
        for (input, expected) in cases {
            let got = try_clean_string(input);
            assert_eq!(got.as_deref(), Some(*expected), "clean {input:?}");
        }
    }

    #[test]
    fn clean_string_doesnt_need_cleaning() {
        let cases = &[
            "",
            "Super movie(2009).mp4",
            "[rec].mkv",
            "American.Psycho.mkv",
            "American Psycho.mkv",
            "Run lola run (lola rennt) (2009).mp4",
        ];
        for input in cases {
            assert_eq!(try_clean_string(input), None, "no-clean {input:?}");
        }
    }
}
