//! Season-folder parsing, ported from `Emby.Naming.TV.SeasonPathParser`.
//!
//! Recognizes `Season 1`, `S01`, `Specials`/`Extras` (→ season 0), bare numeric
//! folders, and localized season keywords (`Staffel`, `Temporada`, `시즌`, …).

use fancy_regex::{Regex, RegexBuilder};
use once_cell::sync::Lazy;

const SEASON_KEYWORDS: &str = concat!(
    r"시즌|シーズン|сезон",
    r"|season|sæson|saison|staffel|series|stagione|säsong|seizoen|seasong",
    r"|sezon|sezona|sezóna|sezonul|série|séria|serie|seria|temporada|kausi"
);

/// Lower the backtracking step budget well below fancy_regex's 1M default so an
/// adversarial folder name can't burn CPU during a scan, while staying far above
/// what any legitimate season name needs. Mirrors `episode::NAMING_BACKTRACK_LIMIT`.
const SEASON_BACKTRACK_LIMIT: usize = 50_000;

fn season_re(pat: &str) -> Regex {
    RegexBuilder::new(pat)
        .backtrack_limit(SEASON_BACKTRACK_LIMIT)
        .build()
        .unwrap_or_else(|err| panic!("season expression failed to compile: {pat}\n{err}"))
}

// `[sS](\d{1,4})(?!\d|[eE]\d)(?=\.|_|-|\[|\]|\s|$)` — upstream compiles this one
// case-sensitive (RegexOptions.None).
static SEASON_PREFIX: Lazy<Regex> =
    Lazy::new(|| season_re(r"[sS](\d{1,4})(?!\d|[eE]\d)(?=\.|_|-|\[|\]|\s|$)"));

static PROCESS_PRE: Lazy<Regex> = Lazy::new(|| {
    season_re(&format!(
        r"(?i)^\s*((?<seasonnumber>(?>\d+))(?:st|nd|rd|th|\.)*(?!\s*[Ee]\d+))\s*(?:{SEASON_KEYWORDS})\s*(?<rightpart>.*)$"
    ))
});

static PROCESS_POST: Lazy<Regex> = Lazy::new(|| {
    season_re(&format!(
        r"(?i)^\s*(?:{SEASON_KEYWORDS})\s*(?<seasonnumber>\d+?)(?=\d{{3,4}}p|[^\d]|$)(?!\s*[Ee]\d)(?<rightpart>.*)$"
    ))
});

static SEASON_KEYWORD: Lazy<Regex> = Lazy::new(|| season_re(&format!(r"(?i){SEASON_KEYWORDS}")));

/// Outcome of parsing a folder name as a season.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeasonResult {
    pub season_number: Option<i32>,
    pub is_season_folder: bool,
    pub success: bool,
}

/// Remove every char Jellyfin's `CleanNameRegex` (`[ ._\-\[\]]`) strips.
fn clean_name(s: &str) -> String {
    s.chars()
        .filter(|c| !matches!(c, ' ' | '.' | '_' | '-' | '[' | ']'))
        .collect()
}

/// Case-insensitive removal of every occurrence of `needle` from `haystack`
/// (mirrors `string.Replace(old, "", OrdinalIgnoreCase)`). No-op on empty needle.
///
/// Char-safe throughout: we compare per-`char` (folded with `eq_ignore_ascii_case`
/// for the common ASCII path, and a Unicode lowercase fold otherwise) and only
/// ever push whole original `char`s — never byte-slice. The old byte-offset
/// version could panic when a Unicode case-fold changed a slice boundary
/// (e.g. a folder named with `İ`/`ẞ`); this can't (L6).
fn remove_all_ci(haystack: &str, needle: &str) -> String {
    if needle.is_empty() {
        return haystack.to_string();
    }
    let hay: Vec<char> = haystack.chars().collect();
    let need: Vec<char> = needle.chars().collect();
    let mut out = String::with_capacity(haystack.len());
    let mut i = 0;
    while i < hay.len() {
        if i + need.len() <= hay.len() && (0..need.len()).all(|k| char_eq_ci(hay[i + k], need[k])) {
            i += need.len();
        } else {
            out.push(hay[i]);
            i += 1;
        }
    }
    out
}

/// Case-insensitive single-`char` equality. ASCII fast-path, then a Unicode
/// lowercase fold; comparing folded iterators handles chars whose fold differs
/// in length without ever indexing a byte slice.
fn char_eq_ci(a: char, b: char) -> bool {
    if a == b || a.eq_ignore_ascii_case(&b) {
        return true;
    }
    a.to_lowercase().eq(b.to_lowercase())
}

/// Parse a season number from a folder path.
///
/// `parent_path` is the containing series folder (used to strip the series name
/// out of folders like `Show Season 1`). `support_special_aliases` enables
/// `Specials`/`Extras` → season 0; `support_numeric_season_folders` enables bare
/// `01` folders. The library scanner passes both `true`.
pub fn parse(
    path: &str,
    parent_path: Option<&str>,
    support_special_aliases: bool,
    support_numeric_season_folders: bool,
) -> SeasonResult {
    let parent_folder_name = parent_path.map(super::file_name);
    let (season_number, is_season_folder) = get_season_number_from_path(
        path,
        parent_folder_name,
        support_special_aliases,
        support_numeric_season_folders,
    );
    SeasonResult {
        success: season_number.is_some(),
        season_number,
        is_season_folder,
    }
}

fn get_season_number_from_path(
    path: &str,
    parent_folder_name: Option<&str>,
    support_special_aliases: bool,
    support_numeric_season_folders: bool,
) -> (Option<i32>, bool) {
    let file_name = super::file_name(path);

    if let Ok(Some(caps)) = SEASON_PREFIX.captures(file_name) {
        if let Some(m) = caps.get(1) {
            if let Ok(v) = m.as_str().parse::<i32>() {
                return (Some(v), true);
            }
        }
    }

    let mut filename = clean_name(file_name);
    if let Some(parent) = parent_folder_name {
        let clean_parent = clean_name(parent);
        filename = remove_all_ci(&filename, &clean_parent);
    }

    if support_special_aliases
        && (filename.eq_ignore_ascii_case("specials") || filename.eq_ignore_ascii_case("extras"))
    {
        return (Some(0), true);
    }

    if support_numeric_season_folders {
        if let Ok(v) = filename.parse::<i32>() {
            return (Some(v), true);
        }
    }

    let is_mixed_library = !support_numeric_season_folders && !support_special_aliases;

    if let Ok(Some(pre)) = PROCESS_PRE.captures(&filename) {
        if is_mixed_library && !matches!(SEASON_KEYWORD.is_match(file_name), Ok(true)) {
            return (None, false);
        }
        return check_match(&pre);
    }

    if let Ok(Some(post)) = PROCESS_POST.captures(&filename) {
        if is_mixed_library && !matches!(SEASON_KEYWORD.is_match(file_name), Ok(true)) {
            return (None, false);
        }
        return check_match(&post);
    }

    (None, false)
}

fn check_match(caps: &fancy_regex::Captures) -> (Option<i32>, bool) {
    if let Some(m) = caps.name("seasonnumber") {
        if let Ok(v) = m.as_str().parse::<i32>() {
            return (Some(v), true);
        }
    }
    (None, false)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn season(path: &str, parent: Option<&str>) -> Option<i32> {
        parse(path, parent, true, true).season_number
    }

    #[test]
    fn standard_season_folders() {
        assert_eq!(season("/Show/Season 1", Some("/Show")), Some(1));
        assert_eq!(season("/Show/Season 02", Some("/Show")), Some(2));
        assert_eq!(season("/Show/S01", Some("/Show")), Some(1));
        assert_eq!(season("/Show/s3", Some("/Show")), Some(3));
        assert_eq!(season("/Show/Season 2009", Some("/Show")), Some(2009));
    }

    #[test]
    fn specials_and_extras_are_season_zero() {
        assert_eq!(season("/Show/Specials", Some("/Show")), Some(0));
        assert_eq!(season("/Show/Extras", Some("/Show")), Some(0));
    }

    #[test]
    fn numeric_folder() {
        assert_eq!(season("/Show/01", Some("/Show")), Some(1));
        assert_eq!(season("/Show/2", Some("/Show")), Some(2));
    }

    #[test]
    fn series_name_stripped_from_folder() {
        assert_eq!(
            season("/The Office/The Office Season 1", Some("/The Office")),
            Some(1)
        );
    }

    #[test]
    fn non_season_folder_is_none() {
        assert_eq!(season("/Show/Bonus Material", Some("/Show")), None);
    }

    // L6 — a folder name with a length-changing Unicode case-fold (e.g. `İ`/`ẞ`)
    // must not panic in the series-name strip (`remove_all_ci`); the old
    // byte-slicing path could. We only assert it returns cleanly + produces a
    // sane result.
    #[test]
    fn unicode_case_fold_does_not_panic() {
        // Turkish dotted capital I + sharp-S, both fold to differing-length forms.
        let _ = season("/İẞ Show/İẞ Show Season 1", Some("/İẞ Show"));
        let _ = season("/Daß/Daß Staffel 2", Some("/Daß"));

        // Stripping the parent name out still works when it shares a case-folding char.
        assert_eq!(
            season("/İstanbul/İstanbul Season 3", Some("/İstanbul")),
            Some(3)
        );

        // Direct unit check of the char-safe removal.
        assert_eq!(remove_all_ci("İẞSeason1", "İẞ"), "Season1");
        assert_eq!(remove_all_ci("AbCaBc", "abc"), "");
    }
}
