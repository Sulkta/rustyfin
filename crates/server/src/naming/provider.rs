//! Provider-id extraction from path tags like `[tmdbid-603]` / `[imdbid-tt0133093]`.
//!
//! This is NOT part of `Emby.Naming` (Jellyfin parses these in its library
//! layer, not the filename parser), but the rustyfin plan calls for honoring
//! `[tmdbid=…]`-style folder/file tags during the scan so a hand-tagged library
//! resolves to the right TMDB/TVDB id without a metadata round-trip. We accept
//! both `-` and `=` (and a space) as the id separator.

use fancy_regex::Regex;
use once_cell::sync::Lazy;

static PROVIDER_TAG: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?i)\[(tmdb|imdb|tvdb|anidb|tvmaze|tvrage|zap2it)id[-=\s]([^\]]+)\]").unwrap()
});

/// Canonical Jellyfin provider key for a lowercased tag prefix.
fn canonical(provider: &str) -> &'static str {
    match provider.to_ascii_lowercase().as_str() {
        "tmdb" => "Tmdb",
        "imdb" => "Imdb",
        "tvdb" => "Tvdb",
        "anidb" => "AniDb",
        "tvmaze" => "TvMaze",
        "tvrage" => "TvRage",
        "zap2it" => "Zap2It",
        _ => "Unknown",
    }
}

/// Extract `(provider, value)` pairs from a path's file name and its immediate
/// parent folder name. First occurrence of each provider wins; order preserved.
pub fn provider_ids_from_path(path: &str) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();

    let name = super::file_name(path);
    let parent = path
        .trim_end_matches(['/', '\\'])
        .rfind(['/', '\\'])
        .map(|i| super::file_name(&path[..i]));

    for hay in [Some(name), parent].into_iter().flatten() {
        for caps in PROVIDER_TAG.captures_iter(hay).flatten() {
            if let (Some(p), Some(v)) = (caps.get(1), caps.get(2)) {
                let key = canonical(p.as_str()).to_string();
                let val = v.as_str().trim().to_string();
                if val.is_empty() {
                    continue;
                }
                if !out.iter().any(|(k, _)| *k == key) {
                    out.push((key, val));
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_dash_and_equals_forms() {
        assert_eq!(
            provider_ids_from_path("/m/The Matrix (1999) [tmdbid-603].mkv"),
            vec![("Tmdb".to_string(), "603".to_string())]
        );
        assert_eq!(
            provider_ids_from_path("480 Super movie [tmdbid=12345].mp4"),
            vec![("Tmdb".to_string(), "12345".to_string())]
        );
        assert_eq!(
            provider_ids_from_path("/m/Blade Runner [imdbid-tt0083658].mkv"),
            vec![("Imdb".to_string(), "tt0083658".to_string())]
        );
    }

    #[test]
    fn reads_from_parent_folder() {
        // Tag on the immediate parent folder (how the scanner calls it for a
        // movie folder / series folder).
        assert_eq!(
            provider_ids_from_path("/tv/The Wire [tvdbid-79126]/folder.mkv"),
            vec![("Tvdb".to_string(), "79126".to_string())]
        );
    }

    #[test]
    fn none_when_untagged() {
        assert!(provider_ids_from_path("/m/The Matrix (1999).mkv").is_empty());
    }
}
