//! Filename intelligence, ported from Jellyfin's `Emby.Naming`.
//!
//! These parsers are the heart of the library scanner: they turn a path like
//! `Show/Season 01/Show S01E02.mkv` into structured (series, season, episode)
//! info, and `The Matrix (1999).mkv` into (title, year). They are a faithful
//! port of Jellyfin's logic so our scan resolves the same library layouts a
//! Jellyfin/Emby user already has on disk.
//!
//! **Engine choice:** the upstream expressions use lookahead/lookbehind
//! (`(?!…)`, `(?<=…)`), which the standard `regex` crate cannot express, so we
//! use `fancy-regex` (pure-Rust, backtracking, .NET-compatible). The expression
//! strings are pasted verbatim from `NamingOptions.cs`; all are compiled
//! case-insensitive (`(?i)`) to match `RegexOptions.IgnoreCase`, except
//! `SeasonPrefix` which upstream compiles case-sensitive.
//!
//! Correctness is pinned to Jellyfin's own `Jellyfin.Naming.Tests` vectors,
//! ported as unit tests in the submodules.

pub mod clean;
pub mod episode;
pub mod provider;
pub mod season;

/// Video container extensions Jellyfin recognizes (verbatim from
/// `NamingOptions.VideoFileExtensions`), stored without the leading dot.
pub const VIDEO_EXTENSIONS: &[&str] = &[
    "001", "3g2", "3gp", "amv", "asf", "asx", "avi", "bin", "bivx", "divx", "dv", "dvr-ms", "f4v",
    "fli", "flv", "ifo", "img", "iso", "m2t", "m2ts", "m2v", "m4v", "mkv", "mk3d", "mov", "mp4",
    "mpe", "mpeg", "mpg", "mts", "mxf", "nrg", "nsv", "nuv", "ogg", "ogm", "ogv", "pva", "qt",
    "rec", "rm", "rmvb", "strm", "svq3", "tp", "ts", "ty", "viv", "vob", "vp3", "webm", "wmv",
    "wtv", "xvid",
];

/// The lowercased extension (no dot) of a path, if any.
pub fn extension_of(path: &str) -> Option<String> {
    let name = file_name(path);
    let dot = name.rfind('.')?;
    if dot == 0 {
        // Dotfile like ".bashrc" — no extension.
        return None;
    }
    Some(name[dot + 1..].to_ascii_lowercase())
}

/// True if the path's extension is a recognized video container.
pub fn is_video_file(path: &str) -> bool {
    match extension_of(path) {
        Some(ext) => VIDEO_EXTENSIONS.contains(&ext.as_str()),
        None => false,
    }
}

/// The final path component, splitting on both `/` and `\` (libraries may carry
/// Windows-style separators in stored paths).
pub fn file_name(path: &str) -> &str {
    let end = path.trim_end_matches(['/', '\\']);
    match end.rfind(['/', '\\']) {
        Some(i) => &end[i + 1..],
        None => end,
    }
}

/// The file name with its extension stripped (Jellyfin's
/// `Path.GetFileNameWithoutExtension`).
pub fn file_stem(path: &str) -> &str {
    let name = file_name(path);
    match name.rfind('.') {
        Some(0) | None => name,
        Some(i) => &name[..i],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn video_extension_detection() {
        assert!(is_video_file("/m/The Matrix (1999).mkv"));
        assert!(is_video_file("relative/clip.MP4")); // case-insensitive
        assert!(!is_video_file("/m/poster.jpg"));
        assert!(!is_video_file("/m/no-extension"));
        assert!(!is_video_file("/m/.hidden"));
    }

    #[test]
    fn file_name_and_stem() {
        assert_eq!(file_name("/a/b/c.mkv"), "c.mkv");
        assert_eq!(file_name(r"a\b\c.mkv"), "c.mkv");
        assert_eq!(file_name("/a/b/"), "b");
        assert_eq!(file_stem("/a/b/c.mkv"), "c");
        assert_eq!(file_stem("The Matrix (1999).mkv"), "The Matrix (1999)");
        assert_eq!(file_stem("no_ext"), "no_ext");
    }
}
