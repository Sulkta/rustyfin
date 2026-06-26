//! Library scanner: walk a configured movie/TV library root, resolve each path
//! into an item (using the `naming` parsers + `ffprobe`), and build the `items`
//! tree in the database.
//!
//! Item ids are deterministic (uuid v5 over `kind:path`) so re-scans are
//! idempotent — an unchanged file keeps its id, a vanished file is pruned. The
//! filesystem walk is synchronous metadata I/O; the slow part (ffprobe) is
//! awaited per media file.
//!
//! Scope: movie + TV resolvers (Series → Season → Episode), folder-style and
//! file-style movies, virtual seasons for loose episodes, extras-folder
//! skipping. Stacking/multi-version grouping and music/photos are out of scope.

use std::collections::HashMap;
use std::collections::HashSet;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use sqlx::SqlitePool;
use uuid::Uuid;

use crate::db::{self, ItemRow};
use crate::naming::{self, clean, episode, provider, season};
use crate::probe::{self, ProbeResult, ProbeStream};

/// Fixed namespace for deterministic item ids ("rustyfin" ASCII-ish).
const RUSTYFIN_NAMESPACE: Uuid = Uuid::from_u128(0x7275_7374_7966_696e_7273_7479_6669_6e01);

/// Folder names Jellyfin treats as "extras" (not real media) — skipped.
const EXTRAS_DIRS: &[&str] = &[
    "trailers",
    "backdrops",
    "theme-music",
    "behind the scenes",
    "deleted scenes",
    "interviews",
    "scenes",
    "samples",
    "shorts",
    "featurettes",
    "extras",
    "extra",
    "other",
    "clips",
];

/// Deterministic 32-hex item id derived from a stable key (e.g. `Movie:/path`).
pub fn item_id(key: &str) -> String {
    Uuid::new_v5(&RUSTYFIN_NAMESPACE, key.as_bytes())
        .simple()
        .to_string()
}

/// Kind of media a library holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LibraryKind {
    Movies,
    TvShows,
}

impl LibraryKind {
    pub fn collection_type(self) -> &'static str {
        match self {
            LibraryKind::Movies => "movies",
            LibraryKind::TvShows => "tvshows",
        }
    }

    /// Parse a config token (`movies` / `tvshows`).
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "movies" | "movie" => Some(LibraryKind::Movies),
            "tvshows" | "tv" | "shows" | "tvshow" => Some(LibraryKind::TvShows),
            _ => None,
        }
    }
}

/// A configured library root.
#[derive(Debug, Clone)]
pub struct Library {
    pub name: String,
    pub kind: LibraryKind,
    pub paths: Vec<String>,
}

impl Library {
    /// The CollectionFolder item id for this library (stable on its name).
    pub fn id(&self) -> String {
        item_id(&format!("CollectionFolder:{}", self.name))
    }
}

/// Outcome of a scan.
#[derive(Debug, Default, Clone, Copy)]
pub struct ScanReport {
    pub upserted: usize,
    pub pruned: usize,
}

/// An item staged in memory before it (and its streams/providers/ancestors)
/// are written. Built parents-before-children so FK inserts succeed.
struct Staged {
    row: ItemRow,
    streams: Vec<ProbeStream>,
    providers: Vec<(String, String)>,
    ancestors: Vec<String>,
}

/// Scan one library into the database. Idempotent: upserts everything found and
/// prunes items under this library that were not rediscovered.
pub async fn scan_library(
    pool: &SqlitePool,
    ffprobe: &str,
    lib: &Library,
) -> anyhow::Result<ScanReport> {
    let cf_id = lib.id();
    db::ensure_library(
        pool,
        &cf_id,
        &lib.name,
        lib.kind.collection_type(),
        &lib.paths,
    )
    .await?;

    let mut staged: Vec<Staged> = Vec::new();

    // The library's CollectionFolder item (its own top_parent).
    staged.push(Staged {
        row: ItemRow {
            id: cf_id.clone(),
            kind: "CollectionFolder".into(),
            path: lib.paths.first().cloned(),
            name: Some(lib.name.clone()),
            sort_name: sort_name(&lib.name),
            clean_name: clean_key(&lib.name),
            is_folder: true,
            top_parent_id: Some(cf_id.clone()),
            date_created: crate::models::jellyfin_now(),
            ..Default::default()
        },
        streams: Vec::new(),
        providers: Vec::new(),
        ancestors: Vec::new(),
    });

    for root in &lib.paths {
        let root = Path::new(root);
        match lib.kind {
            LibraryKind::Movies => scan_movies(root, &cf_id, ffprobe, &mut staged).await,
            LibraryKind::TvShows => scan_tv(root, &cf_id, ffprobe, &mut staged).await,
        }
    }

    // Write (insertion order guarantees parents precede children).
    let mut keep: HashSet<String> = HashSet::new();
    for s in &staged {
        db::upsert_item(pool, &s.row).await?;
        db::replace_streams(pool, &s.row.id, &s.streams).await?;
        db::replace_providers(pool, &s.row.id, &s.providers).await?;
        db::replace_ancestors(pool, &s.row.id, &s.ancestors).await?;
        keep.insert(s.row.id.clone());
    }

    // Prune vanished items (cascade removes their children/streams/ancestors).
    let existing = db::item_ids_under(pool, &cf_id).await?;
    let to_prune: Vec<String> = existing
        .into_iter()
        .filter(|id| !keep.contains(id))
        .collect();
    let pruned = to_prune.len();
    for id in to_prune {
        db::delete_item(pool, &id).await?;
    }

    Ok(ScanReport {
        upserted: staged.len(),
        pruned,
    })
}

// ── Movie resolver ────────────────────────────────────────────────────────

async fn scan_movies(root: &Path, cf_id: &str, ffprobe: &str, out: &mut Vec<Staged>) {
    for (path, is_dir) in sorted_dir(root) {
        if is_dir {
            if is_extras_dir(&file_name(&path)) {
                continue;
            }
            // Folder-style movie: name from the folder, media from the primary
            // (largest) video file inside.
            if let Some(video) = primary_video_in(&path) {
                let folder = path.to_string_lossy().to_string();
                let staged = build_movie(&folder, &video, &folder, cf_id, ffprobe, true).await;
                out.push(staged);
            }
        } else {
            let p = path.to_string_lossy().to_string();
            if naming::is_video_file(&p) {
                // File-style movie: name + id from the file itself.
                let staged = build_movie(&p, &path, &p, cf_id, ffprobe, false).await;
                out.push(staged);
            }
        }
    }
}

async fn build_movie(
    name_source: &str,
    video: &Path,
    id_key: &str,
    cf_id: &str,
    ffprobe: &str,
    // A folder-movie's title is the whole folder name; a bare file drops its
    // extension. Stripping at the last dot for a folder would clip dotted titles.
    from_dir: bool,
) -> Staged {
    let raw_name = if from_dir {
        naming::file_name(name_source)
    } else {
        naming::file_stem(name_source)
    };
    let (title, year) = clean_title_and_year(raw_name);
    let providers = provider::provider_ids_from_path(name_source);
    let vpath = video.to_string_lossy().to_string();
    let probe = probe::probe_file(ffprobe, &vpath).await;
    // Key includes the library (cf_id) so the same path under two libraries
    // yields distinct items rather than fighting over one id.
    let id = item_id(&format!("Movie:{cf_id}:{id_key}"));

    let row = ItemRow {
        id,
        kind: "Movie".into(),
        media_type: Some("Video".into()),
        path: Some(vpath.clone()),
        name: Some(title.clone()),
        sort_name: sort_name(&title),
        clean_name: clean_key(&title),
        production_year: year,
        container: naming::extension_of(&vpath).or_else(|| container_of(&probe)),
        run_time_ticks: probe.as_ref().and_then(|p| p.run_time_ticks),
        size: probe
            .as_ref()
            .and_then(|p| p.size)
            .or_else(|| file_size(video)),
        width: probe.as_ref().and_then(|p| p.width),
        height: probe.as_ref().and_then(|p| p.height),
        is_folder: false,
        parent_id: Some(cf_id.to_string()),
        top_parent_id: Some(cf_id.to_string()),
        date_created: crate::models::jellyfin_now(),
        date_modified: mtime_rfc3339(video),
        ..Default::default()
    };
    Staged {
        streams: probe.map(|p| p.streams).unwrap_or_default(),
        providers,
        ancestors: vec![cf_id.to_string()],
        row,
    }
}

// ── TV resolver ─────────────────────────────────────────────────────────────

async fn scan_tv(root: &Path, cf_id: &str, ffprobe: &str, out: &mut Vec<Staged>) {
    for (sdir, is_dir) in sorted_dir(root) {
        // Only top-level directories are series.
        if !is_dir || is_extras_dir(&file_name(&sdir)) {
            continue;
        }
        let series_path = sdir.to_string_lossy().to_string();
        // A series is a directory, so its name is the whole folder name — using
        // file_stem here would clip dotted titles like "Marvel's Agents of
        // S.H.I.E.L.D" at the last dot.
        let (series_name, series_year) = clean_title_and_year(naming::file_name(&series_path));
        let series_id = item_id(&format!("Series:{cf_id}:{series_path}"));

        out.push(Staged {
            row: ItemRow {
                id: series_id.clone(),
                kind: "Series".into(),
                path: Some(series_path.clone()),
                name: Some(series_name.clone()),
                sort_name: sort_name(&series_name),
                clean_name: clean_key(&series_name),
                production_year: series_year,
                is_folder: true,
                parent_id: Some(cf_id.to_string()),
                top_parent_id: Some(cf_id.to_string()),
                date_created: crate::models::jellyfin_now(),
                date_modified: mtime_rfc3339(&sdir),
                ..Default::default()
            },
            streams: Vec::new(),
            providers: provider::provider_ids_from_path(&series_path),
            ancestors: vec![cf_id.to_string()],
        });

        // season_number → season_id, so loose episodes reuse a folder season.
        let mut season_ids: HashMap<i32, String> = HashMap::new();
        let mut loose: Vec<String> = Vec::new();

        for (child, c_is_dir) in sorted_dir(&sdir) {
            let cpath = child.to_string_lossy().to_string();
            if c_is_dir {
                if is_extras_dir(&file_name(&child)) {
                    continue;
                }
                let sr = season::parse(&cpath, Some(&series_path), true, true);
                let Some(snum) = sr.season_number else {
                    continue; // non-season subfolder; ignored
                };
                let season_id = item_id(&format!("Season:{cf_id}:{cpath}"));
                let sname = season_display(snum);
                push_season(
                    out,
                    &season_id,
                    Some(&cpath),
                    snum,
                    &sname,
                    &series_id,
                    &series_name,
                    cf_id,
                    false,
                );
                season_ids.insert(snum, season_id.clone());

                // Episodes inside the season folder (season number known).
                for (epath, e_is_dir) in sorted_dir(&child) {
                    if e_is_dir {
                        continue;
                    }
                    let estr = epath.to_string_lossy().to_string();
                    if let Some(staged) = build_episode(
                        &estr,
                        Some(snum),
                        &series_id,
                        Some(&season_id),
                        &series_name,
                        Some(&sname),
                        cf_id,
                        ffprobe,
                    )
                    .await
                    {
                        out.push(staged);
                    }
                }
            } else if naming::is_video_file(&cpath) {
                loose.push(cpath);
            }
        }

        // Loose episodes directly under the series folder: group under a season
        // (real if a matching folder existed, else a virtual season).
        for estr in loose {
            let Some(info) = episode::resolve(&estr, false) else {
                continue;
            };
            let (parent_season_id, snum, sname): (Option<String>, Option<i32>, Option<String>) =
                match info.season_number {
                    Some(n) => {
                        let sid = if let Some(existing) = season_ids.get(&n) {
                            existing.clone()
                        } else {
                            let vid = item_id(&format!("Season:{cf_id}:{series_path}#s{n}"));
                            let display = season_display(n);
                            push_season(
                                out,
                                &vid,
                                None,
                                n,
                                &display,
                                &series_id,
                                &series_name,
                                cf_id,
                                true,
                            );
                            season_ids.insert(n, vid.clone());
                            vid
                        };
                        (Some(sid), Some(n), Some(season_display(n)))
                    }
                    // Absolute-numbered/anime with no season: attach to series.
                    None => (None, None, None),
                };

            if let Some(staged) = build_episode(
                &estr,
                snum,
                &series_id,
                parent_season_id.as_deref(),
                &series_name,
                sname.as_deref(),
                cf_id,
                ffprobe,
            )
            .await
            {
                out.push(staged);
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn push_season(
    out: &mut Vec<Staged>,
    season_id: &str,
    path: Option<&str>,
    season_number: i32,
    season_name: &str,
    series_id: &str,
    series_name: &str,
    cf_id: &str,
    virtual_item: bool,
) {
    out.push(Staged {
        row: ItemRow {
            id: season_id.to_string(),
            kind: "Season".into(),
            path: path.map(str::to_string),
            name: Some(season_name.to_string()),
            sort_name: Some(season_sort_key(season_number)),
            clean_name: clean_key(season_name),
            index_number: Some(season_number),
            is_folder: true,
            is_virtual_item: virtual_item,
            parent_id: Some(series_id.to_string()),
            top_parent_id: Some(cf_id.to_string()),
            series_id: Some(series_id.to_string()),
            series_name: Some(series_name.to_string()),
            season_name: Some(season_name.to_string()),
            date_created: crate::models::jellyfin_now(),
            date_modified: path.and_then(|p| mtime_rfc3339(Path::new(p))),
            ..Default::default()
        },
        streams: Vec::new(),
        providers: Vec::new(),
        ancestors: vec![series_id.to_string(), cf_id.to_string()],
    });
}

#[allow(clippy::too_many_arguments)]
async fn build_episode(
    path: &str,
    season_number: Option<i32>,
    series_id: &str,
    season_id: Option<&str>,
    series_name: &str,
    season_name: Option<&str>,
    cf_id: &str,
    ffprobe: &str,
) -> Option<Staged> {
    let info = episode::resolve(path, false)?;
    let probe = probe::probe_file(ffprobe, path).await;
    let id = item_id(&format!("Episode:{cf_id}:{path}"));
    let video = Path::new(path);

    let ancestors = match season_id {
        Some(sid) => vec![sid.to_string(), series_id.to_string(), cf_id.to_string()],
        None => vec![series_id.to_string(), cf_id.to_string()],
    };

    let row = ItemRow {
        id,
        kind: "Episode".into(),
        media_type: Some("Video".into()),
        path: Some(path.to_string()),
        name: Some(naming::file_stem(path).to_string()),
        sort_name: match info.episode_number {
            Some(ep) => Some(episode_sort_key(season_number.or(info.season_number), ep)),
            None => sort_name(naming::file_stem(path)),
        },
        clean_name: clean_key(naming::file_stem(path)),
        index_number: info.episode_number,
        parent_index_number: season_number.or(info.season_number),
        container: naming::extension_of(path).or_else(|| container_of(&probe)),
        run_time_ticks: probe.as_ref().and_then(|p| p.run_time_ticks),
        size: probe
            .as_ref()
            .and_then(|p| p.size)
            .or_else(|| file_size(video)),
        width: probe.as_ref().and_then(|p| p.width),
        height: probe.as_ref().and_then(|p| p.height),
        is_folder: false,
        parent_id: Some(season_id.unwrap_or(series_id).to_string()),
        top_parent_id: Some(cf_id.to_string()),
        series_id: Some(series_id.to_string()),
        season_id: season_id.map(str::to_string),
        series_name: Some(series_name.to_string()),
        season_name: season_name.map(str::to_string),
        date_created: crate::models::jellyfin_now(),
        date_modified: mtime_rfc3339(video),
        ..Default::default()
    };
    Some(Staged {
        streams: probe.map(|p| p.streams).unwrap_or_default(),
        providers: provider::provider_ids_from_path(path),
        ancestors,
        row,
    })
}

// ── helpers ───────────────────────────────────────────────────────────────

/// Apply Jellyfin's movie-name cleaning: year extraction then junk stripping.
fn clean_title_and_year(stem: &str) -> (String, Option<i32>) {
    let cd = clean::clean_datetime(stem);
    let mut title = cd.name;
    if let Some(cleaned) = clean::try_clean_string(&title) {
        title = cleaned;
    }
    (title, cd.year)
}

fn season_display(n: i32) -> String {
    if n == 0 {
        "Specials".to_string()
    } else {
        format!("Season {n}")
    }
}

/// Index-encoded sort key for a season, mirroring Jellyfin's
/// `Season.CreateSortName` (`IndexNumber.ToString("0000")`). Zero-padded so a
/// lexical sort by `sort_name` is a numeric sort — Season 2 before Season 10.
pub(crate) fn season_sort_key(index: i32) -> String {
    format!("{index:04}")
}

/// Index-encoded sort key for an episode (season then episode, zero-padded),
/// mirroring Jellyfin's index-suffixed episode sort name. Sorting by
/// `sort_name` then yields true episode order (E1 before E2) for every client,
/// instead of alphabetical-by-title ("Cat's in the Bag…" before "Pilot").
pub(crate) fn episode_sort_key(season: Option<i32>, episode: i32) -> String {
    format!("{:04}{:04}", season.unwrap_or(0), episode)
}

/// A sort key: lowercased, leading article ("the/a/an") dropped.
pub(crate) fn sort_name(name: &str) -> Option<String> {
    if name.is_empty() {
        return None;
    }
    let lower = name.to_lowercase();
    let stripped = lower
        .strip_prefix("the ")
        .or_else(|| lower.strip_prefix("a "))
        .or_else(|| lower.strip_prefix("an "))
        .unwrap_or(&lower);
    Some(stripped.to_string())
}

/// A search key: lowercased, non-alphanumeric folded to single spaces.
pub(crate) fn clean_key(name: &str) -> Option<String> {
    if name.is_empty() {
        return None;
    }
    let mut out = String::with_capacity(name.len());
    let mut prev_space = false;
    for c in name.chars() {
        if c.is_alphanumeric() {
            out.push(c.to_ascii_lowercase());
            prev_space = false;
        } else if !prev_space {
            out.push(' ');
            prev_space = true;
        }
    }
    Some(out.trim().to_string())
}

fn container_of(probe: &Option<ProbeResult>) -> Option<String> {
    probe.as_ref().and_then(|p| p.container.clone())
}

fn file_name(path: &Path) -> String {
    path.file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default()
}

fn is_extras_dir(name: &str) -> bool {
    let lower = name.to_lowercase();
    EXTRAS_DIRS.contains(&lower.as_str())
}

/// Directory entries as `(path, is_dir)`, sorted by file name for determinism.
/// Returns empty on read error (logged).
fn sorted_dir(dir: &Path) -> Vec<(PathBuf, bool)> {
    let rd = match std::fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e) => {
            tracing::debug!(error = %e, dir = %dir.display(), "could not read directory");
            return Vec::new();
        }
    };
    let mut entries: Vec<(PathBuf, bool)> = rd
        .filter_map(Result::ok)
        .map(|e| {
            let is_dir = e.file_type().map(|t| t.is_dir()).unwrap_or(false);
            (e.path(), is_dir)
        })
        .collect();
    entries.sort_by(|a, b| a.0.file_name().cmp(&b.0.file_name()));
    entries
}

/// The largest video file directly inside `dir` (the movie's primary media).
fn primary_video_in(dir: &Path) -> Option<PathBuf> {
    let mut best: Option<(PathBuf, u64)> = None;
    for (p, is_dir) in sorted_dir(dir) {
        if is_dir {
            continue;
        }
        if !naming::is_video_file(&p.to_string_lossy()) {
            continue;
        }
        let size = std::fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
        match &best {
            // `>` (not `>=`) keeps the first on ties → deterministic via sort.
            Some((_, bs)) if *bs >= size => {}
            _ => best = Some((p, size)),
        }
    }
    best.map(|(p, _)| p)
}

fn file_size(path: &Path) -> Option<i64> {
    std::fs::metadata(path).ok().map(|m| m.len() as i64)
}

fn mtime_rfc3339(path: &Path) -> Option<String> {
    let modified = std::fs::metadata(path).ok()?.modified().ok()?;
    let dt: DateTime<Utc> = modified.into();
    Some(crate::models::jellyfin_datetime(dt))
}

#[cfg(test)]
mod tests {
    use super::*;
    use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
    use std::fs;

    async fn test_pool(db_path: &Path) -> SqlitePool {
        let opts = SqliteConnectOptions::new()
            .filename(db_path)
            .create_if_missing(true)
            .foreign_keys(true);
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(opts)
            .await
            .unwrap();
        sqlx::migrate!("./migrations").run(&pool).await.unwrap();
        pool
    }

    fn touch(path: &Path) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, b"x").unwrap();
    }

    // Done-criterion: point the scanner at a movie + TV library and the DB
    // builds the right item tree. ffprobe is intentionally absent (the binary
    // name is bogus) so the scan is exercised fail-soft, with no stream rows.
    #[tokio::test]
    async fn scan_builds_movie_and_tv_libraries() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();

        // Movies
        let movies = root.join("movies");
        touch(&movies.join("The Matrix (1999)/The Matrix (1999).mkv"));
        touch(&movies.join("Blade Runner (1982).mkv"));
        // an extras folder that must be ignored
        touch(&movies.join("trailers/some-trailer.mkv"));

        // TV
        let tv = root.join("tv");
        touch(&tv.join("The Office/Season 01/The Office S01E01.mkv"));
        touch(&tv.join("The Office/Season 01/The Office S01E02.mkv"));
        touch(&tv.join("Firefly/Firefly S01E01.mkv")); // loose, no season folder

        let pool = test_pool(&root.join("rustyfin.db")).await;
        let ffprobe = "rustyfin-no-such-ffprobe";

        let movie_lib = Library {
            name: "Movies".into(),
            kind: LibraryKind::Movies,
            paths: vec![movies.to_string_lossy().to_string()],
        };
        let tv_lib = Library {
            name: "Shows".into(),
            kind: LibraryKind::TvShows,
            paths: vec![tv.to_string_lossy().to_string()],
        };

        // ── movie library ──
        let rep = scan_library(&pool, ffprobe, &movie_lib).await.unwrap();
        assert!(rep.upserted >= 3, "cf + 2 movies");
        let cf_movies = movie_lib.id();
        assert_eq!(
            db::count_items_of_kind(&pool, &cf_movies, "Movie")
                .await
                .unwrap(),
            2,
            "two movies (extras folder ignored)"
        );
        // Year extraction + title cleaning.
        let matrix: (String, Option<i64>) = sqlx::query_as(
            "SELECT name, production_year FROM items WHERE type='Movie' AND name LIKE 'The Matrix%'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(matrix.0, "The Matrix");
        assert_eq!(matrix.1, Some(1999));
        let blade: (String, Option<i64>) = sqlx::query_as(
            "SELECT name, production_year FROM items WHERE type='Movie' AND name LIKE 'Blade Runner%'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(blade.1, Some(1982));

        // ── tv library ──
        scan_library(&pool, ffprobe, &tv_lib).await.unwrap();
        let cf_tv = tv_lib.id();
        assert_eq!(
            db::count_items_of_kind(&pool, &cf_tv, "Series")
                .await
                .unwrap(),
            2,
            "The Office + Firefly"
        );
        assert_eq!(
            db::count_items_of_kind(&pool, &cf_tv, "Season")
                .await
                .unwrap(),
            2,
            "Office S1 folder + Firefly virtual S1"
        );
        assert_eq!(
            db::count_items_of_kind(&pool, &cf_tv, "Episode")
                .await
                .unwrap(),
            3,
            "two Office + one Firefly"
        );

        // Episode hierarchy + ancestor closure.
        let ep: (Option<i64>, Option<i64>, Option<String>) = sqlx::query_as(
            "SELECT index_number, parent_index_number, season_id FROM items \
             WHERE type='Episode' AND name LIKE 'The Office S01E01%'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(ep.0, Some(1), "episode number");
        assert_eq!(ep.1, Some(1), "season number");
        assert!(ep.2.is_some(), "linked to a season");
        let anc: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM ancestor_ids a JOIN items i ON i.id = a.item_id \
             WHERE i.type='Episode' AND i.name LIKE 'The Office S01E01%'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(anc, 3, "episode → season, series, collection-folder");

        // Firefly virtual season is flagged virtual.
        let virt: i64 = sqlx::query_scalar(
            "SELECT i.is_virtual_item FROM items i \
             JOIN items s ON s.id = i.parent_id \
             WHERE i.type='Season' AND s.name='Firefly'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(virt, 1, "loose-episode season is virtual");

        // ── idempotency: re-scan, counts stable ──
        scan_library(&pool, ffprobe, &movie_lib).await.unwrap();
        assert_eq!(
            db::count_items_of_kind(&pool, &cf_movies, "Movie")
                .await
                .unwrap(),
            2
        );

        // ── prune: delete a movie file, re-scan → it's gone ──
        fs::remove_file(movies.join("Blade Runner (1982).mkv")).unwrap();
        let rep = scan_library(&pool, ffprobe, &movie_lib).await.unwrap();
        assert_eq!(rep.pruned, 1, "Blade Runner pruned");
        assert_eq!(
            db::count_items_of_kind(&pool, &cf_movies, "Movie")
                .await
                .unwrap(),
            1
        );
    }
}
