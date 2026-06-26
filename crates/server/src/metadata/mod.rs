//! Metadata enrichment: resolve each scanned item against TMDB, write back
//! overview / year / genres / studios / ratings / cast / provider-ids, download
//! artwork into the cache, and fill in real episode titles.
//!
//! Runs *after* the structural scan — it's additive and fully fail-soft: no
//! TMDB key, a network blip, or a missing match all leave the structural item
//! (which already browses + direct-plays) untouched. Idempotent: an item
//! that already has a Primary image is skipped unless `force`.

pub mod images;
pub mod tmdb;

use sqlx::SqlitePool;

use crate::db::{self, ImageInsert, ItemRecord, MetaUpdate, PersonInsert};
use crate::scan::{clean_key, episode_sort_key, sort_name, LibraryKind};
use tmdb::{Details, Tmdb};

/// Outcome of an enrichment pass over one library.
#[derive(Debug, Default, Clone, Copy)]
pub struct EnrichReport {
    pub enriched: usize,
    pub skipped: usize,
    pub failed: usize,
}

/// Enrich every Movie/Series under a library (and, for series, their episodes).
pub async fn enrich_library(
    pool: &SqlitePool,
    tmdb: &Tmdb,
    metadata_root: &str,
    cf_id: &str,
    _kind: LibraryKind,
    force: bool,
) -> EnrichReport {
    let mut report = EnrichReport::default();

    let filter = db::ListFilter {
        parent_id: Some(cf_id.to_string()),
        recursive: true,
        include_types: vec!["Movie".to_string(), "Series".to_string()],
        ..Default::default()
    };
    let rows = match db::list_items(pool, &filter).await {
        Ok((rows, _)) => rows,
        Err(e) => {
            tracing::error!(error = %e, "metadata: could not list items to enrich");
            return report;
        }
    };

    for rec in rows {
        let result = match rec.item_type.as_str() {
            "Movie" => enrich_movie(pool, tmdb, metadata_root, &rec, force).await,
            "Series" => enrich_series(pool, tmdb, metadata_root, &rec, force).await,
            _ => Ok(Outcome::Skipped),
        };
        match result {
            Ok(Outcome::Enriched) => report.enriched += 1,
            Ok(Outcome::Skipped) => report.skipped += 1,
            Err(e) => {
                report.failed += 1;
                tracing::warn!(item = %rec.id, name = ?rec.name, error = %e, "metadata: enrich failed");
            }
        }
    }
    report
}

enum Outcome {
    Enriched,
    Skipped,
}

/// True if the item has already been enriched (has an overview or Primary image),
/// so a force=false refresh skips it without re-hitting TMDB. See `db::is_enriched`.
async fn already_enriched(pool: &SqlitePool, item_id: &str) -> bool {
    db::is_enriched(pool, item_id).await.unwrap_or(false)
}

/// Resolve the TMDB id for an item: a `[tmdbid-…]` path tag wins; else search.
async fn resolve_tmdb_id(
    pool: &SqlitePool,
    tmdb: &Tmdb,
    item_id: &str,
    is_movie: bool,
    title: &str,
    year: Option<i32>,
) -> anyhow::Result<Option<i64>> {
    if let Some(existing) = db::get_provider(pool, item_id, "Tmdb").await? {
        if let Ok(id) = existing.parse::<i64>() {
            return Ok(Some(id));
        }
    }
    if title.trim().is_empty() {
        return Ok(None);
    }
    if is_movie {
        tmdb.search_movie(title, year).await
    } else {
        tmdb.search_tv(title, year).await
    }
}

async fn enrich_movie(
    pool: &SqlitePool,
    tmdb: &Tmdb,
    metadata_root: &str,
    rec: &ItemRecord,
    force: bool,
) -> anyhow::Result<Outcome> {
    if !force && already_enriched(pool, &rec.id).await {
        return Ok(Outcome::Skipped);
    }
    let title = rec.name.clone().unwrap_or_default();
    let Some(id) = resolve_tmdb_id(pool, tmdb, &rec.id, true, &title, rec.production_year).await?
    else {
        return Ok(Outcome::Skipped);
    };
    let details = tmdb.movie_details(id).await?;
    write_common(pool, tmdb, metadata_root, &rec.id, &details).await?;
    Ok(Outcome::Enriched)
}

async fn enrich_series(
    pool: &SqlitePool,
    tmdb: &Tmdb,
    metadata_root: &str,
    rec: &ItemRecord,
    force: bool,
) -> anyhow::Result<Outcome> {
    let needs = force || !already_enriched(pool, &rec.id).await;
    let title = rec.name.clone().unwrap_or_default();
    let Some(id) = resolve_tmdb_id(pool, tmdb, &rec.id, false, &title, rec.production_year).await?
    else {
        return Ok(Outcome::Skipped);
    };
    if needs {
        let details = tmdb.tv_details(id).await?;
        write_common(pool, tmdb, metadata_root, &rec.id, &details).await?;
    }
    // Episodes: fetch each present season once, then map titles/overviews/stills.
    enrich_episodes(pool, tmdb, metadata_root, &rec.id, id, force).await?;
    Ok(if needs {
        Outcome::Enriched
    } else {
        Outcome::Skipped
    })
}

async fn enrich_episodes(
    pool: &SqlitePool,
    tmdb: &Tmdb,
    metadata_root: &str,
    series_id: &str,
    series_tmdb_id: i64,
    force: bool,
) -> anyhow::Result<()> {
    // Internal enrichment over all episodes — not a user-scoped browse, so no ACL.
    let episodes = db::episodes(pool, series_id, None, None).await?;
    if episodes.is_empty() {
        return Ok(());
    }
    // Distinct season numbers present (in order), so each season is fetched once.
    let mut seasons: Vec<i32> = episodes
        .iter()
        .filter_map(|e| e.parent_index_number)
        .collect();
    seasons.sort_unstable();
    seasons.dedup();

    let mut by_season: std::collections::HashMap<
        i32,
        std::collections::HashMap<i32, tmdb::EpisodeMeta>,
    > = std::collections::HashMap::new();
    for snum in seasons {
        match tmdb.season_episodes(series_tmdb_id, snum).await {
            Ok(list) => {
                let map = list.into_iter().map(|e| (e.episode_number, e)).collect();
                by_season.insert(snum, map);
            }
            Err(e) => tracing::debug!(season = snum, error = %e, "metadata: season fetch failed"),
        }
    }

    for ep in episodes {
        if !force && already_enriched(pool, &ep.id).await {
            continue;
        }
        let (Some(snum), Some(enum_)) = (ep.parent_index_number, ep.index_number) else {
            continue;
        };
        let Some(meta) = by_season.get(&snum).and_then(|m| m.get(&enum_)) else {
            continue;
        };
        let update = MetaUpdate {
            name: meta.name.clone(),
            // Keep the index-encoded sort key (E1 before E2) — do NOT re-derive
            // it from the now-known episode title, which would sort alphabetically.
            sort_name: Some(episode_sort_key(Some(snum), enum_)),
            clean_name: meta.name.as_deref().and_then(clean_key),
            overview: meta.overview.clone(),
            premiere_date: meta.air_date.clone(),
            community_rating: meta.community_rating,
            ..Default::default()
        };
        db::update_item_metadata(pool, &ep.id, &update).await?;
        if let Some(tid) = meta.tmdb_id {
            db::replace_providers(pool, &ep.id, &[("Tmdb".to_string(), tid.to_string())]).await?;
        }

        if let Some(still) = &meta.still_path {
            let imgs = collect_images(tmdb, metadata_root, &ep.id, Some(still), None, None).await;
            db::replace_images(pool, &ep.id, &imgs).await?;
        }
    }
    Ok(())
}

/// Write metadata + providers + people + artwork shared by movies and series.
async fn write_common(
    pool: &SqlitePool,
    tmdb: &Tmdb,
    metadata_root: &str,
    item_id: &str,
    details: &Details,
) -> anyhow::Result<()> {
    // Provider ids (Tmdb always; Imdb/Tvdb when present).
    let mut providers = vec![("Tmdb".to_string(), details.tmdb_id.clone())];
    if let Some(imdb) = &details.imdb_id {
        providers.push(("Imdb".to_string(), imdb.clone()));
    }
    if let Some(tvdb) = &details.tvdb_id {
        providers.push(("Tvdb".to_string(), tvdb.clone()));
    }
    db::replace_providers(pool, item_id, &providers).await?;

    // Core metadata.
    let update = MetaUpdate {
        name: details.title.clone(),
        sort_name: details.title.as_deref().and_then(sort_name),
        clean_name: details.title.as_deref().and_then(clean_key),
        original_title: details.original_title.clone(),
        overview: details.overview.clone(),
        premiere_date: details.premiere_date.clone(),
        production_year: details.production_year,
        community_rating: details.community_rating,
        official_rating: details.official_rating.clone(),
        genres_json: json_array(&details.genres),
        studios_json: json_array(&details.studios),
    };
    db::update_item_metadata(pool, item_id, &update).await?;

    // People.
    let people: Vec<PersonInsert> = details
        .people
        .iter()
        .enumerate()
        .filter_map(|(i, p)| {
            let clean = clean_key(&p.name)?;
            Some(PersonInsert {
                name: p.name.clone(),
                clean_name: clean,
                role: p.role.clone(),
                person_type: p.person_type.clone(),
                sort_order: i as i64,
            })
        })
        .collect();
    if !people.is_empty() {
        db::replace_people(pool, item_id, &people).await?;
    }

    // Artwork: poster → Primary, backdrop → Backdrop[0], logo → Logo.
    let imgs = collect_images(
        tmdb,
        metadata_root,
        item_id,
        details.poster_path.as_deref(),
        details.backdrop_path.as_deref(),
        details.logo_path.as_deref(),
    )
    .await;
    if !imgs.is_empty() {
        db::replace_images(pool, item_id, &imgs).await?;
    }
    Ok(())
}

/// Download the requested artwork paths for an item, returning the rows that
/// downloaded successfully (each download is independently fail-soft).
async fn collect_images(
    tmdb: &Tmdb,
    metadata_root: &str,
    item_id: &str,
    poster: Option<&str>,
    backdrop: Option<&str>,
    logo: Option<&str>,
) -> Vec<ImageInsert> {
    let dir = images::item_dir(metadata_root, item_id);
    let now = crate::models::jellyfin_now();
    let mut out = Vec::new();
    for (image_type, path) in [("Primary", poster), ("Backdrop", backdrop), ("Logo", logo)] {
        let Some(path) = path else { continue };
        // TMDB always returns leading-slash relative paths; requiring one keeps a
        // hostile/garbage value (e.g. `@evil.com/x`) from turning the CDN-base
        // concat into a different host (SSRF hardening).
        if !path.starts_with('/') {
            continue;
        }
        let url = tmdb.image_url(path);
        match images::download_and_store(tmdb.raw_client(), &url, &dir, image_type).await {
            Ok(s) => out.push(ImageInsert {
                image_type: image_type.to_string(),
                image_index: 0,
                path: s.path,
                width: Some(s.width),
                height: Some(s.height),
                blurhash: s.blurhash,
                date_modified: Some(now.clone()),
            }),
            Err(e) => tracing::debug!(%image_type, error = %e, "metadata: image fetch failed"),
        }
    }
    out
}

fn json_array(items: &[String]) -> Option<String> {
    if items.is_empty() {
        None
    } else {
        serde_json::to_string(items).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan::{Library, LibraryKind};
    use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
    use std::path::Path;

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

    fn tiny_png() -> Vec<u8> {
        let mut img = image::RgbImage::new(40, 60);
        for p in img.pixels_mut() {
            *p = image::Rgb([20, 80, 160]);
        }
        let mut buf = Vec::new();
        image::DynamicImage::ImageRgb8(img)
            .write_to(&mut std::io::Cursor::new(&mut buf), image::ImageFormat::Png)
            .unwrap();
        buf
    }

    // End-to-end: scan a synthetic movie, enrich it against an in-process TMDB
    // stand-in (API + image CDN), and assert the metadata / providers / images /
    // people all landed in the DB. No live network.
    #[tokio::test]
    async fn enrich_writes_metadata_images_people() {
        use axum::http::header;
        use axum::{routing::get, Json, Router};
        use serde_json::json;

        let tmp = tempfile::tempdir().unwrap();
        let movies = tmp.path().join("movies");
        std::fs::create_dir_all(&movies).unwrap();
        std::fs::write(movies.join("The Matrix (1999).mkv"), b"x").unwrap();

        let pool = test_pool(&tmp.path().join("rustyfin.db")).await;
        let lib = Library {
            name: "Movies".into(),
            kind: LibraryKind::Movies,
            paths: vec![movies.to_string_lossy().into()],
        };
        crate::scan::scan_library(&pool, "rustyfin-no-ffprobe", &lib)
            .await
            .unwrap();

        // Mock TMDB.
        let png = tiny_png();
        let app = Router::new()
            .route("/search/movie", get(|| async {
                Json(json!({"results": [{"id": 603, "popularity": 88.0}]}))
            }))
            .route("/movie/603", get(|| async {
                Json(json!({
                    "id": 603, "title": "The Matrix", "original_title": "The Matrix",
                    "overview": "A hacker learns the truth.", "release_date": "1999-03-30",
                    "vote_average": 8.2,
                    "genres": [{"id": 28, "name": "Action"}],
                    "production_companies": [{"id": 1, "name": "Warner Bros."}],
                    "poster_path": "/poster.png", "backdrop_path": null,
                    "credits": {"cast": [{"name": "Keanu Reeves", "character": "Neo", "order": 0}], "crew": []},
                    "images": {"logos": []},
                    "external_ids": {"imdb_id": "tt0133093"},
                    "release_dates": {"results": []}
                }))
            }))
            .route("/img/poster.png", get(move || {
                let png = png.clone();
                async move { ([(header::CONTENT_TYPE, "image/png")], png) }
            }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let tmdb = Tmdb::with_bases(
            "k".into(),
            format!("http://{addr}"),
            format!("http://{addr}/img"),
        );

        let meta_root = tmp.path().join("metadata");
        let rep = enrich_library(
            &pool,
            &tmdb,
            &meta_root.to_string_lossy(),
            &lib.id(),
            LibraryKind::Movies,
            false,
        )
        .await;
        assert_eq!(rep.enriched, 1, "one movie enriched");
        assert_eq!(rep.failed, 0);

        // Metadata written onto the item.
        let row: (String, Option<String>, Option<i64>, Option<String>) = sqlx::query_as(
            "SELECT name, overview, production_year, genres FROM items WHERE type='Movie'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(row.0, "The Matrix");
        assert_eq!(row.1.as_deref(), Some("A hacker learns the truth."));
        assert_eq!(row.2, Some(1999));
        assert!(row.3.unwrap().contains("Action"), "genres JSON written");

        let mid: String = sqlx::query_scalar("SELECT id FROM items WHERE type='Movie'")
            .fetch_one(&pool)
            .await
            .unwrap();

        // Providers.
        assert_eq!(
            db::get_provider(&pool, &mid, "Tmdb")
                .await
                .unwrap()
                .as_deref(),
            Some("603")
        );
        assert_eq!(
            db::get_provider(&pool, &mid, "Imdb")
                .await
                .unwrap()
                .as_deref(),
            Some("tt0133093")
        );

        // Image downloaded + decoded (blurhash + dims) + on disk.
        let imgs = db::images_for_item(&pool, &mid).await.unwrap();
        let primary = imgs
            .iter()
            .find(|i| i.image_type == "Primary")
            .expect("a Primary image");
        assert!(primary.blurhash.is_some(), "blurhash computed");
        assert_eq!(primary.width, Some(40));
        assert_eq!(primary.height, Some(60));
        assert!(Path::new(&primary.path).exists(), "image cached to disk");

        // People.
        let people = db::people_for_item(&pool, &mid).await.unwrap();
        assert!(people.iter().any(|p| p.name == "Keanu Reeves"));

        // Idempotent: re-enrich (force=false) skips the already-enriched movie.
        let rep2 = enrich_library(
            &pool,
            &tmdb,
            &meta_root.to_string_lossy(),
            &lib.id(),
            LibraryKind::Movies,
            false,
        )
        .await;
        assert_eq!(rep2.skipped, 1, "already-enriched movie skipped");
    }
}
