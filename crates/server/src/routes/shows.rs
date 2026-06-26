//! `/Shows/*` — season/episode browse for TV.

use axum::extract::{Path, RawQuery, State};
use axum::Json;

use crate::auth::AuthUser;
use crate::db;
use crate::dto::ItemsResult;
use crate::error::AppError;
use crate::query::Query;
use crate::routes::items::{build_items, parse_fields};
use crate::routes::normalize_id;
use crate::state::AppState;

/// Resolve a series for a `/Shows/{seriesId}/…` request, enforcing the per-user
/// library ACL: an inaccessible (or missing) series is reported as not-found, so
/// its seasons/episodes can't be reached by a user who can't see the library.
async fn accessible_series(
    state: &AppState,
    auth: &AuthUser,
    series_id: &str,
) -> Result<db::ItemRecord, AppError> {
    let series = db::get_item(&state.db, series_id)
        .await?
        .ok_or(AppError::NotFound)?;
    if !db::user_can_access_item(&auth.user, series.top_parent_id.as_deref()) {
        return Err(AppError::NotFound);
    }
    Ok(series)
}

/// `GET /Shows/{seriesId}/Seasons` — the seasons of a series.
pub async fn seasons(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(series_id): Path<String>,
    RawQuery(raw): RawQuery,
) -> Result<Json<ItemsResult>, AppError> {
    let fields = parse_fields(&Query::parse(raw.as_deref()));
    let sid = normalize_id(&series_id);
    accessible_series(&state, &auth, &sid).await?;
    // The season rows live under this (now-verified accessible) series; the
    // allow-list is also passed for defense-in-depth.
    let allowed = db::allowed_libraries_for(&auth.user);
    let rows = db::seasons(&state.db, &sid, allowed.as_deref()).await?;
    let items = build_items(&state, &rows, fields, &auth.user.id).await?;
    let total = items.len() as i32;
    Ok(Json(ItemsResult {
        items,
        total_record_count: total,
        start_index: 0,
    }))
}

/// `GET /Shows/{seriesId}/Episodes` — episodes of a series, optionally scoped to
/// one season via `?seasonId=`.
pub async fn episodes(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(series_id): Path<String>,
    RawQuery(raw): RawQuery,
) -> Result<Json<ItemsResult>, AppError> {
    let q = Query::parse(raw.as_deref());
    let sid = normalize_id(&series_id);
    let season_id = q.get("SeasonId").map(normalize_id);
    let fields = parse_fields(&q);
    accessible_series(&state, &auth, &sid).await?;
    let allowed = db::allowed_libraries_for(&auth.user);
    let rows = db::episodes(&state.db, &sid, season_id.as_deref(), allowed.as_deref()).await?;
    let items = build_items(&state, &rows, fields, &auth.user.id).await?;
    let total = items.len() as i32;
    Ok(Json(ItemsResult {
        items,
        total_record_count: total,
        start_index: 0,
    }))
}

/// `GET /Shows/NextUp` — the next episode to watch per series the user has
/// started, most-recently-active series first. `ParentId` scopes to one library;
/// `Limit` caps the row (Jellyfin default 20).
pub async fn next_up(
    State(state): State<AppState>,
    auth: AuthUser,
    RawQuery(raw): RawQuery,
) -> Result<Json<ItemsResult>, AppError> {
    let q = Query::parse(raw.as_deref());
    let fields = parse_fields(&q);
    let parent_id = q.get("ParentId").map(normalize_id);
    let limit = q.int("Limit").filter(|n| *n > 0).unwrap_or(20);
    let allowed = db::allowed_libraries_for(&auth.user);
    let rows = db::next_up_episodes(
        &state.db,
        &auth.user.id,
        parent_id.as_deref(),
        allowed.as_deref(),
        limit,
    )
    .await?;
    let total = rows.len() as i32;
    let items = build_items(&state, &rows, fields, &auth.user.id).await?;
    Ok(Json(ItemsResult {
        items,
        total_record_count: total,
        start_index: 0,
    }))
}
