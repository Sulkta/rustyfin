//! `/Items`, `/UserViews`, and single-item routes — the browse read path.

use axum::extract::{Path, RawQuery, State};
use axum::Json;

use crate::auth::AuthUser;
use crate::db::{self, ItemRecord, User};
use crate::dto::{BaseItemDto, DtoFields, ItemsResult, UserItemDataDto};
use crate::error::AppError;
use crate::query::Query;
use crate::routes::normalize_id;
use crate::state::AppState;

/// Parse the `Fields` query param into the gating flags we honor. Requesting
/// MediaSources implies MediaStreams (a source carries its streams). Image
/// fields + genres are always emitted, so they're not gated here.
pub(crate) fn parse_fields(q: &Query) -> DtoFields {
    let fields = q.csv("Fields");
    let has = |name: &str| fields.iter().any(|f| f.eq_ignore_ascii_case(name));
    let media_sources = has("MediaSources");
    DtoFields {
        media_sources,
        media_streams: media_sources || has("MediaStreams"),
        studios: has("Studios"),
        people: has("People"),
        provider_ids: has("ProviderIds"),
        original_title: has("OriginalTitle"),
        path: has("Path"),
    }
}

/// Build DTOs for a row set. Every per-field lookup (images, play state, streams,
/// people, provider ids) is batch-loaded for the WHOLE set in one query each —
/// never per row. The earlier per-item streams/people/providers loop was an N+1
/// that, on a large page with expensive `Fields`, fanned a single authenticated
/// request out to tens of thousands of serial queries against the small pool.
pub(crate) async fn build_items(
    state: &AppState,
    rows: &[ItemRecord],
    fields: DtoFields,
    user_id: &str,
) -> Result<Vec<BaseItemDto>, AppError> {
    if rows.is_empty() {
        return Ok(Vec::new());
    }
    let ids: Vec<String> = rows.iter().map(|r| r.id.clone()).collect();
    let images = db::images_for_items(&state.db, &ids).await?;
    // One batched query for the whole row set's play state; items with no row
    // keep `from_record`'s `unplayed` default (which already carries the id).
    let user_data = db::user_data_for_items(&state.db, user_id, &ids).await?;
    let want_streams = fields.media_sources || fields.media_streams;
    // Batch the streams/people/providers lookups too (one query each for the page),
    // gated on the requested Fields so we never query for data we won't emit.
    let streams = if want_streams {
        db::streams_for_items(&state.db, &ids).await?
    } else {
        std::collections::HashMap::new()
    };
    let people = if fields.people {
        db::people_for_items(&state.db, &ids).await?
    } else {
        std::collections::HashMap::new()
    };
    let providers = if fields.provider_ids {
        db::providers_for_items(&state.db, &ids).await?
    } else {
        std::collections::HashMap::new()
    };

    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        // Streams only for Video items (matches the prior per-item gate exactly).
        let item_streams: &[db::StreamRecord] =
            if want_streams && r.media_type.as_deref() == Some("Video") {
                streams.get(&r.id).map(Vec::as_slice).unwrap_or(&[])
            } else {
                &[]
            };
        let imgs = images.get(&r.id).map(Vec::as_slice).unwrap_or(&[]);
        let mut dto = BaseItemDto::from_record(r, &state.server_id, item_streams, imgs, fields);
        if let Some(row) = user_data.get(&r.id) {
            dto.set_user_data(UserItemDataDto::from_row(row, r.run_time_ticks));
        }
        // When the field is requested, always set it — even with no rows — so the
        // wire shape matches the prior per-item path (`People: []` / `ProviderIds:
        // {}` rather than the field being omitted).
        if fields.people {
            dto.set_people(people.get(&r.id).map(Vec::as_slice).unwrap_or(&[]));
        }
        if fields.provider_ids {
            dto.set_provider_ids(providers.get(&r.id).cloned().unwrap_or_default());
        }
        out.push(dto);
    }
    Ok(out)
}

/// `GET /UserViews` — the top-level library list a client loads first.
pub async fn user_views(
    State(state): State<AppState>,
    auth: AuthUser,
    RawQuery(_raw): RawQuery,
) -> Result<Json<ItemsResult>, AppError> {
    views_response(&state, &auth.user).await
}

/// `GET /Users/{userId}/Views` — legacy alias for `/UserViews` (same result).
pub async fn user_views_legacy(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(_user_id): Path<String>,
) -> Result<Json<ItemsResult>, AppError> {
    views_response(&state, &auth.user).await
}

async fn views_response(state: &AppState, user: &User) -> Result<Json<ItemsResult>, AppError> {
    // Per-user library ACL: only the CollectionFolders this user may access
    // (faithful to Jellyfin's Folder.IsVisible on the top-level views).
    let rows: Vec<ItemRecord> = db::library_views(&state.db)
        .await?
        .into_iter()
        .filter(|r| db::user_can_access_library(user, &r.id))
        .collect();
    let items = build_items(state, &rows, DtoFields::default(), &user.id).await?;
    let total = items.len() as i32;
    Ok(Json(ItemsResult {
        items,
        total_record_count: total,
        start_index: 0,
    }))
}

/// `GET /Items` (and `/Users/{userId}/Items`) — the main browse query.
pub async fn items(
    State(state): State<AppState>,
    auth: AuthUser,
    RawQuery(raw): RawQuery,
) -> Result<Json<ItemsResult>, AppError> {
    items_response(&state, raw.as_deref(), &auth.user).await
}

/// `GET /Users/{userId}/Items` — user-scoped alias of `/Items`.
pub async fn items_for_user(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(_user_id): Path<String>,
    RawQuery(raw): RawQuery,
) -> Result<Json<ItemsResult>, AppError> {
    items_response(&state, raw.as_deref(), &auth.user).await
}

async fn items_response(
    state: &AppState,
    raw: Option<&str>,
    user: &User,
) -> Result<Json<ItemsResult>, AppError> {
    let q = Query::parse(raw);
    let fields = parse_fields(&q);
    let sort_order = q.csv("SortOrder");
    let parent_id = q.get("ParentId").map(normalize_id);
    // Forbidden-ParentId gate, faithful to `ItemsController`: when the request
    // names a `ParentId` library the user can't access, return 401 (Jellyfin's
    // `Unauthorized("{user} is not permitted to access Library {name}")`) rather
    // than silently filter — the client asked for a specific library it can't
    // see. An unresolvable ParentId falls through to an empty filtered list.
    if let Some(pid) = parent_id.as_deref() {
        if let Some(parent) = db::get_item(&state.db, pid).await? {
            if !db::user_can_access_item(user, parent.top_parent_id.as_deref()) {
                return Err(AppError::Unauthorized);
            }
        }
    }
    let filter = db::ListFilter {
        parent_id,
        recursive: q.bool("Recursive").unwrap_or(false),
        include_types: q.csv("IncludeItemTypes"),
        exclude_types: q.csv("ExcludeItemTypes"),
        search_term: q.get("SearchTerm").map(|s| s.to_string()),
        sort_by: q.csv("SortBy").into_iter().next(),
        sort_descending: sort_order
            .first()
            .is_some_and(|s| s.eq_ignore_ascii_case("Descending")),
        start_index: q.int("StartIndex").unwrap_or(0).max(0),
        limit: q.int("Limit").filter(|n| *n >= 0),
        allowed_libraries: db::allowed_libraries_for(user),
    };
    let start_index = filter.start_index as i32;
    let (rows, total) = db::list_items(&state.db, &filter).await?;
    let items = build_items(state, &rows, fields, &user.id).await?;
    Ok(Json(ItemsResult {
        items,
        total_record_count: total as i32,
        start_index,
    }))
}

/// `GET /Items/Suggestions` — suggested items for a client's "Suggestions" row.
/// Real Jellyfin runs a recommendation query; rustyfin returns a simple capped
/// set of the requested leaf types (clients just render whatever comes back).
/// The point is returning a valid `ItemsResult` instead of 404 — a stock client
/// (Findroid) throws "Invalid HTTP status 404" when this endpoint is missing.
pub async fn suggestions(
    State(state): State<AppState>,
    auth: AuthUser,
    RawQuery(raw): RawQuery,
) -> Result<Json<ItemsResult>, AppError> {
    let q = Query::parse(raw.as_deref());
    let fields = parse_fields(&q);
    // Jellyfin's param is `type`; fall back to IncludeItemTypes, then to the
    // top-level browsable types so the row shows movies/series, not folders.
    let mut include_types = q.csv("Type");
    if include_types.is_empty() {
        include_types = q.csv("IncludeItemTypes");
    }
    if include_types.is_empty() {
        include_types = vec!["Movie".to_string(), "Series".to_string()];
    }
    let limit = q.int("Limit").filter(|n| *n > 0).unwrap_or(20);
    let filter = db::ListFilter {
        parent_id: None,
        recursive: true,
        include_types,
        exclude_types: Vec::new(),
        search_term: None,
        sort_by: None,
        sort_descending: false,
        start_index: 0,
        limit: Some(limit),
        allowed_libraries: db::allowed_libraries_for(&auth.user),
    };
    let (rows, total) = db::list_items(&state.db, &filter).await?;
    let items = build_items(&state, &rows, fields, &auth.user.id).await?;
    Ok(Json(ItemsResult {
        items,
        total_record_count: total as i32,
        start_index: 0,
    }))
}

/// `GET /Users/{userId}/Items/Latest` (and `/Items/Latest`) — recently-added
/// items for the Home screen. Jellyfin returns a **bare array** (not the wrapped
/// `ItemsResult`); the client renders one "Latest …" row per library, calling
/// this once per `ParentId`.
pub async fn latest(
    State(state): State<AppState>,
    auth: AuthUser,
    RawQuery(raw): RawQuery,
) -> Result<Json<Vec<BaseItemDto>>, AppError> {
    latest_response(&state, raw.as_deref(), &auth.user).await
}

/// `/Users/{userId}/Items/Latest` path-param variant (path user id ignored — the
/// authenticated user's play state is used).
pub async fn latest_for_user(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(_user_id): Path<String>,
    RawQuery(raw): RawQuery,
) -> Result<Json<Vec<BaseItemDto>>, AppError> {
    latest_response(&state, raw.as_deref(), &auth.user).await
}

async fn latest_response(
    state: &AppState,
    raw: Option<&str>,
    user: &User,
) -> Result<Json<Vec<BaseItemDto>>, AppError> {
    let q = Query::parse(raw);
    let fields = parse_fields(&q);
    let parent_id = q.get("ParentId").map(normalize_id);
    // Jellyfin's default Latest limit is 20.
    let limit = q.int("Limit").filter(|n| *n > 0).unwrap_or(20);
    let allowed = db::allowed_libraries_for(user);
    let rows = db::latest_items(&state.db, parent_id.as_deref(), allowed.as_deref(), limit).await?;
    let items = build_items(state, &rows, fields, &user.id).await?;
    Ok(Json(items))
}

/// `GET /Items/{itemId}` — a single item, with media sources/streams populated.
pub async fn item(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(item_id): Path<String>,
) -> Result<Json<BaseItemDto>, AppError> {
    single_item(&state, &item_id, &auth.user).await
}

/// `GET /Users/{userId}/Items/{itemId}` — user-scoped single item.
pub async fn item_for_user(
    State(state): State<AppState>,
    auth: AuthUser,
    Path((_user_id, item_id)): Path<(String, String)>,
) -> Result<Json<BaseItemDto>, AppError> {
    single_item(&state, &item_id, &auth.user).await
}

async fn single_item(
    state: &AppState,
    item_id: &str,
    user: &User,
) -> Result<Json<BaseItemDto>, AppError> {
    let id = normalize_id(item_id);
    let rec = db::get_item(&state.db, &id)
        .await?
        .ok_or(AppError::NotFound)?;
    // Per-user library ACL: an item the user can't reach is reported as
    // not-found (Jellyfin treats invisible items as 404 — don't leak existence).
    if !db::user_can_access_item(user, rec.top_parent_id.as_deref()) {
        return Err(AppError::NotFound);
    }
    let streams = if rec.media_type.as_deref() == Some("Video") {
        db::streams(&state.db, &rec.id).await?
    } else {
        Vec::new()
    };
    let images = db::images_for_item(&state.db, &rec.id).await?;
    // A single item always carries its full detail (Jellyfin does too) — except
    // the filesystem path, which stays gated behind `Fields=Path` even here.
    let fields = DtoFields {
        media_sources: true,
        media_streams: true,
        studios: true,
        people: true,
        provider_ids: true,
        original_title: true,
        path: false,
    };
    let mut dto = BaseItemDto::from_record(&rec, &state.server_id, &streams, &images, fields);
    if let Some(row) = db::get_user_data(&state.db, &user.id, &rec.id).await? {
        dto.set_user_data(UserItemDataDto::from_row(&row, rec.run_time_ticks));
    }
    let people = db::people_for_item(&state.db, &rec.id).await?;
    dto.set_people(&people);
    dto.set_provider_ids(db::providers_for_item(&state.db, &rec.id).await?);
    Ok(Json(dto))
}

/// `GET /UserItems/Resume` (and `/Users/{userId}/Items/Resume`) — the
/// continue-watching row: in-progress leaf items, newest first. `ParentId`
/// scopes to one library; `Limit` caps the row.
pub async fn resume(
    State(state): State<AppState>,
    auth: AuthUser,
    RawQuery(raw): RawQuery,
) -> Result<Json<ItemsResult>, AppError> {
    resume_response(&state, raw.as_deref(), &auth.user).await
}

/// `/Users/{userId}/Items/Resume` path-param variant.
pub async fn resume_for_user(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(_user_id): Path<String>,
    RawQuery(raw): RawQuery,
) -> Result<Json<ItemsResult>, AppError> {
    resume_response(&state, raw.as_deref(), &auth.user).await
}

async fn resume_response(
    state: &AppState,
    raw: Option<&str>,
    user: &User,
) -> Result<Json<ItemsResult>, AppError> {
    let q = Query::parse(raw);
    let fields = parse_fields(&q);
    let parent_id = q.get("ParentId").map(normalize_id);
    let limit = q.int("Limit").filter(|n| *n > 0).unwrap_or(20);
    let allowed = db::allowed_libraries_for(user);
    let rows = db::resume_items(
        &state.db,
        &user.id,
        parent_id.as_deref(),
        allowed.as_deref(),
        limit,
    )
    .await?;
    let total = rows.len() as i32;
    let items = build_items(state, &rows, fields, &user.id).await?;
    Ok(Json(ItemsResult {
        items,
        total_record_count: total,
        start_index: 0,
    }))
}
