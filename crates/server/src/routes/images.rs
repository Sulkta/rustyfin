//! `/Items/{id}/Images/{type}[/{index}]` — artwork serving.
//!
//! Anonymous, matching Jellyfin: the image-serve endpoints carry no token
//! (`ImageController.GetItemImage` / `GetItemImageByIndex` have no `[Authorize]`,
//! verified against the reference Jellyfin source). A client `<img>` tag can't
//! send auth headers, and posters aren't secret; the byte-serve is
//! capability-based on the item id, exactly like Jellyfin — so there is no
//! per-user library ACL here either.
//!
//! There is no path-traversal surface here — the request only supplies the item
//! id / image type / index, which are used as DB lookup keys; the on-disk path
//! comes from the `item_images` row the enricher wrote, never from request input.
//!
//! Supports the resize query params real clients send: `maxWidth` / `maxHeight`
//! (fit-within), `fillWidth` / `fillHeight` (crop-to-fill), `quality`, `format`.
//! `tag` is accepted and ignored (it's a client-side cache-buster).

use axum::body::Body;
use axum::extract::{Path, RawQuery, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};

use crate::db;
use crate::error::AppError;
use crate::metadata::images;
use crate::query::Query;
use crate::routes::normalize_id;
use crate::state::AppState;

/// Upper bound on any client-requested resize dimension (px). Bounds the
/// post-decode output-buffer allocation on this anonymous route.
const MAX_REQUEST_DIM: u32 = 4096;

/// Bounds *concurrent* image decode/resize jobs. The resize path is anonymous and
/// both CPU- and memory-heavy (full decode + Lanczos3 + an output buffer up to
/// `MAX_REQUEST_DIM`²·4 bytes), so without a cap a burst of resize requests
/// against scrapeable item ids could saturate every CPU and OOM the box even with
/// the per-request dimension clamp. Sized to the host's parallelism so resizes run
/// a bounded number at a time; excess requests `await` a permit (cheap) instead of
/// all decoding at once. Real client traffic is well under this.
fn resize_limiter() -> &'static tokio::sync::Semaphore {
    static LIMIT: std::sync::OnceLock<tokio::sync::Semaphore> = std::sync::OnceLock::new();
    LIMIT.get_or_init(|| {
        let n = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4)
            .clamp(2, 8);
        tokio::sync::Semaphore::new(n)
    })
}

/// `GET /Items/{itemId}/Images/{imageType}` (index 0).
pub async fn item_image(
    State(state): State<AppState>,
    Path((item_id, image_type)): Path<(String, String)>,
    RawQuery(raw): RawQuery,
) -> Result<Response, AppError> {
    serve(&state, &item_id, &image_type, 0, raw.as_deref()).await
}

/// `GET /Items/{itemId}/Images/{imageType}/{imageIndex}`.
pub async fn item_image_indexed(
    State(state): State<AppState>,
    Path((item_id, image_type, index)): Path<(String, String, String)>,
    RawQuery(raw): RawQuery,
) -> Result<Response, AppError> {
    let idx = index.parse::<i64>().unwrap_or(0).max(0);
    serve(&state, &item_id, &image_type, idx, raw.as_deref()).await
}

async fn serve(
    state: &AppState,
    item_id: &str,
    image_type: &str,
    index: i64,
    raw: Option<&str>,
) -> Result<Response, AppError> {
    let id = normalize_id(item_id);
    let rec = db::find_image(&state.db, &id, image_type, index)
        .await?
        .ok_or(AppError::NotFound)?;
    // The file is server-written; a missing file (e.g. cache cleared) is a 404,
    // not a 500 — the client just renders its placeholder.
    let bytes = tokio::fs::read(&rec.path)
        .await
        .map_err(|_| AppError::NotFound)?;

    let q = Query::parse(raw);
    // Clamp every client-supplied resize dimension. The route is anonymous, and
    // `resize`/`resize_to_fill` allocate an output buffer sized to the request —
    // the decode-time `image::Limits` do NOT bound that — so an unclamped
    // `?fillWidth=60000&fillHeight=60000` would allocate ~10 GB and OOM the box.
    // Real client requests are well under this ceiling (posters ~2000px).
    let dim = |name: &str| {
        q.int(name)
            .and_then(|v| u32::try_from(v).ok())
            .map(|v| v.min(MAX_REQUEST_DIM))
    };
    let max_width = dim("maxWidth");
    let max_height = dim("maxHeight");
    let fill_width = dim("fillWidth");
    let fill_height = dim("fillHeight");
    let quality = q.int("quality").and_then(|v| u8::try_from(v).ok());
    let format = q.get("format").map(str::to_string);

    let want_resize = max_width.is_some()
        || max_height.is_some()
        || fill_width.is_some()
        || fill_height.is_some()
        || format.is_some();

    let (body, content_type) = if want_resize {
        // Decode + re-encode is CPU-bound — run it off the async worker so a
        // large image can't stall the runtime. Falls back to the original bytes
        // if the transform fails (a broken cached file shouldn't 500 the grid).
        let original = bytes.clone();
        let orig_ct = images::content_type_for_path(&rec.path).to_string();
        // Hold a resize permit across the blocking decode so only a bounded number
        // run at once (see `resize_limiter`). `acquire` only errors if the
        // semaphore is closed (never here); on the impossible error we proceed
        // unthrottled rather than fail the request.
        let _permit = resize_limiter().acquire().await.ok();
        let result = tokio::task::spawn_blocking(move || {
            images::resize_encode(
                &original,
                max_width,
                max_height,
                fill_width,
                fill_height,
                quality,
                format.as_deref(),
            )
        })
        .await
        .map_err(|e| AppError::Internal(format!("image task join: {e}")))?;
        match result {
            Ok((out, ct)) => (out, ct.to_string()),
            Err(e) => {
                tracing::debug!(error = %e, "image resize failed — serving original");
                (bytes.to_vec(), orig_ct)
            }
        }
    } else {
        (
            bytes.to_vec(),
            images::content_type_for_path(&rec.path).to_string(),
        )
    };

    let mut resp = Response::new(Body::from(body));
    let headers = resp.headers_mut();
    if let Ok(ct) = HeaderValue::from_str(&content_type) {
        headers.insert(header::CONTENT_TYPE, ct);
    }
    // Artwork is immutable per (item, type, index) + cache tag; let clients cache.
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=2592000"),
    );
    *resp.status_mut() = StatusCode::OK;
    Ok(resp.into_response())
}
