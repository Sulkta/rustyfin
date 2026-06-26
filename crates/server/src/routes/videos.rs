//! `/Videos/{id}/…` — playback serving.
//!
//! Direct play serves the original file unmodified (HTTP Range). The transcode
//! side adds: the HLS master + variant playlists, the segment endpoint
//! (spawns NVENC ffmpeg via [`crate::transcode`] and waits for each segment), a
//! progressive-transcode stream, and `DELETE /Videos/ActiveEncodings`.
//!
//! Dispatch on `/Videos/{id}/{filename}`:
//!   - `master.m3u8` / `main.m3u8` → HLS playlists
//!   - `stream[.x]` with a transcode query (no `static=true`) → progressive transcode
//!   - anything else → direct play (byte-identical to the direct-play path — existing clients can't regress)
//!
//! Auth posture matches Jellyfin's controllers exactly:
//!   - **direct play + progressive transcode are ANONYMOUS** — faithful to
//!     `VideosController.GetVideoStream` / `GetVideoStreamByContainer`, which
//!     carry no `[Authorize]`. A player's media `DataSource` (ExoPlayer /
//!     AVPlayer) sends no `MediaBrowser` auth header, so Jellyfin gates the
//!     direct-play byte-serve on the unguessable item id instead. The byte-serve
//!     is capability-based: a user can't learn an item's id without browse
//!     access, and there is no per-user library ACL on these routes (matching
//!     Jellyfin's anonymous `GetVideoStream`).
//!   - **the HLS playlists + segments are AUTHED** — faithful to
//!     `DynamicHlsController`, which is class-level `[Authorize]`. The client
//!     embeds the api_key in the m3u8 URL and forwards it into the variant +
//!     segment URLs. Jellyfin's HLS path does not run a per-user `IsVisible`
//!     check beyond the token, so neither do we (token required, no library ACL).
//!
//! The item path always comes from the scanner-populated `items.path` column,
//! never client input, so there's no traversal surface; transcode output files
//! live only under the server's own transcode dir.

use std::collections::HashMap;
use std::io::SeekFrom;

use axum::body::Body;
use axum::extract::{Path, Query, RawQuery, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use tokio::io::{AsyncReadExt, AsyncSeekExt};
use tokio_util::io::ReaderStream;

use crate::auth::{AuthInfo, AuthUser};
use crate::db::{self, ItemRecord};
use crate::error::AppError;
use crate::routes::normalize_id;
use crate::state::AppState;
use crate::transcode::{self, JobBuild, JobType, OutputPaths, TranscodeParams};

const HLS_PLAYLIST_CT: &str = "application/vnd.apple.mpegurl";

/// `GET /Videos/{itemId}/{filename}` — dispatches direct play vs HLS playlists vs
/// progressive transcode based on the filename + query.
///
/// Soft auth: the HLS-playlist branches require a token (matching
/// `DynamicHlsController`'s `[Authorize]`); direct play + progressive transcode
/// are anonymous (matching `VideosController.GetVideoStream`, which carries no
/// `[Authorize]`). No per-user library ACL — the byte-serve is capability-based
/// on the unguessable item id, exactly like Jellyfin.
pub async fn stream(
    State(state): State<AppState>,
    auth: AuthInfo,
    Path((item_id, filename)): Path<(String, String)>,
    headers: HeaderMap,
    RawQuery(raw_query): RawQuery,
    Query(params): Query<HashMap<String, String>>,
) -> Result<Response, AppError> {
    let id = normalize_id(&item_id);
    let rec = db::get_item(&state.db, &id)
        .await?
        .ok_or(AppError::NotFound)?;
    let raw_query = raw_query.unwrap_or_default();

    match filename.as_str() {
        // HLS playlists are authed (DynamicHlsController is `[Authorize]`). The
        // client embeds the api_key in the m3u8 URL and forwards it into the
        // variant + segment URLs; real Jellyfin 401s the m3u8 endpoints without
        // it. No per-user ACL — Jellyfin's HLS path is token-gated only.
        "master.m3u8" => {
            require_token_user(&state, &auth).await?;
            hls_master(&rec, &params, &raw_query).await
        }
        "main.m3u8" => {
            require_token_user(&state, &auth).await?;
            hls_variant(&rec, &params, &raw_query).await
        }
        // Direct play and progressive transcode are anonymous: a player's media
        // DataSource (ExoPlayer / AVPlayer) does NOT carry the MediaBrowser auth
        // header, so Jellyfin gates these on the unguessable item id (no
        // `[Authorize]` on GetVideoStream). The transcode job is scoped to the
        // token's user when present (so `DELETE /Videos/ActiveEncodings` can
        // target it), else left unscoped.
        _ if transcode::is_transcode_request(&params) => {
            let user_id = token_user_id(&state, &auth).await?.unwrap_or_default();
            progressive_transcode(&state, &rec, &filename, &params, &user_id, &auth, &headers).await
        }
        _ => direct_play(&rec, &headers).await,
    }
}

/// Resolve the request's token (if any) to a user id. `None` = no token, or a
/// token that no longer maps to a user.
async fn token_user_id(state: &AppState, auth: &AuthInfo) -> Result<Option<String>, AppError> {
    match auth.token.as_deref() {
        Some(t) => Ok(db::find_user_by_token(&state.db, t).await?.map(|u| u.id)),
        None => Ok(None),
    }
}

/// Enforce the HLS-playlist auth gate: a valid token is required (matching real
/// Jellyfin's `DynamicHlsController`, which 401s the m3u8 endpoints without one).
async fn require_token_user(state: &AppState, auth: &AuthInfo) -> Result<(), AppError> {
    token_user_id(state, auth)
        .await?
        .map(|_| ())
        .ok_or(AppError::Unauthorized)
}

/// Direct play: serve the indexed file with HTTP Range support. Anonymous,
/// matching Jellyfin's `GetVideoStream`.
async fn direct_play(rec: &ItemRecord, headers: &HeaderMap) -> Result<Response, AppError> {
    let path = rec.path.clone().ok_or(AppError::NotFound)?;
    let mut file = tokio::fs::File::open(&path)
        .await
        .map_err(|_| AppError::NotFound)?;
    let total = file
        .metadata()
        .await
        .map_err(|e| AppError::Internal(format!("stat failed: {e}")))?
        .len();
    let content_type = content_type_for(&path);

    let range = headers
        .get(header::RANGE)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| parse_range(s, total));

    match range {
        Some((start, end)) => {
            let len = end - start + 1;
            file.seek(SeekFrom::Start(start))
                .await
                .map_err(|e| AppError::Internal(format!("seek failed: {e}")))?;
            let body = Body::from_stream(ReaderStream::new(file.take(len)));
            Ok((
                StatusCode::PARTIAL_CONTENT,
                [
                    (header::CONTENT_TYPE, content_type.to_string()),
                    (header::ACCEPT_RANGES, "bytes".to_string()),
                    (
                        header::CONTENT_RANGE,
                        format!("bytes {start}-{end}/{total}"),
                    ),
                    (header::CONTENT_LENGTH, len.to_string()),
                ],
                body,
            )
                .into_response())
        }
        None => {
            let body = Body::from_stream(ReaderStream::new(file));
            Ok((
                StatusCode::OK,
                [
                    (header::CONTENT_TYPE, content_type.to_string()),
                    (header::ACCEPT_RANGES, "bytes".to_string()),
                    (header::CONTENT_LENGTH, total.to_string()),
                ],
                body,
            )
                .into_response())
        }
    }
}

/// HLS master playlist — one variant, query forwarded so the variant + segments
/// inherit the transcode parameters + api_key.
async fn hls_master(
    rec: &ItemRecord,
    params: &HashMap<String, String>,
    raw_query: &str,
) -> Result<Response, AppError> {
    let p = TranscodeParams::parse(params);
    let total_bitrate = p.video_bitrate.unwrap_or(0) + p.audio_bitrate.unwrap_or(0);
    let total_bitrate = if total_bitrate > 0 {
        total_bitrate
    } else {
        rec.bitrate().unwrap_or(8_000_000)
    };
    let width = p.max_width.or_else(|| rec.width.map(|w| w as i32));
    let height = p.max_height.or_else(|| rec.height.map(|h| h as i32));
    let pl = transcode::master_playlist(raw_query, total_bitrate, width, height, p.max_framerate);
    Ok(playlist_response(pl))
}

/// HLS variant (media) playlist — the equal-length segment list. Needs the item
/// runtime; without it we can't build a VOD playlist (live/unknown-duration is
/// out of scope, matching the recon).
async fn hls_variant(
    rec: &ItemRecord,
    params: &HashMap<String, String>,
    raw_query: &str,
) -> Result<Response, AppError> {
    let p = TranscodeParams::parse(params);
    let runtime = rec.run_time_ticks.unwrap_or(0);
    let segments = transcode::compute_equal_length_segments(p.segment_length, runtime);
    if segments.is_empty() {
        return Err(AppError::Internal(
            "cannot build HLS playlist: unknown media runtime".into(),
        ));
    }
    let ext = if p.segment_container.eq_ignore_ascii_case("mp4") {
        "mp4"
    } else {
        "ts"
    };
    let pl = transcode::variant_playlist(&segments, ext, raw_query);
    Ok(playlist_response(pl))
}

/// `GET /Videos/{itemId}/hls1/{playlistId}/{segment}` — serve segment N, spawning
/// (or restarting) ffmpeg and waiting for the file. `{segment}` is `N.ext` (or
/// `-1.mp4` for the fMP4 init segment).
pub async fn hls_segment(
    State(state): State<AppState>,
    auth: AuthUser,
    Path((item_id, _playlist_id, segment)): Path<(String, String, String)>,
    headers: HeaderMap,
    Query(params): Query<HashMap<String, String>>,
) -> Result<Response, AppError> {
    let id = normalize_id(&item_id);
    let rec = db::get_item(&state.db, &id)
        .await?
        .ok_or(AppError::NotFound)?;
    // The HLS segment route is authed (DynamicHlsController is `[Authorize]`) via
    // the `AuthUser` extractor, but carries no per-user library ACL — Jellyfin's
    // HLS path is token-gated only, with no `IsVisible` check.
    let streams = db::streams(&state.db, &rec.id).await?;
    let path = rec.path.clone().ok_or(AppError::NotFound)?;

    // Segment index: "0.ts" → 0, "-1.mp4" → -1 (init).
    let seg_index: i64 = segment
        .rsplit_once('.')
        .map(|(n, _)| n)
        .unwrap_or(&segment)
        .parse()
        .map_err(|_| AppError::NotFound)?;

    let p = TranscodeParams::parse(&params);

    // Bound the requested segment to the playlist's range so an absurd index can't
    // tie up a 45s waiter (and ffmpeg seeking past EOF). Init segment (-1) exempt.
    if seg_index >= 0 {
        let total = transcode::compute_equal_length_segments(
            p.segment_length,
            rec.run_time_ticks.unwrap_or(0),
        )
        .len() as i64;
        if total > 0 && seg_index >= total {
            return Err(AppError::NotFound);
        }
    }

    // Per-segment cumulative runtime ticks the playlist embedded → the `-ss` seek
    // for a (re)started ffmpeg (jellyfin's CurrentRuntimeTicks). When the runtime
    // is known, cap the seek a few seconds short of EOF so a client can't seek
    // past the end and leave a segment waiter hanging on output that never comes.
    let seek_cap = match rec.run_time_ticks {
        Some(ticks) if ticks > 0 => (ticks - 50_000_000).max(0),
        _ => i64::MAX,
    };
    let seek_ticks = params
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("runtimeTicks"))
        .and_then(|(_, v)| v.parse::<i64>().ok())
        .unwrap_or(0)
        .clamp(0, seek_cap);

    let mgr = &state.transcode;
    let dir = mgr.transcode_dir.clone();
    let user_id = auth.user.id.clone();
    let device_id = device_id_for(&params, &auth.info);
    let user_agent = user_agent_for(&headers);
    let play_session = p.play_session_id.clone().unwrap_or_default();

    let key = transcode::output_key(&path, &user_agent, &device_id, &play_session);
    let paths = OutputPaths::hls(&dir, &key, &p.segment_container);
    let hwaccel = transcode::resolve_hwaccel(&p.video_codec, state.config.enable_nvenc);

    let make_job = |start_segment: i64| {
        transcode::build_encoding_job(&JobBuild {
            params: &p,
            item: &rec,
            streams: &streams,
            job_type: JobType::Hls,
            hwaccel,
            paths: &paths,
            start_segment,
            seek_ticks,
        })
    };

    let job = mgr
        .ensure_hls_job(
            &key,
            &paths,
            seg_index,
            p.segment_length,
            &user_id,
            &play_session,
            &device_id,
            make_job,
        )
        .await
        .map_err(transcode_start_error)?;

    job.begin_request();
    let result = serve_segment(&job, &dir, seg_index).await;
    job.end_request();

    let bytes = result.map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => AppError::NotFound,
        _ => AppError::Internal(format!("segment unavailable: {e}")),
    })?;

    let ct = transcode::segment_content_type(&paths.segment_ext);
    Ok((
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, ct.to_string()),
            (header::CONTENT_LENGTH, bytes.len().to_string()),
        ],
        bytes,
    )
        .into_response())
}

async fn serve_segment(
    job: &transcode::TranscodingJob,
    dir: &str,
    seg_index: i64,
) -> std::io::Result<Vec<u8>> {
    if seg_index < 0 {
        // fMP4 init segment: complete once it exists.
        let target = job.paths.segment_file(dir, -1);
        return transcode::wait_for_segment(job, &target, None, transcode::SEGMENT_TIMEOUT).await;
    }
    // On-disk file index == URL segment index (ffmpeg `-start_number` names files
    // by URL index), so no offset math — robust across seek restarts.
    let target = job.paths.segment_file(dir, seg_index);
    let next = job.paths.segment_file(dir, seg_index + 1);
    transcode::wait_for_segment(job, &target, Some(&next), transcode::SEGMENT_TIMEOUT).await
}

/// Map an `ensure_*_job` failure to the right HTTP status: the capacity ceiling
/// (`WouldBlock`) is a retryable 503; everything else is a 500.
fn transcode_start_error(e: std::io::Error) -> AppError {
    if e.kind() == std::io::ErrorKind::WouldBlock {
        AppError::ServiceUnavailable("transcode capacity reached".into())
    } else {
        AppError::Internal(format!("failed to start transcode: {e}"))
    }
}

/// Progressive transcode: spawn ffmpeg writing a single growing file and stream
/// it to the client as it encodes (200, chunked — no Range; the file grows).
/// Anonymous like direct play (no `[Authorize]` on `GetVideoStream`); the job is
/// scoped to the token's user when one is present (resolved by [`stream`]) so the
/// client can stop its own encode via `DELETE /Videos/ActiveEncodings`.
async fn progressive_transcode(
    state: &AppState,
    rec: &ItemRecord,
    filename: &str,
    params: &HashMap<String, String>,
    user_id: &str,
    auth: &AuthInfo,
    headers: &HeaderMap,
) -> Result<Response, AppError> {
    let path = rec.path.clone().ok_or(AppError::NotFound)?;
    let streams = db::streams(&state.db, &rec.id).await?;
    let p = TranscodeParams::parse(params);

    // Output container from the `stream.{ext}` filename (default mp4).
    let container = filename
        .rsplit_once('.')
        .map(|(_, ext)| ext.to_string())
        .filter(|e| !e.is_empty())
        .unwrap_or_else(|| "mp4".into());

    let mgr = &state.transcode;
    let dir = mgr.transcode_dir.clone();
    let device_id = device_id_for(params, auth);
    let user_agent = user_agent_for(headers);
    let play_session = p.play_session_id.clone().unwrap_or_default();
    let key = transcode::output_key(&path, &user_agent, &device_id, &play_session);
    let paths = OutputPaths::progressive(&dir, &key, &container);
    let hwaccel = transcode::resolve_hwaccel(&p.video_codec, state.config.enable_nvenc);

    let encoding = transcode::build_encoding_job(&JobBuild {
        params: &p,
        item: rec,
        streams: &streams,
        job_type: JobType::Progressive,
        hwaccel,
        paths: &paths,
        start_segment: 0,
        seek_ticks: 0, // progressive seeks via the request's StartTimeTicks (in `p`)
    });

    let job = mgr
        .ensure_progressive_job(&key, &paths, user_id, &play_session, &device_id, &encoding)
        .await
        .map_err(transcode_start_error)?;

    // Wait for the output file to appear (ffmpeg just spawned), then stream it as
    // it grows. A short existence wait keeps us from racing the spawn.
    wait_for_file_exists(&paths.output_path, transcode::SEGMENT_TIMEOUT)
        .await
        .map_err(|e| AppError::Internal(format!("transcode did not start: {e}")))?;
    let reader = transcode::GrowingFileReader::open(&paths.output_path, job.clone())
        .await
        .map_err(|e| AppError::Internal(format!("open transcode output: {e}")))?;
    let body = Body::from_stream(ReaderStream::new(reader));
    Ok((
        StatusCode::OK,
        [(header::CONTENT_TYPE, progressive_content_type(&container))],
        body,
    )
        .into_response())
}

/// `DELETE /Videos/ActiveEncodings?deviceId=&playSessionId=` — stop a client's
/// transcode (HlsSegmentController.StopEncodingProcess). Requires auth and is
/// scoped to the caller's own jobs — a client can never kill another user's
/// transcode (the kill filter ANDs `user_id`).
pub async fn delete_active_encodings(
    State(state): State<AppState>,
    auth: AuthUser,
    Query(params): Query<HashMap<String, String>>,
) -> Result<StatusCode, AppError> {
    let device_id = params
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("deviceId"))
        .map(|(_, v)| v.clone())
        .unwrap_or_default();
    let play_session = params
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("playSessionId"))
        .map(|(_, v)| v.clone())
        .unwrap_or_default();
    let n = state
        .transcode
        .kill_session_device(&auth.user.id, &play_session, &device_id)
        .await;
    tracing::info!(%device_id, %play_session, killed = n, "ActiveEncodings delete");
    Ok(StatusCode::NO_CONTENT)
}

fn playlist_response(body: String) -> Response {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, HLS_PLAYLIST_CT)],
        body,
    )
        .into_response()
}

/// Poll until a path exists (and is non-empty), or time out.
async fn wait_for_file_exists(path: &str, timeout: std::time::Duration) -> std::io::Result<()> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        // tokio::fs offloads the stat to the blocking pool — never stalls the executor.
        if tokio::fs::metadata(path)
            .await
            .map(|m| m.len() > 0)
            .unwrap_or(false)
        {
            return Ok(());
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "output file never appeared",
            ));
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
}

/// Stable device id for the job key: the query `DeviceId` (forwarded into every
/// segment URL by the playlist), falling back to the auth header's device id.
fn device_id_for(params: &HashMap<String, String>, auth: &AuthInfo) -> String {
    params
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("DeviceId"))
        .map(|(_, v)| v.clone())
        .or_else(|| auth.device_id.clone())
        .unwrap_or_default()
}

fn user_agent_for(headers: &HeaderMap) -> String {
    headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string()
}

fn progressive_content_type(container: &str) -> String {
    content_type_for(&format!("x.{container}")).to_string()
}

/// Parse a single-range `Range: bytes=...` header into an inclusive
/// `(start, end)` clamped to the file size. Returns `None` for absent, malformed,
/// multi-range, or unsatisfiable ranges (caller then serves the full 200).
fn parse_range(value: &str, total: u64) -> Option<(u64, u64)> {
    if total == 0 {
        return None;
    }
    let spec = value.trim();
    let spec = spec.strip_prefix("bytes=").or_else(|| {
        // case-insensitive unit
        spec.get(..6)
            .filter(|p| p.eq_ignore_ascii_case("bytes="))
            .map(|_| &spec[6..])
    })?;
    // Single range only; ignore anything after a comma.
    let first = spec.split(',').next()?.trim();
    let (s, e) = first.split_once('-')?;
    let (start, end) = match (s.trim(), e.trim()) {
        ("", "") => return None,
        // suffix: last N bytes
        ("", n) => {
            let suffix: u64 = n.parse().ok()?;
            if suffix == 0 {
                return None;
            }
            (total.saturating_sub(suffix), total - 1)
        }
        // open-ended: start..EOF
        (a, "") => {
            let start: u64 = a.parse().ok()?;
            (start, total - 1)
        }
        (a, b) => {
            let start: u64 = a.parse().ok()?;
            let end: u64 = b.parse().ok()?;
            (start, end.min(total - 1))
        }
    };
    // Unsatisfiable / inverted → fall back to full response.
    if start > end || start >= total {
        return None;
    }
    Some((start, end))
}

/// Map a file extension to a sensible video MIME type for the Content-Type.
fn content_type_for(path: &str) -> &'static str {
    let ext = path.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
    match ext.as_str() {
        "mp4" | "m4v" => "video/mp4",
        "mkv" => "video/x-matroska",
        "webm" => "video/webm",
        "avi" => "video/x-msvideo",
        "mov" => "video/quicktime",
        "ts" | "m2ts" | "mts" => "video/mp2t",
        "wmv" => "video/x-ms-wmv",
        "flv" => "video/x-flv",
        "3gp" => "video/3gpp",
        "ogv" => "video/ogg",
        _ => "application/octet-stream",
    }
}

#[cfg(test)]
mod tests {
    use super::parse_range;

    #[test]
    fn closed_range() {
        assert_eq!(parse_range("bytes=0-99", 1000), Some((0, 99)));
        assert_eq!(parse_range("bytes=100-199", 1000), Some((100, 199)));
    }

    #[test]
    fn open_ended_clamps_to_eof() {
        assert_eq!(parse_range("bytes=500-", 1000), Some((500, 999)));
        assert_eq!(parse_range("bytes=0-100000", 1000), Some((0, 999)));
    }

    #[test]
    fn suffix_range() {
        assert_eq!(parse_range("bytes=-200", 1000), Some((800, 999)));
        assert_eq!(parse_range("bytes=-100000", 1000), Some((0, 999)));
    }

    #[test]
    fn unsatisfiable_and_malformed_fall_back() {
        assert_eq!(parse_range("bytes=1000-1100", 1000), None, "start past EOF");
        assert_eq!(parse_range("bytes=500-100", 1000), None, "inverted");
        assert_eq!(parse_range("bytes=abc", 1000), None);
        assert_eq!(parse_range("items=0-1", 1000), None, "wrong unit");
        assert_eq!(parse_range("bytes=0-0", 0), None, "empty file");
    }

    #[test]
    fn case_insensitive_unit() {
        assert_eq!(parse_range("Bytes=0-9", 100), Some((0, 9)));
    }
}
