//! `/Items/{id}/PlaybackInfo` — the source-selection handshake before playback.
//!
//! A client POSTs its `DeviceProfile`; we run the decision engine (StreamBuilder
//! port) to decide direct-play vs transcode and return the matching `MediaSourceInfo`.
//! With NO usable profile (a bare GET / empty body), we fall back to the legacy
//! single direct-play File source — byte-identical to the direct-play behaviour, so the
//! existing Findroid/Emby browse+direct-play path never regresses. The transcode URL
//! we emit here is served by the transcode serving path.

use axum::extract::{Path, State};
use axum::Json;

use crate::auth::AuthUser;
use crate::db;
use crate::dto::{MediaSourceInfo, PlaybackInfoBody, PlaybackInfoResponse};
use crate::error::AppError;
use crate::routes::normalize_id;
use crate::state::AppState;
use crate::streaming::{
    build_video_stream, DeviceProfile, EncodingContext, MediaSourceView, PlayMethod,
    PlaybackOptions, StreamInfo,
};

/// `GET /Items/{itemId}/PlaybackInfo` — no body, so always the direct-play offer.
pub async fn get(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(item_id): Path<String>,
) -> Result<Json<PlaybackInfoResponse>, AppError> {
    playback_info(&state, &auth, &item_id, None).await
}

/// `POST /Items/{itemId}/PlaybackInfo`. The body's `DeviceProfile` drives the
/// transcode decision. Body is optional + deserialized loosely, so a missing/odd
/// body never 400s.
pub async fn post(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(item_id): Path<String>,
    body: Option<Json<PlaybackInfoBody>>,
) -> Result<Json<PlaybackInfoResponse>, AppError> {
    playback_info(&state, &auth, &item_id, body.map(|Json(b)| b)).await
}

async fn playback_info(
    state: &AppState,
    auth: &AuthUser,
    item_id: &str,
    body: Option<PlaybackInfoBody>,
) -> Result<Json<PlaybackInfoResponse>, AppError> {
    let id = normalize_id(item_id);
    let rec = db::get_item(&state.db, &id)
        .await?
        .ok_or(AppError::NotFound)?;
    // Per-user library ACL — the key gate: a user who can't reach the item here
    // never gets a playable source (and so never a stream URL). Reported as
    // not-found so an inaccessible item leaks nothing about its existence.
    if !db::user_can_access_item(&auth.user, rec.top_parent_id.as_deref()) {
        return Err(AppError::NotFound);
    }
    // Only playable (video) items have a media source; folders don't.
    if rec.media_type.as_deref() != Some("Video") {
        return Err(AppError::NotFound);
    }
    let streams = db::streams(&state.db, &rec.id).await?;
    let play_session_id = db::new_id();

    let mut source = MediaSourceInfo::from_record(&rec, &streams);

    // Only run the decision engine when the client declared a usable DeviceProfile;
    // otherwise the legacy direct-play offer stands (matches real Jellyfin).
    if let Some(body) = body {
        if let Some(profile) = body.device_profile.filter(DeviceProfile::is_usable) {
            let view = MediaSourceView::from_records(&rec, &streams);
            let options = PlaybackOptions {
                max_streaming_bitrate: body.max_streaming_bitrate,
                audio_stream_index: body.audio_stream_index,
                subtitle_stream_index: body.subtitle_stream_index,
                context: EncodingContext::Streaming,
                play_session_id: play_session_id.clone(),
            };
            let info = build_video_stream(&view, &profile, &options);
            apply_decision(&mut source, &info, &profile, auth);
        }
    }

    // On a direct-play offer we leave the URL for the client to build
    // (`/Videos/{id}/stream?static=true`), matching Jellyfin — its direct-play
    // serve is anonymous, so no token is embedded. On a transcode/direct-stream
    // decision the client uses `TranscodingUrl` (set by the decision engine),
    // which carries the token for the authed HLS path.
    Ok(Json(PlaybackInfoResponse {
        media_sources: vec![source],
        play_session_id,
    }))
}

/// Translate the decision into the `MediaSourceInfo` flags + transcode URL, per
/// Jellyfin's `MediaInfoHelper.SetDeviceSpecificData` (default config:
/// `EnableDirectStream=false`, so DirectStream ⇒ Transcode at the flag level).
fn apply_decision(
    source: &mut MediaSourceInfo,
    info: &StreamInfo,
    profile: &DeviceProfile,
    auth: &AuthUser,
) {
    let is_direct_play = info.play_method == PlayMethod::DirectPlay;
    let has_video_transcode_profile = profile.transcoding_profiles.iter().any(|p| {
        matches!(
            p.profile_type,
            crate::streaming::profile::DlnaProfileType::Video
        ) && p.context == EncodingContext::Streaming
    });

    source.supports_direct_play = is_direct_play;
    // EnableDirectStream defaults off → DirectStream only when DirectPlay.
    source.supports_direct_stream = is_direct_play;
    source.supports_transcoding = !is_direct_play && has_video_transcode_profile;
    source.transcoding_sub_protocol = info.sub_protocol.as_str().to_string();
    source.default_audio_stream_index = info.audio_stream_index;

    if !source.supports_direct_play
        && (source.supports_transcoding || source.supports_direct_stream)
    {
        let token = auth.info.token.as_deref();
        let device_id = auth.info.device_id.as_deref();
        source.transcoding_url = Some(info.to_url(token, device_id));
        source.transcoding_container = Some(info.container.clone());
        if !info.transcode_reasons.is_empty() {
            source.transcode_reasons = Some(info.transcode_reasons.names());
        }
    }
}
