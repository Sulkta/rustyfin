//! Browse + playback wire DTOs, serialized PascalCase to match Jellyfin.
//!
//! Shapes were captured from a live Jellyfin 10.11.11 reference instance —
//! `/UserViews`, `/Items`, `/Items/{id}/PlaybackInfo`, `/Shows/*` — rather than
//! guessed from the spec, so they match what real clients (Findroid, the
//! official apps) actually consume.
//!
//! Convention difference from `models.rs`: the giant `BaseItemDto` omits absent
//! optional fields (`skip_serializing_if`) rather than emitting `null`. Jellyfin
//! gates most `BaseItemDto` fields behind the `Fields` query param and omits the
//! rest; clients (kotlinx-serialization / System.Text.Json) treat an absent key
//! the same as `null`. Collections that real Jellyfin always includes (`ImageTags`,
//! `BackdropImageTags`) are kept present-but-empty.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::db::{self, ImageRecord, ItemRecord, PersonRecord, StreamRecord};

/// `QueryResult<BaseItemDto>` — the list envelope returned by `/Items`,
/// `/UserViews`, `/Shows/*`, etc.
#[derive(Debug, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct ItemsResult {
    pub items: Vec<BaseItemDto>,
    pub total_record_count: i32,
    pub start_index: i32,
}

/// `{Name, Id}` pair — Jellyfin's shape for GenreItems / Studios. The `Id` is an
/// opaque hashed GUID (clients only use it to navigate); we derive it from the name.
#[derive(Debug, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct NameGuidPair {
    pub name: String,
    pub id: String,
}

/// One cast/crew entry in the `People` array.
#[derive(Debug, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct BaseItemPerson {
    pub name: String,
    pub id: String,
    pub role: String,
    #[serde(rename = "Type")]
    pub person_type: String,
}

/// The one flat DTO for every media type. Clients ignore fields they don't know,
/// so a Movie row and an Episode row fill different subsets of the same struct.
#[derive(Debug, Default, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct BaseItemDto {
    pub name: Option<String>,
    pub server_id: String,
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub etag: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub date_created: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sort_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub overview: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub official_rating: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub community_rating: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub run_time_ticks: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub production_year: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub premiere_date: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub index_number: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_index_number: Option<i32>,
    pub is_folder: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_id: Option<String>,
    /// BaseItemKind discriminator: "Movie" / "Series" / "Season" / "Episode" /
    /// "CollectionFolder". Pass-through from the DB `type` column.
    #[serde(rename = "Type")]
    pub item_type: String,
    /// "Video" for playable leaf items (Movie/Episode); "Unknown" for folders,
    /// series and seasons. Non-nullable in the spec (it has a default, so a
    /// strict client tolerates absence) — we always emit it to match real
    /// Jellyfin byte-for-byte. (The actual `/UserViews` decode failure was
    /// `UserData`'s missing `ItemId`, which has no default.)
    pub media_type: String,
    /// "movies" / "tvshows" — only on library (CollectionFolder) views.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub collection_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub container: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub series_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub series_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub season_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub season_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub video_type: Option<String>,
    pub location_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub child_count: Option<i32>,
    pub user_data: UserItemDataDto,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub primary_image_aspect_ratio: Option<f64>,
    /// ImageType -> opaque cache tag (single-instance images: Primary/Logo/Thumb/…).
    pub image_tags: BTreeMap<String, String>,
    /// Tags for the multi-instance Backdrop image, in index order.
    pub backdrop_image_tags: Vec<String>,
    /// ImageType -> {tag -> blurhash}, mirroring Jellyfin's nested shape.
    pub image_blur_hashes: BTreeMap<String, BTreeMap<String, String>>,
    /// Genre names (always present; empty until enriched).
    pub genres: Vec<String>,
    /// `{Name, Id}` genre pairs (always present).
    pub genre_items: Vec<NameGuidPair>,
    /// Studios — detail-only (gated by `Fields`), so empty/omitted on browse lists.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub studios: Vec<NameGuidPair>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub original_title: Option<String>,
    /// Cast/crew — detail-only (gated by `Fields=People`); attached by the route.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub people: Option<Vec<BaseItemPerson>>,
    /// External provider ids — detail-only (gated); attached by the route.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider_ids: Option<BTreeMap<String, String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub media_sources: Option<Vec<MediaSourceInfo>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub media_streams: Option<Vec<MediaStream>>,
    pub play_access: String,
}

/// Options that gate which (expensive / detail-only) fields a `BaseItemDto`
/// carries, parsed from the request `Fields` query param. Image fields + genres
/// are always emitted (Jellyfin sends them on every item so grids show posters);
/// these gate the heavier detail fields.
#[derive(Debug, Default, Clone, Copy)]
pub struct DtoFields {
    pub media_sources: bool,
    pub media_streams: bool,
    pub studios: bool,
    pub people: bool,
    pub provider_ids: bool,
    pub original_title: bool,
    /// Filesystem path is sensitive, so we only emit it when a client explicitly
    /// asks for `Fields=Path` — mirroring how Jellyfin gates it.
    pub path: bool,
}

impl BaseItemDto {
    /// Build a `BaseItemDto` from an item row + its images. `streams` is only
    /// consulted when `fields` asks for MediaSources/MediaStreams. People and
    /// provider ids are attached separately by the route (they need extra
    /// queries) via `set_people` / `set_provider_ids`.
    pub fn from_record(
        rec: &ItemRecord,
        server_id: &str,
        streams: &[StreamRecord],
        images: &[ImageRecord],
        fields: DtoFields,
    ) -> Self {
        let has_path = rec.path.is_some();
        let media_sources = if fields.media_sources && rec.media_type.as_deref() == Some("Video") {
            Some(vec![MediaSourceInfo::from_record(rec, streams)])
        } else {
            None
        };
        let media_streams = if fields.media_streams {
            Some(streams.iter().map(MediaStream::from_record).collect())
        } else {
            None
        };

        // Image tags / blurhashes / aspect ratio, from the stored images.
        let mut image_tags: BTreeMap<String, String> = BTreeMap::new();
        let mut backdrop_image_tags: Vec<String> = Vec::new();
        let mut image_blur_hashes: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
        let mut primary_image_aspect_ratio = None;
        for img in images {
            let tag = img.tag();
            if let Some(bh) = &img.blurhash {
                image_blur_hashes
                    .entry(img.image_type.clone())
                    .or_default()
                    .insert(tag.clone(), bh.clone());
            }
            if img.image_type.eq_ignore_ascii_case("Backdrop") {
                backdrop_image_tags.push(tag);
            } else {
                image_tags.insert(img.image_type.clone(), tag);
            }
            if img.image_type.eq_ignore_ascii_case("Primary") {
                primary_image_aspect_ratio = img.aspect_ratio();
            }
        }

        let genres = rec.genre_list();
        let genre_items = genres
            .iter()
            .map(|g| NameGuidPair {
                name: g.clone(),
                id: db::name_id("genre", g),
            })
            .collect();
        let studios = if fields.studios {
            rec.studio_list()
                .iter()
                .map(|s| NameGuidPair {
                    name: s.clone(),
                    id: db::name_id("studio", s),
                })
                .collect()
        } else {
            Vec::new()
        };
        let original_title = if fields.original_title {
            rec.original_title.clone()
        } else {
            None
        };

        BaseItemDto {
            name: rec.name.clone(),
            server_id: server_id.to_string(),
            id: rec.id.clone(),
            etag: None,
            date_created: rec.date_created.clone(),
            sort_name: rec.sort_name.clone(),
            overview: rec.overview.clone(),
            path: fields.path.then(|| rec.path.clone()).flatten(),
            official_rating: rec.official_rating.clone(),
            community_rating: rec.community_rating,
            run_time_ticks: rec.run_time_ticks,
            production_year: rec.production_year,
            premiere_date: rec.premiere_date.clone(),
            index_number: rec.index_number,
            parent_index_number: rec.parent_index_number,
            is_folder: rec.is_folder != 0,
            parent_id: rec.parent_id.clone(),
            item_type: rec.item_type.clone(),
            media_type: rec
                .media_type
                .clone()
                .unwrap_or_else(|| "Unknown".to_string()),
            collection_type: rec.collection_type.clone(),
            container: rec.container.clone(),
            series_name: rec.series_name.clone(),
            series_id: rec.series_id.clone(),
            season_id: rec.season_id.clone(),
            season_name: rec.season_name.clone(),
            video_type: (rec.media_type.as_deref() == Some("Video")).then(|| "VideoFile".into()),
            location_type: if has_path { "FileSystem" } else { "Virtual" }.into(),
            child_count: rec.child_count,
            // Real play-state comes from the UserData table; here every item is
            // reported unplayed so resume/watched render as "fresh".
            user_data: UserItemDataDto::unplayed(&rec.id),
            primary_image_aspect_ratio,
            image_tags,
            backdrop_image_tags,
            image_blur_hashes,
            genres,
            genre_items,
            studios,
            original_title,
            people: None,
            provider_ids: None,
            media_sources,
            media_streams,
            play_access: "Full".into(),
        }
    }

    /// Attach the cast/crew (detail view / `Fields=People`).
    pub fn set_people(&mut self, people: &[PersonRecord]) {
        self.people = Some(
            people
                .iter()
                .map(|p| BaseItemPerson {
                    name: p.name.clone(),
                    id: p.id.clone(),
                    role: p.role.clone(),
                    person_type: p.person_type.clone().unwrap_or_else(|| "Actor".into()),
                })
                .collect(),
        );
    }

    /// Attach external provider ids (detail view / `Fields=ProviderIds`).
    pub fn set_provider_ids(&mut self, ids: BTreeMap<String, String>) {
        self.provider_ids = Some(ids);
    }

    /// Attach the per-user play state (resume point, watched, favorite). Routes
    /// with a user context call this after `from_record`; otherwise the item
    /// keeps the `unplayed` default.
    pub fn set_user_data(&mut self, ud: UserItemDataDto) {
        self.user_data = ud;
    }
}

/// Per-user play state. A missing `user_data` row reads identically to the
/// `unplayed` shape, so browse lists fill `unplayed` for items the user hasn't
/// touched. The two nullable fields (`PlayedPercentage`, `LastPlayedDate`) are
/// omitted when absent — both are nullable in the spec, so strict clients
/// tolerate the omission.
#[derive(Debug, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct UserItemDataDto {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub played_percentage: Option<f64>,
    pub playback_position_ticks: i64,
    pub play_count: i32,
    pub is_favorite: bool,
    pub played: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_played_date: Option<String>,
    pub key: String,
    /// The owning item's id. Non-nullable in the spec — omitting it makes the
    /// strict SDK throw, so every item we return must carry it.
    pub item_id: String,
}

impl Default for UserItemDataDto {
    fn default() -> Self {
        UserItemDataDto::unplayed("")
    }
}

impl UserItemDataDto {
    /// `key` is the item id in our store, so it doubles as `ItemId`.
    pub fn unplayed(key: &str) -> Self {
        UserItemDataDto {
            played_percentage: None,
            playback_position_ticks: 0,
            play_count: 0,
            is_favorite: false,
            played: false,
            last_played_date: None,
            key: key.to_string(),
            item_id: key.to_string(),
        }
    }

    /// Build from a stored `user_data` row. `runtime_ticks` is the owning item's
    /// runtime, used to compute the nullable `PlayedPercentage` on the fly.
    pub fn from_row(row: &db::UserDataRow, runtime_ticks: Option<i64>) -> Self {
        UserItemDataDto {
            played_percentage: crate::playstate::played_percentage(
                row.playback_position_ticks,
                runtime_ticks,
            ),
            playback_position_ticks: row.playback_position_ticks,
            play_count: row.play_count,
            is_favorite: row.is_favorite,
            played: row.played,
            last_played_date: row.last_played_date.clone(),
            key: row.item_id.clone(),
            item_id: row.item_id.clone(),
        }
    }
}

/// `PlaybackInfoResponse` — what a client gets back from `/Items/{id}/PlaybackInfo`.
#[derive(Debug, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct PlaybackInfoResponse {
    pub media_sources: Vec<MediaSourceInfo>,
    pub play_session_id: String,
}

/// `PlaybackInfoDto` — the POST request body. The `DeviceProfile` + bitrate/stream
/// hints drive the transcode decision. Deserialized loosely (defaults +
/// permissive enums) so an unknown/rich body from a real client never 400s.
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct PlaybackInfoBody {
    pub user_id: Option<String>,
    pub media_source_id: Option<String>,
    pub device_profile: Option<crate::streaming::DeviceProfile>,
    #[serde(default, deserialize_with = "crate::streaming::profile::de_opt_i64")]
    pub max_streaming_bitrate: Option<i64>,
    #[serde(default, deserialize_with = "crate::streaming::profile::de_opt_i32")]
    pub audio_stream_index: Option<i32>,
    #[serde(default, deserialize_with = "crate::streaming::profile::de_opt_i32")]
    pub subtitle_stream_index: Option<i32>,
}

/// `MediaSourceInfo` — one playable source for an item. The direct-play path only
/// ever produces a single File-protocol direct-play source (the original file).
#[derive(Debug, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct MediaSourceInfo {
    pub protocol: String,
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(rename = "Type")]
    pub source_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub container: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub is_remote: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub run_time_ticks: Option<i64>,
    pub read_at_native_framerate: bool,
    pub ignore_dts: bool,
    pub ignore_index: bool,
    pub gen_pts_input: bool,
    // We serve the file as-is here; the transcode decision (StreamBuilder) is handled by the transcode path.
    pub supports_transcoding: bool,
    pub supports_direct_stream: bool,
    pub supports_direct_play: bool,
    /// Non-nullable enum in Jellyfin's C# DTO (always serialized); a strict client
    /// can fail to deserialize the whole PlaybackInfo if it's absent. Always
    /// "http" for us on direct play — we never hand back an HLS sub-protocol here.
    pub transcoding_sub_protocol: String,
    pub has_segments: bool,
    pub is_infinite_stream: bool,
    pub requires_opening: bool,
    pub requires_closing: bool,
    pub requires_looping: bool,
    pub supports_probing: bool,
    /// Non-nullable in the spec (has a default, so optional for a strict
    /// client); emitted to match real Jellyfin exactly. We never force a
    /// transcoding profile, so always false.
    pub use_most_compatible_transcoding_profile: bool,
    /// The playback URL when the decision is transcode/direct-stream — the
    /// client calls this instead of building a direct-play URL. Omitted on direct play.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transcoding_url: Option<String>,
    /// Target container for the transcode (omitted on direct play).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transcoding_container: Option<String>,
    /// Why we're transcoding (comma-joined flag names), omitted on direct play.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transcode_reasons: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub video_type: Option<String>,
    pub media_streams: Vec<MediaStream>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_audio_stream_index: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bitrate: Option<i64>,
    pub formats: Vec<String>,
    pub required_http_headers: BTreeMap<String, String>,
}

impl MediaSourceInfo {
    /// Build the single direct-play source for a video item. In Jellyfin the
    /// MediaSource id equals the item id for a single-version item; clients build
    /// the stream URL as `/Videos/{id}/stream?static=true&mediaSourceId={id}`.
    pub fn from_record(rec: &ItemRecord, streams: &[StreamRecord]) -> Self {
        let media_streams: Vec<MediaStream> =
            streams.iter().map(MediaStream::from_record).collect();
        let default_audio = media_streams
            .iter()
            .find(|s| s.stream_type == "Audio" && s.is_default)
            .or_else(|| media_streams.iter().find(|s| s.stream_type == "Audio"))
            .map(|s| s.index);
        MediaSourceInfo {
            protocol: "File".into(),
            id: rec.id.clone(),
            path: rec.path.clone(),
            source_type: "Default".into(),
            container: rec.container.clone(),
            size: rec.size,
            name: rec.name.clone(),
            is_remote: false,
            run_time_ticks: rec.run_time_ticks,
            read_at_native_framerate: false,
            ignore_dts: false,
            ignore_index: false,
            gen_pts_input: false,
            supports_transcoding: false,
            supports_direct_stream: true,
            supports_direct_play: true,
            transcoding_sub_protocol: "http".into(),
            has_segments: false,
            is_infinite_stream: false,
            requires_opening: false,
            requires_closing: false,
            requires_looping: false,
            supports_probing: true,
            use_most_compatible_transcoding_profile: false,
            transcoding_url: None,
            transcoding_container: None,
            transcode_reasons: None,
            video_type: rec.path.as_ref().map(|_| "VideoFile".into()),
            media_streams,
            default_audio_stream_index: default_audio,
            bitrate: rec.bitrate(),
            formats: Vec::new(),
            required_http_headers: BTreeMap::new(),
        }
    }
}

/// `MediaStream` — one audio/video/subtitle track inside a media source.
#[derive(Debug, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct MediaStream {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub codec: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub codec_tag: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub language: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_title: Option<String>,
    /// "SDR"/"HDR" (video only); real Jellyfin always emits these on a video stream.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub video_range: Option<String>,
    /// "SDR"/"HDR10"/"HLG" (video only).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub video_range_type: Option<String>,
    /// "None" on audio streams (Atmos/spatial detection is a later phase).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub audio_spatial_format: Option<String>,
    pub is_interlaced: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bit_rate: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bit_depth: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ref_frames: Option<i32>,
    pub is_default: bool,
    pub is_forced: bool,
    /// Non-nullable, no spec default ⇒ a strict client throws if absent. We
    /// don't track the hearing-impaired subtitle disposition, so always false.
    pub is_hearing_impaired: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub height: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub width: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub average_frame_rate: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub real_frame_rate: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub channel_layout: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub channels: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sample_rate: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub aspect_ratio: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pixel_format: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub level: Option<f64>,
    #[serde(rename = "Type")]
    pub stream_type: String,
    pub index: i32,
    pub is_external: bool,
    pub is_text_subtitle_stream: bool,
    pub supports_external_stream: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub color_space: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub color_transfer: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub color_primaries: Option<String>,
}

impl MediaStream {
    pub fn from_record(s: &StreamRecord) -> Self {
        let display_title = s.display_title();
        let (video_range, video_range_type) = if s.stream_type == "Video" {
            let (r, t) = s.video_range();
            (Some(r), Some(t))
        } else {
            (None, None)
        };
        let audio_spatial_format = (s.stream_type == "Audio").then(|| "None".to_string());
        MediaStream {
            codec: s.codec.clone(),
            codec_tag: s.codec_tag.clone(),
            language: s.language.clone(),
            title: s.title.clone(),
            profile: s.profile.clone(),
            display_title,
            video_range,
            video_range_type,
            audio_spatial_format,
            is_interlaced: s.is_interlaced != 0,
            bit_rate: s.bit_rate,
            bit_depth: s.bit_depth.map(|v| v as i32),
            ref_frames: s.ref_frames.map(|v| v as i32),
            is_default: s.is_default != 0,
            is_forced: s.is_forced != 0,
            is_hearing_impaired: false,
            height: s.height.map(|v| v as i32),
            width: s.width.map(|v| v as i32),
            average_frame_rate: s.average_frame_rate,
            real_frame_rate: s.real_frame_rate,
            channel_layout: s.channel_layout.clone(),
            channels: s.channels.map(|v| v as i32),
            sample_rate: s.sample_rate.map(|v| v as i32),
            aspect_ratio: s.aspect_ratio.clone(),
            pixel_format: s.pixel_format.clone(),
            level: s.level,
            stream_type: s.stream_type.clone(),
            index: s.stream_index as i32,
            is_external: s.is_external != 0,
            is_text_subtitle_stream: s.stream_type == "Subtitle" && s.is_external == 0,
            supports_external_stream: false,
            color_space: s.color_space.clone(),
            color_transfer: s.color_transfer.clone(),
            color_primaries: s.color_primaries.clone(),
        }
    }
}
