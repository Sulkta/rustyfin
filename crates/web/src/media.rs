//! Media-client auth + API surface for the rustyfin web SPA.
//!
//! The web client authenticates exactly like a native Jellyfin client:
//! `POST /Users/AuthenticateByName` with a `MediaBrowser` authorization header,
//! receives an access token, and carries that token on every later media call.
//! The token (with the resolved user) is persisted to `localStorage` so a reload
//! stays signed in; a stored token is re-validated against `/Users/Me` on boot.
//!
//! This is the *media* auth surface (a token). It is deliberately distinct from
//! the Devices / API-keys page, which is gated by the SSO session cookie — a
//! token for the media API, a cookie for the management surface.

use gloo_net::http::Request;
use serde::{Deserialize, Serialize};

/// Client identity sent in the `MediaBrowser` auth header. The server hashes
/// `client + deviceId` into the session id, so `DEVICE_ID` must be stable per
/// browser (persisted below) for the session to be addressable across reloads.
const CLIENT: &str = "rustyfin-web";
const DEVICE: &str = "Web Browser";
const VERSION: &str = env!("CARGO_PKG_VERSION");
const SESSION_KEY: &str = "rfin_session";
const DEVICE_ID_KEY: &str = "rfin_device_id";

/// A signed-in media session: the access token plus the resolved user identity,
/// persisted to `localStorage` so a page reload stays authenticated.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Session {
    pub token: String,
    pub user_id: String,
    pub username: String,
    pub server_id: String,
    pub device_id: String,
    pub is_admin: bool,
}

impl Session {
    /// The `Authorization` header value for an authenticated media request.
    /// `Client`/`Device`/`Version` are fixed ASCII constants; the variable
    /// `DeviceId` and `Token` are [`header_encode`]d so that whatever bytes they
    /// carry can never break out of the quoted value and smuggle extra header
    /// fields — the safety is enforced at the boundary, not assumed from value
    /// shape. The server URL-decodes the value, so the encoding round-trips.
    pub fn auth_header(&self) -> String {
        format!(
            "MediaBrowser Client=\"{CLIENT}\", Device=\"{DEVICE}\", DeviceId=\"{}\", Version=\"{VERSION}\", Token=\"{}\"",
            header_encode(&self.device_id),
            header_encode(&self.token)
        )
    }

    fn save(&self) {
        if let (Some(store), Ok(json)) = (local_storage(), serde_json::to_string(self)) {
            let _ = store.set_item(SESSION_KEY, &json);
        }
    }

    /// Load a previously-saved session, if any. (Not yet validated — call
    /// [`validate`] before trusting it.)
    pub fn load() -> Option<Session> {
        let raw = local_storage()?.get_item(SESSION_KEY).ok().flatten()?;
        serde_json::from_str(&raw).ok()
    }

    /// Drop the persisted session (sign out, client side).
    pub fn clear() {
        if let Some(store) = local_storage() {
            let _ = store.remove_item(SESSION_KEY);
        }
    }
}

fn local_storage() -> Option<web_sys::Storage> {
    web_sys::window()?.local_storage().ok().flatten()
}

/// A stable, per-browser device id (random on first use, then persisted). Used
/// in the auth header so the server-side session id is consistent across logins
/// and reloads from this browser.
fn device_id() -> String {
    if let Some(store) = local_storage() {
        if let Ok(Some(existing)) = store.get_item(DEVICE_ID_KEY) {
            if !existing.is_empty() {
                return existing;
            }
        }
        let id = random_hex();
        let _ = store.set_item(DEVICE_ID_KEY, &id);
        return id;
    }
    random_hex()
}

/// 16 cryptographically-random bytes, hex-encoded. Every browser that can run
/// this WASM exposes `crypto.getRandomValues`; the all-zero fallback only ever
/// surfaces if `window`/`crypto` are somehow absent (never in practice).
fn random_hex() -> String {
    let mut buf = [0u8; 16];
    if let Some(crypto) = web_sys::window().and_then(|w| w.crypto().ok()) {
        let _ = crypto.get_random_values_with_u8_array(&mut buf);
    }
    buf.iter().map(|b| format!("{b:02x}")).collect()
}

/// Percent-encode the characters that are structurally significant to the
/// server's `MediaBrowser` auth-header parser: `"` and `,` delimit values and
/// `%`/`+` are consumed by its URL-decoder. Encoding them at the boundary means
/// whatever bytes a token or device id carries can never break out of the quoted
/// value and smuggle extra header fields — the invariant is enforced, not
/// assumed. The server URL-decodes the value, so each `%XX` round-trips to the
/// original byte. Today's tokens/device-ids are hex so nothing here changes, but
/// this stays correct if either ever carries other bytes.
fn header_encode(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            '"' => "%22".to_string(),
            ',' => "%2C".to_string(),
            '%' => "%25".to_string(),
            '+' => "%2B".to_string(),
            c => c.to_string(),
        })
        .collect()
}

/// Percent-encode a value for safe inclusion in a URL path segment or query
/// value (RFC 3986 unreserved set passes through; everything else becomes
/// `%XX`). Item ids and image tags are server-issued hex today, so this changes
/// nothing now — it's a boundary guard against a future less-constrained value
/// breaking out of the path/query.
fn url_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct AuthBody<'a> {
    username: &'a str,
    pw: &'a str,
}

#[derive(Deserialize)]
struct AuthResult {
    #[serde(rename = "AccessToken")]
    access_token: String,
    #[serde(rename = "ServerId")]
    server_id: String,
    #[serde(rename = "User")]
    user: UserDto,
}

#[derive(Deserialize)]
struct UserDto {
    #[serde(rename = "Id")]
    id: String,
    #[serde(rename = "Name")]
    name: String,
    #[serde(rename = "Policy")]
    policy: Policy,
}

#[derive(Deserialize)]
struct Policy {
    #[serde(rename = "IsAdministrator")]
    is_administrator: bool,
}

/// Sign in with a username + password (or an `rfat_` app-token pasted as the
/// password — the server accepts either as `Pw`). On success the session is
/// persisted and returned.
pub async fn authenticate(username: &str, pw: &str) -> Result<Session, String> {
    let device_id = device_id();
    // No `Token=` on the login request — the server fills the session from the
    // body credentials and returns the access token.
    let header = format!(
        "MediaBrowser Client=\"{CLIENT}\", Device=\"{DEVICE}\", DeviceId=\"{}\", Version=\"{VERSION}\"",
        header_encode(&device_id)
    );
    let resp = Request::post("/Users/AuthenticateByName")
        .header("Authorization", &header)
        .header("X-Emby-Authorization", &header)
        .json(&AuthBody { username, pw })
        .map_err(|e| e.to_string())?
        .send()
        .await
        .map_err(|e| e.to_string())?;
    match resp.status() {
        200 => {
            let r: AuthResult = resp.json().await.map_err(|e| e.to_string())?;
            let s = Session {
                token: r.access_token,
                user_id: r.user.id,
                username: r.user.name,
                server_id: r.server_id,
                device_id,
                is_admin: r.user.policy.is_administrator,
            };
            s.save();
            Ok(s)
        }
        401 => Err("Incorrect username or password.".to_string()),
        s => Err(format!("Sign-in failed (HTTP {s}).")),
    }
}

/// One item in a browse result — a library, folder, series, season, movie, or
/// episode. Only the fields the browse UI reads are declared; serde ignores the
/// rest of the (large) `BaseItemDto`.
#[derive(Clone, Debug, Deserialize)]
pub struct MediaItem {
    #[serde(rename = "Id")]
    pub id: String,
    #[serde(rename = "Name", default)]
    pub name: Option<String>,
    #[serde(rename = "Type", default)]
    pub item_type: String,
    #[serde(rename = "IsFolder", default)]
    pub is_folder: bool,
    #[serde(rename = "ProductionYear", default)]
    pub production_year: Option<i32>,
    #[serde(rename = "IndexNumber", default)]
    pub index_number: Option<i32>,
    /// Image kind -> cache tag. We read the `Primary` (poster) tag.
    #[serde(rename = "ImageTags", default)]
    pub image_tags: std::collections::HashMap<String, String>,
}

impl MediaItem {
    pub fn display_name(&self) -> String {
        self.name.clone().unwrap_or_else(|| "Untitled".to_string())
    }

    /// A short secondary line for the grid card: the episode number for
    /// episodes, otherwise the production year (when known).
    pub fn subtitle(&self) -> String {
        if self.item_type == "Episode" {
            return self
                .index_number
                .map(|n| format!("Episode {n}"))
                .unwrap_or_default();
        }
        self.production_year
            .map(|y| y.to_string())
            .unwrap_or_default()
    }

    /// The poster (`Primary`) image URL, if this item has one. Image routes are
    /// anonymous (an `<img>` tag can't send the auth header), so no token is
    /// needed — the tag is carried as a cache-buster. The id (path) and tag
    /// (query) are percent-encoded so a value can never break out of the URL.
    pub fn poster_url(&self, max_height: u32) -> Option<String> {
        self.image_tags.get("Primary").map(|tag| {
            format!(
                "/Items/{}/Images/Primary?fillHeight={max_height}&quality=90&tag={}",
                url_encode(&self.id),
                url_encode(tag)
            )
        })
    }
}

#[derive(Deserialize)]
struct ItemsResult {
    #[serde(rename = "Items", default)]
    items: Vec<MediaItem>,
}

/// The user's top-level libraries (`/UserViews`).
pub async fn get_user_views(session: &Session) -> Result<Vec<MediaItem>, String> {
    fetch_items(session, "/UserViews").await
}

/// The children of a container (`/Items?ParentId=…`) — items in a library,
/// seasons in a series, episodes in a season, etc. Scoped server-side to the
/// authenticated user's library ACL.
pub async fn get_items(session: &Session, parent_id: &str) -> Result<Vec<MediaItem>, String> {
    let url = format!(
        "/Items?ParentId={}&SortBy=SortName&SortOrder=Ascending",
        url_encode(parent_id)
    );
    fetch_items(session, &url).await
}

/// One cast/crew member on an item detail.
#[derive(Clone, Debug, Deserialize)]
pub struct Person {
    #[serde(rename = "Name", default)]
    pub name: String,
    #[serde(rename = "Role", default)]
    pub role: String,
    #[serde(rename = "Type", default)]
    pub person_type: String,
}

/// The fuller view of a single item (`/Items/{id}`) shown on the detail page.
/// Only the fields the detail UI reads are declared; serde ignores the rest.
#[derive(Clone, Debug, Deserialize)]
pub struct MediaDetail {
    #[serde(rename = "Id")]
    pub id: String,
    #[serde(rename = "Name", default)]
    pub name: Option<String>,
    #[serde(rename = "Type", default)]
    pub item_type: String,
    #[serde(rename = "Overview", default)]
    pub overview: Option<String>,
    #[serde(rename = "ProductionYear", default)]
    pub production_year: Option<i32>,
    #[serde(rename = "RunTimeTicks", default)]
    pub run_time_ticks: Option<i64>,
    #[serde(rename = "OfficialRating", default)]
    pub official_rating: Option<String>,
    #[serde(rename = "CommunityRating", default)]
    pub community_rating: Option<f64>,
    #[serde(rename = "Genres", default)]
    pub genres: Vec<String>,
    #[serde(rename = "People", default)]
    pub people: Vec<Person>,
    #[serde(rename = "SeriesName", default)]
    pub series_name: Option<String>,
    #[serde(rename = "IndexNumber", default)]
    pub index_number: Option<i32>,
    #[serde(rename = "ParentIndexNumber", default)]
    pub parent_index_number: Option<i32>,
    #[serde(rename = "ImageTags", default)]
    pub image_tags: std::collections::HashMap<String, String>,
    #[serde(rename = "BackdropImageTags", default)]
    pub backdrop_image_tags: Vec<String>,
}

impl MediaDetail {
    pub fn display_name(&self) -> String {
        self.name.clone().unwrap_or_else(|| "Untitled".to_string())
    }

    /// Runtime in whole minutes (1 minute = 600,000,000 .NET ticks).
    pub fn runtime_minutes(&self) -> Option<i64> {
        self.run_time_ticks.map(|t| t / 600_000_000)
    }

    pub fn poster_url(&self, max_height: u32) -> Option<String> {
        self.image_tags.get("Primary").map(|tag| {
            format!(
                "/Items/{}/Images/Primary?fillHeight={max_height}&quality=90&tag={}",
                url_encode(&self.id),
                url_encode(tag)
            )
        })
    }

    pub fn backdrop_url(&self) -> Option<String> {
        self.backdrop_image_tags.first().map(|tag| {
            format!(
                "/Items/{}/Images/Backdrop/0?maxWidth=1280&quality=85&tag={}",
                url_encode(&self.id),
                url_encode(tag)
            )
        })
    }

    /// A single line of metadata: for episodes the series + S:E, then year,
    /// runtime, rating, and community score (whichever are known).
    pub fn meta_line(&self) -> String {
        let mut parts: Vec<String> = Vec::new();
        if self.item_type == "Episode" {
            if let Some(series) = self.series_name.as_ref().filter(|s| !s.is_empty()) {
                parts.push(series.clone());
            }
            match (self.parent_index_number, self.index_number) {
                (Some(s), Some(e)) => parts.push(format!("S{s}:E{e}")),
                (None, Some(e)) => parts.push(format!("Episode {e}")),
                _ => {}
            }
        }
        if let Some(y) = self.production_year {
            parts.push(y.to_string());
        }
        if let Some(m) = self.runtime_minutes().filter(|m| *m > 0) {
            parts.push(format!("{m} min"));
        }
        if let Some(r) = self.official_rating.as_ref().filter(|r| !r.is_empty()) {
            parts.push(r.clone());
        }
        if let Some(c) = self.community_rating {
            parts.push(format!("\u{2605} {c:.1}"));
        }
        parts.join(" \u{00b7} ")
    }
}

/// Fetch a single item's full detail (`/Items/{id}`), requesting the
/// detail-only fields (`People`/`Studios` are gated server-side; `Overview` and
/// `Genres` always come back).
pub async fn get_item(session: &Session, id: &str) -> Result<MediaDetail, String> {
    let url = format!(
        "/Items/{}?Fields=Overview,People,Genres,Studios",
        url_encode(id)
    );
    let resp = Request::get(&url)
        .header("Authorization", &session.auth_header())
        .send()
        .await
        .map_err(|e| e.to_string())?;
    match resp.status() {
        200 => resp.json::<MediaDetail>().await.map_err(|e| e.to_string()),
        401 => Err("Your session has expired. Please sign in again.".to_string()),
        404 => Err("Not found.".to_string()),
        s => Err(format!("Could not load (HTTP {s}).")),
    }
}

async fn fetch_items(session: &Session, url: &str) -> Result<Vec<MediaItem>, String> {
    let resp = Request::get(url)
        .header("Authorization", &session.auth_header())
        .send()
        .await
        .map_err(|e| e.to_string())?;
    match resp.status() {
        200 => resp
            .json::<ItemsResult>()
            .await
            .map(|r| r.items)
            .map_err(|e| e.to_string()),
        401 => Err("Your session has expired. Please sign in again.".to_string()),
        s => Err(format!("Could not load (HTTP {s}).")),
    }
}

/// The resolved playback target after the `/Items/{id}/PlaybackInfo` handshake.
#[derive(Clone, Debug, PartialEq)]
pub struct Playback {
    pub item_id: String,
    pub media_source_id: String,
    pub play_session_id: String,
    /// The URL to feed the player: a transcode HLS playlist (token-carrying,
    /// served via hls.js) or the anonymous direct-play stream.
    pub url: String,
    pub is_hls: bool,
}

#[derive(Deserialize)]
struct PlaybackInfoResp {
    #[serde(rename = "MediaSources", default)]
    media_sources: Vec<PlaybackSource>,
    #[serde(rename = "PlaySessionId", default)]
    play_session_id: String,
}

#[derive(Deserialize)]
struct PlaybackSource {
    #[serde(rename = "Id", default)]
    id: String,
    #[serde(rename = "TranscodingUrl", default)]
    transcoding_url: Option<String>,
    #[serde(rename = "TranscodingSubProtocol", default)]
    transcoding_sub_protocol: String,
}

/// A browser `DeviceProfile`: direct-play the common web-native containers/codecs,
/// otherwise ask the server to transcode to HLS (h264/aac in an MPEG-TS segment).
/// Sending a usable profile is what lets the server's decision engine pick
/// direct-play vs transcode (an absent profile always yields a direct-play offer).
fn device_profile_body() -> serde_json::Value {
    serde_json::json!({
        "DeviceProfile": {
            "Name": "rustyfin-web",
            "MaxStreamingBitrate": 120_000_000i64,
            "DirectPlayProfiles": [{
                "Container": "mp4,m4v,mov,webm,mkv",
                "Type": "Video",
                "VideoCodec": "h264,vp8,vp9,av1",
                "AudioCodec": "aac,mp3,opus,vorbis,flac,ac3"
            }],
            "TranscodingProfiles": [{
                "Container": "ts",
                "Type": "Video",
                "VideoCodec": "h264",
                "AudioCodec": "aac",
                "Protocol": "hls",
                "Context": "Streaming"
            }]
        }
    })
}

/// Run the PlaybackInfo handshake and resolve a playable URL. A transcode
/// decision yields the server-built `TranscodingUrl` (HLS, carries the token);
/// a direct-play decision yields the anonymous `/Videos/{id}/stream?static=true`
/// URL the client builds itself (matching real Jellyfin).
pub async fn post_playback_info(session: &Session, item_id: &str) -> Result<Playback, String> {
    let resp = Request::post(&format!("/Items/{}/PlaybackInfo", url_encode(item_id)))
        .header("Authorization", &session.auth_header())
        .json(&device_profile_body())
        .map_err(|e| e.to_string())?
        .send()
        .await
        .map_err(|e| e.to_string())?;
    let pi: PlaybackInfoResp = match resp.status() {
        200 => resp.json().await.map_err(|e| e.to_string())?,
        401 => return Err("Your session has expired. Please sign in again.".to_string()),
        s => return Err(format!("Could not start playback (HTTP {s}).")),
    };
    let src = pi
        .media_sources
        .into_iter()
        .next()
        .ok_or_else(|| "No playable source for this item.".to_string())?;

    if let Some(turl) = src.transcoding_url.filter(|u| !u.is_empty()) {
        // Transcode / direct-stream: the server built the URL (with the token).
        // The server always emits a leading-slash same-origin path, so anchor on
        // that — never trust an absolute/off-origin URL into the player. A bare
        // `starts_with('/')` let a protocol-relative `//host/...` (browsers treat
        // it as off-origin) slip through; reject anything starting with `//`,
        // carrying a `://` scheme, or containing a backslash (WHATWG URL parsing
        // treats `\` as `/` for special schemes, so `/\host/...` resolves
        // off-origin). Only a genuine same-origin forward-slash path is accepted.
        let is_hls = src.transcoding_sub_protocol.eq_ignore_ascii_case("hls");
        let off_origin = turl.starts_with("//") || turl.contains("://") || turl.contains('\\');
        let url = if !off_origin && turl.starts_with('/') {
            turl
        } else {
            // Not a trusted same-origin path: anchor it under our origin, stripping
            // any leading `/` AND `\` so the authority can't survive (a leading
            // `\host` would otherwise re-resolve off-origin under the `/` prefix).
            format!("/{}", turl.trim_start_matches(['/', '\\']))
        };
        Ok(Playback {
            item_id: item_id.to_string(),
            media_source_id: src.id,
            play_session_id: pi.play_session_id,
            url,
            is_hls,
        })
    } else {
        // Direct play: anonymous static stream, URL built client-side. `static=true`
        // is what keeps the server from treating it as a transcode request.
        let url = format!(
            "/Videos/{}/stream?static=true&mediaSourceId={}",
            url_encode(item_id),
            url_encode(&src.id)
        );
        Ok(Playback {
            item_id: item_id.to_string(),
            media_source_id: src.id,
            play_session_id: pi.play_session_id,
            url,
            is_hls: false,
        })
    }
}

/// Which playstate endpoint a report targets.
#[derive(Clone, Copy)]
pub enum Report {
    Start,
    Progress,
    Stop,
}

/// Fire-and-forget a playstate report (`/Sessions/Playing[/Progress|/Stopped]`).
/// Authed; failures are ignored — a dropped progress ping must never disrupt
/// playback. `position_ticks` is `currentTime * 10_000_000` (1s = 1e7 .NET ticks).
pub fn report_playstate(
    session: &Session,
    pb: &Playback,
    position_ticks: i64,
    is_paused: bool,
    report: Report,
) {
    let session = session.clone();
    let pb = pb.clone();
    wasm_bindgen_futures::spawn_local(async move {
        let path = match report {
            Report::Start => "/Sessions/Playing",
            Report::Progress => "/Sessions/Playing/Progress",
            Report::Stop => "/Sessions/Playing/Stopped",
        };
        let body = serde_json::json!({
            "ItemId": pb.item_id,
            "MediaSourceId": pb.media_source_id,
            "PlaySessionId": pb.play_session_id,
            "PositionTicks": position_ticks,
            "IsPaused": is_paused,
        });
        if let Ok(req) = Request::post(path)
            .header("Authorization", &session.auth_header())
            .json(&body)
        {
            let _ = req.send().await;
        }
    });
}

/// Re-validate a stored session against `/Users/Me`.
/// - `Ok(true)`  — the token is still good.
/// - `Ok(false)` — the token was rejected (401); the caller should clear + re-login.
/// - `Err(_)`    — a network/transport problem (keep the session and let later
///   calls surface any real failure rather than logging the user out on a blip).
pub async fn validate(session: &Session) -> Result<bool, String> {
    let resp = Request::get("/Users/Me")
        .header("Authorization", &session.auth_header())
        .send()
        .await
        .map_err(|e| e.to_string())?;
    match resp.status() {
        200 => Ok(true),
        401 => Ok(false),
        s => Err(format!("HTTP {s}")),
    }
}
