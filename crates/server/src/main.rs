//! rustyfin — a pure-Rust, Jellyfin/Emby-API-compatible media server.
//!
//! Foundation: config, SQLite + migrations, the `MediaBrowser` auth
//! header parser, PBKDF2-SHA512 password verification (Jellyfin-compatible so
//! existing hashes migrate verbatim), and the `/System/Info` + login endpoints.

mod auth;
mod config;
mod crypto;
mod db;
mod dto;
mod error;
mod metadata;
mod models;
mod naming;
/// Pure play-state logic (UpdatePlayState port + played-percentage).
mod playstate;
mod probe;
mod query;
mod routes;
mod scan;
mod session;
/// OIDC SSO ("Sign in with Sulkta") web surface — the OIDC client + Devices page.
mod sso;
mod state;
mod streaming;
/// SyncPlay — group playback over the `/socket` push channel.
mod syncplay;
/// ffmpeg arg generator + transcode serving lifecycle.
mod transcode;

use std::collections::HashMap;
use std::sync::{Arc, OnceLock};

use axum::extract::Request;
use axum::http::Uri;
use axum::middleware::{self, Next};
use axum::response::Response;
use axum::routing::{delete, get, post};
use axum::Router;
use chrono::Utc;
use tower_http::cors::CorsLayer;
use tower_http::services::{ServeDir, ServeFile};
use tower_http::set_header::SetResponseHeaderLayer;
use tower_http::trace::TraceLayer;

use crate::config::Config;
use crate::state::AppState;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "rustyfin_server=info,tower_http=info".into()),
        )
        .init();

    let config = Config::from_env();
    tracing::info!(
        version = %config.reported_version,
        server_name = %config.server_name,
        "starting rustyfin"
    );

    let (db, server_id) = db::init(&config).await?;

    // Seed an initial admin user the first time the DB is empty, from env so no
    // credential is compiled in. Without RUSTYFIN_ADMIN_USERNAME we leave it
    // empty (a CLI create-user lands in a later phase).
    if db::user_count(&db).await? == 0 {
        match (config.admin_username.clone(), config.admin_password.clone()) {
            (Some(username), Some(pw)) if !pw.is_empty() => {
                db::create_user(&db, &username, db::hash_password(&pw), true).await?;
                tracing::info!(%username, "seeded initial admin user");
            }
            // A set username with a missing/empty password would otherwise seed a
            // passwordless, network-reachable ADMIN (empty pw → NULL hash → the
            // login path authenticates on `Pw=""`). Refuse it rather than create a
            // silent auth-bypass account from a half-finished first-boot config.
            (Some(_), _) => tracing::error!(
                "RUSTYFIN_ADMIN_USERNAME is set but RUSTYFIN_ADMIN_PASSWORD is \
                 missing or empty — refusing to seed a passwordless admin; set \
                 RUSTYFIN_ADMIN_PASSWORD and restart to seed the initial admin"
            ),
            (None, _) => tracing::warn!(
                "no users present and RUSTYFIN_ADMIN_USERNAME is unset — set it (and \
                 RUSTYFIN_ADMIN_PASSWORD) to seed an admin"
            ),
        }
    }

    if config.libraries.is_empty() {
        tracing::info!(
            "no libraries configured (set RUSTYFIN_LIBRARIES); POST /Library/Refresh is a no-op"
        );
    } else {
        for lib in &config.libraries {
            tracing::info!(
                name = %lib.name,
                kind = lib.kind.collection_type(),
                paths = ?lib.paths,
                "configured library"
            );
        }
    }

    let bind = config.bind.clone();
    let port = config.port;
    let transcode = Arc::new(transcode::TranscodeManager::new(
        config.ffmpeg.clone(),
        config.transcode_path.clone(),
        config.max_transcodes,
    ));
    let sessions = Arc::new(session::SessionManager::new());
    let syncplay = Arc::new(syncplay::SyncPlayManager::new(sessions.clone()));
    // Build the OIDC client once if SSO is configured; `None` ⇒ the /sso/* routes
    // 404 and the media API is unaffected. (Computed before `config` is moved.)
    let oidc = config
        .oidc
        .clone()
        .map(|c| Arc::new(sso::OidcClient::new(c)));
    let state = AppState {
        db,
        config: Arc::new(config),
        transcode,
        sessions: sessions.clone(),
        syncplay: syncplay.clone(),
        oidc,
        server_id,
        started_at: Utc::now(),
        scan_lock: Arc::new(tokio::sync::Mutex::new(())),
    };

    // Background sweep: drop idle sessions with no live socket so the registry
    // can't grow without bound, and reap each pruned session's SyncPlay group
    // membership (so a client that joins via HTTP but never opens `/socket` —
    // hence never hits the disconnect auto-leave — can't leak group state).
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(60));
        loop {
            tick.tick().await;
            for pruned in sessions.prune_idle() {
                syncplay.on_session_ended(&pruned);
            }
            // Reap SyncPlay membership for sessions removed by cap-eviction (which
            // happens off the prune path). Skip any id re-created since eviction —
            // a re-login regenerates the deterministic session id, and that live
            // session must keep its group membership.
            for evicted in sessions.take_evicted() {
                if sessions.get(&evicted).is_none() {
                    syncplay.on_session_ended(&evicted);
                }
            }
        }
    });

    // Kept past `build_router` (which moves `state`) so we can stop in-flight
    // transcodes on graceful shutdown rather than orphaning ffmpeg children.
    let transcode = state.transcode.clone();
    let app = build_router(state);

    let addr = format!("{bind}:{port}");
    let listener = tokio::net::TcpListener::bind(&addr).await?;
    tracing::info!(%addr, "listening");
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await?;

    transcode.shutdown().await;
    Ok(())
}

async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
    tracing::info!("shutdown signal received");
}

/// Canonical casing for every literal segment in the route table below.
///
/// Jellyfin's API (ASP.NET) routes case-insensitively, and real clients rely on
/// it: Findroid's image-URL builder hardcodes a lowercase `items` segment
/// (`/items/{id}/Images/Primary`) while our browse routes use `/Items`. axum's
/// router is case-sensitive, so the lowercase form 404s and posters never load.
/// We canonicalize each *known literal* segment to the casing the router expects
/// before routing; segments that aren't a known literal (item/user ids, image
/// types, filenames) pass through untouched, so their case is preserved for the
/// handler. Item ids are hex and image types are matched `COLLATE NOCASE`, so a
/// param value can never be wrongly "corrected" — never add a literal here whose
/// lowercase could equal a real path-parameter value.
const CANONICAL_SEGMENTS: &[&str] = &[
    "System",
    "Info",
    "Public",
    "Branding",
    "Configuration",
    "QuickConnect",
    "Enabled",
    "DisplayPreferences",
    "Suggestions",
    "Users",
    "AuthenticateByName",
    "Me",
    "Policy",
    "Password",
    // Per-user app-tokens (this server's own auth).
    "Sulkta",
    "AppTokens",
    "Views",
    "Sessions",
    "Capabilities",
    "Full",
    "Command",
    "Message",
    "socket",
    "Library",
    "Refresh",
    "UserViews",
    "Items",
    "Latest",
    "UserItems",
    "Resume",
    "Shows",
    "NextUp",
    "Seasons",
    "Episodes",
    "PlaybackInfo",
    "Playing",
    "Progress",
    "Stopped",
    "Ping",
    "UserPlayedItems",
    "PlayedItems",
    "UserFavoriteItems",
    "FavoriteItems",
    "Videos",
    "ActiveEncodings",
    "hls1",
    "Images",
    // SyncPlay.
    "GetUtcTime",
    "SyncPlay",
    "New",
    "Join",
    "Leave",
    "List",
    "SetNewQueue",
    "SetPlaylistItem",
    "RemoveFromPlaylist",
    "MovePlaylistItem",
    "Queue",
    "Unpause",
    "Pause",
    "Stop",
    "Seek",
    "Buffering",
    "Ready",
    "SetIgnoreWait",
    "NextItem",
    "PreviousItem",
    "SetRepeatMode",
    "SetShuffleMode",
];

/// Lazily-built `lowercased segment -> canonical segment` lookup.
fn canonical_segments() -> &'static HashMap<String, &'static str> {
    static MAP: OnceLock<HashMap<String, &'static str>> = OnceLock::new();
    MAP.get_or_init(|| {
        CANONICAL_SEGMENTS
            .iter()
            .map(|s| (s.to_ascii_lowercase(), *s))
            .collect()
    })
}

/// Rewrite a request path so its literal segments use the router's canonical
/// casing. Returns `None` when nothing changed — the common case, so an
/// already-canonical path costs no allocation past the per-segment lookup.
fn canonicalize_path(path: &str) -> Option<String> {
    let map = canonical_segments();
    let mut changed = false;
    let mut out = String::with_capacity(path.len());
    for (i, seg) in path.split('/').enumerate() {
        if i > 0 {
            out.push('/');
        }
        match map.get(&seg.to_ascii_lowercase()) {
            Some(&canon) if canon != seg => {
                changed = true;
                out.push_str(canon);
            }
            _ => out.push_str(seg),
        }
    }
    changed.then_some(out)
}

/// Middleware: canonicalize path casing before the (case-sensitive) router runs.
/// The query string is preserved verbatim (its keys are already matched
/// case-insensitively in `Query`).
async fn case_insensitive_paths(mut req: Request, next: Next) -> Response {
    if let Some(new_path) = canonicalize_path(req.uri().path()) {
        let new_uri = match req.uri().query() {
            Some(q) => format!("{new_path}?{q}"),
            None => new_path,
        };
        if let Ok(uri) = new_uri.parse::<Uri>() {
            *req.uri_mut() = uri;
        }
    }
    next.run(req).await
}

/// The OIDC SSO web surface (`/sso/*`). Built as a separate sub-router so it is
/// merged in AFTER the permissive CORS + trace layers below and never wrapped by
/// them — a cookie surface must not advertise credentialed cross-origin access
/// (`very_permissive` reflects the request Origin with `Allow-Credentials: true`,
/// which combined with cookies would be a cross-site read-exfil vector). These
/// routes are same-origin browser navigations + form posts, so they need no CORS.
/// They are also lowercase-by-design (not in CANONICAL_SEGMENTS), so the
/// case-insensitive middleware leaves them untouched.
fn sso_router() -> Router<AppState> {
    // The per-handler `harden()` only stamps successful responses; an `AppError`
    // (401/403/503) from a `/sso/*` handler returns WITHOUT the no-store/XFO/
    // nosniff/CSP/referrer headers (L3). Apply them as response-header layers on
    // the whole sub-router so EVERY `/sso/*` response — success or error — carries
    // them, mirroring the `/web` layer pattern. `overriding` is used so the values
    // are identical whether the per-handler `harden()` also ran or not. These are
    // the same values as `routes::sso::harden`; the `/sso` CSP is `script-src
    // 'none'` (server-rendered HTML, no script) — distinct from the `/web` CSP.
    const SSO_CSP: &str = "default-src 'self'; script-src 'none'; \
        style-src 'self' 'unsafe-inline'; img-src 'self'; object-src 'none'; \
        base-uri 'none'; frame-ancestors 'none'; form-action 'self'";
    Router::new()
        .route("/sso/login", get(routes::sso::login))
        .route("/sso/callback", get(routes::sso::callback))
        .route("/sso", get(routes::sso::devices))
        .route("/sso/tokens", post(routes::sso::mint))
        .route("/sso/tokens/:id/revoke", post(routes::sso::revoke))
        .route("/sso/logout", post(routes::sso::logout))
        // JSON surface for the Leptos web client. Same cookie-gating;
        // CSRF via the X-CSRF-Token header on mutations.
        .route("/sso/api/session", get(routes::sso::api_session))
        .route(
            "/sso/api/tokens",
            get(routes::sso::api_list_tokens).post(routes::sso::api_mint_token),
        )
        .route("/sso/api/tokens/:id", delete(routes::sso::api_revoke_token))
        .route("/sso/api/logout", post(routes::sso::api_logout))
        .layer(SetResponseHeaderLayer::overriding(
            axum::http::header::CACHE_CONTROL,
            axum::http::HeaderValue::from_static("no-store"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            axum::http::header::X_FRAME_OPTIONS,
            axum::http::HeaderValue::from_static("DENY"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            axum::http::header::X_CONTENT_TYPE_OPTIONS,
            axum::http::HeaderValue::from_static("nosniff"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            axum::http::header::REFERRER_POLICY,
            axum::http::HeaderValue::from_static("no-referrer"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            axum::http::header::CONTENT_SECURITY_POLICY,
            axum::http::HeaderValue::from_static(SSO_CSP),
        ))
}

/// Build the full application router. Extracted so tests can exercise the real
/// route table (path-conflict-free, same handlers) without binding a socket.
fn build_router(state: AppState) -> Router {
    // Static-serve the Leptos WASM web client at /web/. A directory request
    // serves index.html; any unknown sub-path falls back to index.html so the SPA
    // can own client-side routing. A missing web_root just 404s — the server runs
    // fine without a built UI. Static assets carry no secrets, so being under the
    // permissive CORS layer is harmless.
    let web_root = state.config.web_root.clone();
    // The web client renders a one-time app-token plaintext, so the surface that
    // hosts it must not be frameable (clickjacking), must not MIME-sniff, and is
    // locked down with a Content-Security-Policy. `script-src` keeps `'unsafe-eval'`
    // OUT but must allow `'wasm-unsafe-eval'` (WASM instantiate) and `'unsafe-inline'`
    // — Trunk injects an inline module bootstrap whose content (and thus hash)
    // changes every build, so it can't be hash- or nonce-pinned in a static header;
    // the `/web` HTML is static with no server-side injection point, so an inline
    // script can't be smuggled in. `worker-src`/`media-src` `blob:` are for hls.js
    // (its web worker + MSE). `connect-src 'self'` keeps the SPA's fetches same-origin.
    const WEB_CSP: &str = "default-src 'self'; \
        script-src 'self' 'wasm-unsafe-eval' 'unsafe-inline'; \
        style-src 'self' 'unsafe-inline'; img-src 'self' data:; \
        media-src 'self' blob:; connect-src 'self'; worker-src 'self' blob:; \
        object-src 'none'; base-uri 'none'; frame-ancestors 'none'";
    let web_service = tower::ServiceBuilder::new()
        .layer(SetResponseHeaderLayer::overriding(
            axum::http::header::CONTENT_SECURITY_POLICY,
            axum::http::HeaderValue::from_static(WEB_CSP),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            axum::http::header::X_FRAME_OPTIONS,
            axum::http::HeaderValue::from_static("DENY"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            axum::http::header::X_CONTENT_TYPE_OPTIONS,
            axum::http::HeaderValue::from_static("nosniff"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            axum::http::header::REFERRER_POLICY,
            axum::http::HeaderValue::from_static("no-referrer"),
        ))
        .service(
            ServeDir::new(&web_root).fallback(ServeFile::new(format!("{web_root}/index.html"))),
        );
    let routed = Router::new()
        .route("/healthz", get(routes::healthz))
        // Bare host → the web app (Jellyfin does this; otherwise `host:port` 404s).
        .route("/", get(routes::root_to_web))
        .nest_service("/web", web_service)
        .route("/System/Info/Public", get(routes::system::public_info))
        .route("/System/Info", get(routes::system::info))
        // Unauthenticated handshake endpoints the SDK probes at the server-add /
        // login screen (Findroid 404'd on these before; harmless but expected).
        .route(
            "/Branding/Configuration",
            get(routes::system::branding_configuration),
        )
        .route(
            "/QuickConnect/Enabled",
            get(routes::system::quick_connect_enabled),
        )
        // Home-screen layout prefs. Findroid fetches these right after login and
        // a 404 here is a hard client error; stateless minimal v1 stub.
        .route(
            "/DisplayPreferences/:id",
            get(routes::displaypreferences::get_display_preferences)
                .post(routes::displaypreferences::update_display_preferences),
        )
        .route("/Users/Public", get(routes::users::public_users))
        // Admin user management. `GET` lists users; `POST /Users` updates a
        // display name. Static `New`/`Password` beat the `:user_id` param.
        .route(
            "/Users",
            get(routes::users::list_users).post(routes::users::update_user),
        )
        .route("/Users/New", post(routes::users::create_user))
        .route("/Users/Password", post(routes::users::update_password))
        // A single user by id (`/Users/Me` is the self-shortcut). Static
        // `Public`/`Me`/`AuthenticateByName`/`New`/`Password` win in matchit;
        // this param sibling catches a concrete user id (GET) or a delete.
        .route(
            "/Users/:user_id",
            get(routes::users::user_by_id).delete(routes::users::delete_user),
        )
        .route(
            "/Users/:user_id/Policy",
            post(routes::users::update_policy),
        )
        .route(
            "/Users/AuthenticateByName",
            post(routes::users::authenticate_by_name),
        )
        .route("/Users/Me", get(routes::users::me))
        // ── Per-user app-tokens (this server's own auth) ──
        // A user mints/lists/revokes its own revocable device tokens; a native
        // client pastes one as its password so the master password never lands
        // on a device. Static `AppTokens` beats the `:id` param sibling.
        .route(
            "/Sulkta/AppTokens",
            get(routes::apptokens::list).post(routes::apptokens::create),
        )
        .route(
            "/Sulkta/AppTokens/:id",
            delete(routes::apptokens::revoke),
        )
        // The OIDC SSO web surface (`/sso/*`) is registered separately below, so
        // it is NOT wrapped by the permissive CORS layer — a cookie surface must
        // not advertise credentialed cross-origin access.
        // The client posts its capabilities right after a successful login.
        .route(
            "/Sessions/Capabilities/Full",
            post(routes::sessions::capabilities_full),
        )
        .route(
            "/Sessions/Capabilities",
            post(routes::sessions::capabilities),
        )
        // ── Sessions + remote control ──
        .route("/Sessions", get(routes::sessions::get_sessions))
        // Live push channel (keep-alive + Sessions/UserDataChanged/remote-control).
        .route("/socket", get(session::socket::socket_handler))
        .route(
            "/Sessions/:session_id/Playing",
            post(routes::sessions::send_play),
        )
        .route(
            "/Sessions/:session_id/Playing/:command",
            post(routes::sessions::send_playstate),
        )
        .route(
            "/Sessions/:session_id/Command",
            post(routes::sessions::send_command_body),
        )
        .route(
            "/Sessions/:session_id/Command/:command",
            post(routes::sessions::send_command_named),
        )
        .route(
            "/Sessions/:session_id/System/:command",
            post(routes::sessions::send_command_named),
        )
        .route(
            "/Sessions/:session_id/Message",
            post(routes::sessions::send_message),
        )
        // ── SyncPlay ──
        // The client clock-sync probe (unauthenticated).
        .route("/GetUtcTime", get(routes::syncplay::get_utc_time))
        .route("/SyncPlay/New", post(routes::syncplay::new_group))
        .route("/SyncPlay/Join", post(routes::syncplay::join_group))
        .route("/SyncPlay/Leave", post(routes::syncplay::leave_group))
        .route("/SyncPlay/List", get(routes::syncplay::list_groups))
        .route("/SyncPlay/SetNewQueue", post(routes::syncplay::set_new_queue))
        .route(
            "/SyncPlay/SetPlaylistItem",
            post(routes::syncplay::set_playlist_item),
        )
        .route(
            "/SyncPlay/RemoveFromPlaylist",
            post(routes::syncplay::remove_from_playlist),
        )
        .route(
            "/SyncPlay/MovePlaylistItem",
            post(routes::syncplay::move_playlist_item),
        )
        .route("/SyncPlay/Queue", post(routes::syncplay::queue))
        .route("/SyncPlay/Unpause", post(routes::syncplay::unpause))
        .route("/SyncPlay/Pause", post(routes::syncplay::pause))
        .route("/SyncPlay/Stop", post(routes::syncplay::stop))
        .route("/SyncPlay/Seek", post(routes::syncplay::seek))
        .route("/SyncPlay/Buffering", post(routes::syncplay::buffering))
        .route("/SyncPlay/Ready", post(routes::syncplay::ready))
        .route(
            "/SyncPlay/SetIgnoreWait",
            post(routes::syncplay::set_ignore_wait),
        )
        .route("/SyncPlay/NextItem", post(routes::syncplay::next_item))
        .route(
            "/SyncPlay/PreviousItem",
            post(routes::syncplay::previous_item),
        )
        .route(
            "/SyncPlay/SetRepeatMode",
            post(routes::syncplay::set_repeat_mode),
        )
        .route(
            "/SyncPlay/SetShuffleMode",
            post(routes::syncplay::set_shuffle_mode),
        )
        .route("/SyncPlay/Ping", post(routes::syncplay::ping))
        // Static SyncPlay routes are registered above; the `{groupId}` getter is
        // the param sibling (matchit prefers the statics).
        .route("/SyncPlay/:group_id", get(routes::syncplay::get_group))
        .route("/Library/Refresh", post(routes::library::refresh))
        // ── Browse ──
        .route("/UserViews", get(routes::items::user_views))
        .route(
            "/Users/:user_id/Views",
            get(routes::items::user_views_legacy),
        )
        .route("/Items", get(routes::items::items))
        .route("/Users/:user_id/Items", get(routes::items::items_for_user))
        // Recently-added (Home rows). Static `Latest` beats the `:item_id`
        // param route below in matchit, so order doesn't matter.
        .route("/Items/Latest", get(routes::items::latest))
        // Suggestions row. A stock client throws "Invalid HTTP status 404" if
        // this is missing; static `Suggestions` beats the `:item_id` param.
        .route("/Items/Suggestions", get(routes::items::suggestions))
        .route(
            "/Users/:user_id/Items/Latest",
            get(routes::items::latest_for_user),
        )
        // Continue-watching. Static `Resume` beats `:item_id` in matchit.
        .route("/UserItems/Resume", get(routes::items::resume))
        .route(
            "/Users/:user_id/Items/Resume",
            get(routes::items::resume_for_user),
        )
        .route("/Items/:item_id", get(routes::items::item))
        .route(
            "/Users/:user_id/Items/:item_id",
            get(routes::items::item_for_user),
        )
        .route("/Shows/NextUp", get(routes::shows::next_up))
        .route("/Shows/:series_id/Seasons", get(routes::shows::seasons))
        .route("/Shows/:series_id/Episodes", get(routes::shows::episodes))
        // ── Playback ──
        .route(
            "/Items/:item_id/PlaybackInfo",
            get(routes::mediainfo::get).post(routes::mediainfo::post),
        )
        // ── Playback state + UserData ──
        .route("/Sessions/Playing", post(routes::playstate::report_start))
        .route(
            "/Sessions/Playing/Progress",
            post(routes::playstate::report_progress),
        )
        .route(
            "/Sessions/Playing/Stopped",
            post(routes::playstate::report_stopped),
        )
        .route("/Sessions/Playing/Ping", post(routes::playstate::ping))
        .route(
            "/UserPlayedItems/:item_id",
            post(routes::playstate::mark_played).delete(routes::playstate::mark_unplayed),
        )
        .route(
            "/Users/:user_id/PlayedItems/:item_id",
            post(routes::playstate::mark_played_legacy)
                .delete(routes::playstate::mark_unplayed_legacy),
        )
        .route(
            "/UserFavoriteItems/:item_id",
            post(routes::playstate::add_favorite).delete(routes::playstate::remove_favorite),
        )
        .route(
            "/Users/:user_id/FavoriteItems/:item_id",
            post(routes::playstate::add_favorite_legacy)
                .delete(routes::playstate::remove_favorite_legacy),
        )
        // ── Transcode serving ──
        // Kill a client's active encodings (static 2-segment path; distinct depth
        // from the param routes below so no matchit conflict).
        .route(
            "/Videos/ActiveEncodings",
            delete(routes::videos::delete_active_encodings),
        )
        // HLS segment endpoint (spawns/serves NVENC ffmpeg). `master.m3u8` /
        // `main.m3u8` / `stream[.x]` are dispatched inside the `:filename` handler.
        .route(
            "/Videos/:item_id/hls1/:playlist_id/:segment",
            get(routes::videos::hls_segment),
        )
        .route("/Videos/:item_id/:filename", get(routes::videos::stream))
        // ── Images ──
        .route(
            "/Items/:item_id/Images/:image_type",
            get(routes::images::item_image),
        )
        .route(
            "/Items/:item_id/Images/:image_type/:image_index",
            get(routes::images::item_image_indexed),
        )
        .layer(
            // Log the request path only, never the query string — the direct-play
            // stream URL carries the access token as `?api_key=`, which must not
            // land in logs or any upstream proxy access log.
            TraceLayer::new_for_http()
                .make_span_with(|req: &axum::extract::Request| {
                    tracing::info_span!("http", method = %req.method(), path = %req.uri().path())
                })
                // One info line per request with method + path (path ONLY — the
                // direct-play stream URL carries the token as `?api_key=`, which
                // must never land in logs or an upstream access log).
                .on_request(|req: &axum::extract::Request, _: &tracing::Span| {
                    tracing::info!(method = %req.method(), path = %req.uri().path(), "request");
                }),
        )
        // Jellyfin serves permissive CORS; web clients need it, native clients are
        // unaffected. The media API carries tokens in headers, not cookies, so the
        // credentialed-reflected-origin CORS is safe here. The `/sso/*` cookie
        // surface is merged in AFTER this layer (below) so it is explicitly NOT
        // covered by it.
        .layer(CorsLayer::very_permissive())
        .merge(sso_router())
        .with_state(state);

    // Path-case canonicalization must run BEFORE routing, but `Router::layer`
    // only wraps a route's service *after* the match (a URI rewritten there
    // can't re-route). So we make the fully-routed router the fallback of an
    // empty outer router and layer the middleware there: every request misses
    // the routeless outer router, the middleware-wrapped fallback canonicalizes
    // the path, then `routed` runs its own matcher on the corrected path.
    Router::new()
        .fallback_service(routed)
        .layer(middleware::from_fn(case_insensitive_paths))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use http_body_util::BodyExt;
    use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
    use std::path::Path;
    use tower::ServiceExt;

    const TOKEN: &str = "p3testtoken00000000000000000000a";
    // A second, NON-admin user + token for cross-user authorization tests.
    const TOKEN2: &str = "p6btoken000000000000000000000gst";

    // Build a router over a temp DB seeded with a synthetic movie + TV library
    // (ffprobe absent → fail-soft, no streams), plus an admin user + token.
    async fn seeded_app(tmp: &Path) -> Router {
        let opts = SqliteConnectOptions::new()
            .filename(tmp.join("rustyfin.db"))
            .create_if_missing(true)
            .foreign_keys(true);
        let pool = SqlitePoolOptions::new()
            .max_connections(2)
            .connect_with(opts)
            .await
            .unwrap();
        sqlx::migrate!("./migrations").run(&pool).await.unwrap();

        // Synthetic library tree.
        let media = tmp.join("media");
        let movies = media.join("movies");
        let tv = media.join("tv");
        for f in [
            movies.join("The Matrix (1999)/The Matrix (1999).mp4"),
            movies.join("Blade Runner (1982).mkv"),
            tv.join("The Office/Season 01/The Office S01E01.mkv"),
            tv.join("The Office/Season 01/The Office S01E02.mkv"),
            tv.join("Firefly/Firefly S01E01.mkv"),
        ] {
            std::fs::create_dir_all(f.parent().unwrap()).unwrap();
            std::fs::write(&f, b"not-a-real-video-but-has-bytes").unwrap();
        }

        let movie_lib = scan::Library {
            name: "Movies".into(),
            kind: scan::LibraryKind::Movies,
            paths: vec![movies.to_string_lossy().into()],
        };
        let tv_lib = scan::Library {
            name: "Shows".into(),
            kind: scan::LibraryKind::TvShows,
            paths: vec![tv.to_string_lossy().into()],
        };
        let ffprobe = "rustyfin-no-ffprobe";
        scan::scan_library(&pool, ffprobe, &movie_lib)
            .await
            .unwrap();
        scan::scan_library(&pool, ffprobe, &tv_lib).await.unwrap();

        // Admin user + a fixed access token to satisfy AuthUser.
        let user = db::create_user(&pool, "kayos", db::hash_password("pw"), true)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO access_tokens (token, user_id, is_active, created_at, last_activity_at) \
             VALUES (?1, ?2, 1, ?3, ?3)",
        )
        .bind(TOKEN)
        .bind(&user.id)
        .bind(chrono::Utc::now().to_rfc3339())
        .execute(&pool)
        .await
        .unwrap();
        // A second NON-admin user + token (cross-user remote-control tests).
        let guest = db::create_user(&pool, "guest", db::hash_password("pw"), false)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO access_tokens (token, user_id, is_active, created_at, last_activity_at) \
             VALUES (?1, ?2, 1, ?3, ?3)",
        )
        .bind(TOKEN2)
        .bind(&guest.id)
        .bind(chrono::Utc::now().to_rfc3339())
        .execute(&pool)
        .await
        .unwrap();

        let config = Config::from_env();
        let transcode = Arc::new(transcode::TranscodeManager::new(
            "rustyfin-no-ffmpeg".into(),
            tmp.join("transcodes").to_string_lossy().into_owned(),
            8,
        ));
        let sessions = Arc::new(session::SessionManager::new());
        let syncplay = Arc::new(syncplay::SyncPlayManager::new(sessions.clone()));
        build_router(AppState {
            db: pool,
            config: Arc::new(config),
            transcode,
            sessions,
            syncplay,
            oidc: None,
            server_id: "srv0000000000000000000000000000a".into(),
            started_at: Utc::now(),
            scan_lock: Arc::new(tokio::sync::Mutex::new(())),
        })
    }

    // GET with the test token, returning the status + the body as text (for the
    // HLS playlists, which are `text/*` not JSON).
    async fn get_text(app: &Router, uri: &str) -> (StatusCode, String) {
        let resp = app
            .clone()
            .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        let status = resp.status();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        (status, String::from_utf8_lossy(&bytes).into_owned())
    }

    async fn get_json(app: &Router, uri: &str) -> (StatusCode, serde_json::Value) {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(uri)
                    .header("X-Emby-Token", TOKEN)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = resp.status();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let json = if bytes.is_empty() {
            serde_json::Value::Null
        } else {
            serde_json::from_slice(&bytes).unwrap()
        };
        (status, json)
    }

    // POST/DELETE with the test token + optional JSON body.
    async fn send_json(
        app: &Router,
        method: &str,
        uri: &str,
        body: Option<serde_json::Value>,
    ) -> (StatusCode, serde_json::Value) {
        let builder = Request::builder()
            .method(method)
            .uri(uri)
            .header("X-Emby-Token", TOKEN);
        let req = match body {
            Some(b) => builder
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&b).unwrap()))
                .unwrap(),
            None => builder.body(Body::empty()).unwrap(),
        };
        let resp = app.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let json = if bytes.is_empty() {
            serde_json::Value::Null
        } else {
            serde_json::from_slice(&bytes).unwrap()
        };
        (status, json)
    }

    // POST/DELETE carrying a full MediaBrowser auth header (token + client +
    // deviceId) so the session is registered under a known (client, device) pair.
    #[allow(clippy::too_many_arguments)]
    async fn mb(
        app: &Router,
        method: &str,
        uri: &str,
        token: &str,
        client: &str,
        device_id: &str,
        body: Option<serde_json::Value>,
    ) -> (StatusCode, serde_json::Value) {
        let hdr = format!(
            "MediaBrowser Token=\"{token}\", Client=\"{client}\", Device=\"Dev\", \
             DeviceId=\"{device_id}\", Version=\"1.0\""
        );
        let builder = Request::builder()
            .method(method)
            .uri(uri)
            .header("Authorization", hdr);
        let req = match body {
            Some(b) => builder
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&b).unwrap()))
                .unwrap(),
            None => builder.body(Body::empty()).unwrap(),
        };
        let resp = app.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let json = if bytes.is_empty() {
            serde_json::Value::Null
        } else {
            serde_json::from_slice(&bytes).unwrap()
        };
        (status, json)
    }

    // Home-shell endpoints Findroid fetches right after login — the hard 404 a
    // device test hit (`/DisplayPreferences/*`) plus the single-user GET.
    #[tokio::test]
    async fn displaypreferences_and_single_user() {
        let tmp = tempfile::tempdir().unwrap();
        let app = seeded_app(tmp.path()).await;

        // DisplayPreferences GET → 200 with a faithful default DTO (Client
        // echoed, CustomPrefs present, ShowBackdrop default true) when nothing's
        // stored yet.
        let (st, dp) = get_json(&app, "/DisplayPreferences/usersettings?client=emby").await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(dp["Client"], "emby");
        assert!(dp["CustomPrefs"].is_object());
        assert_eq!(dp["ShowBackdrop"], true);

        // An empty POST → 204.
        let (st, _) = send_json(
            &app,
            "POST",
            "/DisplayPreferences/usersettings?client=emby",
            Some(serde_json::json!({ "CustomPrefs": {} })),
        )
        .await;
        assert_eq!(st, StatusCode::NO_CONTENT);

        // Round-trip: a real POST persists and is read back faithfully. The
        // scalar custom prefs (skipForwardLength / enableNextVideoInfoOverlay)
        // route through typed columns; a genuinely-custom key and a home section
        // survive verbatim. enableNextVideoInfoOverlay round-trips through the C#
        // bool, so "false" comes back as "False".
        let (st, _) = send_json(
            &app,
            "POST",
            "/DisplayPreferences/usersettings?client=emby",
            Some(serde_json::json!({
                "ShowBackdrop": false,
                "SortBy": "DateCreated",
                "SortOrder": "Descending",
                "CustomPrefs": {
                    "skipForwardLength": "20000",
                    "enableNextVideoInfoOverlay": "false",
                    "myCustomKey": "myval",
                    "homesection0": "resume"
                }
            })),
        )
        .await;
        assert_eq!(st, StatusCode::NO_CONTENT);

        let (st, dp) = get_json(&app, "/DisplayPreferences/usersettings?client=emby").await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(dp["ShowBackdrop"], false);
        assert_eq!(dp["SortBy"], "DateCreated");
        assert_eq!(dp["SortOrder"], "Descending");
        assert_eq!(dp["CustomPrefs"]["skipForwardLength"], "20000");
        assert_eq!(dp["CustomPrefs"]["enableNextVideoInfoOverlay"], "False");
        assert_eq!(dp["CustomPrefs"]["myCustomKey"], "myval");
        assert_eq!(dp["CustomPrefs"]["homesection0"], "resume");

        // An omitted ShowBackdrop in a POST defaults to true (the C# DTO ctor
        // default), overwriting the stored false — NOT the Rust bool default.
        let (st, _) = send_json(
            &app,
            "POST",
            "/DisplayPreferences/usersettings?client=emby",
            Some(serde_json::json!({ "CustomPrefs": {} })),
        )
        .await;
        assert_eq!(st, StatusCode::NO_CONTENT);
        let (_, dp) = get_json(&app, "/DisplayPreferences/usersettings?client=emby").await;
        assert_eq!(dp["ShowBackdrop"], true);

        // A concrete user id resolves; `/Users/Me` still wins the static match;
        // an unknown id 404s (not a 500).
        let (st, me) = get_json(&app, "/Users/Me").await;
        assert_eq!(st, StatusCode::OK);
        let uid = me["Id"].as_str().unwrap().to_string();
        let (st, u) = get_json(&app, &format!("/Users/{uid}")).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(u["Id"], uid);
        let (st, _) = get_json(&app, "/Users/ffffffffffffffffffffffffffffffff").await;
        assert_eq!(st, StatusCode::NOT_FOUND);

        // Suggestions row — Findroid's hard-404 endpoint — must return a valid
        // ItemsResult, not 404.
        let (st, sug) = get_json(&app, "/Items/Suggestions?limit=5").await;
        assert_eq!(st, StatusCode::OK);
        assert!(sug["Items"].is_array());
        assert!(sug["TotalRecordCount"].is_number());
    }

    // Sessions list, capabilities, and remote-control authorization.
    #[tokio::test]
    async fn sessions_capabilities_list_and_remote_control() {
        let tmp = tempfile::tempdir().unwrap();
        let app = seeded_app(tmp.path()).await;

        // Admin client reports capabilities → its session registers with media
        // control supported.
        let (st, _) = mb(
            &app,
            "POST",
            "/Sessions/Capabilities/Full",
            TOKEN,
            "WebA",
            "devA",
            Some(serde_json::json!({
                "PlayableMediaTypes": ["Video"],
                "SupportedCommands": ["DisplayMessage", "Play"],
                "SupportsMediaControl": true,
                "SupportsPersistentIdentifier": true
            })),
        )
        .await;
        assert_eq!(st, StatusCode::NO_CONTENT);

        // Admin GET /Sessions sees the session; read its (opaque) id from the list.
        let (st, list) = get_json(&app, "/Sessions").await;
        assert_eq!(st, StatusCode::OK);
        let arr = list.as_array().unwrap();
        let s = arr
            .iter()
            .find(|s| s["DeviceId"] == "devA")
            .expect("admin session present");
        let sid = s["Id"].as_str().expect("session id").to_string();
        // The reported capability is recorded …
        assert_eq!(s["Capabilities"]["SupportsMediaControl"], true);
        // … but with no live `/socket` the session isn't actually controllable yet
        // (Jellyfin requires both the capability AND a live controller).
        assert_eq!(s["SupportsRemoteControl"], false);
        assert_eq!(s["SupportsMediaControl"], false);

        // Admin can control its own session.
        let (st, _) = send_json(
            &app,
            "POST",
            &format!("/Sessions/{sid}/Playing/Pause"),
            None,
        )
        .await;
        assert_eq!(st, StatusCode::NO_CONTENT);

        // Unknown session → 404.
        let (st, _) = send_json(
            &app,
            "POST",
            "/Sessions/deadbeefdeadbeefdeadbeefdeadbeef/Playing/Pause",
            None,
        )
        .await;
        assert_eq!(st, StatusCode::NOT_FOUND);

        // Invalid playstate command → 400.
        let (st, _) = send_json(
            &app,
            "POST",
            &format!("/Sessions/{sid}/Playing/Bogus"),
            None,
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);

        // A non-admin user may NOT control another user's session → 403.
        let (st, _) = mb(
            &app,
            "POST",
            &format!("/Sessions/{sid}/Playing/Pause"),
            TOKEN2,
            "GuestApp",
            "devG",
            None,
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "cross-user control is forbidden");

        // …and the non-admin's session list does NOT include the admin's session.
        let (st, gl) = mb(&app, "GET", "/Sessions", TOKEN2, "GuestApp", "devG", None).await;
        assert_eq!(st, StatusCode::OK);
        assert!(
            gl.as_array()
                .unwrap()
                .iter()
                .all(|s| s["DeviceId"] != "devA"),
            "non-admin must not see another user's session"
        );
    }

    // The `/socket` WebSocket: auth-gated, and a `SessionsStart` subscription gets
    // a `Sessions` push. Uses a real bound server + a tungstenite client.
    #[tokio::test]
    async fn socket_requires_auth_and_pushes_sessions() {
        use futures_util::{SinkExt, StreamExt};
        use tokio_tungstenite::tungstenite::Message as WsMsg;

        let tmp = tempfile::tempdir().unwrap();
        let app = seeded_app(tmp.path()).await;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        // No token → the upgrade is rejected (AuthUser → 401, never 101).
        let no_auth = tokio_tungstenite::connect_async(format!("ws://{addr}/socket")).await;
        assert!(no_auth.is_err(), "unauthenticated /socket must be refused");

        // With a token → upgrade succeeds; SessionsStart yields a Sessions push.
        let url = format!("ws://{addr}/socket?api_key={TOKEN}&client=WSClient&deviceId=devWS");
        let (mut ws, _resp) = tokio_tungstenite::connect_async(url)
            .await
            .expect("authenticated upgrade");
        ws.send(WsMsg::Text(
            r#"{"MessageType":"SessionsStart","Data":"0,1000"}"#.into(),
        ))
        .await
        .unwrap();

        let got = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while let Some(Ok(msg)) = ws.next().await {
                if let WsMsg::Text(t) = msg {
                    let v: serde_json::Value = serde_json::from_str(&t).unwrap();
                    if v["MessageType"] == "Sessions" {
                        return v;
                    }
                }
            }
            panic!("socket closed before a Sessions push");
        })
        .await
        .expect("Sessions push within 5s");

        // The push carries an array that includes our own ws session.
        let arr = got["Data"].as_array().expect("Sessions Data is an array");
        assert!(
            arr.iter().any(|s| s["DeviceId"] == "devWS"),
            "our own session appears in the Sessions push"
        );
    }

    // A `/socket` that omits `client=` still binds to the SAME session the login
    // registered — the auth layer fills client/deviceId from the token's stored
    // device. Guards the remote-control-addressability fix.
    #[tokio::test]
    async fn socket_binds_to_login_session_without_client_query() {
        use futures_util::{SinkExt, StreamExt};
        use tokio_tungstenite::tungstenite::Message as WsMsg;

        let tmp = tempfile::tempdir().unwrap();
        let app = seeded_app(tmp.path()).await;

        // Log in with a full MediaBrowser header so the token persists its device.
        let (st, auth) = mb(
            &app,
            "POST",
            "/Users/AuthenticateByName",
            "ignored",
            "TokenApp",
            "devTok",
            Some(serde_json::json!({ "Username": "kayos", "Pw": "pw" })),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let token = auth["AccessToken"].as_str().unwrap().to_string();
        let login_sid = auth["SessionInfo"]["Id"].as_str().unwrap().to_string();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        // Connect WITHOUT client=/deviceId= on the ws URL — only the token.
        let (mut ws, _) =
            tokio_tungstenite::connect_async(format!("ws://{addr}/socket?api_key={token}"))
                .await
                .expect("authenticated upgrade");
        ws.send(WsMsg::Text(
            r#"{"MessageType":"SessionsStart","Data":"0,1000"}"#.into(),
        ))
        .await
        .unwrap();

        let push = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while let Some(Ok(WsMsg::Text(t))) = ws.next().await {
                let v: serde_json::Value = serde_json::from_str(&t).unwrap();
                if v["MessageType"] == "Sessions" {
                    return v;
                }
            }
            panic!("no Sessions push");
        })
        .await
        .expect("Sessions push within 5s");

        // The socket resolved to the login session id (token-device fallback),
        // not a phantom MD5("…||") session.
        let arr = push["Data"].as_array().unwrap();
        assert!(
            arr.iter()
                .any(|s| s["Id"] == login_sid && s["DeviceId"] == "devTok"),
            "socket bound to the login session via the token's stored device"
        );
    }

    // `GET /GetUtcTime` — unauthenticated, two jellyfin-shaped timestamps.
    #[tokio::test]
    async fn get_utc_time_is_unauthenticated_and_jellyfin_shaped() {
        let tmp = tempfile::tempdir().unwrap();
        let app = seeded_app(tmp.path()).await;
        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/GetUtcTime")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let b = resp.into_body().collect().await.unwrap().to_bytes();
        let v: serde_json::Value = serde_json::from_slice(&b).unwrap();
        assert!(v["RequestReceptionTime"].as_str().unwrap().ends_with('Z'));
        assert!(v["ResponseTransmissionTime"]
            .as_str()
            .unwrap()
            .ends_with('Z'));
    }

    // Drain a ws until a frame whose `MessageType` (or, for a `SyncPlayGroupUpdate`,
    // inner `Type`) equals `want`. Skips intermediate frames; panics on timeout.
    async fn ws_wait<S>(ws: &mut S, want: &str) -> serde_json::Value
    where
        S: futures_util::Stream<
                Item = Result<
                    tokio_tungstenite::tungstenite::Message,
                    tokio_tungstenite::tungstenite::Error,
                >,
            > + Unpin,
    {
        use futures_util::StreamExt;
        use tokio_tungstenite::tungstenite::Message as WsMsg;
        let fut = async {
            while let Some(Ok(WsMsg::Text(t))) = ws.next().await {
                let v: serde_json::Value = serde_json::from_str(&t).unwrap();
                let mt = v["MessageType"].as_str().unwrap_or_default();
                if mt == want || (mt == "SyncPlayGroupUpdate" && v["Data"]["Type"] == want) {
                    return v;
                }
            }
            panic!("socket closed before a {want} frame");
        };
        tokio::time::timeout(std::time::Duration::from_secs(5), fut)
            .await
            .unwrap_or_else(|_| panic!("timed out waiting for {want}"))
    }

    // SyncPlay end-to-end: two clients, each with a live `/socket`, driven
    // through the real HTTP routes — New → Join → SetNewQueue → both Ready — and
    // the group syncs to Playing with an Unpause broadcast. The HTTP calls hit a
    // clone of the router that SHARES the served instance's `AppState` (Arc'd
    // managers), so the oneshot HTTP path and the bound ws path see one registry.
    #[tokio::test]
    async fn syncplay_two_client_group_sync_arc() {
        let tmp = tempfile::tempdir().unwrap();
        let app = seeded_app(tmp.path()).await;
        let http = app.clone(); // shares AppState with the served instance below

        let (_, movies) = get_json(&http, "/Items?IncludeItemTypes=Movie&Recursive=true").await;
        let mid = movies["Items"][0]["Id"].as_str().unwrap().to_string();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        // Two clients, each with a live /socket bound to its (token, client, dev).
        let (mut a, _) = tokio_tungstenite::connect_async(format!(
            "ws://{addr}/socket?api_key={TOKEN}&client=WebA&deviceId=devA"
        ))
        .await
        .expect("client A socket");
        let (mut b, _) = tokio_tungstenite::connect_async(format!(
            "ws://{addr}/socket?api_key={TOKEN2}&client=WebB&deviceId=devB"
        ))
        .await
        .expect("client B socket");

        // A creates the group → A's socket gets GroupJoined (Idle).
        let (st, info) = mb(
            &http,
            "POST",
            "/SyncPlay/New",
            TOKEN,
            "WebA",
            "devA",
            Some(serde_json::json!({ "GroupName": "Movie Night" })),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let gid = info["GroupId"].as_str().unwrap().to_string();
        assert_eq!(
            ws_wait(&mut a, "GroupJoined").await["Data"]["Data"]["State"],
            "Idle"
        );

        // B joins → B gets GroupJoined; A gets UserJoined(guest).
        let (st, _) = mb(
            &http,
            "POST",
            "/SyncPlay/Join",
            TOKEN2,
            "WebB",
            "devB",
            Some(serde_json::json!({ "GroupId": gid })),
        )
        .await;
        assert_eq!(st, StatusCode::NO_CONTENT);
        ws_wait(&mut b, "GroupJoined").await;
        assert_eq!(ws_wait(&mut a, "UserJoined").await["Data"]["Data"], "guest");

        // A loads a single-item queue → both clients get PlayQueue(NewPlaylist).
        let (st, _) = mb(
            &http,
            "POST",
            "/SyncPlay/SetNewQueue",
            TOKEN,
            "WebA",
            "devA",
            Some(serde_json::json!({
                "PlayingQueue": [mid],
                "PlayingItemPosition": 0,
                "StartPositionTicks": 0
            })),
        )
        .await;
        assert_eq!(st, StatusCode::NO_CONTENT);
        let pq = ws_wait(&mut a, "PlayQueue").await;
        ws_wait(&mut b, "PlayQueue").await;
        assert_eq!(pq["Data"]["Data"]["Reason"], "NewPlaylist");
        // The clients learn the server-assigned PlaylistItemId here + echo it back.
        let pl_id = pq["Data"]["Data"]["Playlist"][0]["PlaylistItemId"]
            .as_str()
            .unwrap()
            .to_string();

        // Both report Ready → group goes Playing + an Unpause is broadcast.
        let now = chrono::Utc::now().to_rfc3339();
        for (tok, cl, dev) in [(TOKEN2, "WebB", "devB"), (TOKEN, "WebA", "devA")] {
            let (st, _) = mb(
                &http,
                "POST",
                "/SyncPlay/Ready",
                tok,
                cl,
                dev,
                Some(serde_json::json!({
                    "When": now,
                    "PositionTicks": 0,
                    "IsPlaying": false,
                    "PlaylistItemId": pl_id
                })),
            )
            .await;
            assert_eq!(st, StatusCode::NO_CONTENT);
        }
        // The all-ready Unpause lands on A's socket (AllGroup broadcast).
        assert_eq!(
            ws_wait(&mut a, "SyncPlayCommand").await["Data"]["Command"],
            "Unpause"
        );

        // The group is now Playing with both participants.
        let (st, group) = mb(
            &http,
            "GET",
            &format!("/SyncPlay/{gid}"),
            TOKEN,
            "WebA",
            "devA",
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(group["State"], "Playing");
        assert_eq!(group["Participants"].as_array().unwrap().len(), 2);

        // A leaves → A gets GroupLeft, B gets UserLeft(kayos); group survives.
        let (st, _) = mb(
            &http,
            "POST",
            "/SyncPlay/Leave",
            TOKEN,
            "WebA",
            "devA",
            None,
        )
        .await;
        assert_eq!(st, StatusCode::NO_CONTENT);
        ws_wait(&mut a, "GroupLeft").await;
        assert_eq!(ws_wait(&mut b, "UserLeft").await["Data"]["Data"], "kayos");
        // Sockets close on drop at the end of the test.
    }

    /// Play-state end-to-end: progress report → resume row → mark played (clears resume)
    /// → favorite, plus Next Up after marking an episode watched.
    #[tokio::test]
    async fn playstate_resume_watched_favorite_and_nextup() {
        let tmp = tempfile::tempdir().unwrap();
        let app = seeded_app(tmp.path()).await;

        // A movie id (scan gave it no runtime — ffprobe absent — so set a 1h
        // runtime directly, otherwise UpdatePlayState correctly treats a
        // no-runtime item as "fully played" and it's never resumable).
        let (_, movies) = get_json(&app, "/Items?IncludeItemTypes=Movie&Recursive=true").await;
        let mid = movies["Items"][0]["Id"].as_str().unwrap().to_string();
        const HOUR: i64 = 3600 * 10_000_000;
        {
            let pool = SqlitePoolOptions::new()
                .max_connections(1)
                .connect_with(
                    SqliteConnectOptions::new()
                        .filename(tmp.path().join("rustyfin.db"))
                        .foreign_keys(true),
                )
                .await
                .unwrap();
            sqlx::query("UPDATE items SET run_time_ticks = ?1 WHERE id = ?2")
                .bind(HOUR)
                .bind(&mid)
                .execute(&pool)
                .await
                .unwrap();
        }

        // Report progress at 50% → 204.
        let (st, _) = send_json(
            &app,
            "POST",
            "/Sessions/Playing/Progress",
            Some(serde_json::json!({ "ItemId": mid, "PositionTicks": HOUR / 2 })),
        )
        .await;
        assert_eq!(st, StatusCode::NO_CONTENT);

        // Single item now carries the resume point + ~50% played percentage.
        let (_, item) = get_json(&app, &format!("/Items/{mid}")).await;
        assert_eq!(
            item["UserData"]["PlaybackPositionTicks"].as_i64(),
            Some(HOUR / 2)
        );
        assert_eq!(item["UserData"]["Played"].as_bool(), Some(false));
        let pct = item["UserData"]["PlayedPercentage"].as_f64().unwrap();
        assert!((pct - 50.0).abs() < 0.5, "PlayedPercentage ~50, got {pct}");

        // Resume row contains it.
        let (_, resume) = get_json(&app, "/UserItems/Resume").await;
        let in_resume = |v: &serde_json::Value| {
            v["Items"]
                .as_array()
                .unwrap()
                .iter()
                .any(|it| it["Id"].as_str() == Some(mid.as_str()))
        };
        assert!(in_resume(&resume), "movie should be in the resume row");

        // Mark played → 200, Played=true, resume point cleared.
        let (st, played) = send_json(&app, "POST", &format!("/UserPlayedItems/{mid}"), None).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(played["Played"].as_bool(), Some(true));
        assert_eq!(played["PlaybackPositionTicks"].as_i64(), Some(0));

        // No longer resumable.
        let (_, resume2) = get_json(&app, "/UserItems/Resume").await;
        assert!(
            !in_resume(&resume2),
            "played item must leave the resume row"
        );

        // Favorite → reflected on the item DTO.
        let (st, fav) = send_json(&app, "POST", &format!("/UserFavoriteItems/{mid}"), None).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(fav["IsFavorite"].as_bool(), Some(true));
        let (_, item2) = get_json(&app, &format!("/Items/{mid}")).await;
        assert_eq!(item2["UserData"]["IsFavorite"].as_bool(), Some(true));
        assert_eq!(item2["UserData"]["Played"].as_bool(), Some(true));

        // Next Up: mark The Office S01E01 played → NextUp surfaces S01E02.
        let (_, series) = get_json(&app, "/Items?IncludeItemTypes=Series&Recursive=true").await;
        let office = series["Items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["Name"].as_str() == Some("The Office"))
            .expect("seeded series");
        let sid = office["Id"].as_str().unwrap().to_string();
        let (_, eps) = get_json(&app, &format!("/Shows/{sid}/Episodes")).await;
        let e01 = eps["Items"][0]["Id"].as_str().unwrap().to_string();
        let e02 = eps["Items"][1]["Id"].as_str().unwrap().to_string();

        // Before any watch history, NextUp is empty (never-started series excluded).
        let (_, nu0) = get_json(&app, "/Shows/NextUp").await;
        assert_eq!(nu0["Items"].as_array().unwrap().len(), 0);

        let (st, _) = send_json(&app, "POST", &format!("/UserPlayedItems/{e01}"), None).await;
        assert_eq!(st, StatusCode::OK);

        let (_, nu) = get_json(&app, "/Shows/NextUp").await;
        let nu_ids: Vec<&str> = nu["Items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|it| it["Id"].as_str().unwrap())
            .collect();
        assert_eq!(
            nu_ids,
            vec![e02.as_str()],
            "NextUp = the episode after the watched one"
        );
        assert!(!nu_ids.contains(&e01.as_str()));

        // A finished series (its only/last episode watched) has no next episode,
        // so it drops out of Next Up entirely.
        let firefly = series["Items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["Name"].as_str() == Some("Firefly"))
            .expect("seeded series");
        let f_sid = firefly["Id"].as_str().unwrap().to_string();
        let (_, f_eps) = get_json(&app, &format!("/Shows/{f_sid}/Episodes")).await;
        let f_e01 = f_eps["Items"][0]["Id"].as_str().unwrap().to_string();
        let (st, _) = send_json(&app, "POST", &format!("/UserPlayedItems/{f_e01}"), None).await;
        assert_eq!(st, StatusCode::OK);
        let (_, nu_after) = get_json(&app, "/Shows/NextUp").await;
        let after_ids: Vec<&str> = nu_after["Items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|it| it["Id"].as_str().unwrap())
            .collect();
        assert!(
            !after_ids.contains(&f_e01.as_str()),
            "a finished series has no Next Up"
        );
        assert!(
            after_ids.contains(&e02.as_str()),
            "the in-progress series still surfaces"
        );
    }

    // The build_router call itself proves the route table has no path conflicts
    // (matchit panics on conflict at construction) — exercising the whole browse
    // → play arc against a real (synthetic) scanned DB.
    #[tokio::test]
    async fn browse_and_play_arc() {
        let tmp = tempfile::tempdir().unwrap();
        let app = seeded_app(tmp.path()).await;

        // 1. UserViews → two CollectionFolder views with lowercase collection types.
        let (st, views) = get_json(&app, "/UserViews").await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(views["TotalRecordCount"], 2);
        let view_arr = views["Items"].as_array().unwrap();
        let movies_view = view_arr
            .iter()
            .find(|v| v["CollectionType"] == "movies")
            .expect("a movies view");
        assert_eq!(movies_view["Type"], "CollectionFolder");
        assert_eq!(movies_view["IsFolder"], true);
        assert!(movies_view["ImageTags"].is_object(), "ImageTags present");
        let shows_view = view_arr
            .iter()
            .find(|v| v["CollectionType"] == "tvshows")
            .expect("a tvshows view");
        let movies_id = movies_view["Id"].as_str().unwrap();
        let shows_id = shows_view["Id"].as_str().unwrap();

        // 2. Items under the movies view → two Movies, sorted by name.
        let (st, movies) = get_json(&app, &format!("/Items?ParentId={movies_id}")).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(movies["TotalRecordCount"], 2);
        let names: Vec<&str> = movies["Items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| m["Name"].as_str().unwrap())
            .collect();
        assert_eq!(names, vec!["Blade Runner", "The Matrix"], "sort_name order");
        for m in movies["Items"].as_array().unwrap() {
            assert_eq!(m["Type"], "Movie");
            assert_eq!(m["MediaType"], "Video");
            assert!(
                m.get("MediaSources").is_none(),
                "no MediaSources without Fields"
            );
        }

        // 3. Recursive includeItemTypes=Movie from the movies view.
        let (_, rec) = get_json(
            &app,
            &format!("/Items?ParentId={movies_id}&Recursive=true&IncludeItemTypes=Movie"),
        )
        .await;
        assert_eq!(rec["TotalRecordCount"], 2);

        // 4. Series list under the shows view.
        let (_, series) = get_json(
            &app,
            &format!("/Items?ParentId={shows_id}&IncludeItemTypes=Series"),
        )
        .await;
        let series_arr = series["Items"].as_array().unwrap();
        assert_eq!(series_arr.len(), 2, "The Office + Firefly");
        let office = series_arr
            .iter()
            .find(|s| s["Name"] == "The Office")
            .unwrap();
        assert_eq!(office["Type"], "Series");
        assert_eq!(office["ChildCount"], 1, "one season folder");
        let office_id = office["Id"].as_str().unwrap().to_string();

        // 5. Seasons + Episodes of The Office.
        let (_, seasons) = get_json(&app, &format!("/Shows/{office_id}/Seasons")).await;
        assert_eq!(seasons["TotalRecordCount"], 1);
        assert_eq!(seasons["Items"][0]["Type"], "Season");
        assert_eq!(seasons["Items"][0]["IndexNumber"], 1);

        let (_, eps) = get_json(&app, &format!("/Shows/{office_id}/Episodes")).await;
        let eps_arr = eps["Items"].as_array().unwrap();
        assert_eq!(eps_arr.len(), 2);
        assert_eq!(eps_arr[0]["Type"], "Episode");
        assert_eq!(eps_arr[0]["IndexNumber"], 1);
        assert_eq!(eps_arr[0]["ParentIndexNumber"], 1);
        assert_eq!(eps_arr[0]["SeriesName"], "The Office");
        assert!(eps_arr[0]["SeriesId"].is_string());
        assert!(eps_arr[0]["SeasonId"].is_string());

        // 6. Single movie item carries MediaSources for direct play.
        let matrix_id = movies["Items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["Name"] == "The Matrix")
            .unwrap()["Id"]
            .as_str()
            .unwrap()
            .to_string();
        let (st, item) = get_json(&app, &format!("/Items/{matrix_id}")).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(item["Type"], "Movie");
        assert_eq!(item["ProductionYear"], 1999);
        let src = &item["MediaSources"][0];
        assert_eq!(src["Protocol"], "File");
        assert_eq!(src["SupportsDirectPlay"], true);
        assert_eq!(src["Id"], serde_json::Value::String(matrix_id.clone()));

        // 7. PlaybackInfo (GET + POST) → one direct-play source + a session id.
        let (st, pi) = get_json(&app, &format!("/Items/{matrix_id}/PlaybackInfo")).await;
        assert_eq!(st, StatusCode::OK);
        assert!(pi["PlaySessionId"].is_string());
        assert_eq!(pi["MediaSources"][0]["SupportsDirectPlay"], true);
        // Direct play => the client builds its own stream URL; the server emits no
        // tokenized DirectStreamUrl (faithful to Jellyfin, whose direct-play serve
        // is anonymous).
        assert!(
            pi["MediaSources"][0]["DirectStreamUrl"].is_null(),
            "direct play => no server-built stream URL"
        );

        let post_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/Items/{matrix_id}/PlaybackInfo"))
                    .header("X-Emby-Token", TOKEN)
                    .header("content-type", "application/json")
                    .body(Body::from(
                        r#"{"DeviceProfile":{},"EnableDirectPlay":true}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(post_resp.status(), StatusCode::OK);
        let post_json: serde_json::Value = {
            let b = post_resp.into_body().collect().await.unwrap().to_bytes();
            serde_json::from_slice(&b).unwrap()
        };
        let post_src = &post_json["MediaSources"][0];
        // H1: non-nullable C# enum fields a strict client requires must be present.
        assert_eq!(post_src["TranscodingSubProtocol"], "http");
        assert_eq!(post_src["HasSegments"], false);
        assert_eq!(post_src["SupportsDirectPlay"], true);

        // 8. Direct-play stream with a Range request → 206 + Content-Range.
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/Videos/{matrix_id}/stream?static=true&api_key={TOKEN}"
                    ))
                    .header("Range", "bytes=0-9")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::PARTIAL_CONTENT);
        let cr = resp
            .headers()
            .get("content-range")
            .unwrap()
            .to_str()
            .unwrap();
        assert!(cr.starts_with("bytes 0-9/"), "content-range: {cr}");
        let ar = resp.headers().get("accept-ranges").unwrap();
        assert_eq!(ar, "bytes");
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(body.len(), 10, "10 bytes for 0-9 inclusive");

        // 8b. Direct play is ANONYMOUS — a player's media DataSource (ExoPlayer /
        // AVPlayer) can't carry the MediaBrowser auth header, so Jellyfin gates the
        // direct-play stream on the unguessable item id, not a token. No api_key
        // here ⇒ still 206 (faithful to Jellyfin's `GetVideoStream`).
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/Videos/{matrix_id}/stream?static=true"))
                    .header("Range", "bytes=0-9")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::PARTIAL_CONTENT,
            "direct play must serve without a token (anonymous, like Jellyfin)"
        );

        // 9. Full stream (no Range) → 200 with the whole file.
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/Videos/{matrix_id}/stream.mp4?api_key={TOKEN}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(body.len(), "not-a-real-video-but-has-bytes".len());

        // 10. Image request → 404 (no artwork seeded here), client falls back gracefully.
        let (st, _) = get_json(&app, &format!("/Items/{matrix_id}/Images/Primary")).await;
        assert_eq!(st, StatusCode::NOT_FOUND);
    }

    // Bare /Items (no ParentId, non-recursive) must return ONLY the top-level
    // library views, not the flat item table — the fix for Findroid's "My media"
    // listing every movie/season as a card. Plus the Home `/Items/Latest` row.
    #[tokio::test]
    async fn items_root_scoping_and_latest() {
        let tmp = tempfile::tempdir().unwrap();
        let app = seeded_app(tmp.path()).await;

        // Bare /Items → exactly the two CollectionFolder views.
        let (st, top) = get_json(&app, "/Items").await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(top["TotalRecordCount"], 2, "top-level = the two libraries");
        for it in top["Items"].as_array().unwrap() {
            assert_eq!(it["Type"], "CollectionFolder");
        }

        // Recursive with no ParentId stays library-wide (unaffected by the fix).
        let (_, all_movies) = get_json(&app, "/Items?Recursive=true&IncludeItemTypes=Movie").await;
        assert_eq!(all_movies["TotalRecordCount"], 2);

        // /Items/Latest → a BARE array of leaf items (no folders), newest first.
        let (st, latest) = get_json(&app, "/Items/Latest").await;
        assert_eq!(st, StatusCode::OK);
        let arr = latest.as_array().expect("Latest returns a bare array");
        assert!(!arr.is_empty(), "recently-added items present");
        for it in arr {
            assert_eq!(it["IsFolder"], false);
            assert_ne!(it["Type"], "CollectionFolder");
            assert_ne!(it["Type"], "Series");
            assert_ne!(it["Type"], "Season");
        }

        // Latest scoped to the movies library → only the two movies.
        let (_, views) = get_json(&app, "/UserViews").await;
        let movies_id = views["Items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|v| v["CollectionType"] == "movies")
            .unwrap()["Id"]
            .as_str()
            .unwrap()
            .to_string();
        let (_, latest_movies) =
            get_json(&app, &format!("/Items/Latest?ParentId={movies_id}")).await;
        let marr = latest_movies.as_array().unwrap();
        assert_eq!(marr.len(), 2, "two movies in the movies library");
        for m in marr {
            assert_eq!(m["Type"], "Movie");
        }
    }

    // The HLS master + variant playlists serve (routing + api_key auth + the
    // DB-runtime → equal-length segment math) WITHOUT spawning ffmpeg — only the
    // segment endpoint spawns, which the live GPU smoke covers. A transcode-shaped
    // query (VideoCodec present, no Static) drives the transcode path.
    #[tokio::test]
    async fn hls_playlists_serve() {
        let tmp = tempfile::tempdir().unwrap();
        let app = seeded_app(tmp.path()).await;

        // Give a movie a known runtime so the variant playlist has segments.
        let opts = SqliteConnectOptions::new().filename(tmp.path().join("rustyfin.db"));
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(opts)
            .await
            .unwrap();
        let mid: String =
            sqlx::query_scalar("SELECT id FROM items WHERE type='Movie' AND name='The Matrix'")
                .fetch_one(&pool)
                .await
                .unwrap();
        // 7 seconds → 3s segments ⇒ [3,3,1] = three segments.
        sqlx::query("UPDATE items SET run_time_ticks = 70000000 WHERE id = ?1")
            .bind(&mid)
            .execute(&pool)
            .await
            .unwrap();

        let q = format!(
            "VideoCodec=h264&AudioCodec=aac&MediaSourceId={mid}&SegmentContainer=ts&SegmentLength=3&PlaySessionId=sess&api_key={TOKEN}"
        );

        // Master playlist → one variant pointing at main.m3u8 (query forwarded).
        let (st, master) = get_text(&app, &format!("/Videos/{mid}/master.m3u8?{q}")).await;
        assert_eq!(st, StatusCode::OK);
        assert!(master.starts_with("#EXTM3U"), "master: {master}");
        assert!(master.contains("#EXT-X-STREAM-INF:BANDWIDTH="));
        assert!(
            master.contains("main.m3u8?"),
            "variant url forwarded: {master}"
        );

        // Variant playlist → VOD segment list, 3 segments, ENDLIST, segment URLs
        // carry the forwarded query + runtime/length ticks.
        let (st, variant) = get_text(&app, &format!("/Videos/{mid}/main.m3u8?{q}")).await;
        assert_eq!(st, StatusCode::OK);
        assert!(variant.contains("#EXT-X-PLAYLIST-TYPE:VOD"));
        assert!(variant.contains("#EXT-X-TARGETDURATION:3"));
        assert_eq!(variant.matches("#EXTINF:").count(), 3, "three segments");
        assert!(variant.contains("hls1/main/0.ts?VideoCodec=h264"));
        assert!(variant.contains("&runtimeTicks=0&actualSegmentLengthTicks=30000000"));
        assert!(variant.trim_end().ends_with("#EXT-X-ENDLIST"));

        // Playlists require auth (api_key) like every other stream route.
        let (st, _) = get_text(
            &app,
            &format!(
                "/Videos/{mid}/master.m3u8?{q_noauth}",
                q_noauth = "VideoCodec=h264"
            ),
        )
        .await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);
    }

    // Auth gate: browse endpoints require a valid token.
    #[tokio::test]
    async fn browse_requires_auth() {
        let tmp = tempfile::tempdir().unwrap();
        let app = seeded_app(tmp.path()).await;
        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/UserViews")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    // Unknown IncludeItemTypes must not leak the whole library.
    #[tokio::test]
    async fn unknown_item_type_returns_empty() {
        let tmp = tempfile::tempdir().unwrap();
        let app = seeded_app(tmp.path()).await;
        let (st, r) = get_json(&app, "/Items?Recursive=true&IncludeItemTypes=BogusKind").await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(r["TotalRecordCount"], 0);
    }

    fn tiny_png(path: &Path) {
        let mut img = image::RgbImage::new(40, 60);
        for p in img.pixels_mut() {
            *p = image::Rgb([20, 80, 160]);
        }
        let mut buf = Vec::new();
        image::DynamicImage::ImageRgb8(img)
            .write_to(&mut std::io::Cursor::new(&mut buf), image::ImageFormat::Png)
            .unwrap();
        std::fs::write(path, buf).unwrap();
    }

    // Image route: a stored Primary image serves (anonymous), resizes on
    // request, 404s for an absent type, and surfaces ImageTags + aspect ratio +
    // blurhash on the browse DTO.
    #[tokio::test]
    async fn image_route_and_dto_image_fields() {
        let tmp = tempfile::tempdir().unwrap();
        let app = seeded_app(tmp.path()).await;

        // Find a movie id via the API, then seed a Primary image for it directly.
        let opts = SqliteConnectOptions::new().filename(tmp.path().join("rustyfin.db"));
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(opts)
            .await
            .unwrap();
        let mid: String =
            sqlx::query_scalar("SELECT id FROM items WHERE type='Movie' AND name='The Matrix'")
                .fetch_one(&pool)
                .await
                .unwrap();
        let png_path = tmp.path().join("primary.png");
        tiny_png(&png_path);
        db::replace_images(
            &pool,
            &mid,
            &[db::ImageInsert {
                image_type: "Primary".into(),
                image_index: 0,
                path: png_path.to_string_lossy().into(),
                width: Some(40),
                height: Some(60),
                blurhash: Some("LKO2:N%2Tw=w]~RBVZRi};RPxuwH".into()),
                date_modified: Some("2026-06-22T00:00:00Z".into()),
            }],
        )
        .await
        .unwrap();

        // Image route is anonymous (no token) — matches real Jellyfin
        // (`ImageController.GetItemImage` carries no `[Authorize]`).
        let img = |uri: String| {
            let app = app.clone();
            async move {
                app.oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
                    .await
                    .unwrap()
            }
        };

        let resp = img(format!("/Items/{mid}/Images/Primary")).await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get("content-type").unwrap(),
            "image/png",
            "original served verbatim"
        );
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        assert!(!body.is_empty(), "image bytes served");

        // Case-insensitive routing (Jellyfin/ASP.NET parity): Findroid's image
        // URL builder hardcodes a lowercase `items` segment, so `/items/{id}/...`
        // must resolve the same as `/Items/{id}/...` — otherwise posters 404.
        let resp = img(format!("/items/{mid}/Images/Primary")).await;
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "lowercase `items` literal must route (Findroid sends it)"
        );
        // Fully case-folded literals + image-type param (find_image is NOCASE).
        let resp = img(format!("/ITEMS/{mid}/images/primary")).await;
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "all literal segments are case-insensitive"
        );

        // Resize → JPEG, smaller.
        let resp = img(format!("/Items/{mid}/Images/Primary?maxWidth=20")).await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.headers().get("content-type").unwrap(), "image/jpeg");

        // No backdrop → 404.
        let resp = img(format!("/Items/{mid}/Images/Backdrop")).await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);

        // The browse DTO now carries the image tag + aspect ratio + blurhash.
        let (st, item) = get_json(&app, &format!("/Items/{mid}")).await;
        assert_eq!(st, StatusCode::OK);
        assert!(
            item["ImageTags"]["Primary"].is_string(),
            "ImageTags.Primary set"
        );
        let aspect = item["PrimaryImageAspectRatio"].as_f64().unwrap();
        assert!((aspect - 40.0 / 60.0).abs() < 1e-6, "aspect ratio = w/h");
        assert!(
            item["ImageBlurHashes"]["Primary"].is_object(),
            "ImageBlurHashes.Primary present"
        );
    }

    #[test]
    fn canonicalize_path_rewrites_literals_preserves_params() {
        // Findroid's lowercase image path → canonical casing.
        assert_eq!(
            canonicalize_path("/items/b9f7/Images/Primary").as_deref(),
            Some("/Items/b9f7/Images/Primary")
        );
        // Whole-path case folding of known literals.
        assert_eq!(
            canonicalize_path("/system/info/public").as_deref(),
            Some("/System/Info/Public")
        );
        assert_eq!(
            canonicalize_path("/USERVIEWS").as_deref(),
            Some("/UserViews")
        );
        // Already canonical → no rewrite, no allocation.
        assert_eq!(canonicalize_path("/Items/abc/Images/Primary"), None);
        assert_eq!(canonicalize_path("/Items"), None);
        // Non-literal segments (ids, image-type param) pass through untouched —
        // their case is preserved for the handler / DB lookup.
        assert_eq!(canonicalize_path("/Items/AbCdEf123/Images/Backdrop"), None);
        // A param value that isn't a known literal is never "corrected".
        assert_eq!(canonicalize_path("/Videos/AbC/stream"), None);
        // Trailing slash + empty segments survive.
        assert_eq!(canonicalize_path("/items/").as_deref(), Some("/Items/"));
    }

    // Parse the real route table out of this source file so the case-insensitive
    // routing invariant can't silently rot as routes are added: every literal
    // segment of every registered route path must be canonicalizable (present in
    // CANONICAL_SEGMENTS) — otherwise that route stays case-sensitive and a
    // lowercase client request 404s with no test/compile failure to catch it.
    // Exceptions must be opted in explicitly.
    #[test]
    fn every_route_literal_is_case_insensitive_or_explicitly_opted_out() {
        // `healthz` (container healthcheck) and the `/sso/*` web surface are
        // rustyfin's own routes, not Jellyfin's — there's no shipped client
        // requesting a different casing, so they stay case-sensitive (lowercase)
        // by design and are excluded from the canonical-casing invariant.
        const INTENTIONALLY_CASE_SENSITIVE: &[&str] = &[
            "healthz", "sso", "login", "callback", "tokens", "revoke", "logout", "api", "session",
        ];
        // Built without the contiguous registrar token so this test's own source
        // doesn't match when we scan the file for route registrations.
        let marker = concat!(".rou", "te(");
        let src = include_str!("main.rs");
        let known: std::collections::HashSet<String> = CANONICAL_SEGMENTS
            .iter()
            .chain(INTENTIONALLY_CASE_SENSITIVE)
            .map(|s| s.to_ascii_lowercase())
            .collect();
        let mut routes_seen = 0usize;
        let mut missing = Vec::new();
        for chunk in src.split(marker).skip(1) {
            // The route path is the first string literal after the registrar.
            let Some((_, after_quote)) = chunk.split_once('"') else {
                continue;
            };
            let Some(path) = after_quote.split('"').next() else {
                continue;
            };
            if !path.starts_with('/') {
                continue;
            }
            routes_seen += 1;
            for seg in path.split('/') {
                if seg.is_empty() || seg.starts_with(':') || seg.starts_with('*') {
                    continue;
                }
                if !known.contains(&seg.to_ascii_lowercase()) {
                    missing.push(format!("{seg} (route {path})"));
                }
            }
        }
        assert!(
            routes_seen >= 15,
            "route-table scan found too few routes ({routes_seen}) — parser likely broke"
        );
        assert!(
            missing.is_empty(),
            "route literal(s) not covered for case-insensitive routing — add each \
             to CANONICAL_SEGMENTS or INTENTIONALLY_CASE_SENSITIVE: {missing:?}"
        );
    }

    // The `/sso/*` cookie surface must NOT be wrapped
    // by the media API's `CorsLayer::very_permissive()` (which reflects the request
    // Origin with `Allow-Credentials: true` — combined with cookies that would be a
    // cross-site read-exfil vector). The sso routes are merged AFTER the layer, so a
    // refactor that folds them back under it would flip this test.
    #[tokio::test]
    async fn sso_surface_is_not_under_permissive_cors() {
        let tmp = tempfile::tempdir().unwrap();
        let app = seeded_app(tmp.path()).await; // oidc: None — /sso/* still routed, 404s

        // A media-API route IS under the permissive credentialed CORS.
        let media = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/System/Info/Public")
                    .header("Origin", "https://evil.example")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert!(
            media
                .headers()
                .contains_key("access-control-allow-credentials"),
            "media API is expected to carry the permissive credentialed CORS"
        );

        // The cookie surface must NOT advertise credentialed cross-origin access —
        // both the OIDC entry point and the JSON API the web client drives (the
        // latter returns the CSRF token, so a credentialed cross-origin read would
        // be a token-disclosure vector).
        for path in ["/sso/login", "/sso/api/session"] {
            let resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(path)
                        .header("Origin", "https://evil.example")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert!(
                !resp
                    .headers()
                    .contains_key("access-control-allow-credentials"),
                "{path} must NOT be under very_permissive CORS"
            );
        }
    }

    // ── Admin user management ────────────────────────────────────────────────

    // Send a request carrying an explicit X-Emby-Token (so non-admin paths can be
    // exercised with TOKEN2), with an optional JSON body. Returns status + body.
    async fn send_as(
        app: &Router,
        method: &str,
        uri: &str,
        token: &str,
        body: Option<serde_json::Value>,
    ) -> (StatusCode, serde_json::Value) {
        let builder = Request::builder()
            .method(method)
            .uri(uri)
            .header("X-Emby-Token", token);
        let req = match body {
            Some(b) => builder
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&b).unwrap()))
                .unwrap(),
            None => builder.body(Body::empty()).unwrap(),
        };
        let resp = app.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let json = if bytes.is_empty() {
            serde_json::Value::Null
        } else {
            serde_json::from_slice(&bytes).unwrap()
        };
        (status, json)
    }

    // Create a user → it appears in the list with a correct default UserDto +
    // policy; the new user can log in with the password it was created with.
    #[tokio::test]
    async fn create_user_appears_in_list_with_default_policy() {
        let tmp = tempfile::tempdir().unwrap();
        let app = seeded_app(tmp.path()).await;

        let (st, dto) = send_json(
            &app,
            "POST",
            "/Users/New",
            Some(serde_json::json!({ "Name": "bay", "Password": "sunflower" })),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(dto["Name"], "bay");
        assert_eq!(dto["HasPassword"], true);
        let pol = &dto["Policy"];
        // New users default to the permissive policy (zero-regression for a
        // single-admin server) and are NOT admins.
        assert_eq!(pol["IsAdministrator"], false);
        assert_eq!(pol["IsDisabled"], false);
        assert_eq!(pol["EnableAllFolders"], true);
        assert!(pol["EnabledFolders"].as_array().unwrap().is_empty());
        assert_eq!(pol["EnableRemoteControlOfOtherUsers"], false);
        // SyncPlayAccess is the STRING enum name (JsonStringEnumConverter parity).
        assert_eq!(pol["SyncPlayAccess"], "CreateAndJoinGroups");

        // The list (admin) now includes both kayos + guest + bay.
        let (st, list) = get_json(&app, "/Users").await;
        assert_eq!(st, StatusCode::OK);
        let names: Vec<&str> = list
            .as_array()
            .unwrap()
            .iter()
            .map(|u| u["Name"].as_str().unwrap())
            .collect();
        assert!(names.contains(&"bay"), "created user is listed: {names:?}");
        assert!(names.contains(&"kayos") && names.contains(&"guest"));

        // The created password authenticates.
        let (st, _) = send_json(
            &app,
            "POST",
            "/Users/AuthenticateByName",
            Some(serde_json::json!({ "Username": "bay", "Pw": "sunflower" })),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "new user can log in");
    }

    // Set-policy round-trips: enable_all_folders=false + an explicit allow-list +
    // a non-default SyncPlay level persist and re-emit on the UserDto.
    #[tokio::test]
    async fn set_policy_round_trips() {
        let tmp = tempfile::tempdir().unwrap();
        let app = seeded_app(tmp.path()).await;

        // Create a plain user to mutate.
        let (_, bay) = send_json(
            &app,
            "POST",
            "/Users/New",
            Some(serde_json::json!({ "Name": "bay" })),
        )
        .await;
        let uid = bay["Id"].as_str().unwrap().to_string();

        let (st, _) = send_json(
            &app,
            "POST",
            &format!("/Users/{uid}/Policy"),
            Some(serde_json::json!({
                "IsAdministrator": false,
                "IsDisabled": false,
                "EnableAllFolders": false,
                "EnabledFolders": ["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"],
                "SyncPlayAccess": "JoinGroups",
                "EnableRemoteControlOfOtherUsers": true,
                // An ignored, non-enforced policy field must not 400.
                "EnableContentDeletion": true
            })),
        )
        .await;
        assert_eq!(st, StatusCode::NO_CONTENT);

        // Re-read the user → the enforced subset round-tripped (ids normalized to
        // lowercase hex, stored as a JSON allow-list).
        let (_, dto) = get_json(&app, &format!("/Users/{uid}")).await;
        let pol = &dto["Policy"];
        assert_eq!(pol["EnableAllFolders"], false);
        assert_eq!(pol["SyncPlayAccess"], "JoinGroups");
        assert_eq!(pol["EnableRemoteControlOfOtherUsers"], true);
        let folders: Vec<&str> = pol["EnabledFolders"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert_eq!(
            folders,
            vec![
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
            ],
            "allow-list normalized + persisted"
        );

        // An invalid SyncPlayAccess is rejected (400), not silently stored.
        let (st, _) = send_json(
            &app,
            "POST",
            &format!("/Users/{uid}/Policy"),
            Some(serde_json::json!({
                "IsAdministrator": false,
                "EnableAllFolders": true,
                "SyncPlayAccess": "Bogus"
            })),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
    }

    // The last-admin / last-enabled guards all 403 (de-admin, disable, delete the
    // sole admin). seeded_app has exactly one admin (kayos).
    #[tokio::test]
    async fn last_admin_guards() {
        let tmp = tempfile::tempdir().unwrap();
        let app = seeded_app(tmp.path()).await;

        // The sole admin's id.
        let (_, me) = get_json(&app, "/Users/Me").await;
        let admin_id = me["Id"].as_str().unwrap().to_string();

        // De-admin the only admin → 403.
        let (st, _) = send_json(
            &app,
            "POST",
            &format!("/Users/{admin_id}/Policy"),
            Some(serde_json::json!({
                "IsAdministrator": false,
                "EnableAllFolders": true
            })),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "can't drop the last admin");

        // Disabling an admin → 403 (Jellyfin refuses to disable admins outright).
        let (st, _) = send_json(
            &app,
            "POST",
            &format!("/Users/{admin_id}/Policy"),
            Some(serde_json::json!({
                "IsAdministrator": true,
                "IsDisabled": true,
                "EnableAllFolders": true
            })),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "can't disable an admin");

        // Deleting the last admin → 403.
        let (st, _) = send_json(&app, "DELETE", &format!("/Users/{admin_id}"), None).await;
        assert_eq!(st, StatusCode::FORBIDDEN, "can't delete the last admin");

        // The admin still exists + is still an admin.
        let (st, dto) = get_json(&app, &format!("/Users/{admin_id}")).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(dto["Policy"]["IsAdministrator"], true);
    }

    // A user changing its OWN password must supply the correct current password;
    // on success the user's OTHER tokens are revoked but the caller's survives.
    #[tokio::test]
    async fn self_password_change_verifies_current_and_revokes_other_tokens() {
        let tmp = tempfile::tempdir().unwrap();
        let app = seeded_app(tmp.path()).await;

        // guest (TOKEN2, password "pw") gets a SECOND active token we expect to be
        // revoked when guest changes its own password with TOKEN2.
        let other_token = "p8aguestother00000000000000000000";
        {
            let pool = SqlitePoolOptions::new()
                .max_connections(1)
                .connect_with(
                    SqliteConnectOptions::new()
                        .filename(tmp.path().join("rustyfin.db"))
                        .foreign_keys(true),
                )
                .await
                .unwrap();
            let gid: String = sqlx::query_scalar("SELECT id FROM users WHERE username='guest'")
                .fetch_one(&pool)
                .await
                .unwrap();
            sqlx::query(
                "INSERT INTO access_tokens (token, user_id, is_active, created_at, last_activity_at) \
                 VALUES (?1, ?2, 1, ?3, ?3)",
            )
            .bind(other_token)
            .bind(&gid)
            .bind(chrono::Utc::now().to_rfc3339())
            .execute(&pool)
            .await
            .unwrap();
        }

        // Wrong current password → 403, nothing changes.
        let (st, _) = send_as(
            &app,
            "POST",
            "/Users/Password",
            TOKEN2,
            Some(serde_json::json!({ "CurrentPw": "wrong", "NewPw": "next" })),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "wrong current pw rejected");

        // Correct current password → 204.
        let (st, _) = send_as(
            &app,
            "POST",
            "/Users/Password",
            TOKEN2,
            Some(serde_json::json!({ "CurrentPw": "pw", "NewPw": "next" })),
        )
        .await;
        assert_eq!(st, StatusCode::NO_CONTENT);

        // The new password authenticates; the old one no longer does.
        let (st, _) = send_json(
            &app,
            "POST",
            "/Users/AuthenticateByName",
            Some(serde_json::json!({ "Username": "guest", "Pw": "next" })),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "new password works");

        // The caller's own token (TOKEN2) still works; the OTHER token is revoked.
        let (st, _) = send_as(&app, "GET", "/Users/Me", TOKEN2, None).await;
        assert_eq!(st, StatusCode::OK, "caller's token survives");
        let (st, _) = send_as(&app, "GET", "/Users/Me", other_token, None).await;
        assert_eq!(
            st,
            StatusCode::UNAUTHORIZED,
            "other token revoked on password change"
        );
    }

    // Authorization: a non-admin is forbidden from every admin user-management
    // route; an admin may reset a user's password without the current one.
    #[tokio::test]
    async fn non_admin_forbidden_and_admin_can_reset() {
        let tmp = tempfile::tempdir().unwrap();
        let app = seeded_app(tmp.path()).await;

        // guest (TOKEN2) is non-admin → 403 on the admin surface.
        let (st, _) = send_as(
            &app,
            "POST",
            "/Users/New",
            TOKEN2,
            Some(serde_json::json!({ "Name": "intruder" })),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "non-admin can't create users");

        let (st, _) = send_as(&app, "GET", "/Users", TOKEN2, None).await;
        assert_eq!(st, StatusCode::FORBIDDEN, "non-admin can't list users");

        // guest's own id, for the policy/delete probes.
        let (_, guest_dto) = send_as(&app, "GET", "/Users/Me", TOKEN2, None).await;
        let gid = guest_dto["Id"].as_str().unwrap().to_string();
        let (st, _) = send_as(
            &app,
            "POST",
            &format!("/Users/{gid}/Policy"),
            TOKEN2,
            Some(serde_json::json!({ "IsAdministrator": true, "EnableAllFolders": true })),
        )
        .await;
        assert_eq!(
            st,
            StatusCode::FORBIDDEN,
            "non-admin can't grant itself admin via Policy"
        );
        let (st, _) = send_as(&app, "DELETE", &format!("/Users/{gid}"), TOKEN2, None).await;
        assert_eq!(st, StatusCode::FORBIDDEN, "non-admin can't delete users");

        // Admin resets guest's password WITHOUT the current one → 204, and the new
        // password authenticates.
        let (st, _) = send_json(
            &app,
            "POST",
            &format!("/Users/Password?userId={gid}"),
            Some(serde_json::json!({ "NewPw": "adminset" })),
        )
        .await;
        assert_eq!(st, StatusCode::NO_CONTENT, "admin sets pw without current");
        let (st, _) = send_json(
            &app,
            "POST",
            "/Users/AuthenticateByName",
            Some(serde_json::json!({ "Username": "guest", "Pw": "adminset" })),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
    }

    // Delete a non-admin user → 204, gone from the list + its tokens dead. With a
    // second admin present, the first admin CAN be deleted (guard is last-admin,
    // not no-admin).
    #[tokio::test]
    async fn delete_user_and_second_admin_allows_admin_delete() {
        let tmp = tempfile::tempdir().unwrap();
        let app = seeded_app(tmp.path()).await;

        // Delete guest (non-admin) → 204; its token is revoked.
        let (_, guest_dto) = send_as(&app, "GET", "/Users/Me", TOKEN2, None).await;
        let gid = guest_dto["Id"].as_str().unwrap().to_string();
        let (st, _) = send_json(&app, "DELETE", &format!("/Users/{gid}"), None).await;
        assert_eq!(st, StatusCode::NO_CONTENT);
        let (st, _) = send_as(&app, "GET", "/Users/Me", TOKEN2, None).await;
        assert_eq!(st, StatusCode::UNAUTHORIZED, "deleted user's token is dead");
        let (st, _) = get_json(&app, &format!("/Users/{gid}")).await;
        assert_eq!(st, StatusCode::NOT_FOUND);

        // Create + promote a second admin, then the original admin becomes
        // deletable (two admins ⇒ neither is the "last" one).
        let (_, second) = send_json(
            &app,
            "POST",
            "/Users/New",
            Some(serde_json::json!({ "Name": "admin2", "Password": "pw2" })),
        )
        .await;
        let second_id = second["Id"].as_str().unwrap().to_string();
        let (st, _) = send_json(
            &app,
            "POST",
            &format!("/Users/{second_id}/Policy"),
            Some(serde_json::json!({ "IsAdministrator": true, "EnableAllFolders": true })),
        )
        .await;
        assert_eq!(st, StatusCode::NO_CONTENT);

        let (_, me) = get_json(&app, "/Users/Me").await;
        let admin_id = me["Id"].as_str().unwrap().to_string();
        let (st, _) = send_json(&app, "DELETE", &format!("/Users/{admin_id}"), None).await;
        assert_eq!(
            st,
            StatusCode::NO_CONTENT,
            "an admin is deletable once another admin exists"
        );
    }

    // The UserDto + UserPolicy wire shape: PascalCase keys, SyncPlayAccess is a
    // STRING (Jellyfin's JsonStringEnumConverter), and the seeded admin reflects
    // its real stored policy.
    #[tokio::test]
    async fn user_dto_policy_wire_shape() {
        let tmp = tempfile::tempdir().unwrap();
        let app = seeded_app(tmp.path()).await;

        let (st, me) = get_json(&app, "/Users/Me").await;
        assert_eq!(st, StatusCode::OK);
        // PascalCase top-level keys.
        assert!(me["Name"].is_string());
        assert!(me["Id"].is_string());
        assert!(me["Policy"].is_object());
        let pol = &me["Policy"];
        // The seeded admin is an admin, all-folders, with remote-control on
        // (admins get it by default), and CreateAndJoinGroups as a string.
        assert_eq!(pol["IsAdministrator"], true);
        assert_eq!(pol["EnableAllFolders"], true);
        assert_eq!(pol["EnableRemoteControlOfOtherUsers"], true);
        assert!(
            pol["SyncPlayAccess"].is_string(),
            "SyncPlayAccess serializes as a string name, not an int"
        );
        assert_eq!(pol["SyncPlayAccess"], "CreateAndJoinGroups");
    }

    // ── Per-user library access control (faithful to BaseItem.IsVisible) ──────
    //
    // seeded_app has two libraries (Movies, Shows). The admin (TOKEN, all-folders)
    // sees both. We restrict the guest (TOKEN2) to a single library and assert the
    // full ACL surface: filtered lists, forbidden-ParentId 401, invisible-item 404,
    // PlaybackInfo 404, playstate noop/404, and that the anonymous stream + image
    // routes stay reachable with no token (unchanged, matching Jellyfin).

    // Resolve the (movies, shows) library ids + one playable leaf in each, as admin.
    async fn acl_fixtures(app: &Router) -> (String, String, String, String) {
        let (st, views) = get_json(app, "/UserViews").await;
        assert_eq!(st, StatusCode::OK);
        let mut movies = None;
        let mut shows = None;
        for v in views["Items"].as_array().unwrap() {
            let id = v["Id"].as_str().unwrap().to_string();
            match v["Name"].as_str().unwrap() {
                "Movies" => movies = Some(id),
                "Shows" => shows = Some(id),
                _ => {}
            }
        }
        let movies = movies.expect("Movies library");
        let shows = shows.expect("Shows library");
        // A leaf item in each library (recursive list under the library).
        let leaf = |lib: String| {
            let app = app.clone();
            async move {
                let (_, r) = get_json(
                    &app,
                    &format!("/Items?ParentId={lib}&Recursive=true&IncludeItemTypes=Movie,Episode"),
                )
                .await;
                r["Items"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|i| i["IsFolder"].as_bool() != Some(true))
                    .map(|i| i["Id"].as_str().unwrap().to_string())
                    .expect("a leaf item in the library")
            }
        };
        let movie_item = leaf(movies.clone()).await;
        let show_item = leaf(shows.clone()).await;
        (movies, shows, movie_item, show_item)
    }

    // Restrict the guest (TOKEN2) to a single library via the admin Policy route.
    async fn restrict_guest_to(app: &Router, libraries: &[&str]) {
        let (_, me) = send_as(app, "GET", "/Users/Me", TOKEN2, None).await;
        let guest_id = me["Id"].as_str().unwrap().to_string();
        let (st, _) = send_json(
            app,
            "POST",
            &format!("/Users/{guest_id}/Policy"),
            Some(serde_json::json!({
                "IsAdministrator": false,
                "IsDisabled": false,
                "EnableAllFolders": false,
                "EnabledFolders": libraries,
                "SyncPlayAccess": "CreateAndJoinGroups",
                "EnableRemoteControlOfOtherUsers": false
            })),
        )
        .await;
        assert_eq!(st, StatusCode::NO_CONTENT);
    }

    #[tokio::test]
    async fn library_acl_filters_and_gates() {
        let tmp = tempfile::tempdir().unwrap();
        let app = seeded_app(tmp.path()).await;
        let (movies, shows, movie_item, show_item) = acl_fixtures(&app).await;

        // Restrict the guest to Movies only.
        restrict_guest_to(&app, &[&movies]).await;

        // 1. /Items (no ParentId) → only items under Movies; nothing from Shows.
        let (st, items) = send_as(&app, "GET", "/Items?Recursive=true", TOKEN2, None).await;
        assert_eq!(st, StatusCode::OK);
        let ids: Vec<&str> = items["Items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| i["Id"].as_str().unwrap())
            .collect();
        assert!(ids.contains(&movie_item.as_str()), "Movies item is visible");
        assert!(
            !ids.contains(&show_item.as_str()),
            "Shows item filtered out for the restricted user"
        );

        // 2. /UserViews → only Movies.
        let (_, views) = send_as(&app, "GET", "/UserViews", TOKEN2, None).await;
        let view_ids: Vec<&str> = views["Items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v["Id"].as_str().unwrap())
            .collect();
        assert_eq!(view_ids, vec![movies.as_str()], "only the enabled library");

        // 3. /Items?ParentId={Shows} → 401 (faithful to ItemsController's
        //    "not permitted to access Library" Unauthorized).
        let (st, _) = send_as(
            &app,
            "GET",
            &format!("/Items?ParentId={shows}"),
            TOKEN2,
            None,
        )
        .await;
        assert_eq!(st, StatusCode::UNAUTHORIZED, "forbidden ParentId → 401");
        // ...and the allowed ParentId works.
        let (st, _) = send_as(
            &app,
            "GET",
            &format!("/Items?ParentId={movies}"),
            TOKEN2,
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK, "allowed ParentId → 200");

        // 4. GET /Items/{Shows item} → 404 (invisible item not-found).
        let (st, _) = send_as(&app, "GET", &format!("/Items/{show_item}"), TOKEN2, None).await;
        assert_eq!(st, StatusCode::NOT_FOUND, "invisible item → 404");
        // ...and the Movies item is reachable.
        let (st, _) = send_as(&app, "GET", &format!("/Items/{movie_item}"), TOKEN2, None).await;
        assert_eq!(st, StatusCode::OK);

        // 5. PlaybackInfo on the inaccessible item → 404 (no source offered).
        let (st, _) = send_as(
            &app,
            "GET",
            &format!("/Items/{show_item}/PlaybackInfo"),
            TOKEN2,
            None,
        )
        .await;
        assert_eq!(st, StatusCode::NOT_FOUND, "PlaybackInfo on invisible → 404");

        // 6. Playstate writes on the inaccessible item:
        //    - the Playing report 204-noops (treats inaccessible as unresolved)
        //      and writes no user_data;
        //    - mark-played / favorite → 404.
        let (st, _) = send_as(
            &app,
            "POST",
            "/Sessions/Playing",
            TOKEN2,
            Some(serde_json::json!({ "ItemId": show_item })),
        )
        .await;
        assert_eq!(
            st,
            StatusCode::NO_CONTENT,
            "Playing report on invisible noops"
        );
        let (st, _) = send_as(
            &app,
            "POST",
            &format!("/UserPlayedItems/{show_item}"),
            TOKEN2,
            None,
        )
        .await;
        assert_eq!(st, StatusCode::NOT_FOUND, "mark-played invisible → 404");
        let (st, _) = send_as(
            &app,
            "POST",
            &format!("/UserFavoriteItems/{show_item}"),
            TOKEN2,
            None,
        )
        .await;
        assert_eq!(st, StatusCode::NOT_FOUND, "favorite invisible → 404");
        // No user_data was written for the inaccessible item.
        let (_, after) = send_as(&app, "GET", "/Users/me/Items/Resume", TOKEN2, None).await;
        assert!(
            after["Items"]
                .as_array()
                .map(|a| a.is_empty())
                .unwrap_or(true),
            "no resume entry created for the inaccessible item"
        );

        // 7. Playstate writes on the ALLOWED item succeed.
        let (st, _) = send_as(
            &app,
            "POST",
            &format!("/UserPlayedItems/{movie_item}"),
            TOKEN2,
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK, "mark-played accessible → 200");

        // 8. The all-folders admin still sees BOTH items (zero regression).
        let (_, all) = get_json(&app, "/Items?Recursive=true").await;
        let aids: Vec<&str> = all["Items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| i["Id"].as_str().unwrap())
            .collect();
        assert!(aids.contains(&movie_item.as_str()) && aids.contains(&show_item.as_str()));
        // Admin can read the Shows item and its PlaybackInfo.
        let (st, _) = get_json(&app, &format!("/Items/{show_item}")).await;
        assert_eq!(st, StatusCode::OK);

        // 9. Stream + image of the Shows item stay reachable ANONYMOUSLY (no token)
        //    — un-ACL'd, matching Jellyfin's GetVideoStream / GetItemImage.
        let stream = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/Videos/{show_item}/stream?static=true"))
                    .header("Range", "bytes=0-4")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            stream.status(),
            StatusCode::PARTIAL_CONTENT,
            "stream is anonymous + un-ACL'd even for an item the restricted user can't browse"
        );
    }

    #[tokio::test]
    async fn library_acl_empty_allowlist_sees_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let app = seeded_app(tmp.path()).await;
        let (_movies, _shows, _mi, _si) = acl_fixtures(&app).await;

        // A user with zero enabled libraries sees nothing.
        restrict_guest_to(&app, &[]).await;

        let (st, items) = send_as(&app, "GET", "/Items?Recursive=true", TOKEN2, None).await;
        assert_eq!(st, StatusCode::OK);
        assert!(
            items["Items"].as_array().unwrap().is_empty(),
            "empty allow-list ⇒ zero items"
        );
        let (_, views) = send_as(&app, "GET", "/UserViews", TOKEN2, None).await;
        assert!(
            views["Items"].as_array().unwrap().is_empty(),
            "empty allow-list ⇒ no libraries"
        );
    }

    // ── App-tokens ───────────────────────────────────────────────────────────

    // End-to-end: mint an app-token, log in with it via AuthenticateByName (the
    // native-client path), list it (no plaintext leaks), then revoke it and prove
    // the same token no longer authenticates — while the real password still does.
    #[tokio::test]
    async fn app_token_mint_login_list_and_revoke() {
        let tmp = tempfile::tempdir().unwrap();
        let app = seeded_app(tmp.path()).await;

        // Empty name → 400.
        let (st, _) = send_json(
            &app,
            "POST",
            "/Sulkta/AppTokens",
            Some(serde_json::json!({ "Name": "   " })),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "empty name rejected");

        // Mint a token (admin "kayos"). The plaintext is returned exactly here.
        let (st, created) = send_json(
            &app,
            "POST",
            "/Sulkta/AppTokens",
            Some(serde_json::json!({ "Name": "Living room TV" })),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let token = created["Token"].as_str().unwrap().to_string();
        let token_id = created["Id"].as_str().unwrap().to_string();
        assert!(token.starts_with("rfat_"), "token carries the rfat_ prefix");
        assert_eq!(created["Name"], "Living room TV");
        assert!(created["DateCreated"].as_str().unwrap().ends_with('Z'));

        // A native client logs in with the app-token in the Pw field → 200 + a
        // usable session token.
        let (st, auth) = send_as(
            &app,
            "POST",
            "/Users/AuthenticateByName",
            TOKEN,
            Some(serde_json::json!({ "Username": "kayos", "Pw": token })),
        )
        .await;
        assert_eq!(
            st,
            StatusCode::OK,
            "app-token logs in via AuthenticateByName"
        );
        let session_token = auth["AccessToken"].as_str().unwrap().to_string();
        assert!(!session_token.is_empty());
        // The minted session token actually authorizes a request.
        let (st, _) = send_as(&app, "GET", "/Users/Me", &session_token, None).await;
        assert_eq!(st, StatusCode::OK);

        // The list shows the token but NEVER the plaintext or its hash.
        let (st, list) = get_json(&app, "/Sulkta/AppTokens").await;
        assert_eq!(st, StatusCode::OK);
        let arr = list.as_array().unwrap();
        assert_eq!(arr.len(), 1);
        assert_eq!(arr[0]["Id"], token_id);
        assert_eq!(arr[0]["Name"], "Living room TV");
        assert!(
            arr[0].get("Token").is_none(),
            "list must not leak the token"
        );
        assert!(arr[0].get("TokenHash").is_none() && arr[0].get("Hash").is_none());
        // It was used once (the AuthenticateByName above), so LastUsed is set.
        assert!(arr[0]["LastUsed"].is_string(), "verify stamped LastUsed");

        // An ordinary WRONG password still 401s (no regression / no token bypass).
        let (st, _) = send_as(
            &app,
            "POST",
            "/Users/AuthenticateByName",
            TOKEN,
            Some(serde_json::json!({ "Username": "kayos", "Pw": "definitely-wrong" })),
        )
        .await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);

        // The correct REAL password still authenticates (regression guard).
        let (st, _) = send_as(
            &app,
            "POST",
            "/Users/AuthenticateByName",
            TOKEN,
            Some(serde_json::json!({ "Username": "kayos", "Pw": "pw" })),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "real password still works");

        // Revoke the app-token → 204.
        let (st, _) = send_json(
            &app,
            "DELETE",
            &format!("/Sulkta/AppTokens/{token_id}"),
            None,
        )
        .await;
        assert_eq!(st, StatusCode::NO_CONTENT);

        // The now-revoked token no longer authenticates → 401.
        let (st, _) = send_as(
            &app,
            "POST",
            "/Users/AuthenticateByName",
            TOKEN,
            Some(serde_json::json!({ "Username": "kayos", "Pw": token })),
        )
        .await;
        assert_eq!(st, StatusCode::UNAUTHORIZED, "revoked token rejected");

        // Re-revoking (gone) → 404; the list is now empty.
        let (st, _) = send_json(
            &app,
            "DELETE",
            &format!("/Sulkta/AppTokens/{token_id}"),
            None,
        )
        .await;
        assert_eq!(st, StatusCode::NOT_FOUND, "second revoke 404s");
        let (_, list) = get_json(&app, "/Sulkta/AppTokens").await;
        assert!(list.as_array().unwrap().is_empty());
    }
}
