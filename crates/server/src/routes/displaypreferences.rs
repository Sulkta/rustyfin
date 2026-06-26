//! `/DisplayPreferences/*` — per-(user, item, client) layout preferences.
//!
//! Findroid (and the official clients) fetch DisplayPreferences right after
//! login to lay out the Home screen, then POST it back when the user reorders
//! sections / changes sort order / skip lengths. A 404 here surfaces as a hard
//! "Invalid HTTP status 404" on the client.
//!
//! This is a faithful port of Jellyfin's `DisplayPreferencesController`
//! (Jellyfin.Api) backed by the `DisplayPreferencesManager`: GET assembles the
//! `DisplayPreferencesDto` from the stored row (or the entity-constructor
//! defaults when nothing's stored yet), POST parses the DTO back and persists
//! it, scoped to the resolved user. The merged store (one row per
//! user/item/client + a child table of arbitrary custom prefs) lives in
//! `db::{get,upsert}_display_pref` / `{list,set}_custom_display_prefs`.

use std::collections::BTreeMap;

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::Json;
use md5::{Digest, Md5};
use serde::{Deserialize, Serialize};

use crate::auth::AuthUser;
use crate::db::{self, DisplayPrefRow};
use crate::error::AppError;
use crate::routes::normalize_id;
use crate::state::AppState;

/// Subset of `MediaBrowser.Model/Dto/DisplayPreferencesDto.cs`. Field names and
/// defaults mirror the C# DTO + `GetDisplayPreferences`. Null string fields are
/// omitted (Jellyfin serializes with `WhenWritingNull`). `CustomPrefs` values
/// are nullable to match the C# `Dictionary<string, string?>` — a null value
/// serializes as JSON `null`.
#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
pub(crate) struct DisplayPreferencesDto {
    id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    view_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sort_by: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    index_by: Option<String>,
    remember_indexing: bool,
    primary_image_height: i32,
    primary_image_width: i32,
    custom_prefs: BTreeMap<String, Option<String>>,
    scroll_direction: String,
    show_backdrop: bool,
    remember_sorting: bool,
    sort_order: String,
    show_sidebar: bool,
    client: String,
}

/// `?userId=&client=` query. `client` is `[Required]` in the C# but real clients
/// always send it; we default an absent client to "" rather than 400 so a sloppy
/// client still round-trips against a stable (user,item,"") key.
#[derive(Deserialize)]
pub(crate) struct DpQuery {
    #[serde(rename = "userId")]
    user_id: Option<String>,
    client: Option<String>,
}

/// Incoming POST body. PascalCase; every field `#[serde(default)]` so a client
/// that omits a field gets the type default (the C# DTO has the same effect via
/// model binding). `custom_prefs` mirrors the C# `Dictionary<string, string?>`.
#[derive(Deserialize, Default)]
#[serde(rename_all = "PascalCase", default)]
pub(crate) struct IncomingDisplayPreferences {
    index_by: Option<String>,
    /// `DisplayPreferencesDto`'s ctor defaults `ShowBackdrop = true`, and the C#
    /// model binder only overwrites JSON-present properties — so an omitted
    /// `ShowBackdrop` stays `true`. Match that (the other bools default `false`,
    /// which coincides with the Rust bool default).
    #[serde(default = "default_true")]
    show_backdrop: bool,
    show_sidebar: bool,
    scroll_direction: String,
    sort_by: Option<String>,
    sort_order: String,
    remember_indexing: bool,
    remember_sorting: bool,
    custom_prefs: BTreeMap<String, Option<String>>,
}

fn default_true() -> bool {
    true
}

/// Resolve the effective user id from the `?userId=` query, faithful to
/// `RequestHelpers.GetUserId`: absent/empty/`Guid.Empty` ⇒ the caller; equal ⇒
/// the caller; different + admin ⇒ that other user; different + non-admin ⇒ 403.
fn resolve_user_id(auth: &AuthUser, query_user_id: Option<&str>) -> Result<String, AppError> {
    // An all-zero id is `Guid.Empty`, which the C# `IsNullOrEmpty` treats as absent.
    let requested = query_user_id
        .map(normalize_id)
        .filter(|s| s.bytes().any(|b| b != b'0'));
    match requested {
        None => Ok(auth.user.id.clone()),
        Some(requested) if requested == auth.user.id => Ok(auth.user.id.clone()),
        Some(requested) if auth.user.is_admin() => Ok(requested),
        Some(_) => Err(AppError::Forbidden),
    }
}

/// Resolve the path `displayPreferencesId` to our storage/item key, faithful to
/// `Guid.TryParse(id, out itemId) ? itemId : id.GetMD5()`: a 32-hex id is used
/// dashless as-is; anything else is hashed with MD5 (the "usersettings" magic id
/// the web client uses lands here). `GetMD5()` hashes the UTF-16LE bytes
/// (`Encoding.Unicode`), so we do too — byte-identical to Jellyfin's stored key.
fn resolve_item_id(id: &str) -> String {
    let normalized = normalize_id(id);
    if normalized.len() == 32 && normalized.bytes().all(|b| b.is_ascii_hexdigit()) {
        normalized
    } else {
        let utf16: Vec<u8> = id.encode_utf16().flat_map(u16::to_le_bytes).collect();
        hex::encode(Md5::digest(utf16))
    }
}

/// A home section `{Order, Type}` as stored in the `home_sections` JSON array.
/// `Type` is the lowercased section name on the GET side (matching the C#
/// `homeSection.Type.ToString().ToLowerInvariant()`); the value the client POSTs
/// back is stored verbatim.
#[derive(Serialize, Deserialize)]
struct HomeSection {
    #[serde(rename = "Order")]
    order: i64,
    #[serde(rename = "Type")]
    section_type: String,
}

/// Default home-section types by order (`UpdateDisplayPreferences` in the C#).
/// Used only when a posted `homesection{n}` value doesn't parse as a section
/// type; real clients send a valid value, so this is a faithfulness backstop.
const HOME_SECTION_DEFAULTS: [&str; 8] = [
    "SmallLibraryTiles",
    "Resume",
    "ResumeAudio",
    "ResumeBook",
    "LiveTv",
    "NextUp",
    "LatestMedia",
    "None",
];

/// Valid `HomeSectionType` names (Jellyfin enum). A posted `homesection{n}` whose
/// value isn't one of these falls back to the by-order default — faithful to the
/// C# `Enum.TryParse<HomeSectionType>`.
const HOME_SECTION_TYPES: [&str; 8] = [
    "None",
    "SmallLibraryTiles",
    "LibraryButtons",
    "ActiveRecordings",
    "Resume",
    "ResumeAudio",
    "ResumeBook",
    "LatestMedia",
];

/// Whether `value` parses (case-insensitively) to a `HomeSectionType` /
/// `NextUp` / `LiveTv`. The C# enum also has `NextUp` and `LiveTv`; include them.
fn is_valid_home_section_type(value: &str) -> bool {
    let v = value.to_ascii_lowercase();
    HOME_SECTION_TYPES
        .iter()
        .any(|t| t.eq_ignore_ascii_case(&v))
        || v == "nextup"
        || v == "livetv"
}

/// `GET /DisplayPreferences/{id}` — assemble the stored preferences (or entity
/// defaults) into a `DisplayPreferencesDto`, faithful to the C# `GetDisplayPreferences`.
pub async fn get_display_preferences(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<String>,
    Query(q): Query<DpQuery>,
) -> Result<Json<DisplayPreferencesDto>, AppError> {
    let user_id = resolve_user_id(&auth, q.user_id.as_deref())?;
    let item_id = resolve_item_id(&id);
    let client = q.client.unwrap_or_default();

    // On a DB read error, fall back to the entity-default DTO rather than 500 —
    // the layout fetch should never hard-fail a client login.
    let row = db::get_display_pref(&state.db, &user_id, &item_id, &client)
        .await
        .unwrap_or(None)
        .unwrap_or_default();
    let custom = db::list_custom_display_prefs(&state.db, &user_id, &item_id, &client)
        .await
        .unwrap_or_default();

    let dto = build_dto(item_id, client, &row, custom);
    Ok(Json(dto))
}

/// Assemble the outgoing DTO from a stored/default row + the stored custom prefs,
/// in the exact insertion order of the C# `GetDisplayPreferences` (scalars are
/// inserted first; stored custom prefs are merged with `TryAdd`, so a scalar key
/// always wins over a stored custom one with the same name).
fn build_dto(
    item_id: String,
    client: String,
    row: &DisplayPrefRow,
    custom: Vec<(String, Option<String>)>,
) -> DisplayPreferencesDto {
    let mut custom_prefs: BTreeMap<String, Option<String>> = BTreeMap::new();

    // Home sections: `homesection{Order}` => Type (already lowercased when stored).
    if let Ok(sections) = serde_json::from_str::<Vec<HomeSection>>(&row.home_sections) {
        for s in sections {
            custom_prefs.insert(
                format!("homesection{}", s.order),
                Some(s.section_type.to_lowercase()),
            );
        }
    }

    custom_prefs.insert(
        "chromecastVersion".into(),
        Some(row.chromecast_version.to_lowercase()),
    );
    custom_prefs.insert(
        "skipForwardLength".into(),
        Some(row.skip_forward_length.to_string()),
    );
    custom_prefs.insert(
        "skipBackLength".into(),
        Some(row.skip_backward_length.to_string()),
    );
    // C# bool.ToString() → "True"/"False".
    custom_prefs.insert(
        "enableNextVideoInfoOverlay".into(),
        Some(
            if row.enable_next_video_info_overlay != 0 {
                "True"
            } else {
                "False"
            }
            .to_string(),
        ),
    );
    // tvhome / dashboardTheme are nullable on the GET side (null when unset).
    custom_prefs.insert("tvhome".into(), row.tv_home.clone());
    custom_prefs.insert("dashboardTheme".into(), row.dashboard_theme.clone());

    // Merge stored custom prefs — `TryAdd` semantics: a scalar key already present
    // wins, so only genuinely-custom keys are added.
    for (k, v) in custom {
        custom_prefs.entry(k).or_insert(v);
    }

    DisplayPreferencesDto {
        id: item_id,
        // The C# GET never sets ViewType.
        view_type: None,
        sort_by: Some(row.sort_by.clone()),
        index_by: row.index_by.clone(),
        remember_indexing: row.remember_indexing != 0,
        primary_image_height: 250,
        primary_image_width: 250,
        custom_prefs,
        scroll_direction: row.scroll_direction.clone(),
        show_backdrop: row.show_backdrop != 0,
        remember_sorting: row.remember_sorting != 0,
        sort_order: row.sort_order.clone(),
        show_sidebar: row.show_sidebar != 0,
        client,
    }
}

/// `POST /DisplayPreferences/{id}` — parse the DTO and persist it, faithful to
/// the C# `UpdateDisplayPreferences`: scalar keys are pulled out of `CustomPrefs`
/// and written to typed columns; the remaining custom prefs are stored verbatim.
pub async fn update_display_preferences(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<String>,
    Query(q): Query<DpQuery>,
    Json(body): Json<IncomingDisplayPreferences>,
) -> Result<StatusCode, AppError> {
    let user_id = resolve_user_id(&auth, q.user_id.as_deref())?;
    let item_id = resolve_item_id(&id);
    let client = q.client.unwrap_or_default();

    // Start from the existing stored row (or entity defaults) — matches the C#
    // `GetDisplayPreferences` which returns an attached/default entity to mutate.
    let mut row = db::get_display_pref(&state.db, &user_id, &item_id, &client)
        .await?
        .unwrap_or_default();

    // A mutable copy of the posted custom prefs; scalar keys are pulled OUT of it
    // and the remainder is what gets stored as custom prefs.
    let mut custom = body.custom_prefs;

    // IndexBy: the C# parses to the IndexingKind enum (null if it doesn't parse).
    // We store the raw non-empty string (it round-trips fine for our clients) and
    // treat empty/absent as null — never crash on an unrecognized value.
    row.index_by = body.index_by.filter(|s| !s.is_empty());
    row.show_backdrop = i64::from(body.show_backdrop);
    row.show_sidebar = i64::from(body.show_sidebar);
    row.scroll_direction = if body.scroll_direction.is_empty() {
        "Horizontal".into()
    } else {
        body.scroll_direction
    };

    // chromecastVersion: present + non-empty ⇒ that value, else "Stable".
    row.chromecast_version = match custom.remove("chromecastVersion").flatten() {
        Some(v) if !v.is_empty() => v,
        _ => "Stable".into(),
    };

    // enableNextVideoInfoOverlay: absent / null / empty ⇒ TRUE (the C# POST
    // default differs from the entity default); otherwise parse "true"/"false"
    // case-insensitively, defaulting true on a parse failure (lenient).
    row.enable_next_video_info_overlay = match custom.remove("enableNextVideoInfoOverlay").flatten()
    {
        Some(v) if !v.is_empty() => i64::from(!v.eq_ignore_ascii_case("false")),
        _ => 1,
    };

    // skip lengths: present + non-empty parse, else 15000 (the C# POST default).
    row.skip_backward_length = custom
        .remove("skipBackLength")
        .flatten()
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(15000);
    row.skip_forward_length = custom
        .remove("skipForwardLength")
        .flatten()
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(15000);

    // dashboardTheme / tvhome: present ⇒ the value (which may be null), else "".
    // The C# stores string.Empty when the key is absent (NOT null) — so a
    // present-but-null value also becomes "" here, matching `?? string.Empty`.
    row.dashboard_theme = Some(match custom.remove("dashboardTheme") {
        Some(v) => v.unwrap_or_default(),
        None => String::new(),
    });
    row.tv_home = Some(match custom.remove("tvhome") {
        Some(v) => v.unwrap_or_default(),
        None => String::new(),
    });

    // Home sections: every `homesection{order}` key → {Order, Type}. An invalid
    // type falls back to the by-order default (order<8) or "None", faithful to
    // the C# `Enum.TryParse<HomeSectionType>` + `defaults[order]`. Keys are
    // collected first (can't mutate the map while iterating its keys).
    let section_keys: Vec<String> = custom
        .keys()
        .filter(|k| k.to_ascii_lowercase().starts_with("homesection"))
        .cloned()
        .collect();
    let mut sections: Vec<HomeSection> = Vec::new();
    for key in section_keys {
        let value = custom.remove(&key).flatten().unwrap_or_default();
        // The order is the suffix after "homesection" (case-insensitive prefix).
        let order: i64 = key["homesection".len()..].parse().unwrap_or(0);
        let section_type = if is_valid_home_section_type(&value) {
            value
        } else if (0..8).contains(&order) {
            HOME_SECTION_DEFAULTS[order as usize].to_string()
        } else {
            "None".to_string()
        };
        sections.push(HomeSection {
            order,
            section_type,
        });
    }
    row.home_sections = serde_json::to_string(&sections).unwrap_or_else(|_| "[]".into());

    // `landing-*` keys: the C# parses each as a ViewType and drops empty ones AND
    // ones that don't parse (keeping only valid ViewTypes in CustomPrefs). We drop
    // empties but keep non-empty values without the ViewType check — a harmless
    // superset, since real clients only send valid ViewTypes.
    let empty_landing: Vec<String> = custom
        .iter()
        .filter(|(k, v)| {
            k.to_ascii_lowercase().starts_with("landing-")
                && v.as_deref().unwrap_or_default().is_empty()
        })
        .map(|(k, _)| k.clone())
        .collect();
    for key in empty_landing {
        custom.remove(&key);
    }

    // ItemDisplayPreferences fields. SortBy is the C# `SortBy ?? "SortName"` —
    // null-coalesce only (a present empty string passes through, faithfully).
    row.sort_by = body.sort_by.unwrap_or_else(|| "SortName".into());
    row.sort_order = if body.sort_order.is_empty() {
        "Ascending".into()
    } else {
        body.sort_order
    };
    row.remember_indexing = i64::from(body.remember_indexing);
    row.remember_sorting = i64::from(body.remember_sorting);

    // Persist the remaining custom prefs (delete-then-insert) and the row. A real
    // write failure must surface (not claim a fake 204).
    let remaining: Vec<(String, Option<String>)> = custom.into_iter().collect();
    db::set_custom_display_prefs(&state.db, &user_id, &item_id, &client, &remaining).await?;
    db::upsert_display_pref(&state.db, &user_id, &item_id, &client, &row).await?;

    Ok(StatusCode::NO_CONTENT)
}
