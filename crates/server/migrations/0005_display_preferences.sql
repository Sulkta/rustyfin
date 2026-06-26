-- Per-user, per-item, per-client display preferences. Merges Jellyfin's
-- DisplayPreferences + ItemDisplayPreferences into one row; home sections are a
-- JSON array of {Order,Type}; arbitrary custom prefs live in a child table.
--
-- This DB-backs the DisplayPreferencesController GET/POST round-trip (web client
-- layout, skip lengths, sort order, home-screen section order, chromecast
-- version, …). Column defaults mirror the entity constructors in
-- Jellyfin.Database (DisplayPreferences.cs / ItemDisplayPreferences.cs).
CREATE TABLE display_preferences (
    user_id                        TEXT NOT NULL,
    item_id                        TEXT NOT NULL,
    client                         TEXT NOT NULL,
    index_by                       TEXT,
    show_backdrop                  INTEGER NOT NULL DEFAULT 1,
    show_sidebar                   INTEGER NOT NULL DEFAULT 0,
    scroll_direction               TEXT    NOT NULL DEFAULT 'Horizontal',
    chromecast_version             TEXT    NOT NULL DEFAULT 'Stable',
    enable_next_video_info_overlay INTEGER NOT NULL DEFAULT 0,
    skip_forward_length            INTEGER NOT NULL DEFAULT 30000,
    skip_backward_length           INTEGER NOT NULL DEFAULT 10000,
    dashboard_theme                TEXT,
    tv_home                        TEXT,
    sort_by                        TEXT    NOT NULL DEFAULT 'SortName',
    sort_order                     TEXT    NOT NULL DEFAULT 'Ascending',
    remember_indexing              INTEGER NOT NULL DEFAULT 0,
    remember_sorting               INTEGER NOT NULL DEFAULT 0,
    home_sections                  TEXT    NOT NULL DEFAULT '[]',
    PRIMARY KEY (user_id, item_id, client)
);

-- Arbitrary client-defined prefs (Jellyfin's CustomItemDisplayPreferences). The
-- value is nullable to match the C# Dictionary<string,string?>; a NULL value
-- round-trips as JSON `null`. SetCustomItemDisplayPreferences is delete-all-then-
-- insert for a (user,item,client) — see db::set_custom_display_prefs.
CREATE TABLE custom_display_preferences (
    user_id    TEXT NOT NULL,
    item_id    TEXT NOT NULL,
    client     TEXT NOT NULL,
    pref_key   TEXT NOT NULL,
    pref_value TEXT,
    PRIMARY KEY (user_id, item_id, client, pref_key)
);
