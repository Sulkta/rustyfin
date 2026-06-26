-- rustyfin library schema (P2 — data model + library scan, read path).
--
-- A lean, strict superset of the parts of Jellyfin's unified EF Core schema we
-- need for the scan/browse read path: the polymorphic `items` table
-- (BaseItemEntity-equivalent), per-item media streams (MediaStreamInfo),
-- external provider ids (BaseItemProvider), images (BaseItemImageInfo), people
-- (People + PeopleBaseItemMap), the ancestor closure table (AncestorId), and the
-- configured library roots. UserData / Chapters / ItemValue-normalization land
-- with their own phases (P6 / P5 / P3-filter) — genres/studios/tags ride as JSON
-- columns on `items` for now (Jellyfin stores them that way on BaseItemEntity
-- too, alongside the normalized maps).
--
-- Item ids are 32-hex GUIDs (Jellyfin-shaped), derived deterministically from
-- (kind, path) by the scanner so re-scans are idempotent.

-- The polymorphic media item table. `type` is the BaseItemKind discriminator
-- string ("Movie" / "Series" / "Season" / "Episode" / "Folder" /
-- "CollectionFolder" / "Video"). Most columns are nullable — a Series row fills
-- a different subset than an Episode row.
CREATE TABLE items (
    id                    TEXT PRIMARY KEY,        -- 32-hex GUID
    type                  TEXT NOT NULL,           -- BaseItemKind string
    media_type            TEXT,                    -- "Video" / "Audio" / NULL (folders)
    path                  TEXT,                    -- on-disk path; NULL for virtual items
    name                  TEXT,
    sort_name             TEXT,
    clean_name            TEXT,                    -- lowercased, punctuation-folded (search/sort)
    original_title        TEXT,
    overview              TEXT,
    forced_sort_name      TEXT,
    index_number          INTEGER,                 -- episode number
    parent_index_number   INTEGER,                 -- season number (on episodes/seasons)
    production_year       INTEGER,
    premiere_date         TEXT,                    -- RFC3339
    run_time_ticks        INTEGER,                 -- 100ns ticks
    container             TEXT,                    -- file container ("mkv", "mp4", …)
    size                  INTEGER,                 -- file size in bytes
    width                 INTEGER,                 -- primary video stream width
    height                INTEGER,                 -- primary video stream height
    official_rating       TEXT,
    community_rating      REAL,
    critic_rating         REAL,
    genres                TEXT,                    -- JSON array (P4 fills)
    studios               TEXT,                    -- JSON array (P4 fills)
    tags                  TEXT,                    -- JSON array (P4 fills)
    is_folder             INTEGER NOT NULL DEFAULT 0,
    is_virtual_item       INTEGER NOT NULL DEFAULT 0,
    parent_id             TEXT REFERENCES items (id) ON DELETE CASCADE,
    top_parent_id         TEXT,                    -- root library (CollectionFolder) id
    series_id             TEXT,                    -- on seasons + episodes
    season_id             TEXT,                    -- on episodes
    series_name           TEXT,
    season_name           TEXT,
    presentation_unique_key TEXT,
    date_created          TEXT NOT NULL,           -- RFC3339
    date_modified         TEXT                     -- RFC3339 (file mtime)
);

-- Browse/filter access paths, mirroring Jellyfin's load-bearing composite
-- indexes (TopParentId + Type filtering dominates the item queries).
CREATE INDEX idx_items_path ON items (path);
CREATE INDEX idx_items_parent ON items (parent_id);
CREATE INDEX idx_items_top_type_sort ON items (top_parent_id, type, sort_name);
CREATE INDEX idx_items_type_cleanname ON items (type, clean_name);
CREATE INDEX idx_items_presentation_key ON items (presentation_unique_key);
CREATE INDEX idx_items_series ON items (series_id);
CREATE INDEX idx_items_season ON items (season_id);
-- NextUp / episode ordering within a series.
CREATE INDEX idx_items_nextup ON items (type, series_id, parent_index_number, index_number);

-- Per-item media streams (video / audio / subtitle / …), filled from ffprobe.
-- Composite PK (item_id, stream_index) matches Jellyfin's MediaStreamInfo.
CREATE TABLE media_streams (
    item_id            TEXT NOT NULL REFERENCES items (id) ON DELETE CASCADE,
    stream_index       INTEGER NOT NULL,
    stream_type        TEXT NOT NULL,              -- "Video" / "Audio" / "Subtitle" / "Data" / "Attachment" / "EmbeddedImage"
    codec              TEXT,
    language           TEXT,
    title              TEXT,
    channel_layout     TEXT,
    profile            TEXT,
    aspect_ratio       TEXT,
    path               TEXT,                       -- external subtitle file
    is_interlaced      INTEGER NOT NULL DEFAULT 0,
    bit_rate           INTEGER,
    channels           INTEGER,
    sample_rate        INTEGER,
    is_default         INTEGER NOT NULL DEFAULT 0,
    is_forced          INTEGER NOT NULL DEFAULT 0,
    is_external        INTEGER NOT NULL DEFAULT 0,
    height             INTEGER,
    width              INTEGER,
    average_frame_rate REAL,
    real_frame_rate    REAL,
    level              REAL,
    pixel_format       TEXT,
    bit_depth          INTEGER,
    ref_frames         INTEGER,
    codec_tag          TEXT,
    comment            TEXT,
    color_space        TEXT,
    color_transfer     TEXT,
    color_primaries    TEXT,
    PRIMARY KEY (item_id, stream_index)
);

-- External provider ids (Tmdb / Imdb / Tvdb / …). Composite PK + a reverse
-- lookup index by (provider, value) for "find item by tmdbid".
CREATE TABLE item_providers (
    item_id        TEXT NOT NULL REFERENCES items (id) ON DELETE CASCADE,
    provider_id    TEXT NOT NULL,                  -- "Tmdb" / "Imdb" / "Tvdb"
    provider_value TEXT NOT NULL,
    PRIMARY KEY (item_id, provider_id)
);
CREATE INDEX idx_item_providers_lookup ON item_providers (provider_id, provider_value);

-- Per-item images (Primary / Backdrop / Logo / Thumb / Banner / …). Populated in
-- P4 (metadata + artwork); schema exists now so the read path is stable.
CREATE TABLE item_images (
    id            TEXT PRIMARY KEY,
    item_id       TEXT NOT NULL REFERENCES items (id) ON DELETE CASCADE,
    image_type    TEXT NOT NULL,                   -- "Primary" / "Backdrop" / "Logo" / …
    image_index   INTEGER NOT NULL DEFAULT 0,      -- for multi-backdrop ordering
    path          TEXT NOT NULL,
    width         INTEGER,
    height        INTEGER,
    blurhash      TEXT,
    date_modified TEXT
);
CREATE INDEX idx_item_images_item ON item_images (item_id, image_type);

-- People (cast / crew). Deduplicated by clean_name; the per-item link + role
-- lives in people_item_map. Populated in P4.
CREATE TABLE people (
    id          TEXT PRIMARY KEY,
    name        TEXT NOT NULL,
    clean_name  TEXT NOT NULL,
    person_type TEXT                                -- "Actor" / "Director" / "Writer" / …
);
CREATE UNIQUE INDEX idx_people_clean_name ON people (clean_name);

CREATE TABLE people_item_map (
    item_id     TEXT NOT NULL REFERENCES items (id) ON DELETE CASCADE,
    people_id   TEXT NOT NULL REFERENCES people (id) ON DELETE CASCADE,
    role        TEXT NOT NULL DEFAULT '',           -- character name; part of the PK in Jellyfin
    person_type TEXT,
    sort_order  INTEGER,
    list_order  INTEGER,
    PRIMARY KEY (item_id, people_id, role)
);
CREATE INDEX idx_people_map_item ON people_item_map (item_id, sort_order);
CREATE INDEX idx_people_map_person ON people_item_map (people_id);

-- Ancestor closure table: one row per (item, ancestor) for every ancestor up the
-- chain (episode → season → series → collection-folder). Powers descendant
-- queries ("everything under this library / series") without recursive walks.
CREATE TABLE ancestor_ids (
    item_id     TEXT NOT NULL REFERENCES items (id) ON DELETE CASCADE,
    ancestor_id TEXT NOT NULL REFERENCES items (id) ON DELETE CASCADE,
    PRIMARY KEY (item_id, ancestor_id)
);
CREATE INDEX idx_ancestor_ids_ancestor ON ancestor_ids (ancestor_id);

-- Configured library roots. Each library owns one CollectionFolder row in
-- `items` whose id equals libraries.id; everything scanned under it carries
-- top_parent_id = libraries.id.
CREATE TABLE libraries (
    id              TEXT PRIMARY KEY,               -- == the CollectionFolder item id
    name            TEXT NOT NULL,
    collection_type TEXT NOT NULL                   -- "movies" / "tvshows"
);

CREATE TABLE library_paths (
    library_id TEXT NOT NULL REFERENCES libraries (id) ON DELETE CASCADE,
    path       TEXT NOT NULL,
    PRIMARY KEY (library_id, path)
);
