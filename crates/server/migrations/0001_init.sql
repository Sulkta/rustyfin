-- rustyfin initial schema (P1).
--
-- Deliberately a lean, strict superset of the parts of Jellyfin's unified EF
-- schema we need now: users + their access tokens (Jellyfin's "Devices" table
-- doubles as the session/token store) + server-wide API keys + a single-row
-- server config. The library/media tables land in P2.

CREATE TABLE users (
    id               TEXT PRIMARY KEY,        -- 32-hex GUID, no dashes (Jellyfin-shaped)
    username         TEXT NOT NULL,
    password_hash    TEXT,                    -- Jellyfin PHC string; NULL = no password set
    is_admin         INTEGER NOT NULL DEFAULT 0,
    is_disabled      INTEGER NOT NULL DEFAULT 0,
    created_at       TEXT NOT NULL,           -- RFC3339 UTC
    last_login_at    TEXT,
    last_activity_at TEXT
);

-- Usernames are matched case-insensitively (Jellyfin behavior); enforce
-- uniqueness on the folded form.
CREATE UNIQUE INDEX idx_users_username_nocase ON users (username COLLATE NOCASE);

CREATE TABLE access_tokens (
    token            TEXT PRIMARY KEY,        -- opaque bearer token
    user_id          TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    client           TEXT,
    device_name      TEXT,
    device_id        TEXT,
    app_version      TEXT,
    is_active        INTEGER NOT NULL DEFAULT 1,
    created_at       TEXT NOT NULL,
    last_activity_at TEXT
);

CREATE INDEX idx_access_tokens_user ON access_tokens (user_id);

-- Server-wide API keys (not tied to a user). Populated in P8; the table exists
-- now so the auth layer can resolve both token kinds.
CREATE TABLE api_keys (
    token      TEXT PRIMARY KEY,
    app_name   TEXT NOT NULL,
    created_at TEXT NOT NULL
);

-- Single-row server config. server_id is a stable per-install GUID reported to
-- clients (they key cached server state on it).
CREATE TABLE system_config (
    id          INTEGER PRIMARY KEY CHECK (id = 1),
    server_id   TEXT NOT NULL
);
