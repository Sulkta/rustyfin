-- P6: per-user playback state ("UserData" in Jellyfin). One row per (user, item).
-- Drives resume-where-you-left-off, watched/played, favorites, and the
-- continue-watching ("Resume") + Next Up rows. Counters default to the
-- "unplayed" shape so a missing row reads identically to a zeroed row.
CREATE TABLE user_data (
    user_id                 TEXT    NOT NULL,
    item_id                 TEXT    NOT NULL REFERENCES items (id) ON DELETE CASCADE,
    playback_position_ticks INTEGER NOT NULL DEFAULT 0,   -- 100ns ticks; resume point
    play_count              INTEGER NOT NULL DEFAULT 0,
    is_favorite             INTEGER NOT NULL DEFAULT 0,    -- bool 0/1
    played                  INTEGER NOT NULL DEFAULT 0,    -- bool 0/1
    rating                  REAL,                          -- user rating 0..10 (nullable)
    last_played_date        TEXT,                          -- RFC3339 (nullable)
    audio_stream_index      INTEGER,                       -- remembered selection
    subtitle_stream_index   INTEGER,                       -- remembered selection
    PRIMARY KEY (user_id, item_id)
);

-- Continue-watching / Resume query: a user's in-progress items, newest first.
-- (predicate: playback_position_ticks > 0 AND played = 0, ORDER BY last_played_date DESC)
CREATE INDEX idx_user_data_resume ON user_data (user_id, played, last_played_date);
