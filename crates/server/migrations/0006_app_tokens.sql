-- Per-user app-tokens (P8d): a revocable credential a user pastes into a native
-- client's password field, so the real Authentik/Sulkta password never lands on a
-- device. The token plaintext is shown ONCE at mint; only its SHA-256 hash is stored.
CREATE TABLE app_tokens (
    id           TEXT PRIMARY KEY,                 -- dashless 32-hex id
    user_id      TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    -- UNIQUE: a digest collision / duplicate insert is astronomically unlikely for a
    -- 256-bit random token, but the constraint turns any future logic bug into a loud
    -- error rather than two live rows for one secret. Its index also serves the
    -- `WHERE user_id=? AND token_hash=? AND revoked=0` verify lookup — a hash hits at
    -- most one row, then user_id/revoked are residual filters.
    token_hash   TEXT NOT NULL UNIQUE,             -- lowercase hex SHA-256 of the token
    name         TEXT NOT NULL,                    -- user-facing label ("Living room TV")
    created_at   TEXT NOT NULL,                    -- RFC3339
    last_used_at TEXT,                             -- RFC3339, updated on each successful auth
    revoked      INTEGER NOT NULL DEFAULT 0
);
