-- OIDC SSO (P8d Stage 2): the standalone "Sign in with Sulkta" web surface.
--
-- NOT a Jellyfin port — core Jellyfin has no native OIDC. This is the house
-- bridge: a user signs in with the household Authentik in a browser, rustyfin
-- provisions a local account keyed to the IdP identity, and the user mints
-- per-device app-tokens (migration 0006) to paste into native clients — so the
-- real Authentik password never lands on a device.

-- Maps an external IdP identity (issuer + subject) to a local user. Keyed on
-- (iss, sub) so the SAME Authentik account always resolves to the SAME local
-- user, and a `sub` is only ever trusted in the context of the issuer that
-- minted it (a `sub` from issuer A can never impersonate the same `sub` from
-- issuer B). ON DELETE CASCADE so deleting the user drops its identity link.
CREATE TABLE external_identities (
    iss        TEXT NOT NULL,                       -- ID-token `iss` (the OIDC issuer URL)
    sub        TEXT NOT NULL,                       -- ID-token `sub` (stable per-user subject)
    user_id    TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    created_at TEXT NOT NULL,                       -- RFC3339
    PRIMARY KEY (iss, sub)
);

-- Server-side browser sessions for the OIDC-gated web surface. A successful SSO
-- login mints one; the cookie carries only an opaque random value, and only its
-- SHA-256 hash is stored here (a DB read can't reconstruct a live cookie). The
-- session is revocable (logout / expiry) — independent of the media access-token
-- and app-token tables, which are for API clients.
CREATE TABLE web_sessions (
    id         TEXT PRIMARY KEY,                    -- dashless 32-hex id (internal)
    -- UNIQUE: the cookie value is a 256-bit random token, so a digest collision is
    -- astronomically unlikely; the constraint turns any future bug into a loud
    -- error instead of two sessions sharing one cookie. Its index also serves the
    -- `WHERE token_hash = ?` lookup on every gated request.
    token_hash TEXT NOT NULL UNIQUE,                -- lowercase hex SHA-256 of the cookie value
    user_id    TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    csrf       TEXT NOT NULL,                       -- per-session CSRF token (matched on state-changing POSTs)
    created_at TEXT NOT NULL,                       -- RFC3339
    expires_at TEXT NOT NULL                        -- RFC3339; lexically comparable (zero-padded ISO-8601 Z)
);

CREATE INDEX idx_web_sessions_expires ON web_sessions (expires_at);
