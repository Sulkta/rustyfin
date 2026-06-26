-- Per-user access policy fields (multi-user, library ACL, SyncPlay access).
--
-- Until now the only policy bit on a user was `is_admin`; the UserDto's Policy
-- block was emitted from a hardcoded default. These columns DB-back the enforced
-- subset of Jellyfin's UserPolicy: SyncPlay access level, per-library access
-- (all-folders vs an explicit allow-list), and remote control of other users.
--
-- Defaults are permissive so existing rows (the seeded admin) keep behaving
-- exactly as before: all folders, CreateAndJoinGroups SyncPlay. SQLite's
-- ALTER TABLE ADD COLUMN requires a constant DEFAULT for a NOT NULL column,
-- which these satisfy.

ALTER TABLE users ADD COLUMN sync_play_access TEXT NOT NULL DEFAULT 'CreateAndJoinGroups';
ALTER TABLE users ADD COLUMN enable_all_folders INTEGER NOT NULL DEFAULT 1;   -- bool 0/1
-- JSON array of accessible library/collection-folder ids; only consulted when
-- enable_all_folders = 0. NULL is treated as the empty list.
ALTER TABLE users ADD COLUMN enabled_folders TEXT;
ALTER TABLE users ADD COLUMN enable_remote_control_of_other_users INTEGER NOT NULL DEFAULT 0;  -- bool 0/1

-- Existing rows took the DEFAULT 0 above. Restore Jellyfin's rule that admins may
-- remote-control other users (new users get this in create_user); regular users
-- keep 0. Keeps an in-place upgrade's policy identical to a fresh seed.
UPDATE users SET enable_remote_control_of_other_users = 1 WHERE is_admin = 1;
