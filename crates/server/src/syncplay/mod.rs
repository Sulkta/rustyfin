//! SyncPlay — group playback over the `/socket`. A faithful port of
//! Jellyfin's `SyncPlayManager` + `Group` state machine.
//!
//! The manager owns the registry (the three maps from `SyncPlayManager.cs`:
//! `groups`, `session→group`, `active-users`) behind one mutex. Group state is
//! mutated under that lock; the resulting [`group::Effect`]s are drained and then
//! dispatched via [`SessionManager::send_to_session`] AFTER the lock is dropped —
//! so the lock is never held across a send and there's no lock-order question
//! with the session layer's own connection lock.
//!
//! Item runtimes (and fresh `PlaylistItemId`s) are resolved by the *route* before
//! it calls in, so the locked state machine is DB-free (see [`group`]).

pub mod group;
pub mod wire;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use crate::db::User;
use crate::session::{Outbound, SessionManager};

use group::Req;
pub use wire::GroupInfoDto;

/// The caller, resolved from `AuthUser` + the session registry. Mirrors the
/// fields of `SessionInfo` that SyncPlay needs (id / user / display name).
#[derive(Debug, Clone)]
pub struct SyncSession {
    pub id: String,
    pub user_id: String,
    pub user_name: String,
}

/// `User.SyncPlayAccess` — the three Jellyfin access levels. Parsed from the
/// user's stored `sync_play_access` string; an unknown/missing value is treated
/// as the most permissive default (`CreateAndJoinGroups`), matching Jellyfin's
/// `UserPolicy` default.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncPlayAccess {
    CreateAndJoinGroups,
    JoinGroups,
    None,
}

impl SyncPlayAccess {
    /// Parse the stored string form (the enum's name). Unknown ⇒ the permissive
    /// default, so a bad/legacy row never silently locks a user out of SyncPlay.
    pub fn parse(s: &str) -> Self {
        match s {
            "None" => SyncPlayAccess::None,
            "JoinGroups" => SyncPlayAccess::JoinGroups,
            // "CreateAndJoinGroups" and anything unexpected.
            _ => SyncPlayAccess::CreateAndJoinGroups,
        }
    }
}

/// The SyncPlay access level for a user, read from the user's stored policy.
pub fn sync_play_access(user: &User) -> SyncPlayAccess {
    SyncPlayAccess::parse(&user.sync_play_access)
}

/// DoS guard: bound the total number of live groups. Jellyfin has no such cap; a
/// churning client (new deviceId → `/SyncPlay/New`, never opening `/socket`) would
/// otherwise leak groups. The session-prune sweep also reaps a pruned session's
/// group membership, so this is a hard ceiling, not the only defence.
const MAX_GROUPS: usize = 256;

/// Registry maps. `groups` keys on the (dashless) group id; `session_to_group`
/// maps a session id to `(group_id, user_id)`; `active_users` counts a user's
/// active group sessions (drives `IsUserActive`).
#[derive(Default)]
struct Inner {
    groups: HashMap<String, group::Group>,
    session_to_group: HashMap<String, (String, String)>,
    active_users: HashMap<String, i32>,
}

impl Inner {
    /// `UpdateSessionsCounter`. Diverges from the C# `AddOrUpdate(addValue: 1)`
    /// in one safe way: a decrement on an absent/zero key is a clamped no-op,
    /// where the C# would resurrect the key to 1 — that resurrect is a latent
    /// "stuck active" bug (a stray/duplicate leave pins `IsUserActive` true), so
    /// we don't replicate it. The increment path is unchanged.
    fn update_sessions_counter(&mut self, user_id: &str, to_add: i32) {
        let new_val = self.active_users.get(user_id).copied().unwrap_or(0) + to_add;
        if new_val <= 0 {
            self.active_users.remove(user_id);
        } else {
            self.active_users.insert(user_id.to_string(), new_val);
        }
    }

    fn is_user_active(&self, user_id: &str) -> bool {
        self.active_users.get(user_id).copied().unwrap_or(0) > 0
    }

    fn new_group(
        &mut self,
        s: &SyncSession,
        group_name: String,
    ) -> (Option<GroupInfoDto>, Vec<group::Effect>) {
        let mut effects = Vec::new();
        // Make sure the session isn't already in a group.
        if self.session_to_group.contains_key(&s.id) {
            effects.extend(self.leave(s));
        }
        // Refuse past the group cap (still dispatch any leave-first effects above).
        if self.groups.len() >= MAX_GROUPS {
            return (None, effects);
        }
        let group_id = crate::db::new_id();
        let mut group = group::Group::new(group_id.clone());
        self.session_to_group
            .insert(s.id.clone(), (group_id.clone(), s.user_id.clone()));
        self.update_sessions_counter(&s.user_id, 1);
        group.create_group(group_name, &s.id, &s.user_id, &s.user_name);
        let info = group.get_info();
        effects.extend(group.drain_effects());
        self.groups.insert(group_id, group);
        (Some(info), effects)
    }

    fn join_group(
        &mut self,
        s: &SyncSession,
        group_id: &str,
        queue_accessible: bool,
    ) -> Vec<group::Effect> {
        let mut effects = Vec::new();
        if !self.groups.contains_key(group_id) {
            // GroupDoesNotExist → only the requesting session.
            effects.push(group::Effect {
                session_id: s.id.clone(),
                payload: wire::group_does_not_exist(),
            });
            return effects;
        }
        // `Group.HasAccessToPlayQueue` — refuse the join when the caller can't see
        // every item in the group's current play queue (the route resolved this
        // against the per-user library ACL). Faithful to `SyncPlayManager.JoinGroup`,
        // which sends a `SyncPlayLibraryAccessDeniedUpdate` and returns without
        // joining — checked here, before the already-in-group restore, exactly as C#
        // checks it before its restore branch.
        if !queue_accessible {
            effects.push(group::Effect {
                session_id: s.id.clone(),
                payload: wire::library_access_denied(group_id),
            });
            return effects;
        }

        // Already in a group?
        if let Some((existing, _)) = self.session_to_group.get(&s.id).cloned() {
            if existing == group_id {
                // Restore: re-announce the join only. The session is already in
                // the group and already counted in active_users from its first
                // join, so do NOT bump the counter again — a repeated same-group
                // Join must not inflate it (group.session_join is a no-op for an
                // existing member and only one leave/disconnect ever decrements).
                if let Some(group) = self.groups.get_mut(group_id) {
                    group.session_join(&s.id, &s.user_id, &s.user_name);
                    effects.extend(group.drain_effects());
                }
                return effects;
            }
            effects.extend(self.leave(s));
        }

        self.session_to_group
            .insert(s.id.clone(), (group_id.to_string(), s.user_id.clone()));
        self.update_sessions_counter(&s.user_id, 1);
        if let Some(group) = self.groups.get_mut(group_id) {
            group.session_join(&s.id, &s.user_id, &s.user_name);
            effects.extend(group.drain_effects());
        }
        effects
    }

    fn leave(&mut self, s: &SyncSession) -> Vec<group::Effect> {
        let mut effects = Vec::new();
        let Some((group_id, _uid)) = self.session_to_group.remove(&s.id) else {
            // Not in any group → NotInGroup error to the session.
            effects.push(group::Effect {
                session_id: s.id.clone(),
                payload: wire::not_in_group(),
            });
            return effects;
        };
        self.update_sessions_counter(&s.user_id, -1);
        if let Some(group) = self.groups.get_mut(&group_id) {
            group.session_leave(&s.id);
            effects.extend(group.drain_effects());
            if group.is_empty() {
                self.groups.remove(&group_id);
            }
        }
        effects
    }

    fn handle_request(&mut self, s: &SyncSession, req: Req) -> Vec<group::Effect> {
        let Some((group_id, _uid)) = self.session_to_group.get(&s.id).cloned() else {
            return vec![group::Effect {
                session_id: s.id.clone(),
                payload: wire::not_in_group(),
            }];
        };
        let Some(group) = self.groups.get_mut(&group_id) else {
            return Vec::new();
        };
        if group.is_empty() {
            return Vec::new();
        }
        group.handle_request(req, &s.id);
        group.drain_effects()
    }
}

/// The SyncPlay manager — held as `Arc<SyncPlayManager>` in `AppState`.
pub struct SyncPlayManager {
    inner: Mutex<Inner>,
    sessions: Arc<SessionManager>,
}

impl SyncPlayManager {
    pub fn new(sessions: Arc<SessionManager>) -> Self {
        SyncPlayManager {
            inner: Mutex::new(Inner::default()),
            sessions,
        }
    }

    /// Lock the registry, recovering from poisoning instead of cascading: if a
    /// future panic ever occurs under the guard, one bad op degrades gracefully
    /// rather than every subsequent `lock()` panicking into a total outage.
    fn locked(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Dispatch drained effects to their target sockets. Called AFTER the registry
    /// lock is released, so a send never happens under our lock.
    fn dispatch(&self, effects: Vec<group::Effect>) {
        for e in effects {
            self.sessions
                .send_to_session(&e.session_id, Outbound::Json(e.payload));
        }
    }

    /// `POST /SyncPlay/New` → the created group, or `None` if the server's group
    /// cap is reached.
    pub fn new_group(&self, s: &SyncSession, group_name: String) -> Option<GroupInfoDto> {
        let (info, effects) = self.locked().new_group(s, group_name);
        self.dispatch(effects);
        info
    }

    /// `POST /SyncPlay/Join`. `queue_accessible` is the route's verdict from
    /// `Group.HasAccessToPlayQueue` (the caller can see every item in the target
    /// group's queue); when false the join is refused with a `LibraryAccessDenied`.
    pub fn join_group(&self, s: &SyncSession, group_id: &str, queue_accessible: bool) {
        let effects = self.locked().join_group(s, group_id, queue_accessible);
        self.dispatch(effects);
    }

    /// `POST /SyncPlay/Leave`.
    pub fn leave_group(&self, s: &SyncSession) {
        let effects = self.locked().leave(s);
        self.dispatch(effects);
    }

    /// `GET /SyncPlay/List` — every group with its play-queue item ids, so the
    /// route can keep only groups the caller can fully access (`Group.HasAccessToPlayQueue`).
    pub fn list_groups_with_queues(&self) -> Vec<(GroupInfoDto, Vec<String>)> {
        let inner = self.locked();
        inner
            .groups
            .values()
            .map(|g| (g.get_info(), g.queue_item_ids()))
            .collect()
    }

    /// `GET /SyncPlay/{id}` — the group's info + play-queue item ids, or `None` if
    /// no such group. The route returns 404 both when the group is missing AND when
    /// the caller can't access its queue, matching C# `GetGroup` returning null in
    /// both cases (existence isn't leaked to a no-access user).
    pub fn get_group_with_queue(&self, group_id: &str) -> Option<(GroupInfoDto, Vec<String>)> {
        let inner = self.locked();
        inner
            .groups
            .get(group_id)
            .map(|g| (g.get_info(), g.queue_item_ids()))
    }

    /// The target group's play-queue item ids for a `Join` pre-check, or `None` if
    /// the group doesn't exist (the join itself then emits `GroupDoesNotExist`).
    pub fn group_queue_item_ids(&self, group_id: &str) -> Option<Vec<String>> {
        self.locked()
            .groups
            .get(group_id)
            .map(|g| g.queue_item_ids())
    }

    /// The (deduped) user ids of every participant in the group the given session
    /// belongs to — the route's input to `AllUsersHaveAccessToQueue` on a queue
    /// mutation. `None` if the session isn't in any group.
    pub fn group_participant_user_ids(&self, session_id: &str) -> Option<Vec<String>> {
        let inner = self.locked();
        let (group_id, _uid) = inner.session_to_group.get(session_id)?;
        let group = inner.groups.get(group_id)?;
        let mut ids = group.participant_user_ids();
        ids.sort();
        ids.dedup();
        Some(ids)
    }

    /// Every `HandleRequest`-style endpoint (`SetNewQueue`/`Unpause`/…). The
    /// route resolves item runtimes + assigns `PlaylistItemId`s before building
    /// `req`, so this stays sync + DB-free.
    pub fn handle_request(&self, s: &SyncSession, req: Req) {
        let effects = self.locked().handle_request(s, req);
        self.dispatch(effects);
    }

    /// `IsUserActive` — drives the `SyncPlayIsInGroup` / `HasAccess` policies.
    pub fn is_user_active(&self, user_id: &str) -> bool {
        self.locked().is_user_active(user_id)
    }

    /// `OnSessionEnded` — auto-leave when a session's socket drops. The socket
    /// layer calls this once a session has no live connection left; the user id is
    /// recovered from the registry (the disconnect path has only the session id).
    pub fn on_session_ended(&self, session_id: &str) {
        let effects = {
            let mut inner = self.locked();
            match inner.session_to_group.get(session_id).cloned() {
                Some((_gid, uid)) => {
                    let s = SyncSession {
                        id: session_id.to_string(),
                        user_id: uid,
                        user_name: String::new(),
                    };
                    inner.leave(&s)
                }
                None => Vec::new(),
            }
        };
        self.dispatch(effects);
    }
}

// ── SyncPlay access policies (SyncPlayAccessHandler) ─────────────────────────

/// `SyncPlayHasAccess` — can use any SyncPlay endpoint at all.
pub fn policy_has_access(mgr: &SyncPlayManager, user: &User) -> bool {
    matches!(
        sync_play_access(user),
        SyncPlayAccess::CreateAndJoinGroups | SyncPlayAccess::JoinGroups
    ) || mgr.is_user_active(&user.id)
}

/// `SyncPlayCreateGroup`.
pub fn policy_create_group(user: &User) -> bool {
    matches!(sync_play_access(user), SyncPlayAccess::CreateAndJoinGroups)
}

/// `SyncPlayJoinGroup`.
pub fn policy_join_group(user: &User) -> bool {
    matches!(
        sync_play_access(user),
        SyncPlayAccess::CreateAndJoinGroups | SyncPlayAccess::JoinGroups
    )
}

/// `SyncPlayIsInGroup`.
pub fn policy_is_in_group(mgr: &SyncPlayManager, user: &User) -> bool {
    mgr.is_user_active(&user.id)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mgr() -> SyncPlayManager {
        SyncPlayManager::new(Arc::new(SessionManager::new()))
    }

    fn sess(id: &str, user: &str, name: &str) -> SyncSession {
        SyncSession {
            id: id.into(),
            user_id: user.into(),
            user_name: name.into(),
        }
    }

    #[test]
    fn new_join_leave_tracks_active_users_and_group_lifecycle() {
        let m = mgr();
        let a = sess("sA", "uA", "Cobb");
        let b = sess("sB", "uB", "Bay");

        // Create → uA active, one group.
        let info = m.new_group(&a, "Movie Night".into()).unwrap();
        assert_eq!(info.group_name, "Movie Night");
        assert!(m.is_user_active("uA"));
        assert!(!m.is_user_active("uB"));
        assert_eq!(m.list_groups_with_queues().len(), 1);
        let gid = info.group_id.clone();
        assert!(m.get_group_with_queue(&gid).is_some());

        // B joins → both active.
        m.join_group(&b, &gid, true);
        assert!(m.is_user_active("uB"));
        assert_eq!(m.list_groups_with_queues().len(), 1);

        // B leaves → uB inactive, group survives (A still in it).
        m.leave_group(&b);
        assert!(!m.is_user_active("uB"));
        assert_eq!(m.list_groups_with_queues().len(), 1);

        // A leaves → group is empty → removed.
        m.leave_group(&a);
        assert!(!m.is_user_active("uA"));
        assert_eq!(m.list_groups_with_queues().len(), 0);
        assert!(m.get_group_with_queue(&gid).is_none());
    }

    #[test]
    fn join_missing_group_does_not_register() {
        let m = mgr();
        let a = sess("sA", "uA", "Cobb");
        m.join_group(&a, "deadbeefdeadbeefdeadbeefdeadbeef", true);
        // Failed join must not mark the user active or create a membership.
        assert!(!m.is_user_active("uA"));
        assert_eq!(m.list_groups_with_queues().len(), 0);
    }

    #[test]
    fn new_group_while_in_another_leaves_the_first() {
        let m = mgr();
        let a = sess("sA", "uA", "Cobb");
        let g1 = m.new_group(&a, "One".into()).unwrap().group_id;
        let g2 = m.new_group(&a, "Two".into()).unwrap().group_id;
        assert_ne!(g1, g2);
        // The first (now empty) group was torn down; only the second remains.
        assert_eq!(m.list_groups_with_queues().len(), 1);
        assert!(m.get_group_with_queue(&g1).is_none());
        assert!(m.get_group_with_queue(&g2).is_some());
        // Re-joining itself didn't double-count → still exactly one active session.
        assert!(m.is_user_active("uA"));
    }

    #[test]
    fn handle_request_when_not_in_group_is_a_noop_for_state() {
        let m = mgr();
        let a = sess("sA", "uA", "Cobb");
        // Not in a group → no panic, no group created (a NotInGroup frame would be
        // sent to the live socket, but there's none in this unit context).
        m.handle_request(&a, Req::Pause);
        assert_eq!(m.list_groups_with_queues().len(), 0);
    }

    #[test]
    fn group_cap_refuses_past_the_max() {
        let m = mgr();
        // Fill to the cap with distinct sessions/users.
        for i in 0..MAX_GROUPS {
            let s = sess(&format!("s{i}"), &format!("u{i}"), "x");
            assert!(m.new_group(&s, "g".into()).is_some());
        }
        // The next group is refused (and the refused creator isn't marked active).
        let over = sess("sX", "uX", "x");
        assert!(m.new_group(&over, "g".into()).is_none());
        assert!(!m.is_user_active("uX"));
        assert_eq!(m.list_groups_with_queues().len(), MAX_GROUPS);
    }

    #[test]
    fn same_group_rejoin_does_not_inflate_active_counter() {
        let m = mgr();
        let a = sess("sA", "uA", "Cobb");
        let gid = m.new_group(&a, "Movie".into()).unwrap().group_id;
        // The same session re-joins the SAME group (a valid, idempotent op — e.g.
        // a /socket reconnect re-announcing). This must NOT bump the active-user
        // counter again; otherwise the single matching leave below would leave
        // the user pinned "active" forever (the stuck-IsUserActive leak).
        m.join_group(&a, &gid, true);
        m.join_group(&a, &gid, true);
        assert!(m.is_user_active("uA"));
        assert_eq!(m.list_groups_with_queues().len(), 1);
        // One leave fully clears the user — the counter must be back to 0.
        m.leave_group(&a);
        assert!(!m.is_user_active("uA"));
        assert_eq!(m.list_groups_with_queues().len(), 0);
    }

    #[test]
    fn on_session_ended_auto_leaves() {
        let m = mgr();
        let a = sess("sA", "uA", "Cobb");
        let b = sess("sB", "uB", "Bay");
        let gid = m.new_group(&a, "N".into()).unwrap().group_id;
        m.join_group(&b, &gid, true);
        // B's socket drops → auto-leave.
        m.on_session_ended("sB");
        assert!(!m.is_user_active("uB"));
        assert!(m.is_user_active("uA"));
        // A's socket drops → group emptied + removed.
        m.on_session_ended("sA");
        assert_eq!(m.list_groups_with_queues().len(), 0);
    }

    #[test]
    fn join_denied_when_queue_inaccessible_does_not_register() {
        let m = mgr();
        let a = sess("sA", "uA", "Cobb");
        let b = sess("sB", "uB", "Bay");
        let gid = m.new_group(&a, "N".into()).unwrap().group_id;
        // B is told it can't access the group's queue → the join is refused (the
        // C# LibraryAccessDenied path): B is NOT marked active and joins nothing.
        m.join_group(&b, &gid, false);
        assert!(!m.is_user_active("uB"));
        assert_eq!(m.group_participant_user_ids("sB"), None);
        // Only A remains in the group.
        assert_eq!(
            m.group_participant_user_ids("sA"),
            Some(vec!["uA".to_string()])
        );
    }

    #[test]
    fn queue_item_ids_and_participants_surface_for_acl() {
        let m = mgr();
        let a = sess("sA", "uA", "Cobb");
        let b = sess("sB", "uB", "Bay");
        let gid = m.new_group(&a, "Movie".into()).unwrap().group_id;
        m.join_group(&b, &gid, true);
        // Set a 2-item queue (the route resolves runtimes; build directly here).
        let queue = vec![
            group::QueueItem {
                item_id: "itemA".into(),
                playlist_item_id: "pli1".into(),
                run_time_ticks: 0,
            },
            group::QueueItem {
                item_id: "itemB".into(),
                playlist_item_id: "pli2".into(),
                run_time_ticks: 0,
            },
        ];
        m.handle_request(
            &a,
            Req::Play {
                queue,
                playing_item_position: 0,
                start_position_ticks: 0,
            },
        );
        // The queue's library item ids surface for HasAccessToPlayQueue filtering.
        let mut ids = m.group_queue_item_ids(&gid).unwrap();
        ids.sort();
        assert_eq!(ids, vec!["itemA".to_string(), "itemB".to_string()]);
        // Both participants surface (deduped + sorted) for AllUsersHaveAccessToQueue.
        assert_eq!(
            m.group_participant_user_ids("sA"),
            Some(vec!["uA".to_string(), "uB".to_string()])
        );
        // A session not in any group has no participant set.
        assert_eq!(m.group_participant_user_ids("sZ"), None);
    }
}
