//! A SyncPlay `Group` + its state machine — a faithful port of Jellyfin's
//! `Group` (`IGroupStateContext`), the four `GroupState`s, and `PlayQueueManager`.
//!
//! ## Faithful-but-deliberate divergences
//! - **Pure / effect-collecting.** Jellyfin's states call
//!   `context.SendCommand(...)` / `SendGroupUpdate(...)` which reach the socket
//!   directly. Here those push pre-serialized [`Effect`]s onto `self.pending`; the
//!   [`super::SyncPlayManager`] drains them and dispatches via `send_to_session`
//!   AFTER dropping its lock — so the group stays DB- and socket-free, hence
//!   unit-testable, and there's no nested lock.
//! - **Flattened states.** C# creates a fresh state *object* per transition (so
//!   `ResumePlaying` / `InitialState` / `IgnoreBuffering` reset). We store those on
//!   the group and [`Group::set_state`] resets them on entry — equivalent.
//! - **Eager runtime ticks.** C# re-reads `RunTimeTicks` from the library on each
//!   item change. We bake `run_time_ticks` onto each [`QueueItem`] (resolved from
//!   the DB by the manager *before* it takes the lock) and read the current item's
//!   value — same values, no DB inside the locked state body.
//! - **Library access is a permissive stub** (single-tenant server, all users trusted);
//!   the message path exists.

use chrono::{DateTime, Duration, Utc};
use rand::seq::SliceRandom;

use super::wire::{self, GroupRepeatMode, GroupShuffleMode, GroupStateType, PlaybackRequestType};
use crate::models::jellyfin_datetime;

/// `Group.DefaultPing` — ms (the per-member ping floor, also the unpause delay
/// floor).
pub const DEFAULT_PING: i64 = 500;
/// `Group.TimeSyncOffset` — ms (Ready elapsed-time tolerance).
pub const TIME_SYNC_OFFSET: i64 = 2000;
/// `Group.MaxPlaybackOffset` — ms (Ready position tolerance).
pub const MAX_PLAYBACK_OFFSET: i64 = 500;
/// `TimeSpan.TicksPerMillisecond`. A .NET tick is 100 ns.
const TICKS_PER_MS: i64 = 10_000;

/// `(later - earlier)` expressed in .NET ticks (100 ns units).
fn ticks_between(later: DateTime<Utc>, earlier: DateTime<Utc>) -> i64 {
    (later - earlier).num_nanoseconds().unwrap_or(0) / 100
}

/// `dt.AddTicks(ticks)` (ticks are 100 ns).
fn add_ticks(dt: DateTime<Utc>, ticks: i64) -> DateTime<Utc> {
    dt + Duration::nanoseconds(ticks.saturating_mul(100))
}

/// One pre-serialized outbound frame destined for a specific session's
/// `/socket`. The manager dispatches these via `SessionManager::send_to_session`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Effect {
    pub session_id: String,
    pub payload: String,
}

/// `SyncPlayBroadcastType` — the fan-out selector for `FilterSessions`.
#[derive(Debug, Clone, Copy)]
enum Broadcast {
    AllGroup,
    CurrentSession,
    AllExceptCurrentSession,
    AllReady,
}

/// `GroupQueueMode` (inbound) — append vs insert-after-current.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupQueueMode {
    Queue,
    QueueNext,
}

/// `GroupMember` — runtime per-participant state.
#[derive(Debug, Clone)]
struct GroupMember {
    session_id: String,
    user_id: String,
    user_name: String,
    ping: i64,
    is_buffering: bool,
    ignore_group_wait: bool,
}

/// One queue entry. `playlist_item_id` is server-assigned (distinct from the
/// library `item_id`); `run_time_ticks` is resolved eagerly so the locked state
/// machine never touches the DB.
#[derive(Debug, Clone)]
pub struct QueueItem {
    pub item_id: String,
    pub playlist_item_id: String,
    pub run_time_ticks: i64,
}

/// The state-machine request set (one variant per `IGroupPlaybackRequest`).
#[derive(Debug, Clone)]
pub enum Req {
    Play {
        queue: Vec<QueueItem>,
        playing_item_position: i32,
        start_position_ticks: i64,
    },
    SetPlaylistItem {
        playlist_item_id: String,
    },
    RemoveFromPlaylist {
        playlist_item_ids: Vec<String>,
        clear_playlist: bool,
        clear_playing_item: bool,
    },
    MovePlaylistItem {
        playlist_item_id: String,
        new_index: i32,
    },
    Queue {
        items: Vec<QueueItem>,
        mode: GroupQueueMode,
    },
    Unpause,
    Pause,
    Stop,
    Seek {
        position_ticks: i64,
    },
    // Buffer carries player status on the wire, but every Jellyfin Buffer handler
    // reads only the playlist item id (to confirm the client is on the right item)
    // — so that's all we keep.
    Buffer {
        playlist_item_id: String,
    },
    Ready {
        when: DateTime<Utc>,
        position_ticks: i64,
        is_playing: bool,
        playlist_item_id: String,
    },
    NextItem {
        playlist_item_id: String,
    },
    PreviousItem {
        playlist_item_id: String,
    },
    SetRepeatMode {
        mode: GroupRepeatMode,
    },
    SetShuffleMode {
        mode: GroupShuffleMode,
    },
    Ping {
        ping: i64,
    },
    IgnoreWait {
        ignore_wait: bool,
    },
}

// ── PlayQueueManager ─────────────────────────────────────────────────────────

const NO_PLAYING_ITEM_INDEX: i32 = -1;

/// Faithful port of Jellyfin's `PlayQueueManager`.
///
/// Two parallel lists are maintained, exactly as in C#: `sorted` is the queue in
/// its insertion order, `shuffled` is a permutation of it. The *active* list —
/// the one clients see and `playing_index` indexes into — is chosen by
/// `shuffle_mode` (see [`PlayQueue::current_playlist`], mirroring C#'s
/// `GetPlaylistInternal`). In `Sorted` mode `shuffled` is empty; the two lists are
/// always equal length while `Shuffle` is active, which is what makes the
/// C# bound-checks against `sorted.len()` in `next`/`previous`/`remove` safe.
#[derive(Debug)]
struct PlayQueue {
    sorted: Vec<QueueItem>,
    shuffled: Vec<QueueItem>,
    playing_index: i32,
    last_change: DateTime<Utc>,
    shuffle_mode: GroupShuffleMode,
    repeat_mode: GroupRepeatMode,
}

impl PlayQueue {
    fn new() -> Self {
        PlayQueue {
            sorted: Vec::new(),
            shuffled: Vec::new(),
            playing_index: NO_PLAYING_ITEM_INDEX,
            last_change: Utc::now(),
            shuffle_mode: GroupShuffleMode::Sorted,
            repeat_mode: GroupRepeatMode::RepeatNone,
        }
    }

    fn reset(&mut self) {
        self.sorted.clear();
        self.shuffled.clear();
        self.playing_index = NO_PLAYING_ITEM_INDEX;
        self.shuffle_mode = GroupShuffleMode::Sorted;
        self.repeat_mode = GroupRepeatMode::RepeatNone;
        self.last_change = Utc::now();
    }

    /// `GetPlaylistInternal` — the active list for the current shuffle mode.
    fn current_playlist(&self) -> &[QueueItem] {
        match self.shuffle_mode {
            GroupShuffleMode::Shuffle => &self.shuffled,
            GroupShuffleMode::Sorted => &self.sorted,
        }
    }

    /// Mutable counterpart to [`PlayQueue::current_playlist`] — used by the
    /// in-place reorder in `move_playlist_item`.
    fn current_playlist_mut(&mut self) -> &mut Vec<QueueItem> {
        match self.shuffle_mode {
            GroupShuffleMode::Shuffle => &mut self.shuffled,
            GroupShuffleMode::Sorted => &mut self.sorted,
        }
    }

    fn is_item_playing(&self) -> bool {
        self.playing_index != NO_PLAYING_ITEM_INDEX
    }

    /// `GetPlayingItem` — reads the active list at `playing_index`.
    fn playing_item(&self) -> Option<&QueueItem> {
        if self.playing_index == NO_PLAYING_ITEM_INDEX {
            return None;
        }
        self.current_playlist().get(self.playing_index as usize)
    }

    fn playing_item_playlist_id(&self) -> String {
        self.playing_item()
            .map(|i| i.playlist_item_id.clone())
            .unwrap_or_else(|| wire::EMPTY_GUID.to_string())
    }

    fn current_run_time_ticks(&self) -> i64 {
        self.playing_item().map(|i| i.run_time_ticks).unwrap_or(0)
    }

    fn set_playlist(&mut self, items: Vec<QueueItem>) {
        self.sorted.clear();
        self.shuffled.clear();
        self.sorted = items;
        if self.shuffle_mode == GroupShuffleMode::Shuffle {
            // C# copies the sorted list then shuffles the copy in place.
            self.shuffled = self.sorted.clone();
            self.shuffled.shuffle(&mut rand::thread_rng());
        }
        self.playing_index = NO_PLAYING_ITEM_INDEX;
        self.last_change = Utc::now();
    }

    fn queue(&mut self, items: Vec<QueueItem>) {
        if self.shuffle_mode == GroupShuffleMode::Shuffle {
            // Appended verbatim (same order) to both lists.
            self.shuffled.extend(items.iter().cloned());
        }
        self.sorted.extend(items);
        self.last_change = Utc::now();
    }

    fn queue_next(&mut self, items: Vec<QueueItem>) {
        if self.shuffle_mode == GroupShuffleMode::Shuffle {
            // Insert after the playing item in BOTH lists: into sorted at the
            // playing item's index *in sorted* + 1, into shuffled at
            // `playing_index + 1` (playing_index indexes the active = shuffled
            // list). Both insertions preserve the supplied order.
            let sorted_playing_index = self
                .playing_item()
                .and_then(|p| {
                    self.sorted
                        .iter()
                        .position(|i| i.playlist_item_id == p.playlist_item_id)
                })
                .map_or(0, |idx| idx + 1);
            let sorted_at = sorted_playing_index.min(self.sorted.len());
            let shuffled_at = self
                .playing_index
                .saturating_add(1)
                .max(0)
                .min(self.shuffled.len() as i32) as usize;
            for (offset, item) in items.iter().cloned().enumerate() {
                self.sorted.insert(sorted_at + offset, item);
            }
            for (offset, item) in items.into_iter().enumerate() {
                self.shuffled.insert(shuffled_at + offset, item);
            }
        } else {
            let at = self.playing_index.saturating_add(1).max(0) as usize;
            let at = at.min(self.sorted.len());
            for (offset, item) in items.into_iter().enumerate() {
                self.sorted.insert(at + offset, item);
            }
        }
        self.last_change = Utc::now();
    }

    fn clear_playlist(&mut self, clear_playing_item: bool) {
        let playing = self.playing_item().cloned();
        self.sorted.clear();
        self.shuffled.clear();
        self.last_change = Utc::now();
        if !clear_playing_item {
            if let Some(item) = playing {
                if self.shuffle_mode == GroupShuffleMode::Shuffle {
                    self.shuffled.push(item.clone());
                }
                self.sorted.push(item);
                self.playing_index = 0;
                return;
            }
        }
        self.playing_index = NO_PLAYING_ITEM_INDEX;
    }

    // Used by the FullNowPlayingItem queue-seeding on CreateGroup, deferred for now.
    #[allow(dead_code)]
    fn set_playing_item_by_id(&mut self, item_id: &str) {
        // C# searches the active list (`GetPlaylistInternal()`).
        self.playing_index = self
            .current_playlist()
            .iter()
            .position(|i| i.item_id == item_id)
            .map_or(NO_PLAYING_ITEM_INDEX, |p| p as i32);
        self.last_change = Utc::now();
    }

    fn set_playing_item_by_playlist_id(&mut self, playlist_item_id: &str) -> bool {
        // C# searches the active list (`GetPlaylistInternal()`).
        self.playing_index = self
            .current_playlist()
            .iter()
            .position(|i| i.playlist_item_id == playlist_item_id)
            .map_or(NO_PLAYING_ITEM_INDEX, |p| p as i32);
        self.last_change = Utc::now();
        self.playing_index != NO_PLAYING_ITEM_INDEX
    }

    fn set_playing_item_by_index(&mut self, index: i32) {
        // `> len` (not `>=`) is the C# bound; SetPlayQueue pre-validates `< len`.
        // C# measures against the active list (`GetPlaylistInternal().Count`).
        if index < 0 || index > self.current_playlist().len() as i32 {
            self.playing_index = NO_PLAYING_ITEM_INDEX;
        } else {
            self.playing_index = index;
        }
        self.last_change = Utc::now();
    }

    /// `ShufflePlaylist` — (re-)build the shuffled list and switch to `Shuffle`.
    /// Three cases, exactly as C#:
    /// (a) nothing playing — shuffled is a shuffled copy of sorted;
    /// (b) first-time shuffle (was `Sorted`) with a playing item — copy sorted,
    ///     drop the playing item, shuffle the rest, reinsert it at the front,
    ///     `playing_index = 0`;
    /// (c) re-shuffle (already `Shuffle`) — same but operating on the shuffled list.
    fn shuffle_playlist(&mut self) {
        if self.playing_index == NO_PLAYING_ITEM_INDEX {
            self.shuffled = self.sorted.clone();
            self.shuffled.shuffle(&mut rand::thread_rng());
        } else if self.shuffle_mode == GroupShuffleMode::Sorted {
            // First time shuffle. `playing_index` indexes the active (sorted) list.
            if let Some(playing) = self.sorted.get(self.playing_index as usize).cloned() {
                let mut rest = self.sorted.clone();
                rest.remove(self.playing_index as usize);
                rest.shuffle(&mut rand::thread_rng());
                rest.insert(0, playing);
                self.shuffled = rest;
                self.playing_index = 0;
            }
        } else {
            // Re-shuffle. `playing_index` indexes the active (shuffled) list.
            if let Some(playing) = self.shuffled.get(self.playing_index as usize).cloned() {
                self.shuffled.remove(self.playing_index as usize);
                self.shuffled.shuffle(&mut rand::thread_rng());
                self.shuffled.insert(0, playing);
                self.playing_index = 0;
            }
        }
        self.shuffle_mode = GroupShuffleMode::Shuffle;
        self.last_change = Utc::now();
    }

    /// `RestoreSortedPlaylist` — switch back to `Sorted`. If something is playing,
    /// map `playing_index` from the shuffled item back to its position in sorted
    /// (via the playing item), then clear the shuffled list.
    fn restore_sorted_playlist(&mut self) {
        if self.playing_index != NO_PLAYING_ITEM_INDEX {
            // Read the playing item from the still-active (shuffled) list, then
            // resolve its index in sorted.
            if let Some(playing) = self.shuffled.get(self.playing_index as usize).cloned() {
                self.playing_index = self
                    .sorted
                    .iter()
                    .position(|i| i.playlist_item_id == playing.playlist_item_id)
                    .map_or(NO_PLAYING_ITEM_INDEX, |p| p as i32);
            }
        }
        self.shuffled.clear();
        self.shuffle_mode = GroupShuffleMode::Sorted;
        self.last_change = Utc::now();
    }

    /// Returns whether the playing item was removed.
    fn remove_from_playlist(&mut self, ids: &[String]) -> bool {
        // HashSet membership → O(queue) instead of O(queue·ids). The id list is
        // client-supplied (capped at the route), so this avoids a quadratic scan
        // under the registry lock.
        let id_set: std::collections::HashSet<&str> = ids.iter().map(String::as_str).collect();
        let playing = self.playing_item().cloned();
        self.sorted
            .retain(|i| !id_set.contains(i.playlist_item_id.as_str()));
        self.shuffled
            .retain(|i| !id_set.contains(i.playlist_item_id.as_str()));
        self.last_change = Utc::now();
        match playing {
            Some(p) if id_set.contains(p.playlist_item_id.as_str()) => {
                self.playing_index = self.playing_index.saturating_sub(1);
                if self.playing_index < 0 {
                    // C# checks `_sortedPlaylist.Count` here; both lists are always
                    // equal length while active, so this is the live list's length.
                    self.playing_index = if self.sorted.is_empty() {
                        NO_PLAYING_ITEM_INDEX
                    } else {
                        0
                    };
                }
                true
            }
            Some(p) => {
                // Re-resolve in the active list (searches `current_playlist`).
                self.set_playing_item_by_playlist_id(&p.playlist_item_id);
                false
            }
            None => false,
        }
    }

    fn move_playlist_item(&mut self, playlist_item_id: &str, new_index: i32) -> bool {
        // C# reorders the active list (`GetPlaylistInternal()`) in place; only that
        // list's ordering is user-facing, so the inactive list is left untouched.
        let playing = self.playing_item().cloned();
        let list = self.current_playlist_mut();
        let Some(old) = list
            .iter()
            .position(|i| i.playlist_item_id == playlist_item_id)
        else {
            return false;
        };
        let item = list.remove(old);
        let new = new_index.clamp(0, list.len() as i32) as usize;
        list.insert(new, item);
        self.last_change = Utc::now();
        self.playing_index = match playing {
            Some(p) => self
                .current_playlist()
                .iter()
                .position(|i| i.playlist_item_id == p.playlist_item_id)
                .map_or(NO_PLAYING_ITEM_INDEX, |x| x as i32),
            None => NO_PLAYING_ITEM_INDEX,
        };
        true
    }

    fn set_repeat_mode(&mut self, mode: GroupRepeatMode) {
        self.repeat_mode = mode;
        self.last_change = Utc::now();
    }

    /// `SetShuffleMode` — `Shuffle` (re-)shuffles the queue; `Sorted` restores
    /// the sorted order. Both paths remap `playing_index` so the playing item is
    /// preserved across the switch.
    fn set_shuffle_mode(&mut self, mode: GroupShuffleMode) {
        match mode {
            GroupShuffleMode::Shuffle => self.shuffle_playlist(),
            GroupShuffleMode::Sorted => self.restore_sorted_playlist(),
        }
    }

    fn next(&mut self) -> bool {
        if self.repeat_mode == GroupRepeatMode::RepeatOne {
            self.last_change = Utc::now();
            return true;
        }
        self.playing_index = self.playing_index.saturating_add(1);
        // C# bounds against `_sortedPlaylist.Count`; both lists are equal length
        // while active, so this also bounds the shuffled list correctly.
        if self.playing_index >= self.sorted.len() as i32 {
            if self.repeat_mode == GroupRepeatMode::RepeatAll {
                self.playing_index = 0;
            } else {
                self.playing_index = self.sorted.len() as i32 - 1;
                return false;
            }
        }
        self.last_change = Utc::now();
        true
    }

    fn previous(&mut self) -> bool {
        if self.repeat_mode == GroupRepeatMode::RepeatOne {
            self.last_change = Utc::now();
            return true;
        }
        self.playing_index = self.playing_index.saturating_sub(1);
        if self.playing_index < 0 {
            if self.repeat_mode == GroupRepeatMode::RepeatAll {
                // C# uses `_sortedPlaylist.Count - 1` — equal-length lists make
                // this the active list's last index.
                self.playing_index = self.sorted.len() as i32 - 1;
            } else {
                self.playing_index = 0;
                return false;
            }
        }
        self.last_change = Utc::now();
        true
    }
}

// ── Group (IGroupStateContext) + state machine ───────────────────────────────

/// A live SyncPlay group. Not thread-safe — the manager serializes access.
pub struct Group {
    group_id: String,
    group_name: String,
    participants: Vec<GroupMember>,
    state: GroupStateType,
    // WaitingGroupState instance fields (live only while `state == Waiting`).
    waiting_resume_playing: bool,
    waiting_initial_state: GroupStateType,
    waiting_initial_state_set: bool,
    // PlayingGroupState instance field.
    playing_ignore_buffering: bool,
    queue: PlayQueue,
    position_ticks: i64,
    last_activity: DateTime<Utc>,
    pending: Vec<Effect>,
}

impl Group {
    /// A fresh group, in `Idle`, with no participants.
    pub fn new(group_id: String) -> Self {
        Group {
            group_id,
            group_name: String::new(),
            participants: Vec::new(),
            state: GroupStateType::Idle,
            waiting_resume_playing: false,
            waiting_initial_state: GroupStateType::Idle,
            waiting_initial_state_set: false,
            playing_ignore_buffering: false,
            queue: PlayQueue::new(),
            position_ticks: 0,
            last_activity: Utc::now(),
            pending: Vec::new(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.participants.is_empty()
    }

    /// Drain the accumulated outbound effects (called by the manager after each
    /// operation, then dispatched once the manager lock is released).
    pub fn drain_effects(&mut self) -> Vec<Effect> {
        std::mem::take(&mut self.pending)
    }

    fn member(&self, session_id: &str) -> Option<&GroupMember> {
        self.participants
            .iter()
            .find(|m| m.session_id.eq_ignore_ascii_case(session_id))
    }

    fn member_mut(&mut self, session_id: &str) -> Option<&mut GroupMember> {
        self.participants
            .iter_mut()
            .find(|m| m.session_id.eq_ignore_ascii_case(session_id))
    }

    fn add_session(&mut self, session_id: &str, user_id: &str, user_name: &str) {
        if self.member(session_id).is_some() {
            return; // TryAdd is a no-op if already present.
        }
        self.participants.push(GroupMember {
            session_id: session_id.to_string(),
            user_id: user_id.to_string(),
            user_name: user_name.to_string(),
            ping: DEFAULT_PING,
            is_buffering: false,
            ignore_group_wait: false,
        });
    }

    fn remove_session(&mut self, session_id: &str) {
        self.participants
            .retain(|m| !m.session_id.eq_ignore_ascii_case(session_id));
    }

    // ── IGroupStateContext: clock / queue / fan-out ──────────────────────────

    fn filter_sessions(&self, from: &str, ty: Broadcast) -> Vec<String> {
        match ty {
            Broadcast::CurrentSession => vec![from.to_string()],
            Broadcast::AllGroup => self
                .participants
                .iter()
                .map(|m| m.session_id.clone())
                .collect(),
            Broadcast::AllExceptCurrentSession => self
                .participants
                .iter()
                .filter(|m| !m.session_id.eq_ignore_ascii_case(from))
                .map(|m| m.session_id.clone())
                .collect(),
            Broadcast::AllReady => self
                .participants
                .iter()
                .filter(|m| !m.is_buffering)
                .map(|m| m.session_id.clone())
                .collect(),
        }
    }

    /// Fan a pre-serialized frame out to the sessions matched by `ty`. The frame
    /// is built once and cloned per recipient (clients don't correlate `MessageId`,
    /// so a shared id across one broadcast is harmless).
    fn broadcast(&mut self, from: &str, ty: Broadcast, payload: String) {
        for sid in self.filter_sessions(from, ty) {
            self.pending.push(Effect {
                session_id: sid,
                payload: payload.clone(),
            });
        }
    }

    fn send_command(&mut self, from: &str, ty: Broadcast, cmd: &wire::SendCommand) {
        let payload = wire::sync_play_command(cmd);
        self.broadcast(from, ty, payload);
    }

    fn new_sync_play_command(&self, command: wire::SendCommandType) -> wire::SendCommand {
        wire::SendCommand {
            group_id: self.group_id.clone(),
            playlist_item_id: self.queue.playing_item_playlist_id(),
            when: self.last_activity,
            position_ticks: Some(self.position_ticks),
            command,
            emitted_at: Utc::now(),
        }
    }

    fn run_time_ticks(&self) -> i64 {
        self.queue.current_run_time_ticks()
    }

    fn sanitize_position_ticks(&self, ticks: i64) -> i64 {
        ticks.clamp(0, self.run_time_ticks().max(0))
    }

    fn restart_current_item(&mut self) {
        self.position_ticks = 0;
        self.last_activity = Utc::now();
    }

    fn set_buffering(&mut self, session: &str, buffering: bool) {
        if let Some(m) = self.member_mut(session) {
            m.is_buffering = buffering;
        }
    }

    fn set_all_buffering(&mut self, buffering: bool) {
        for m in &mut self.participants {
            m.is_buffering = buffering;
        }
    }

    /// `true` if any non-ignored member is still buffering.
    fn is_buffering(&self) -> bool {
        self.participants
            .iter()
            .any(|m| m.is_buffering && !m.ignore_group_wait)
    }

    fn highest_ping(&self) -> i64 {
        // Default to DefaultPing (not i64::MIN) for an empty group so the
        // `highest_ping()*2*TicksPerMs` math can never overflow if ever reached.
        self.participants
            .iter()
            .map(|m| m.ping)
            .max()
            .unwrap_or(DEFAULT_PING)
    }

    fn update_ping(&mut self, session: &str, ping: i64) {
        // Clamp to a sane range so a client-reported ping can't blow up the
        // `highest_ping() * 2 * TICKS_PER_MS` delay math into an i64 overflow.
        let ping = ping.clamp(0, 60_000);
        if let Some(m) = self.member_mut(session) {
            m.ping = ping;
        }
    }

    fn set_ignore_group_wait(&mut self, session: &str, ignore: bool) {
        if let Some(m) = self.member_mut(session) {
            m.ignore_group_wait = ignore;
        }
    }

    /// Eager-runtime port of `SetPlayQueue`. Jellyfin's `AllUsersHaveAccessToQueue`
    /// gate runs in the route (it needs per-user library access from the DB, which
    /// this lock-free state machine deliberately can't touch); a refused set never
    /// reaches here.
    fn set_play_queue(
        &mut self,
        items: Vec<QueueItem>,
        playing_item_position: i32,
        start_position_ticks: i64,
    ) -> bool {
        if items.is_empty()
            || playing_item_position >= items.len() as i32
            || playing_item_position < 0
        {
            return false;
        }
        self.queue.reset();
        self.queue.set_playlist(items);
        self.queue.set_playing_item_by_index(playing_item_position);
        self.position_ticks = start_position_ticks;
        self.last_activity = Utc::now();
        true
    }

    fn set_playing_item(&mut self, playlist_item_id: &str) -> bool {
        let found = self.queue.set_playing_item_by_playlist_id(playlist_item_id);
        self.restart_current_item();
        found
    }

    pub fn get_info(&self) -> wire::GroupInfoDto {
        let mut participants: Vec<String> = Vec::new();
        for m in &self.participants {
            if !participants.contains(&m.user_name) {
                participants.push(m.user_name.clone());
            }
        }
        wire::GroupInfoDto {
            group_id: self.group_id.clone(),
            group_name: self.group_name.clone(),
            state: self.state,
            participants,
            last_updated_at: jellyfin_datetime(Utc::now()),
        }
    }

    /// The library item ids in the play queue — the input to Jellyfin's
    /// `Group.HasAccessToQueue`. Reads the canonical `sorted` list (the `shuffled`
    /// list is a permutation, so the id *set* is identical). The route resolves
    /// each id's owning library and applies the per-user ACL, exactly as Jellyfin
    /// checks `item.IsVisibleStandalone(user)` for every queue item.
    pub fn queue_item_ids(&self) -> Vec<String> {
        self.queue
            .sorted
            .iter()
            .map(|i| i.item_id.clone())
            .collect()
    }

    /// The user ids of all current participants — the input to the route's
    /// `AllUsersHaveAccessToQueue` check on queue mutation. A user with multiple
    /// sessions in the group appears once per session; the caller dedups.
    pub fn participant_user_ids(&self) -> Vec<String> {
        self.participants
            .iter()
            .map(|m| m.user_id.clone())
            .collect()
    }

    fn get_play_queue_update(&self, reason: wire::PlayQueueUpdateReason) -> wire::PlayQueueUpdate {
        let mut start = self.position_ticks;
        let is_playing = self.state == GroupStateType::Playing;
        if is_playing {
            start += ticks_between(Utc::now(), self.last_activity).max(0);
        }
        wire::PlayQueueUpdate {
            reason,
            last_update: jellyfin_datetime(self.queue.last_change),
            playlist: self
                .queue
                .current_playlist()
                .iter()
                .map(|i| wire::SyncPlayQueueItem {
                    item_id: i.item_id.clone(),
                    playlist_item_id: i.playlist_item_id.clone(),
                })
                .collect(),
            playing_item_index: self.queue.playing_index,
            start_position_ticks: start,
            is_playing,
            shuffle_mode: self.queue.shuffle_mode,
            repeat_mode: self.queue.repeat_mode,
        }
    }

    fn send_play_queue_update(
        &mut self,
        from: &str,
        ty: Broadcast,
        reason: wire::PlayQueueUpdateReason,
    ) {
        let update = self.get_play_queue_update(reason);
        let payload = wire::play_queue(&self.group_id, &update);
        self.broadcast(from, ty, payload);
    }

    fn send_group_state_update(&mut self, from: &str, reason: PlaybackRequestType) {
        let update = wire::GroupStateUpdate {
            state: self.state,
            reason,
        };
        let payload = wire::state_update(&self.group_id, &update);
        self.broadcast(from, Broadcast::AllGroup, payload);
    }

    /// `SetState` — switch state AND reset the new state's instance fields
    /// (matching C#'s fresh-object-per-transition).
    fn set_state(&mut self, state: GroupStateType) {
        match state {
            GroupStateType::Waiting => {
                self.waiting_resume_playing = false;
                self.waiting_initial_state_set = false;
            }
            GroupStateType::Playing => {
                self.playing_ignore_buffering = false;
            }
            _ => {}
        }
        self.state = state;
    }

    fn capture_initial(&mut self, prev: GroupStateType) {
        if !self.waiting_initial_state_set {
            self.waiting_initial_state = prev;
            self.waiting_initial_state_set = true;
        }
    }

    // ── Group lifecycle (Group.cs CreateGroup / SessionJoin / SessionLeave) ──

    /// `CreateGroup` — v1 skips the `FullNowPlayingItem` queue-seeding (the group
    /// starts `Idle`; the client loads media with `SetNewQueue`).
    pub fn create_group(
        &mut self,
        group_name: String,
        session_id: &str,
        user_id: &str,
        user_name: &str,
    ) {
        self.group_name = group_name;
        self.add_session(session_id, user_id, user_name);
        self.restart_current_item();

        let joined = wire::group_joined(&self.group_id, &self.get_info());
        self.broadcast(session_id, Broadcast::CurrentSession, joined);

        self.session_joined(session_id);
    }

    /// `SessionJoin`.
    pub fn session_join(&mut self, session_id: &str, user_id: &str, user_name: &str) {
        self.add_session(session_id, user_id, user_name);

        let joined = wire::group_joined(&self.group_id, &self.get_info());
        self.broadcast(session_id, Broadcast::CurrentSession, joined);
        let others = wire::user_joined(&self.group_id, user_name);
        self.broadcast(session_id, Broadcast::AllExceptCurrentSession, others);

        self.session_joined(session_id);
    }

    /// `SessionLeave` — state hook runs FIRST (while the member is still present),
    /// then the member is removed and the leave updates are sent. The leaver's
    /// username is captured from the membership before removal, so the caller need
    /// only supply the session id (the socket-disconnect path has nothing else).
    pub fn session_leave(&mut self, session_id: &str) {
        let user_name = self
            .member(session_id)
            .map(|m| m.user_name.clone())
            .unwrap_or_default();
        self.session_leaving(session_id);
        self.remove_session(session_id);

        let left = wire::group_left(&self.group_id);
        self.broadcast(session_id, Broadcast::CurrentSession, left);
        let others = wire::user_left(&self.group_id, &user_name);
        self.broadcast(session_id, Broadcast::AllExceptCurrentSession, others);
    }

    /// `_state.SessionJoined(this, _state.Type, session)`.
    fn session_joined(&mut self, from: &str) {
        let prev = self.state;
        match self.state {
            GroupStateType::Idle => self.idle_send_stop_command(from, GroupStateType::Idle),
            GroupStateType::Playing | GroupStateType::Paused => {
                self.set_state(GroupStateType::Waiting);
                self.waiting_session_joined(prev, from);
            }
            GroupStateType::Waiting => self.waiting_session_joined(prev, from),
        }
    }

    /// `_state.SessionLeaving(this, _state.Type, session)` — only Waiting acts.
    fn session_leaving(&mut self, from: &str) {
        if self.state == GroupStateType::Waiting {
            self.waiting_session_leaving(from);
        }
    }

    // ── Request entry ────────────────────────────────────────────────────────

    /// `HandleRequest` — dispatch into the current state with `prevState =
    /// current state`.
    pub fn handle_request(&mut self, req: Req, from: &str) {
        let prev = self.state;
        self.dispatch(req, prev, from);
    }

    fn dispatch(&mut self, req: Req, prev: GroupStateType, from: &str) {
        match self.state {
            GroupStateType::Idle => self.handle_in_idle(req, prev, from),
            GroupStateType::Waiting => self.handle_in_waiting(req, prev, from),
            GroupStateType::Playing => self.handle_in_playing(req, prev, from),
            GroupStateType::Paused => self.handle_in_paused(req, prev, from),
        }
    }

    /// `AbstractGroupState` defaults — the requests handled identically in every
    /// state (queue mutation, repeat/shuffle, ping, ignore-wait, and the
    /// not-overridden `SetPlaylistItem`). Unhandled playback requests are no-ops.
    // The explicit `if` guards inside the Move/Queue arms mirror the C# (which
    // bails on a failed mutation) and read better than a side-effecting match guard.
    #[allow(clippy::collapsible_match)]
    fn handle_abstract_default(&mut self, req: Req, prev: GroupStateType, from: &str) {
        match req {
            Req::SetPlaylistItem { .. } => {
                self.set_state(GroupStateType::Waiting);
                self.handle_in_waiting(req, prev, from);
            }
            Req::RemoveFromPlaylist {
                playlist_item_ids,
                clear_playlist,
                clear_playing_item,
            } => {
                let playing_removed = if clear_playlist {
                    self.queue.clear_playlist(clear_playing_item);
                    if clear_playing_item {
                        // `ClearPlayQueue(true)` resets PositionTicks/LastActivity.
                        self.restart_current_item();
                    }
                    clear_playing_item
                } else {
                    let removed = self.queue.remove_from_playlist(&playlist_item_ids);
                    if removed {
                        // `RemoveFromPlayQueue` resets position when the playing item drops.
                        self.restart_current_item();
                    }
                    removed
                };
                self.send_play_queue_update(
                    from,
                    Broadcast::AllGroup,
                    wire::PlayQueueUpdateReason::RemoveItems,
                );
                if playing_removed && !self.queue.is_item_playing() {
                    self.set_state(GroupStateType::Idle);
                    self.handle_in_idle(Req::Stop, prev, from);
                }
            }
            Req::MovePlaylistItem {
                playlist_item_id,
                new_index,
            } => {
                if self.queue.move_playlist_item(&playlist_item_id, new_index) {
                    self.send_play_queue_update(
                        from,
                        Broadcast::AllGroup,
                        wire::PlayQueueUpdateReason::MoveItem,
                    );
                }
            }
            Req::Queue { items, mode } => {
                if !items.is_empty() {
                    let reason = match mode {
                        GroupQueueMode::QueueNext => {
                            self.queue.queue_next(items);
                            wire::PlayQueueUpdateReason::QueueNext
                        }
                        GroupQueueMode::Queue => {
                            self.queue.queue(items);
                            wire::PlayQueueUpdateReason::Queue
                        }
                    };
                    self.send_play_queue_update(from, Broadcast::AllGroup, reason);
                }
            }
            Req::SetRepeatMode { mode } => {
                self.queue.set_repeat_mode(mode);
                self.send_play_queue_update(
                    from,
                    Broadcast::AllGroup,
                    wire::PlayQueueUpdateReason::RepeatMode,
                );
            }
            Req::SetShuffleMode { mode } => {
                self.queue.set_shuffle_mode(mode);
                self.send_play_queue_update(
                    from,
                    Broadcast::AllGroup,
                    wire::PlayQueueUpdateReason::ShuffleMode,
                );
            }
            Req::Ping { ping } => self.update_ping(from, ping),
            Req::IgnoreWait { ignore_wait } => self.set_ignore_group_wait(from, ignore_wait),
            // Play/Unpause/Pause/Stop/Seek/Buffer/Ready/NextItem/PreviousItem:
            // UnhandledRequest in the base — a no-op in this state.
            _ => {}
        }
    }

    // ── IdleGroupState ───────────────────────────────────────────────────────

    fn handle_in_idle(&mut self, req: Req, prev: GroupStateType, from: &str) {
        match req {
            Req::Play { .. } | Req::Unpause | Req::NextItem { .. } | Req::PreviousItem { .. } => {
                self.set_state(GroupStateType::Waiting);
                self.handle_in_waiting(req, GroupStateType::Idle, from);
            }
            Req::Pause | Req::Stop | Req::Seek { .. } | Req::Buffer { .. } | Req::Ready { .. } => {
                self.idle_send_stop_command(from, prev);
            }
            other => self.handle_abstract_default(other, prev, from),
        }
    }

    fn idle_send_stop_command(&mut self, from: &str, prev: GroupStateType) {
        let cmd = self.new_sync_play_command(wire::SendCommandType::Stop);
        let ty = if prev != GroupStateType::Idle {
            Broadcast::AllGroup
        } else {
            Broadcast::CurrentSession
        };
        self.send_command(from, ty, &cmd);
    }

    // ── PlayingGroupState ────────────────────────────────────────────────────

    fn handle_in_playing(&mut self, req: Req, prev: GroupStateType, from: &str) {
        match req {
            Req::Play { .. }
            | Req::Seek { .. }
            | Req::NextItem { .. }
            | Req::PreviousItem { .. } => {
                self.set_state(GroupStateType::Waiting);
                self.handle_in_waiting(req, GroupStateType::Playing, from);
            }
            Req::Buffer { .. } => {
                if self.playing_ignore_buffering {
                    return;
                }
                self.set_state(GroupStateType::Waiting);
                self.handle_in_waiting(req, GroupStateType::Playing, from);
            }
            Req::Unpause => {
                if prev != GroupStateType::Playing {
                    let delay_ms = (self.highest_ping() * 2).max(DEFAULT_PING);
                    self.last_activity = add_ticks(Utc::now(), delay_ms * TICKS_PER_MS);
                    let cmd = self.new_sync_play_command(wire::SendCommandType::Unpause);
                    self.send_command(from, Broadcast::AllGroup, &cmd);
                    self.send_group_state_update(from, PlaybackRequestType::Unpause);
                } else {
                    let cmd = self.new_sync_play_command(wire::SendCommandType::Unpause);
                    self.send_command(from, Broadcast::CurrentSession, &cmd);
                }
            }
            Req::Pause => {
                self.set_state(GroupStateType::Paused);
                self.handle_in_paused(Req::Pause, GroupStateType::Playing, from);
            }
            Req::Stop => {
                self.set_state(GroupStateType::Idle);
                self.handle_in_idle(Req::Stop, GroupStateType::Playing, from);
            }
            Req::Ready { .. } => {
                if prev == GroupStateType::Playing {
                    let cmd = self.new_sync_play_command(wire::SendCommandType::Unpause);
                    self.send_command(from, Broadcast::CurrentSession, &cmd);
                } else if prev == GroupStateType::Waiting {
                    self.send_group_state_update(from, PlaybackRequestType::Ready);
                }
            }
            other => self.handle_abstract_default(other, prev, from),
        }
    }

    // ── PausedGroupState ─────────────────────────────────────────────────────

    fn handle_in_paused(&mut self, req: Req, prev: GroupStateType, from: &str) {
        match req {
            Req::Play { .. }
            | Req::Seek { .. }
            | Req::Buffer { .. }
            | Req::NextItem { .. }
            | Req::PreviousItem { .. } => {
                self.set_state(GroupStateType::Waiting);
                self.handle_in_waiting(req, GroupStateType::Paused, from);
            }
            Req::Unpause => {
                self.set_state(GroupStateType::Playing);
                self.handle_in_playing(Req::Unpause, GroupStateType::Paused, from);
            }
            Req::Pause => {
                if prev != GroupStateType::Paused {
                    let now = Utc::now();
                    let elapsed = ticks_between(now, self.last_activity).max(0);
                    self.last_activity = now;
                    self.position_ticks += elapsed;
                    let cmd = self.new_sync_play_command(wire::SendCommandType::Pause);
                    self.send_command(from, Broadcast::AllGroup, &cmd);
                    self.send_group_state_update(from, PlaybackRequestType::Pause);
                } else {
                    let cmd = self.new_sync_play_command(wire::SendCommandType::Pause);
                    self.send_command(from, Broadcast::CurrentSession, &cmd);
                }
            }
            Req::Stop => {
                self.set_state(GroupStateType::Idle);
                self.handle_in_idle(Req::Stop, GroupStateType::Paused, from);
            }
            Req::Ready { .. } => {
                if prev == GroupStateType::Paused {
                    let cmd = self.new_sync_play_command(wire::SendCommandType::Pause);
                    self.send_command(from, Broadcast::CurrentSession, &cmd);
                } else if prev == GroupStateType::Waiting {
                    let cmd = self.new_sync_play_command(wire::SendCommandType::Pause);
                    self.send_command(from, Broadcast::AllGroup, &cmd);
                    self.send_group_state_update(from, PlaybackRequestType::Ready);
                }
            }
            other => self.handle_abstract_default(other, prev, from),
        }
    }

    // ── WaitingGroupState — the gate ─────────────────────────────────────────

    fn waiting_session_joined(&mut self, prev: GroupStateType, from: &str) {
        self.capture_initial(prev);

        if prev == GroupStateType::Playing {
            self.waiting_resume_playing = true;
            let now = Utc::now();
            let elapsed = ticks_between(now, self.last_activity).max(0);
            self.last_activity = now;
            self.position_ticks += elapsed;
        }

        self.send_play_queue_update(
            from,
            Broadcast::CurrentSession,
            wire::PlayQueueUpdateReason::NewPlaylist,
        );
        self.set_buffering(from, true);
        let cmd = self.new_sync_play_command(wire::SendCommandType::Pause);
        self.send_command(from, Broadcast::AllReady, &cmd);
    }

    fn waiting_session_leaving(&mut self, from: &str) {
        // prevState here is Waiting (only Waiting acts on leave); InitialState is
        // captured but `prev` is the current Waiting type.
        self.capture_initial(GroupStateType::Waiting);
        self.set_buffering(from, false);

        if !self.is_buffering() {
            if self.waiting_resume_playing {
                self.set_state(GroupStateType::Playing);
                self.handle_in_playing(Req::Unpause, GroupStateType::Waiting, from);
            } else {
                self.set_state(GroupStateType::Paused);
            }
        }
    }

    fn handle_in_waiting(&mut self, req: Req, prev: GroupStateType, from: &str) {
        match req {
            Req::Play {
                queue,
                playing_item_position,
                start_position_ticks,
            } => {
                self.capture_initial(prev);
                self.waiting_resume_playing = true;
                if self.set_play_queue(queue, playing_item_position, start_position_ticks) {
                    self.send_play_queue_update(
                        from,
                        Broadcast::AllGroup,
                        wire::PlayQueueUpdateReason::NewPlaylist,
                    );
                    self.set_all_buffering(true);
                } else {
                    self.set_state(prev_state_or_idle(prev));
                }
            }
            Req::SetPlaylistItem { playlist_item_id } => {
                self.capture_initial(prev);
                self.waiting_resume_playing = true;
                if self.set_playing_item(&playlist_item_id) {
                    self.send_play_queue_update(
                        from,
                        Broadcast::AllGroup,
                        wire::PlayQueueUpdateReason::SetCurrentItem,
                    );
                    self.set_all_buffering(true);
                } else {
                    self.set_state(prev_state_or_idle(prev));
                }
            }
            Req::Unpause => {
                self.capture_initial(prev);
                if prev == GroupStateType::Idle {
                    self.waiting_resume_playing = true;
                    self.restart_current_item();
                    self.send_play_queue_update(
                        from,
                        Broadcast::AllGroup,
                        wire::PlayQueueUpdateReason::NewPlaylist,
                    );
                    self.set_all_buffering(true);
                } else if self.waiting_resume_playing {
                    // Force start, ignoring not-ready sessions.
                    self.set_all_buffering(false);
                    self.set_state(GroupStateType::Playing);
                    self.playing_ignore_buffering = true;
                    self.handle_in_playing(Req::Unpause, GroupStateType::Waiting, from);
                } else {
                    self.waiting_resume_playing = true;
                    self.send_group_state_update(from, PlaybackRequestType::Unpause);
                }
            }
            Req::Pause => {
                self.capture_initial(prev);
                self.waiting_resume_playing = false;
                self.send_group_state_update(from, PlaybackRequestType::Pause);
            }
            Req::Stop => {
                self.capture_initial(prev);
                self.set_state(GroupStateType::Idle);
                self.handle_in_idle(Req::Stop, GroupStateType::Waiting, from);
            }
            Req::Seek { position_ticks } => {
                self.capture_initial(prev);
                if prev == GroupStateType::Playing {
                    self.waiting_resume_playing = true;
                } else if prev == GroupStateType::Paused {
                    self.waiting_resume_playing = false;
                }
                let ticks = self.sanitize_position_ticks(position_ticks);
                self.position_ticks = ticks;
                self.last_activity = Utc::now();
                let cmd = self.new_sync_play_command(wire::SendCommandType::Seek);
                self.send_command(from, Broadcast::AllGroup, &cmd);
                self.set_all_buffering(true);
                self.send_group_state_update(from, PlaybackRequestType::Seek);
            }
            Req::Buffer { playlist_item_id } => {
                self.capture_initial(prev);
                self.waiting_buffer(prev, from, &playlist_item_id);
            }
            Req::Ready {
                when,
                position_ticks,
                is_playing,
                playlist_item_id,
            } => {
                self.capture_initial(prev);
                self.waiting_ready(from, when, position_ticks, is_playing, &playlist_item_id);
            }
            Req::NextItem { playlist_item_id } => {
                self.capture_initial(prev);
                self.waiting_resume_playing = true;
                if playlist_item_id != self.queue.playing_item_playlist_id() {
                    return;
                }
                if self.queue.next() {
                    self.send_play_queue_update(
                        from,
                        Broadcast::AllGroup,
                        wire::PlayQueueUpdateReason::NextItem,
                    );
                    self.set_all_buffering(true);
                } else {
                    self.set_state(prev_state_or_idle(prev));
                }
            }
            Req::PreviousItem { playlist_item_id } => {
                self.capture_initial(prev);
                self.waiting_resume_playing = true;
                if playlist_item_id != self.queue.playing_item_playlist_id() {
                    return;
                }
                if self.queue.previous() {
                    self.send_play_queue_update(
                        from,
                        Broadcast::AllGroup,
                        wire::PlayQueueUpdateReason::PreviousItem,
                    );
                    self.set_all_buffering(true);
                } else {
                    self.set_state(prev_state_or_idle(prev));
                }
            }
            Req::IgnoreWait { ignore_wait } => {
                // Waiting overrides IgnoreWait (no InitialState capture).
                self.set_ignore_group_wait(from, ignore_wait);
                if !self.is_buffering() {
                    if self.waiting_resume_playing {
                        self.set_state(GroupStateType::Playing);
                        self.handle_in_playing(Req::Unpause, GroupStateType::Waiting, from);
                    } else {
                        self.set_state(GroupStateType::Paused);
                    }
                }
            }
            other => self.handle_abstract_default(other, prev, from),
        }
    }

    fn waiting_buffer(&mut self, prev: GroupStateType, from: &str, playlist_item_id: &str) {
        if playlist_item_id != self.queue.playing_item_playlist_id() {
            self.send_play_queue_update(
                from,
                Broadcast::CurrentSession,
                wire::PlayQueueUpdateReason::SetCurrentItem,
            );
            self.set_buffering(from, true);
            return;
        }

        if prev == GroupStateType::Playing {
            self.waiting_resume_playing = true;
            self.set_buffering(from, true);
            let now = Utc::now();
            let elapsed = ticks_between(now, self.last_activity).max(0);
            self.last_activity = now;
            self.position_ticks += elapsed;
            let cmd = self.new_sync_play_command(wire::SendCommandType::Pause);
            self.send_command(from, Broadcast::AllReady, &cmd);
        } else if prev == GroupStateType::Paused {
            self.waiting_resume_playing = false;
            self.set_buffering(from, true);
            let cmd = self.new_sync_play_command(wire::SendCommandType::Pause);
            self.send_command(from, Broadcast::CurrentSession, &cmd);
        } else if prev == GroupStateType::Waiting {
            self.set_buffering(from, true);
            if !self.waiting_resume_playing {
                let cmd = self.new_sync_play_command(wire::SendCommandType::Pause);
                self.send_command(from, Broadcast::CurrentSession, &cmd);
            }
        }

        self.send_group_state_update(from, PlaybackRequestType::Buffer);
    }

    #[allow(clippy::too_many_arguments)]
    fn waiting_ready(
        &mut self,
        from: &str,
        when: DateTime<Utc>,
        position_ticks: i64,
        is_playing: bool,
        playlist_item_id: &str,
    ) {
        if playlist_item_id != self.queue.playing_item_playlist_id() {
            self.send_play_queue_update(
                from,
                Broadcast::CurrentSession,
                wire::PlayQueueUpdateReason::SetCurrentItem,
            );
            self.set_buffering(from, true);
            return;
        }

        let now = Utc::now();
        let mut elapsed = ticks_between(now, when);
        let threshold = TIME_SYNC_OFFSET * TICKS_PER_MS;
        if elapsed.abs() > threshold {
            elapsed = 0;
        }
        if !is_playing {
            elapsed = 0;
        }

        let request_ticks = self.sanitize_position_ticks(position_ticks);
        let client_position = request_ticks + elapsed;
        let mut delay_ticks = self.position_ticks - client_position;
        let max_offset = MAX_PLAYBACK_OFFSET * TICKS_PER_MS;

        if self.waiting_resume_playing {
            if !is_playing && delay_ticks.abs() > max_offset {
                self.set_buffering(from, true);
                let cmd = self.new_sync_play_command(wire::SendCommandType::Seek);
                self.send_command(from, Broadcast::CurrentSession, &cmd);
                self.send_group_state_update(from, PlaybackRequestType::Ready);
                return;
            }

            self.set_buffering(from, false);

            if self.is_buffering() {
                let mut cmd = self.new_sync_play_command(wire::SendCommandType::Pause);
                cmd.when = add_ticks(now, delay_ticks);
                self.send_command(from, Broadcast::CurrentSession, &cmd);
            } else {
                if delay_ticks > self.highest_ping() * 2 * TICKS_PER_MS {
                    self.last_activity = add_ticks(now, delay_ticks);
                    let cmd = self.new_sync_play_command(wire::SendCommandType::Unpause);
                    let filter = if is_playing {
                        Broadcast::AllExceptCurrentSession
                    } else {
                        Broadcast::AllGroup
                    };
                    self.send_command(from, filter, &cmd);
                } else {
                    delay_ticks = self.highest_ping() * 2 * TICKS_PER_MS;
                    // Verbatim C# quirk: DefaultPing (ms) is max'd against a TICK
                    // value here — effectively a 500-tick floor, not 500 ms.
                    delay_ticks = delay_ticks.max(DEFAULT_PING);
                    self.last_activity = add_ticks(now, delay_ticks);
                    let cmd = self.new_sync_play_command(wire::SendCommandType::Unpause);
                    self.send_command(from, Broadcast::AllGroup, &cmd);
                }
                self.set_state(GroupStateType::Playing);
                self.handle_in_playing(
                    Req::Ready {
                        when,
                        position_ticks,
                        is_playing,
                        playlist_item_id: playlist_item_id.to_string(),
                    },
                    GroupStateType::Waiting,
                    from,
                );
            }
        } else {
            if (self.position_ticks - request_ticks).abs() > max_offset {
                self.set_buffering(from, true);
                let cmd = self.new_sync_play_command(wire::SendCommandType::Seek);
                self.send_command(from, Broadcast::CurrentSession, &cmd);
                self.send_group_state_update(from, PlaybackRequestType::Ready);
                return;
            }

            self.set_buffering(from, false);

            if !self.is_buffering() {
                self.set_state(GroupStateType::Paused);
                match self.waiting_initial_state {
                    GroupStateType::Playing => {
                        self.handle_in_paused(Req::Pause, GroupStateType::Waiting, from);
                    }
                    GroupStateType::Paused => {
                        self.handle_in_paused(
                            Req::Ready {
                                when,
                                position_ticks,
                                is_playing,
                                playlist_item_id: playlist_item_id.to_string(),
                            },
                            GroupStateType::Waiting,
                            from,
                        );
                    }
                    _ => {}
                }
            }
        }
    }
}

/// The "ignore request, return to previous state" target used by several Waiting
/// handlers: Playing/Paused restore, anything else → Idle.
fn prev_state_or_idle(prev: GroupStateType) -> GroupStateType {
    match prev {
        GroupStateType::Playing => GroupStateType::Playing,
        GroupStateType::Paused => GroupStateType::Paused,
        _ => GroupStateType::Idle,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    fn item(id: &str, runtime: i64) -> QueueItem {
        QueueItem {
            item_id: id.to_string(),
            playlist_item_id: format!("pl-{id}"),
            run_time_ticks: runtime,
        }
    }

    // Parse an Effect payload to JSON for assertions.
    fn json(e: &Effect) -> Value {
        serde_json::from_str(&e.payload).unwrap()
    }

    // Effects targeting a session, in order.
    fn to(effects: &[Effect], sid: &str) -> Vec<Value> {
        effects
            .iter()
            .filter(|e| e.session_id == sid)
            .map(json)
            .collect()
    }

    #[test]
    fn create_group_starts_idle_and_stops_the_creator() {
        let mut g = Group::new("g1".into());
        g.create_group("Movie Night".into(), "sA", "uA", "Cobb");
        let fx = g.drain_effects();
        // GroupJoined to the creator, then a Stop command (Idle.SessionJoined).
        let mine = to(&fx, "sA");
        assert_eq!(mine[0]["Data"]["Type"], "GroupJoined");
        assert_eq!(mine[0]["Data"]["Data"]["State"], "Idle");
        assert_eq!(mine[1]["MessageType"], "SyncPlayCommand");
        assert_eq!(mine[1]["Data"]["Command"], "Stop");
        assert_eq!(g.state, GroupStateType::Idle);
    }

    #[test]
    fn second_join_notifies_others() {
        let mut g = Group::new("g1".into());
        g.create_group("N".into(), "sA", "uA", "Cobb");
        g.drain_effects();
        g.session_join("sB", "uB", "Bay");
        let fx = g.drain_effects();
        // Joiner gets GroupJoined; the existing member gets UserJoined.
        assert_eq!(to(&fx, "sB")[0]["Data"]["Type"], "GroupJoined");
        let a = to(&fx, "sA");
        assert!(a
            .iter()
            .any(|m| m["Data"]["Type"] == "UserJoined" && m["Data"]["Data"] == "Bay"));
    }

    // The core two-client sync arc: load a queue (→ Waiting, all buffering),
    // both report Ready (→ Playing, an Unpause goes out with a future When).
    #[test]
    fn play_then_both_ready_unpauses_and_goes_playing() {
        let mut g = Group::new("g1".into());
        g.create_group("N".into(), "sA", "uA", "Cobb");
        g.session_join("sB", "uB", "Bay");
        g.drain_effects();

        // sA loads a single-item queue.
        g.handle_request(
            Req::Play {
                queue: vec![item("m1", 60 * 60 * 10_000_000)],
                playing_item_position: 0,
                start_position_ticks: 0,
            },
            "sA",
        );
        let fx = g.drain_effects();
        assert_eq!(g.state, GroupStateType::Waiting);
        // Everyone got a NewPlaylist PlayQueue update.
        for sid in ["sA", "sB"] {
            assert!(
                to(&fx, sid).iter().any(|m| m["Data"]["Type"] == "PlayQueue"
                    && m["Data"]["Data"]["Reason"] == "NewPlaylist"),
                "{sid} should get the NewPlaylist queue"
            );
        }
        let pl_id = g.queue.playing_item_playlist_id();

        // sB reports Ready first — group still buffering (sA not ready), so sB is
        // told to Pause-when-ready (no state change yet).
        g.handle_request(
            Req::Ready {
                when: Utc::now(),
                position_ticks: 0,
                is_playing: false,
                playlist_item_id: pl_id.clone(),
            },
            "sB",
        );
        g.drain_effects();
        assert_eq!(g.state, GroupStateType::Waiting, "still waiting for sA");

        // sA reports Ready — now all ready → Playing + an Unpause command.
        g.handle_request(
            Req::Ready {
                when: Utc::now(),
                position_ticks: 0,
                is_playing: false,
                playlist_item_id: pl_id,
            },
            "sA",
        );
        let fx = g.drain_effects();
        assert_eq!(g.state, GroupStateType::Playing);
        let unpause = fx
            .iter()
            .map(json)
            .find(|m| m["MessageType"] == "SyncPlayCommand" && m["Data"]["Command"] == "Unpause");
        assert!(unpause.is_some(), "an Unpause command is broadcast");
        // A StateUpdate(Playing, Ready) closes it out.
        assert!(
            fx.iter()
                .map(json)
                .any(|m| m["Data"]["Type"] == "StateUpdate"
                    && m["Data"]["Data"]["State"] == "Playing")
        );
    }

    // Pausing from Playing folds elapsed playback into PositionTicks + broadcasts
    // a Pause command and a StateUpdate(Paused).
    #[test]
    fn pause_from_playing_folds_position_and_broadcasts() {
        let mut g = Group::new("g1".into());
        g.create_group("N".into(), "sA", "uA", "Cobb");
        g.drain_effects();
        // Drive it to Playing with a single ready client.
        let rt = 60 * 60 * 10_000_000;
        g.handle_request(
            Req::Play {
                queue: vec![item("m1", rt)],
                playing_item_position: 0,
                start_position_ticks: 0,
            },
            "sA",
        );
        let pl_id = g.queue.playing_item_playlist_id();
        g.handle_request(
            Req::Ready {
                when: Utc::now(),
                position_ticks: 0,
                is_playing: false,
                playlist_item_id: pl_id,
            },
            "sA",
        );
        g.drain_effects();
        assert_eq!(g.state, GroupStateType::Playing);
        // LastActivity is in the FUTURE (the unpause delay) → elapsed folds to 0,
        // position stays 0; but the Pause path + StateUpdate must fire.
        g.handle_request(Req::Pause, "sA");
        let fx = g.drain_effects();
        assert_eq!(g.state, GroupStateType::Paused);
        assert!(fx.iter().map(json).any(|m| m["Data"]["Command"] == "Pause"));
        assert!(fx
            .iter()
            .map(json)
            .any(|m| m["Data"]["Type"] == "StateUpdate"
                && m["Data"]["Data"]["State"] == "Paused"
                && m["Data"]["Data"]["Reason"] == "Pause"));
    }

    #[test]
    fn position_clamps_to_runtime_on_seek() {
        let mut g = Group::new("g1".into());
        g.create_group("N".into(), "sA", "uA", "Cobb");
        let rt = 10 * 10_000_000; // 10s
        g.handle_request(
            Req::Play {
                queue: vec![item("m1", rt)],
                playing_item_position: 0,
                start_position_ticks: 0,
            },
            "sA",
        );
        // Seek beyond runtime → clamps to runtime.
        g.handle_request(
            Req::Seek {
                position_ticks: rt * 5,
            },
            "sA",
        );
        assert_eq!(g.position_ticks, rt, "seek clamps to RunTimeTicks");
        // Seek negative → clamps to 0.
        g.handle_request(
            Req::Seek {
                position_ticks: -999,
            },
            "sA",
        );
        assert_eq!(g.position_ticks, 0);
    }

    #[test]
    fn ping_updates_member_and_no_broadcast() {
        let mut g = Group::new("g1".into());
        g.create_group("N".into(), "sA", "uA", "Cobb");
        g.drain_effects();
        g.handle_request(Req::Ping { ping: 1234 }, "sA");
        assert!(g.drain_effects().is_empty(), "Ping is silent");
        assert_eq!(g.member("sA").unwrap().ping, 1234);
    }

    // ── PlayQueue shuffle (PlayQueueManager) ─────────────────────────────────

    // A queue of N items at the natural sorted order.
    fn loaded_queue(n: usize) -> PlayQueue {
        let mut q = PlayQueue::new();
        q.set_playlist((0..n).map(|i| item(&format!("m{i}"), 0)).collect());
        q
    }

    // Multiset of playlist ids in a list (order-independent equality).
    fn id_multiset(items: &[QueueItem]) -> std::collections::BTreeMap<String, usize> {
        let mut m = std::collections::BTreeMap::new();
        for it in items {
            *m.entry(it.playlist_item_id.clone()).or_insert(0) += 1;
        }
        m
    }

    // (1) First shuffle with a playing item → playing item moves to index 0 of the
    // active list, playing_index == 0, and the active list is a permutation of
    // sorted (same set + length).
    #[test]
    fn first_shuffle_pins_playing_item_at_front() {
        let mut q = loaded_queue(6);
        q.set_playing_item_by_index(3);
        let playing_id = q.playing_item().unwrap().playlist_item_id.clone();

        q.set_shuffle_mode(GroupShuffleMode::Shuffle);

        assert_eq!(q.shuffle_mode, GroupShuffleMode::Shuffle);
        assert_eq!(q.playing_index, 0, "playing item pinned to the front");
        assert_eq!(q.current_playlist()[0].playlist_item_id, playing_id);
        assert_eq!(q.playing_item().unwrap().playlist_item_id, playing_id);
        // Same set + length as sorted (a permutation).
        assert_eq!(q.current_playlist().len(), q.sorted.len());
        assert_eq!(id_multiset(q.current_playlist()), id_multiset(&q.sorted));
    }

    // (2) Restore to Sorted after a shuffle → mode flips, playing_index maps back
    // to the playing item's position in sorted, active list == sorted order.
    #[test]
    fn restore_sorted_remaps_playing_index() {
        let mut q = loaded_queue(6);
        q.set_playing_item_by_index(4);
        let playing_id = q.playing_item().unwrap().playlist_item_id.clone();
        q.set_shuffle_mode(GroupShuffleMode::Shuffle);
        assert_eq!(q.playing_index, 0);

        q.set_shuffle_mode(GroupShuffleMode::Sorted);

        assert_eq!(q.shuffle_mode, GroupShuffleMode::Sorted);
        assert!(q.shuffled.is_empty(), "shuffled list cleared on restore");
        // playing_index now points at the playing item's slot in sorted.
        let sorted_pos = q
            .sorted
            .iter()
            .position(|i| i.playlist_item_id == playing_id)
            .unwrap();
        assert_eq!(q.playing_index as usize, sorted_pos);
        assert_eq!(q.playing_item().unwrap().playlist_item_id, playing_id);
        // current_playlist() is sorted order.
        let active_ids: Vec<&str> = q
            .current_playlist()
            .iter()
            .map(|i| i.playlist_item_id.as_str())
            .collect();
        let sorted_ids: Vec<&str> = q
            .sorted
            .iter()
            .map(|i| i.playlist_item_id.as_str())
            .collect();
        assert_eq!(active_ids, sorted_ids);
    }

    // (3) Queue in shuffle mode appends to BOTH lists (equal lengths, item present
    // in both).
    #[test]
    fn queue_in_shuffle_mode_appends_to_both() {
        let mut q = loaded_queue(4);
        q.set_playing_item_by_index(0);
        q.set_shuffle_mode(GroupShuffleMode::Shuffle);
        let before = q.sorted.len();

        q.queue(vec![item("new", 0)]);

        assert_eq!(q.sorted.len(), before + 1);
        assert_eq!(q.shuffled.len(), before + 1);
        assert_eq!(q.sorted.len(), q.shuffled.len(), "lists stay equal length");
        assert!(q.sorted.iter().any(|i| i.playlist_item_id == "pl-new"));
        assert!(q.shuffled.iter().any(|i| i.playlist_item_id == "pl-new"));
    }

    // (4) remove_from_playlist removes from both lists; playing index adjusts.
    #[test]
    fn remove_in_shuffle_mode_removes_from_both() {
        let mut q = loaded_queue(5);
        q.set_playing_item_by_index(0);
        q.set_shuffle_mode(GroupShuffleMode::Shuffle);
        // Remove a NON-playing item: pick whatever sits at active index 2.
        let target = q.current_playlist()[2].playlist_item_id.clone();
        let playing_id = q.playing_item().unwrap().playlist_item_id.clone();

        let removed_playing = q.remove_from_playlist(std::slice::from_ref(&target));

        assert!(!removed_playing, "a non-playing item was removed");
        assert_eq!(q.sorted.len(), 4);
        assert_eq!(q.shuffled.len(), 4);
        assert!(!q.sorted.iter().any(|i| i.playlist_item_id == target));
        assert!(!q.shuffled.iter().any(|i| i.playlist_item_id == target));
        // Playing item preserved (re-resolved in the active list).
        assert_eq!(q.playing_item().unwrap().playlist_item_id, playing_id);

        // Now remove the playing item (at active index 0) → index steps back, then
        // clamps to 0 because the list is non-empty.
        let removed_playing = q.remove_from_playlist(&[playing_id]);
        assert!(removed_playing, "the playing item was removed");
        assert_eq!(q.playing_index, 0);
        assert_eq!(q.sorted.len(), 3);
        assert_eq!(q.shuffled.len(), 3);
    }

    // (5) next/previous in shuffle mode walk the shuffled order and respect the
    // repeat-mode bounds.
    #[test]
    fn next_previous_walk_shuffled_order() {
        let mut q = loaded_queue(3);
        q.set_playing_item_by_index(0);
        q.set_shuffle_mode(GroupShuffleMode::Shuffle);
        let order: Vec<String> = q
            .current_playlist()
            .iter()
            .map(|i| i.playlist_item_id.clone())
            .collect();

        // RepeatNone: walk forward through the shuffled list.
        assert!(q.next());
        assert_eq!(q.playing_item().unwrap().playlist_item_id, order[1]);
        assert!(q.next());
        assert_eq!(q.playing_item().unwrap().playlist_item_id, order[2]);
        // At the end with RepeatNone → false, index pinned to last.
        assert!(!q.next());
        assert_eq!(q.playing_index, 2);

        // previous walks back down the shuffled order.
        assert!(q.previous());
        assert_eq!(q.playing_item().unwrap().playlist_item_id, order[1]);

        // RepeatAll wraps using the active list length.
        q.set_repeat_mode(GroupRepeatMode::RepeatAll);
        q.set_playing_item_by_index(2);
        assert!(q.next());
        assert_eq!(q.playing_index, 0, "RepeatAll wraps to front");
        assert!(q.previous());
        assert_eq!(q.playing_index, 2, "RepeatAll wraps to back");

        // RepeatOne holds the current item.
        q.set_repeat_mode(GroupRepeatMode::RepeatOne);
        let held = q.playing_index;
        assert!(q.next());
        assert_eq!(q.playing_index, held, "RepeatOne holds position");
    }

    // (6) Shuffle with no playing item → shuffled is a permutation of sorted,
    // playing_index stays -1.
    #[test]
    fn shuffle_with_no_playing_item_keeps_index_unset() {
        let mut q = loaded_queue(5);
        assert_eq!(q.playing_index, NO_PLAYING_ITEM_INDEX);

        q.set_shuffle_mode(GroupShuffleMode::Shuffle);

        assert_eq!(q.shuffle_mode, GroupShuffleMode::Shuffle);
        assert_eq!(q.playing_index, NO_PLAYING_ITEM_INDEX, "no playing item");
        assert_eq!(q.shuffled.len(), q.sorted.len());
        assert_eq!(id_multiset(&q.shuffled), id_multiset(&q.sorted));
    }

    // The external wire surface (`get_play_queue_update`) emits the ACTIVE
    // (shuffled) order, matching C#'s GetPlaylist().
    #[test]
    fn play_queue_update_reflects_active_order() {
        let mut g = Group::new("g1".into());
        g.create_group("N".into(), "sA", "uA", "Cobb");
        g.handle_request(
            Req::Play {
                queue: (0..5).map(|i| item(&format!("m{i}"), 0)).collect(),
                playing_item_position: 0,
                start_position_ticks: 0,
            },
            "sA",
        );
        g.drain_effects();
        g.handle_request(
            Req::SetShuffleMode {
                mode: GroupShuffleMode::Shuffle,
            },
            "sA",
        );
        let fx = g.drain_effects();
        let update = fx
            .iter()
            .map(json)
            .find(|m| m["Data"]["Type"] == "PlayQueue")
            .expect("a PlayQueue update is broadcast on shuffle");
        let wire_ids: Vec<String> = update["Data"]["Data"]["Playlist"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["PlaylistItemId"].as_str().unwrap().to_string())
            .collect();
        let active_ids: Vec<String> = g
            .queue
            .current_playlist()
            .iter()
            .map(|i| i.playlist_item_id.clone())
            .collect();
        assert_eq!(
            wire_ids, active_ids,
            "wire emits the active (shuffled) order"
        );
        assert_eq!(update["Data"]["Data"]["ShuffleMode"], "Shuffle");
    }
}
