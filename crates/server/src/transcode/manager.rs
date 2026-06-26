//! The transcode lifecycle. Spawns jellyfin-ffmpeg (via
//! `Command::args` — NEVER a shell; the arg generator drops C#'s shell quoting so
//! `file:`/`-force_key_frames` exprs would mis-parse under one), tracks active
//! jobs keyed by their derived output path, serves HLS segments as ffmpeg writes
//! them (segment-wait loop), streams the growing progressive file, and reaps idle
//! jobs (60s HLS / 10s progressive). Faithful to `TranscodeManager` +
//! `TranscodingJob` + the `Videos`/`DynamicHls` controllers' lifecycle.

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWriteExt, ReadBuf};
use tokio::process::{Child, Command};
use tokio::sync::Mutex;
use tokio::time::{sleep, Instant, Sleep};

use super::ffmpeg::{build_video_command, EncodingJob};
use super::serving::{JobType, OutputPaths};

/// Idle timeouts before an unwatched job is reaped (TranscodeManager PingTimer).
/// Jellyfin's HLS timer is 60s but it's also kept alive by periodic
/// PlaybackProgress pings; until those land we use a wider window so a client
/// buffered/paused well ahead isn't reaped mid-playback (on resume, a reaped job
/// restarts correctly — `-start_number` keeps the seek faithful — but that's a
/// brief stall we'd rather avoid). Progressive has no buffer-ahead, so 10s stands.
const HLS_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const PROGRESSIVE_IDLE_TIMEOUT: Duration = Duration::from_secs(10);
/// Anonymous (`user_id == ""`, progressive direct-stream matching Jellyfin's behavior) jobs get
/// their own tight bounds, because they're un-reapable by an authenticated
/// `DELETE /Videos/ActiveEncodings` (that path filters by `user_id`) and a
/// held-open `GrowingFileReader` pins `active_count > 0` so the idle reaper never
/// fires. Without these, one item id + varied DeviceId/UA could mint up to the
/// global `max_jobs` of unstoppable NVENC sessions and 503 every real user.
///   * `ANON_MAX_TRANSCODES` — a sub-cap (well under the global ceiling) on how
///     many anonymous jobs can run at once.
///   * `ANON_MAX_LIFETIME_MS` — a hard wall-clock lifetime after which an
///     anonymous job is reaped regardless of `active_count`, so an idle-pinned
///     reader can't keep it alive forever.
const ANON_MAX_TRANSCODES: usize = 2;
const ANON_MAX_LIFETIME_MS: i64 = 300_000;
/// How often the per-job monitor checks liveness/idleness.
const MONITOR_INTERVAL: Duration = Duration::from_secs(2);
/// How long a segment request waits for ffmpeg to produce its file.
const SEGMENT_WAIT_TIMEOUT: Duration = Duration::from_secs(45);
/// Segment-wait poll interval.
const SEGMENT_POLL: Duration = Duration::from_millis(100);

fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

/// One running (or recently-finished) transcode. `child` is a std Mutex so the
/// registry critical section can store it without awaiting; the async `stop` takes
/// the child out under the sync lock, then awaits the owned `Child` outside it.
pub struct TranscodingJob {
    pub key: String,
    /// The authenticated user who started this job — kill is scoped to the owner.
    pub user_id: String,
    pub play_session_id: String,
    pub device_id: String,
    pub paths: OutputPaths,
    /// The URL segment index this ffmpeg invocation began at (its `-start_number`).
    /// ffmpeg names output files `{key}{N}.ts` with N == the URL segment index, so
    /// serving needs no offset math.
    pub start_segment: i64,
    /// Highest URL segment index requested so far (in-memory; seeded to
    /// `start_segment`). A jump far beyond this signals a seek → restart, without
    /// any filesystem scan on the hot path.
    highest_requested: AtomicI64,
    transcode_dir: String,
    /// Wall-clock spawn time (ms). Used only by the monitor's hard-lifetime reap
    /// of anonymous jobs (see `ANON_MAX_LIFETIME_MS`).
    created_at_ms: i64,
    child: StdMutex<Option<Child>>,
    last_activity_ms: AtomicI64,
    active: AtomicUsize,
    finished: AtomicBool,
    /// Shared count of live ffmpeg children, used by the manager's spawn cap.
    /// Incremented once when this job's ffmpeg is spawned; decremented exactly
    /// once (latched by `count_released`) the moment its process is gone — via
    /// `stop()` OR a natural exit observed by `poll_finished`. This is the count
    /// the cap gates on, NOT `registry.len()`: a restart removes the old job from
    /// the registry and stops it detached (up to 3s), so registry size would
    /// under-count the still-dying ffmpeg and let live NVENC sessions exceed the
    /// ceiling.
    live_counter: Arc<AtomicUsize>,
    count_released: AtomicBool,
}

impl TranscodingJob {
    /// Refresh the idle clock (a request is in flight / just completed).
    pub fn touch(&self) {
        self.last_activity_ms.store(now_ms(), Ordering::Relaxed);
    }
    pub fn last_activity(&self) -> i64 {
        self.last_activity_ms.load(Ordering::Relaxed)
    }
    pub fn active_count(&self) -> usize {
        self.active.load(Ordering::Relaxed)
    }
    pub fn begin_request(&self) {
        self.active.fetch_add(1, Ordering::Relaxed);
        self.touch();
    }
    pub fn end_request(&self) {
        self.active.fetch_sub(1, Ordering::Relaxed);
        self.touch();
    }

    /// Decrement the manager's live-ffmpeg count exactly once for this job, the
    /// moment its process is gone. Idempotent (latched) so the stop() and natural
    /// poll_finished paths can both call it without double-counting.
    fn release_count(&self) {
        if !self.count_released.swap(true, Ordering::Relaxed) {
            self.live_counter.fetch_sub(1, Ordering::Relaxed);
        }
    }

    /// Has ffmpeg exited? Reaps the child non-blockingly and latches `finished`.
    pub fn poll_finished(&self) -> bool {
        if self.finished.load(Ordering::Relaxed) {
            return true;
        }
        let mut guard = self.child.lock().unwrap();
        if let Some(child) = guard.as_mut() {
            match child.try_wait() {
                Ok(Some(_status)) => {
                    self.finished.store(true, Ordering::Relaxed);
                    // ffmpeg exited on its own — release its live-count slot now,
                    // not only when the job is later stopped/reaped.
                    self.release_count();
                    true
                }
                _ => false,
            }
        } else {
            // No child handle (already stopped) ⇒ finished.
            true
        }
    }

    /// Note a segment request's index so the seek-detection (`highest_requested`)
    /// tracks how far the client has walked.
    fn note_request(&self, seg_index: i64) {
        self.highest_requested
            .fetch_max(seg_index, Ordering::Relaxed);
    }

    /// Stop ffmpeg gracefully (`q` on stdin) then forcibly. `delete_files` deletes
    /// the job's output files (true on final reap/kill; false on a restart, where
    /// the files are correct-content — named by absolute URL index — and the new
    /// invocation overwrites them, so deleting would race the new ffmpeg). Idempotent.
    pub async fn stop(&self, delete_files: bool) {
        let child = self.child.lock().unwrap().take();
        if let Some(mut child) = child {
            if let Some(mut stdin) = child.stdin.take() {
                let _ = stdin.write_all(b"q").await;
                let _ = stdin.flush().await;
            }
            match tokio::time::timeout(Duration::from_secs(3), child.wait()).await {
                Ok(_) => {}
                Err(_) => {
                    let _ = child.start_kill();
                    let _ = child.wait().await;
                }
            }
        }
        self.finished.store(true, Ordering::Relaxed);
        self.release_count();
        if delete_files {
            self.delete_partial_files();
        }
    }

    /// Remove every file this job wrote (`{key}*`) from the transcode dir.
    fn delete_partial_files(&self) {
        if let Ok(entries) = std::fs::read_dir(&self.transcode_dir) {
            for entry in entries.flatten() {
                if let Some(name) = entry.file_name().to_str() {
                    if name.starts_with(&self.key) {
                        let _ = std::fs::remove_file(entry.path());
                    }
                }
            }
        }
    }
}

/// The transcode job registry + spawner.
pub struct TranscodeManager {
    jobs: Arc<Mutex<HashMap<String, Arc<TranscodingJob>>>>,
    ffmpeg: String,
    pub transcode_dir: String,
    /// Hard ceiling on concurrent ffmpeg transcodes — the backstop against a
    /// client spinning up unbounded jobs (each is a GPU NVENC session + disk).
    max_jobs: usize,
    /// Count of live ffmpeg children. The spawn cap gates on this, not
    /// `registry.len()`, so a restart's still-dying old ffmpeg (removed from the
    /// registry, stopped detached) is still counted against the ceiling.
    live_children: Arc<AtomicUsize>,
}

/// Returned by `ensure_*_job` when the concurrent-transcode ceiling is hit; the
/// route maps it to 503. (A distinctive `io::ErrorKind` the handler can match.)
fn capacity_error() -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::WouldBlock, "transcode capacity reached")
}

impl TranscodeManager {
    pub fn new(ffmpeg: String, transcode_dir: String, max_jobs: usize) -> Self {
        // Best-effort: create the temp dir up front (also created lazily per spawn).
        let _ = std::fs::create_dir_all(&transcode_dir);
        TranscodeManager {
            jobs: Arc::new(Mutex::new(HashMap::new())),
            ffmpeg,
            transcode_dir,
            max_jobs: max_jobs.max(1),
            live_children: Arc::new(AtomicUsize::new(0)),
        }
    }

    /// Get the running HLS job for `key`, or (re)start ffmpeg at the requested
    /// segment. `make_job(start_segment)` builds the [`EncodingJob`]; the
    /// restart decision (`serving::needs_restart`) uses the in-memory
    /// `highest_requested` (a seek = a jump far beyond it), so there's NO
    /// filesystem scan on the hot path and the whole decision is one non-awaiting
    /// critical section — two concurrent segment requests can't both spawn ffmpeg.
    #[allow(clippy::too_many_arguments)]
    pub async fn ensure_hls_job<F>(
        &self,
        key: &str,
        paths: &OutputPaths,
        requested_segment: i64,
        segment_length: i32,
        user_id: &str,
        play_session_id: &str,
        device_id: &str,
        make_job: F,
    ) -> std::io::Result<Arc<TranscodingJob>>
    where
        F: Fn(i64) -> EncodingJob,
    {
        let requested = requested_segment.max(0);
        let mut registry = self.jobs.lock().await;

        let mut restarting = false;
        if let Some(job) = registry.get(key) {
            let restart = super::serving::needs_restart(
                requested,
                job.start_segment,
                job.highest_requested.load(Ordering::Relaxed),
                segment_length,
            );
            if !restart {
                job.note_request(requested);
                job.touch();
                return Ok(job.clone());
            }
            // Backward seek / far-forward gap: kill the old ffmpeg and start fresh
            // at the requested segment. Don't delete its files (correct-content,
            // absolute-indexed — the new invocation overwrites them; deleting would
            // race the respawn). Detached so we don't await under the lock.
            let old = job.clone();
            registry.remove(key);
            tokio::spawn(async move { old.stop(false).await });
            restarting = true;
        }

        // Gate on live ffmpeg children, not registry size: a restart above just
        // removed the old job from the registry but its ffmpeg is still dying
        // (counted here for up to 3s), so this is the accurate NVENC-session cap.
        // On a RESTART, discount that key's own soon-to-die child — it's one
        // logical stream replacing itself, so it must not 503 against its own
        // dying process (the +1 is transient, bounded by the 3s graceful stop).
        let effective = self
            .live_children
            .load(Ordering::Relaxed)
            .saturating_sub(restarting as usize);
        if effective >= self.max_jobs {
            return Err(capacity_error());
        }
        let encoding = make_job(requested);
        let job = self.spawn_locked(
            key,
            paths.clone(),
            JobType::Hls,
            requested,
            user_id,
            play_session_id,
            device_id,
            &encoding,
        )?;
        registry.insert(key.to_string(), job.clone());
        Ok(job)
    }

    /// Get-or-start the progressive job for `key`.
    #[allow(clippy::too_many_arguments)]
    pub async fn ensure_progressive_job(
        &self,
        key: &str,
        paths: &OutputPaths,
        user_id: &str,
        play_session_id: &str,
        device_id: &str,
        encoding: &EncodingJob,
    ) -> std::io::Result<Arc<TranscodingJob>> {
        let mut registry = self.jobs.lock().await;
        if let Some(job) = registry.get(key) {
            job.touch();
            return Ok(job.clone());
        }
        // Anonymous (`user_id == ""`) progressive jobs are un-reapable by an
        // authenticated DELETE, so a held-open reader can pin one indefinitely.
        // Hold them to a tight sub-cap (well under the global ceiling) so they can
        // never starve real users of the NVENC/job pool. (The companion hard
        // lifetime in `start_monitor` guarantees an idle-pinned one self-reaps.)
        if user_id.is_empty() {
            let anon_running = registry.values().filter(|j| j.user_id.is_empty()).count();
            if anon_running >= ANON_MAX_TRANSCODES {
                return Err(capacity_error());
            }
        }
        // Gate on live ffmpeg children, not registry size (see `ensure_hls_job`).
        if self.live_children.load(Ordering::Relaxed) >= self.max_jobs {
            return Err(capacity_error());
        }
        let job = self.spawn_locked(
            key,
            paths.clone(),
            JobType::Progressive,
            0,
            user_id,
            play_session_id,
            device_id,
            encoding,
        )?;
        registry.insert(key.to_string(), job.clone());
        Ok(job)
    }

    /// Spawn ffmpeg + build the job record + arm the idle monitor. Sync (no
    /// `.await`) so it can run inside the registry critical section. `job_type`
    /// only selects the idle timeout — it isn't stored on the job.
    #[allow(clippy::too_many_arguments)]
    fn spawn_locked(
        &self,
        key: &str,
        paths: OutputPaths,
        job_type: JobType,
        start_segment: i64,
        user_id: &str,
        play_session_id: &str,
        device_id: &str,
        encoding: &EncodingJob,
    ) -> std::io::Result<Arc<TranscodingJob>> {
        std::fs::create_dir_all(&self.transcode_dir)?;
        let args = build_video_command(encoding);

        // stderr → a per-job logfile for diagnosis; stdout is NOT captured (ffmpeg
        // writes media to files, not stdout); stdin is piped for the graceful `q`.
        let log = std::fs::File::create(format!("{}/{}.log", self.transcode_dir, key))?;
        let child = Command::new(&self.ffmpeg)
            .args(&args)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::from(log))
            .kill_on_drop(true)
            .spawn()?;

        // Count this live ffmpeg against the concurrency cap. Released exactly
        // once when the process is gone (`TranscodingJob::release_count`), via
        // either `stop()` or a natural exit seen by `poll_finished`.
        self.live_children.fetch_add(1, Ordering::Relaxed);

        tracing::info!(
            %key,
            ?job_type,
            start_segment,
            ffmpeg = %self.ffmpeg,
            "spawned transcode"
        );

        let job = Arc::new(TranscodingJob {
            key: key.to_string(),
            user_id: user_id.to_string(),
            play_session_id: play_session_id.to_string(),
            device_id: device_id.to_string(),
            paths,
            start_segment,
            highest_requested: AtomicI64::new(start_segment),
            transcode_dir: self.transcode_dir.clone(),
            created_at_ms: now_ms(),
            child: StdMutex::new(Some(child)),
            last_activity_ms: AtomicI64::new(now_ms()),
            active: AtomicUsize::new(0),
            finished: AtomicBool::new(false),
            live_counter: self.live_children.clone(),
            count_released: AtomicBool::new(false),
        });

        let timeout = match job_type {
            JobType::Hls => HLS_IDLE_TIMEOUT,
            JobType::Progressive => PROGRESSIVE_IDLE_TIMEOUT,
        };
        start_monitor(self.jobs.clone(), job.clone(), timeout);
        Ok(job)
    }

    /// Kill the caller's job(s) for a (deviceId, playSessionId) — the `DELETE
    /// /Videos/ActiveEncodings` path. ALWAYS scoped to `user_id` (a client can
    /// only stop its own transcodes — never another user's). Within that scope,
    /// jellyfin's either/or filter: a non-empty `play_session_id` matches by
    /// session (device ignored); else by device; both empty ⇒ all of the caller's.
    pub async fn kill_session_device(
        &self,
        user_id: &str,
        play_session_id: &str,
        device_id: &str,
    ) -> usize {
        let matches = |j: &TranscodingJob| -> bool {
            if j.user_id != user_id {
                return false;
            }
            if !play_session_id.is_empty() {
                j.play_session_id == play_session_id
            } else if !device_id.is_empty() {
                j.device_id == device_id
            } else {
                true
            }
        };
        let to_kill: Vec<Arc<TranscodingJob>> = {
            let mut registry = self.jobs.lock().await;
            let keys: Vec<String> = registry
                .iter()
                .filter(|(_, j)| matches(j))
                .map(|(k, _)| k.clone())
                .collect();
            keys.iter().filter_map(|k| registry.remove(k)).collect()
        };
        let n = to_kill.len();
        for job in to_kill {
            job.stop(true).await;
        }
        n
    }

    /// Refresh the idle clock on the caller's jobs for a play session — the
    /// `/Sessions/Playing/{Ping,Progress}` keepalive. Scoped to `user_id` so one
    /// user can't keep another's transcode alive. Segment requests already touch
    /// HLS jobs; this lets the client hold a *paused* transcode open past the idle
    /// window (Jellyfin's PlaybackProgress-driven liveness).
    pub async fn touch_session(&self, user_id: &str, play_session_id: &str) {
        if play_session_id.is_empty() {
            return;
        }
        let registry = self.jobs.lock().await;
        for job in registry.values() {
            if job.user_id == user_id && job.play_session_id == play_session_id {
                job.touch();
            }
        }
    }

    /// Kill everything (graceful shutdown).
    pub async fn shutdown(&self) {
        let jobs: Vec<Arc<TranscodingJob>> = {
            let mut registry = self.jobs.lock().await;
            registry.drain().map(|(_, j)| j).collect()
        };
        for job in jobs {
            job.stop(true).await;
        }
    }
}

/// Per-job idle monitor: latch `finished` when ffmpeg exits, and reap the job once
/// it's been idle (no in-flight requests) past its timeout. Removes itself from
/// the registry only if it's still the registered job (a restart may have replaced
/// it with a new Arc under the same key).
fn start_monitor(
    jobs: Arc<Mutex<HashMap<String, Arc<TranscodingJob>>>>,
    job: Arc<TranscodingJob>,
    idle_timeout: Duration,
) {
    tokio::spawn(async move {
        let timeout_ms = idle_timeout.as_millis() as i64;
        loop {
            sleep(MONITOR_INTERVAL).await;
            job.poll_finished();
            let idle = now_ms() - job.last_activity();
            let idle_reap = job.active_count() == 0 && idle > timeout_ms;
            // Hard wall-clock backstop for anonymous (un-reapable) jobs: an
            // idle-pinned `GrowingFileReader` holds `active_count > 0` forever,
            // so the idle path above can never fire. Past `ANON_MAX_LIFETIME_MS`
            // we reap regardless. Goes through the same `stop()`/registry-remove
            // as the idle path so `release_count` still fires exactly once.
            let lifetime_reap =
                job.user_id.is_empty() && now_ms() - job.created_at_ms > ANON_MAX_LIFETIME_MS;
            if idle_reap || lifetime_reap {
                job.stop(true).await;
                let mut registry = jobs.lock().await;
                if let Some(existing) = registry.get(&job.key) {
                    if Arc::ptr_eq(existing, &job) {
                        registry.remove(&job.key);
                    }
                }
                if lifetime_reap && !idle_reap {
                    tracing::info!(key = %job.key, "reaped anonymous transcode past lifetime cap");
                } else {
                    tracing::info!(key = %job.key, "reaped idle transcode");
                }
                break;
            }
        }
    });
}

/// Wait for an HLS segment file to be fully written, then read it. A segment is
/// complete when its file exists AND (the next segment exists OR ffmpeg has
/// exited). `next` is `None` for the fMP4 init segment (served on existence).
/// Faithful to `GetSegmentResult` (serve when file exists and next-or-done).
pub async fn wait_for_segment(
    job: &TranscodingJob,
    target: &str,
    next: Option<&str>,
    timeout: Duration,
) -> std::io::Result<Vec<u8>> {
    let deadline = Instant::now() + timeout;
    loop {
        // tokio::fs offloads these to the blocking pool — never stalls the executor.
        let exists = tokio::fs::metadata(target)
            .await
            .map(|m| m.len() > 0)
            .unwrap_or(false);
        let finished = job.poll_finished();
        let next_ready = match next {
            None => true, // init segment: complete once it exists
            Some(n) => tokio::fs::metadata(n).await.is_ok() || finished,
        };
        if exists && next_ready {
            return tokio::fs::read(target).await;
        }
        if finished && !exists {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "ffmpeg exited without producing the requested segment",
            ));
        }
        if Instant::now() >= deadline {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "timed out waiting for transcode segment",
            ));
        }
        job.touch();
        sleep(SEGMENT_POLL).await;
    }
}

pub const SEGMENT_TIMEOUT: Duration = SEGMENT_WAIT_TIMEOUT;

/// An `AsyncRead` over a file ffmpeg is still growing: at EOF, if the producing
/// job hasn't finished, it waits and retries rather than signalling EOF. Used to
/// stream a progressive transcode while it encodes. The job Arc is held so the
/// reader keeps the transcode alive while a client is pulling bytes.
pub struct GrowingFileReader {
    file: tokio::fs::File,
    job: Arc<TranscodingJob>,
    sleep: Option<Pin<Box<Sleep>>>,
}

impl GrowingFileReader {
    pub async fn open(path: &str, job: Arc<TranscodingJob>) -> std::io::Result<Self> {
        let file = tokio::fs::File::open(path).await?;
        // Count this open response as an in-flight request for the job's whole
        // streaming lifetime, so the idle reaper won't kill ffmpeg out from under a
        // connected-but-slow client; `Drop` releases it when the response ends.
        job.begin_request();
        Ok(GrowingFileReader {
            file,
            job,
            sleep: None,
        })
    }
}

impl Drop for GrowingFileReader {
    fn drop(&mut self) {
        self.job.end_request();
    }
}

impl AsyncRead for GrowingFileReader {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        // Self is Unpin (File/Arc/Option<Pin<Box<_>>> are all Unpin), so we can
        // take a plain &mut and work with the fields directly.
        let this = self.get_mut();
        loop {
            // If we're in a back-off after hitting EOF on a not-yet-finished file,
            // wait out the timer before retrying the read.
            if let Some(s) = this.sleep.as_mut() {
                match s.as_mut().poll(cx) {
                    Poll::Ready(()) => this.sleep = None,
                    Poll::Pending => return Poll::Pending,
                }
            }

            let before = buf.filled().len();
            match Pin::new(&mut this.file).poll_read(cx, buf) {
                Poll::Ready(Ok(())) => {
                    if buf.filled().len() > before {
                        // Got data — keep the job alive and return it.
                        this.job.touch();
                        return Poll::Ready(Ok(()));
                    }
                    // EOF. Real end only once ffmpeg has exited.
                    if this.job.poll_finished() {
                        return Poll::Ready(Ok(()));
                    }
                    this.job.touch();
                    this.sleep = Some(Box::pin(sleep(SEGMENT_POLL)));
                    // Loop: poll the sleep so we register a waker (return Pending).
                }
                other => return other,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_job(counter: Arc<AtomicUsize>) -> TranscodingJob {
        TranscodingJob {
            key: "k".into(),
            user_id: "u".into(),
            play_session_id: "s".into(),
            device_id: "d".into(),
            paths: OutputPaths {
                key: "k".into(),
                output_path: "/tmp/k.m3u8".into(),
                segment_pattern: "/tmp/k%d.ts".into(),
                segment_ext: "ts".into(),
            },
            start_segment: 0,
            highest_requested: AtomicI64::new(0),
            transcode_dir: "/tmp".into(),
            created_at_ms: now_ms(),
            child: StdMutex::new(None),
            last_activity_ms: AtomicI64::new(0),
            active: AtomicUsize::new(0),
            finished: AtomicBool::new(false),
            live_counter: counter,
            count_released: AtomicBool::new(false),
        }
    }

    #[test]
    fn release_count_decrements_exactly_once() {
        let counter = Arc::new(AtomicUsize::new(1));
        let job = test_job(counter.clone());
        // First release frees the one live-ffmpeg slot this job holds.
        job.release_count();
        assert_eq!(counter.load(Ordering::Relaxed), 0);
        // A second release (e.g. stop() running after a natural poll_finished exit
        // already released) is a no-op — the latch prevents an underflow /
        // double-decrement that would let the cap drift below the real live count.
        job.release_count();
        assert_eq!(counter.load(Ordering::Relaxed), 0);
    }
}
