//! Deterministic state machines for runner sessions, concurrency slots, and log streaming.

use std::fmt;
use std::ops::Range;

use thiserror::Error;

use crate::protocol::{
    Capacity, MAX_CAPACITY, MAX_LOG_CHUNK_BYTES, MIN_LOG_INTERVAL_SECS, SessionToken, Timestamp,
};

/// Default proactive session renewal lead time before expiry (5 minutes).
pub const DEFAULT_RENEWAL_WINDOW_SECS: u64 = 300;

/// Errors returned on invalid state machine transitions.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum StateError {
    #[error("an ephemeral runner must have capacity 1 (got {capacity})")]
    EphemeralCapacityMustBeOne { capacity: u8 },
    #[error("cannot start poll right now (in flight, full, shutting down, or ephemeral finished)")]
    PollNotAllowed,
    #[error("no poll is currently in flight")]
    NoPollInFlight,
    #[error("job {job_id} is already running on this runner")]
    DuplicateJob { job_id: i64 },
    #[error("job {job_id} is not running on this runner")]
    UnknownJob { job_id: i64 },
    #[error("runner is already at capacity ({capacity})")]
    AtCapacity { capacity: u8 },
    #[error("no log chunk is currently in flight")]
    NoLogChunkInFlight,
    #[error("log batcher max_chunk_bytes must be at least 1")]
    ZeroMaxChunkBytes,
}

/// Decision produced by [`SessionState::plan_session_request`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionAction {
    /// Current token is still outside the renewal window and valid for normal API calls.
    Valid,
    /// Renew by calling `POST /runners/{id}/session` WITH the existing bearer token (even if
    /// expired) so Berrit preserves running jobs.
    RenewWithBearer,
    /// Cold-start by calling `POST /runners/{id}/session` WITHOUT any bearer token so Berrit
    /// starts the runner afresh and returns any orphaned jobs to the queue.
    ColdStartNoBearer,
}

/// Deterministic session lifecycle state machine.
///
/// Tracks the current or last-known [`SessionToken`], enforces proactive renewal before expiry,
/// and preserves the existing bearer across expiration and HTTP 401 renewals so running jobs are
/// never accidentally aborted by a cold-start session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionState {
    current: Option<SessionToken>,
    renewal_window_secs: u64,
}

impl SessionState {
    /// Creates an empty session state with a custom proactive renewal window in seconds.
    #[must_use]
    pub const fn new(renewal_window_secs: u64) -> Self {
        Self {
            current: None,
            renewal_window_secs,
        }
    }

    /// Creates an empty session state using [`DEFAULT_RENEWAL_WINDOW_SECS`].
    #[must_use]
    pub const fn with_default_window() -> Self {
        Self::new(DEFAULT_RENEWAL_WINDOW_SECS)
    }

    /// Installs a newly issued or renewed session token.
    pub fn install(&mut self, token: SessionToken) {
        self.current = Some(token);
    }

    /// Clears any retained session so the next session request performs a cold start (no bearer).
    pub fn reset_for_cold_start(&mut self) {
        self.current = None;
    }

    /// Returns the currently retained token, if any (even if expired).
    #[must_use]
    pub fn current(&self) -> Option<&SessionToken> {
        self.current.as_ref()
    }

    /// Returns the bearer token for normal API calls when a non-expired session is installed.
    #[must_use]
    pub fn active_bearer(&self, now: Timestamp) -> Option<&str> {
        self.current
            .as_ref()
            .filter(|tok| now < tok.until())
            .map(SessionToken::token)
    }

    /// Returns the bearer token to attach to `POST /runners/{id}/session` when renewing.
    ///
    /// Returns `Some` even after expiry so Berrit preserves running jobs; returns `None` only on
    /// cold start.
    #[must_use]
    pub fn renewal_bearer(&self) -> Option<&str> {
        self.current.as_ref().map(SessionToken::token)
    }

    /// Returns `true` if no session is held or the held session has reached/passed its `until`.
    #[must_use]
    pub fn is_expired(&self, now: Timestamp) -> bool {
        self.current.as_ref().is_none_or(|tok| now >= tok.until())
    }

    /// Returns `true` if no session is held or the held session is within `renewal_window_secs`
    /// of expiry (or already expired).
    #[must_use]
    pub fn needs_renewal(&self, now: Timestamp) -> bool {
        match &self.current {
            None => true,
            Some(tok) => {
                let remaining = now.secs_until(tok.until());
                let window = i64::try_from(self.renewal_window_secs).unwrap_or(i64::MAX);
                remaining <= window
            }
        }
    }

    /// Plans whether the runner needs to renew, cold-start, or continue using its current session.
    #[must_use]
    pub fn plan_session_request(&self, now: Timestamp, force_cold_start: bool) -> SessionAction {
        if force_cold_start || self.current.is_none() {
            SessionAction::ColdStartNoBearer
        } else if self.needs_renewal(now) {
            SessionAction::RenewWithBearer
        } else {
            SessionAction::Valid
        }
    }

    /// Determines the recovery action after receiving HTTP 401 from an API call.
    ///
    /// Never discards the retained token, so renewal preserves running jobs.
    #[must_use]
    pub fn on_unauthorized(&self) -> SessionAction {
        if self.current.is_some() {
            SessionAction::RenewWithBearer
        } else {
            SessionAction::ColdStartNoBearer
        }
    }

    /// Handles a dropped `/next` long-poll connection (`run-a-runner.md` §3).
    ///
    /// When `running_jobs == 0`, clears the retained session so the runner starts anew and returns
    /// any job lost in transit immediately (returns `true`). When `running_jobs > 0`, preserves
    /// the retained session so running jobs are NOT aborted (returns `false`).
    pub fn on_lost_poll(&mut self, running_jobs: usize) -> bool {
        if running_jobs == 0 {
            self.current = None;
            true
        } else {
            false
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SlotLifecycle {
    Persistent,
    EphemeralActive,
    EphemeralCompleted,
}

/// Deterministic concurrency, single-flight poll, ephemeral, and shutdown slot tracker backed
/// by a fixed-size stack array of up to `MAX` running job slots (zero heap allocations).
///
/// Each active job is assigned a deterministic, exclusive slot index in `0..capacity` (always
/// choosing the lowest free index) that remains fixed until [`Self::finish_job`] releases it.
#[derive(Clone, PartialEq, Eq)]
pub struct SlotTrackerCore<const MAX: usize> {
    capacity: Capacity,
    lifecycle: SlotLifecycle,
    /// Fixed slot occupancy table for indices `0..capacity.as_usize()`.
    /// `slots[slot_idx] == Some(job_id)` iff slot `slot_idx` is exclusively owned by `job_id`.
    /// Entries at indices `>= capacity.as_usize()` are always `None`.
    slots: [Option<i64>; MAX],
    /// Active running job IDs in `running[..running_len]`; unused tail entries are always `0`.
    running: [i64; MAX],
    running_len: usize,
    poll_in_flight: bool,
    shutting_down: bool,
}

/// Production slot tracker backed by Berrit's hard protocol maximum capacity (`100` slots).
pub type SlotTracker = SlotTrackerCore<100>;

const _: () = {
    assert!(MAX_CAPACITY as usize == 100);
};

impl<const MAX: usize> fmt::Debug for SlotTrackerCore<MAX> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SlotTrackerCore")
            .field("capacity", &self.capacity)
            .field("lifecycle", &self.lifecycle)
            .field("slots", &&self.slots[..self.capacity.as_usize()])
            .field("running", &&self.running[..self.running_len])
            .field("poll_in_flight", &self.poll_in_flight)
            .field("shutting_down", &self.shutting_down)
            .finish()
    }
}

impl<const MAX: usize> SlotTrackerCore<MAX> {
    /// Creates a new slot tracker with zero heap allocations.
    ///
    /// # Errors
    /// Returns [`StateError::EphemeralCapacityMustBeOne`] if `ephemeral` is `true` and `capacity`
    /// is not `1`.
    ///
    /// # Panics
    /// Panics if `capacity.as_usize() > MAX` (impossible for [`SlotTracker`], where `MAX == 100`).
    pub fn new(capacity: Capacity, ephemeral: bool) -> Result<Self, StateError> {
        assert!(
            capacity.as_usize() <= MAX,
            "SlotTrackerCore<{MAX}> cannot hold capacity {}",
            capacity.get()
        );
        if ephemeral && capacity.get() != 1 {
            return Err(StateError::EphemeralCapacityMustBeOne {
                capacity: capacity.get(),
            });
        }
        let lifecycle = if ephemeral {
            SlotLifecycle::EphemeralActive
        } else {
            SlotLifecycle::Persistent
        };
        Ok(Self {
            capacity,
            lifecycle,
            slots: [None; MAX],
            running: [0; MAX],
            running_len: 0,
            poll_in_flight: false,
            shutting_down: false,
        })
    }

    /// Creates a persistent (non-ephemeral) tracker with the given validated capacity.
    ///
    /// # Panics
    /// Panics if `capacity.as_usize() > MAX` (impossible for [`SlotTracker`], where `MAX == 100`).
    #[must_use]
    pub fn persistent(capacity: Capacity) -> Self {
        assert!(
            capacity.as_usize() <= MAX,
            "SlotTrackerCore<{MAX}> cannot hold capacity {}",
            capacity.get()
        );
        Self {
            capacity,
            lifecycle: SlotLifecycle::Persistent,
            slots: [None; MAX],
            running: [0; MAX],
            running_len: 0,
            poll_in_flight: false,
            shutting_down: false,
        }
    }

    /// Creates an ephemeral single-job tracker (capacity `1`).
    #[must_use]
    pub const fn ephemeral() -> Self {
        const {
            assert!(MAX >= 1, "SlotTrackerCore requires MAX >= 1 for ephemeral");
        }
        Self {
            capacity: Capacity::ONE,
            lifecycle: SlotLifecycle::EphemeralActive,
            slots: [None; MAX],
            running: [0; MAX],
            running_len: 0,
            poll_in_flight: false,
            shutting_down: false,
        }
    }

    /// Configured concurrent job capacity (`1..=100`).
    #[must_use]
    pub const fn capacity(&self) -> Capacity {
        self.capacity
    }

    /// Whether this runner is registered as ephemeral (single-job).
    #[must_use]
    pub const fn is_ephemeral(&self) -> bool {
        !matches!(self.lifecycle, SlotLifecycle::Persistent)
    }

    /// Whether an ephemeral runner has completed its one job.
    #[must_use]
    pub const fn is_ephemeral_completed(&self) -> bool {
        matches!(self.lifecycle, SlotLifecycle::EphemeralCompleted)
    }

    /// Whether a `/next` long-poll is currently in flight.
    #[must_use]
    pub const fn is_poll_in_flight(&self) -> bool {
        self.poll_in_flight
    }

    /// Whether graceful shutdown has been requested.
    #[must_use]
    pub const fn is_shutting_down(&self) -> bool {
        self.shutting_down
    }

    /// Number of currently running jobs.
    #[must_use]
    pub const fn running_count(&self) -> usize {
        self.running_len
    }

    /// Slice of currently running job IDs.
    #[must_use]
    pub fn running_jobs(&self) -> &[i64] {
        &self.running[..self.running_len]
    }

    /// Returns the exclusive slot index (`0..capacity`) assigned to `job_id`, if it is currently
    /// running on this runner.
    #[must_use]
    pub fn slot_of(&self, job_id: i64) -> Option<usize> {
        let cap = self.capacity.as_usize();
        let mut i = 0;
        while i < cap && i < MAX {
            if self.slots[i] == Some(job_id) {
                return Some(i);
            }
            i += 1;
        }
        None
    }

    /// Returns the active job ID currently occupying `slot_idx`, or `None` if `slot_idx` is
    /// vacant or outside `0..capacity`.
    #[must_use]
    pub const fn job_in_slot(&self, slot_idx: usize) -> Option<i64> {
        if slot_idx < self.capacity.as_usize() && slot_idx < MAX {
            self.slots[slot_idx]
        } else {
            None
        }
    }

    /// Returns `true` iff `job_id` is currently running on this runner.
    #[must_use]
    pub fn contains_job(&self, job_id: i64) -> bool {
        self.slot_of(job_id).is_some()
    }

    /// Returns `true` iff the runner is permitted to start a new `/next` poll right now.
    #[must_use]
    pub const fn can_poll(&self) -> bool {
        !self.poll_in_flight
            && self.running_len < self.capacity.as_usize()
            && !self.shutting_down
            && !self.is_ephemeral_completed()
    }

    /// Marks a `/next` poll as in flight (enforcing single-flight and capacity invariants).
    ///
    /// # Errors
    /// Returns [`StateError::PollNotAllowed`] if [`Self::can_poll`] is `false`.
    pub fn begin_poll(&mut self) -> Result<(), StateError> {
        if !self.can_poll() {
            return Err(StateError::PollNotAllowed);
        }
        self.poll_in_flight = true;
        Ok(())
    }

    /// Records that the in-flight `/next` poll returned idle (`Keep`).
    ///
    /// # Errors
    /// Returns [`StateError::NoPollInFlight`] if no poll is currently in flight.
    pub fn poll_returned_idle(&mut self) -> Result<(), StateError> {
        if !self.poll_in_flight {
            return Err(StateError::NoPollInFlight);
        }
        self.poll_in_flight = false;
        Ok(())
    }

    /// Records that the in-flight `/next` poll failed or was aborted.
    ///
    /// # Errors
    /// Returns [`StateError::NoPollInFlight`] if no poll is currently in flight.
    pub fn poll_failed(&mut self) -> Result<(), StateError> {
        self.poll_returned_idle()
    }

    /// Records that the in-flight `/next` poll returned `job_id`, reserving and returning the
    /// lowest free deterministic slot index in `0..capacity`.
    ///
    /// # Errors
    /// Returns [`StateError`] if no poll was in flight, the runner is at capacity, or `job_id`
    /// is already running.
    pub fn poll_returned_job(&mut self, job_id: i64) -> Result<usize, StateError> {
        if !self.poll_in_flight {
            return Err(StateError::NoPollInFlight);
        }
        self.poll_in_flight = false;
        let cap = self.capacity.as_usize();
        if self.running_len >= cap || self.running_len >= MAX {
            return Err(StateError::AtCapacity {
                capacity: self.capacity.get(),
            });
        }
        if self.contains_job(job_id) {
            return Err(StateError::DuplicateJob { job_id });
        }
        let mut free_slot = None;
        let mut i = 0;
        while i < cap && i < MAX {
            if self.slots[i].is_none() {
                free_slot = Some(i);
                break;
            }
            i += 1;
        }
        let Some(slot_idx) = free_slot else {
            return Err(StateError::AtCapacity {
                capacity: self.capacity.get(),
            });
        };
        self.slots[slot_idx] = Some(job_id);
        self.running[self.running_len] = job_id;
        self.running_len += 1;
        Ok(slot_idx)
    }

    /// Marks `job_id` as completed, freeing and returning its slot index (and concluding an
    /// ephemeral runner).
    ///
    /// # Errors
    /// Returns [`StateError::UnknownJob`] if `job_id` is not currently running.
    pub fn finish_job(&mut self, job_id: i64) -> Result<usize, StateError> {
        let Some(slot_idx) = self.slot_of(job_id) else {
            return Err(StateError::UnknownJob { job_id });
        };
        self.slots[slot_idx] = None;

        let mut i = 0;
        while i < self.running_len {
            if self.running[i] == job_id {
                self.running_len -= 1;
                self.running[i] = self.running[self.running_len];
                self.running[self.running_len] = 0;
                break;
            }
            i += 1;
        }
        if matches!(self.lifecycle, SlotLifecycle::EphemeralActive) {
            self.lifecycle = SlotLifecycle::EphemeralCompleted;
        }
        Ok(slot_idx)
    }

    /// Requests graceful shutdown: stops new polling while allowing running jobs to drain.
    pub const fn request_shutdown(&mut self) {
        self.shutting_down = true;
    }

    /// Returns `true` when the runner is shutting down or finished its ephemeral job and has
    /// zero running jobs left.
    #[must_use]
    pub const fn is_drained(&self) -> bool {
        (self.shutting_down || self.is_ephemeral_completed()) && self.running_len == 0
    }

    /// Returns `true` when the main runner loop should exit cleanly.
    #[must_use]
    pub const fn should_exit(&self) -> bool {
        self.is_drained() && !self.poll_in_flight
    }
}

/// Converts raw bytes to a valid UTF-8 string keeping the **latest tail bytes** within
/// `max_bytes`, decoding invalid UTF-8 sequences lossily as `U+FFFD` without ever exceeding
/// `max_bytes` or splitting a UTF-8 code point.
#[must_use]
pub fn utf8_tail_bounded(bytes: &[u8], max_bytes: usize) -> String {
    if max_bytes == 0 || bytes.is_empty() {
        return String::new();
    }

    let mut cut = bytes.len().saturating_sub(max_bytes);
    if cut > 0 {
        // If `cut` splits a valid UTF-8 code point starting within 1..=3 bytes before `cut`,
        // advance `cut` past that code point so we do not emit spurious U+FFFD characters.
        let lookback_start = cut.saturating_sub(3);
        let probe_end = (cut + 3).min(bytes.len());
        let mut adjusted = cut;
        for start in lookback_start..cut {
            if let Ok(s) = std::str::from_utf8(&bytes[start..probe_end]) {
                if let Some(ch) = s.chars().next() {
                    let end = start + ch.len_utf8();
                    if end > cut {
                        adjusted = end;
                        break;
                    }
                }
            } else if let Err(err) = std::str::from_utf8(&bytes[start..probe_end]) {
                let valid_prefix = &bytes[start..start + err.valid_up_to()];
                if let Some(ch) = std::str::from_utf8(valid_prefix)
                    .ok()
                    .and_then(|s| s.chars().next())
                {
                    let end = start + ch.len_utf8();
                    if end > cut {
                        adjusted = end;
                        break;
                    }
                }
            }
        }
        cut = adjusted;
    }

    let lossy = String::from_utf8_lossy(&bytes[cut..]);
    if lossy.len() <= max_bytes {
        return lossy.into_owned();
    }

    let mut start = lossy.len() - max_bytes;
    while start < lossy.len() && !lossy.is_char_boundary(start) {
        start += 1;
    }
    lossy[start..].to_owned()
}

/// Compaction instruction returned by [`LogQueueState::ack_sent`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CompactAction {
    None,
    Clear,
    ShiftFrom(usize),
}

/// Pure, allocation-free queue cursor, in-flight window, and rate-limit state backing
/// [`LogBatcher`] (and directly verifiable in Kani over fixed stack buffers).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct LogQueueState {
    max_chunk_bytes: usize,
    min_interval_secs: u64,
    /// Start index of the oldest unacknowledged byte in the backing buffer.
    head: usize,
    /// Number of bytes at `head..head + in_flight_len` currently in flight (`0` if idle).
    in_flight_len: usize,
    next_allowed_send_secs: u64,
}

impl LogQueueState {
    const fn with_limits(
        max_chunk_bytes: usize,
        min_interval_secs: u64,
    ) -> Result<Self, StateError> {
        if max_chunk_bytes == 0 {
            return Err(StateError::ZeroMaxChunkBytes);
        }
        Ok(Self {
            max_chunk_bytes,
            min_interval_secs,
            head: 0,
            in_flight_len: 0,
            next_allowed_send_secs: 0,
        })
    }

    const fn total_pending_len(&self, buffer_len: usize) -> usize {
        buffer_len - self.head
    }

    const fn buffered_len(&self, buffer_len: usize) -> usize {
        self.total_pending_len(buffer_len) - self.in_flight_len
    }

    const fn can_send(&self, buffer_len: usize, now_secs: u64) -> bool {
        self.in_flight_len == 0
            && self.buffered_len(buffer_len) > 0
            && now_secs >= self.next_allowed_send_secs
    }

    fn take_chunk_range(&mut self, buffer_len: usize, now_secs: u64) -> Option<Range<usize>> {
        if !self.can_send(buffer_len, now_secs) {
            return None;
        }
        let n = self.buffered_len(buffer_len).min(self.max_chunk_bytes);
        self.in_flight_len = n;
        Some(self.head..self.head + n)
    }

    fn ack_sent(&mut self, buffer_len: usize, now_secs: u64) -> Result<CompactAction, StateError> {
        if self.in_flight_len == 0 {
            return Err(StateError::NoLogChunkInFlight);
        }
        self.head += self.in_flight_len;
        self.in_flight_len = 0;
        let action = if self.head == buffer_len {
            self.head = 0;
            CompactAction::Clear
        } else if self.head >= self.max_chunk_bytes && self.head * 2 >= buffer_len {
            let from = self.head;
            self.head = 0;
            CompactAction::ShiftFrom(from)
        } else {
            CompactAction::None
        };
        self.next_allowed_send_secs = now_secs.saturating_add(self.min_interval_secs);
        Ok(action)
    }

    fn requeue_on_rate_limit(
        &mut self,
        now_secs: u64,
        retry_after_secs: u64,
    ) -> Result<(), StateError> {
        if self.in_flight_len == 0 {
            return Err(StateError::NoLogChunkInFlight);
        }
        self.in_flight_len = 0;
        let delay = retry_after_secs.max(self.min_interval_secs);
        self.next_allowed_send_secs = now_secs.saturating_add(delay);
        Ok(())
    }

    const fn reset(&mut self) {
        self.head = 0;
        self.in_flight_len = 0;
    }
}

/// Deterministic log streaming batcher enforcing Berrit's chunk size (`1..=1 MiB`), rate limit
/// (`>= 1 s` / `Retry-After`), zero-copy `429` re-queuing, and final UTF-8 tail extraction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogBatcher {
    state: LogQueueState,
    /// Contiguous queue holding all unacknowledged bytes starting at `state.head`.
    buffer: Vec<u8>,
}

impl Default for LogBatcher {
    fn default() -> Self {
        Self::new()
    }
}

impl LogBatcher {
    /// Creates a batcher using Berrit's protocol limits (`1 MiB` chunks, `1 s` minimum cadence).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: LogQueueState {
                max_chunk_bytes: MAX_LOG_CHUNK_BYTES,
                min_interval_secs: MIN_LOG_INTERVAL_SECS,
                head: 0,
                in_flight_len: 0,
                next_allowed_send_secs: 0,
            },
            buffer: Vec::new(),
        }
    }

    /// Creates a batcher with custom chunk-size and interval limits (useful for bounded tests).
    ///
    /// # Errors
    /// Returns [`StateError::ZeroMaxChunkBytes`] if `max_chunk_bytes == 0`.
    pub const fn with_limits(
        max_chunk_bytes: usize,
        min_interval_secs: u64,
    ) -> Result<Self, StateError> {
        match LogQueueState::with_limits(max_chunk_bytes, min_interval_secs) {
            Ok(state) => Ok(Self {
                state,
                buffer: Vec::new(),
            }),
            Err(err) => Err(err),
        }
    }

    /// Configured maximum chunk size in bytes.
    #[must_use]
    pub const fn max_chunk_bytes(&self) -> usize {
        self.state.max_chunk_bytes
    }

    /// Appends already-masked log bytes to the pending queue.
    pub fn push(&mut self, masked_bytes: &[u8]) {
        self.buffer.extend_from_slice(masked_bytes);
    }

    /// Number of queued bytes not yet in flight.
    #[must_use]
    pub fn buffered_len(&self) -> usize {
        self.state.buffered_len(self.buffer.len())
    }

    /// Number of bytes currently in flight (0 when idle).
    #[must_use]
    pub const fn in_flight_len(&self) -> usize {
        self.state.in_flight_len
    }

    /// Total unacknowledged bytes (in-flight + buffered).
    #[must_use]
    pub fn total_pending_len(&self) -> usize {
        self.state.total_pending_len(self.buffer.len())
    }

    /// Returns `true` if a log POST is currently in flight.
    #[must_use]
    pub const fn has_in_flight(&self) -> bool {
        self.state.in_flight_len > 0
    }

    /// Earliest monotonic timestamp (in seconds) at which the next chunk may be sent.
    #[must_use]
    pub const fn next_allowed_send_secs(&self) -> u64 {
        self.state.next_allowed_send_secs
    }

    /// Returns `true` when a chunk can be emitted at `now_secs`.
    #[must_use]
    pub fn can_send(&self, now_secs: u64) -> bool {
        self.state.can_send(self.buffer.len(), now_secs)
    }

    /// Takes the next chunk (`1..=max_chunk_bytes`) if cadence and in-flight rules permit.
    pub fn take_chunk(&mut self, now_secs: u64) -> Option<Vec<u8>> {
        let range = self.state.take_chunk_range(self.buffer.len(), now_secs)?;
        Some(self.buffer[range].to_vec())
    }

    /// Acknowledges successful delivery (`204 No Content`) of the in-flight chunk at `now_secs`.
    ///
    /// # Errors
    /// Returns [`StateError::NoLogChunkInFlight`] if no chunk is in flight.
    pub fn ack_sent(&mut self, now_secs: u64) -> Result<(), StateError> {
        match self.state.ack_sent(self.buffer.len(), now_secs)? {
            CompactAction::Clear => {
                self.buffer.clear();
            }
            CompactAction::ShiftFrom(from) => {
                let remaining = self.buffer.len() - from;
                self.buffer.copy_within(from.., 0);
                self.buffer.truncate(remaining);
            }
            CompactAction::None => {}
        }
        Ok(())
    }

    /// Re-queues the in-flight chunk at the **front** of the buffer after HTTP `429` in O(1)
    /// without losing or reordering any bytes, respecting `max(retry_after_secs, min_interval_secs)`.
    ///
    /// # Errors
    /// Returns [`StateError::NoLogChunkInFlight`] if no chunk is in flight.
    pub fn requeue_on_rate_limit(
        &mut self,
        now_secs: u64,
        retry_after_secs: u64,
    ) -> Result<(), StateError> {
        self.state.requeue_on_rate_limit(now_secs, retry_after_secs)
    }

    /// Re-queues the in-flight chunk at the front after a transient transport/5xx error.
    ///
    /// # Errors
    /// Returns [`StateError::NoLogChunkInFlight`] if no chunk is in flight.
    pub fn requeue_on_error(&mut self, now_secs: u64) -> Result<(), StateError> {
        self.state
            .requeue_on_rate_limit(now_secs, self.state.min_interval_secs)
    }

    /// Returns `true` when unacknowledged bytes exceed one chunk (so the caller should stream
    /// additional chunks before sending `POST /jobs/{id}/result`).
    #[must_use]
    pub fn has_overflow_before_result(&self) -> bool {
        self.total_pending_len() > self.state.max_chunk_bytes
    }

    /// Consumes all remaining unacknowledged bytes and returns the UTF-8-safe final tail
    /// bounded to `<= max_chunk_bytes` (keeping the latest tail bytes at a valid UTF-8 boundary).
    ///
    /// Returns `None` when no bytes remain.
    pub fn take_final_result_log(&mut self) -> Option<String> {
        if self.total_pending_len() == 0 {
            return None;
        }
        let tail = utf8_tail_bounded(&self.buffer[self.state.head..], self.state.max_chunk_bytes);
        self.buffer.clear();
        self.state.reset();
        Some(tail)
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    /// Proves `SlotTrackerCore<2>` never exceeds capacity, enforces single-flight polling, limits
    /// ephemeral runners to at most 1 job, halts new polls upon shutdown, and maintains exact slot
    /// exclusivity and bounds (zero heap allocs).
    #[kani::proof]
    #[kani::unwind(6)]
    fn slot_tracker_never_exceeds_capacity_or_double_polls() {
        let cap_raw: u8 = kani::any();
        kani::assume(cap_raw == 1 || cap_raw == 2);
        let ephemeral: bool = kani::any();
        if ephemeral {
            kani::assume(cap_raw == 1);
        }
        let cap = Capacity::new(cap_raw).unwrap();
        let mut tracker = SlotTrackerCore::<2>::new(cap, ephemeral).unwrap();
        let mut jobs_started: u8 = 0;

        for _step in 0..4_i64 {
            let op: u8 = kani::any();
            kani::assume(op < 6);
            match op {
                0 => {
                    let allowed = tracker.can_poll();
                    let res = tracker.begin_poll();
                    assert!(res.is_ok() == allowed);
                }
                1 => {
                    let was_in_flight = tracker.is_poll_in_flight();
                    let res = tracker.poll_returned_idle();
                    assert!(res.is_ok() == was_in_flight);
                }
                2 => {
                    let job_id_raw: u8 = kani::any();
                    kani::assume(job_id_raw < 3);
                    let job_id = i64::from(job_id_raw);
                    let was_in_flight = tracker.is_poll_in_flight();
                    let was_full = tracker.running_count() == cap.as_usize();
                    let was_dup = tracker.contains_job(job_id);
                    let res = tracker.poll_returned_job(job_id);
                    if !was_in_flight {
                        assert!(res == Err(StateError::NoPollInFlight));
                    } else if was_full {
                        assert!(
                            res == Err(StateError::AtCapacity {
                                capacity: cap.get()
                            })
                        );
                        assert!(!tracker.is_poll_in_flight());
                    } else if was_dup {
                        assert!(res == Err(StateError::DuplicateJob { job_id }));
                        assert!(!tracker.is_poll_in_flight());
                    } else {
                        let slot_idx = res.unwrap();
                        assert!(slot_idx < cap.as_usize());
                        if cap.as_usize() == 1 {
                            assert!(slot_idx == 0);
                        }
                        assert!(tracker.slot_of(job_id) == Some(slot_idx));
                        assert!(tracker.job_in_slot(slot_idx) == Some(job_id));
                        assert!(!tracker.is_poll_in_flight());
                        jobs_started += 1;
                    }
                }
                3 => {
                    let finish_id: u8 = kani::any();
                    kani::assume(finish_id < 3);
                    let id = i64::from(finish_id);
                    let prev_slot = tracker.slot_of(id);
                    let res = tracker.finish_job(id);
                    match prev_slot {
                        Some(slot_idx) => {
                            assert!(res == Ok(slot_idx));
                            assert!(tracker.slot_of(id).is_none());
                            assert!(tracker.job_in_slot(slot_idx).is_none());
                        }
                        None => {
                            assert!(res == Err(StateError::UnknownJob { job_id: id }));
                        }
                    }
                }
                4 => {
                    tracker.request_shutdown();
                }
                _ => {
                    let _ = tracker.poll_failed();
                }
            }

            // Core invariants checked after every single step
            assert!(tracker.running_count() <= cap.as_usize());
            assert!(tracker.job_in_slot(cap.as_usize()).is_none());
            if tracker.is_poll_in_flight()
                || tracker.running_count() == cap.as_usize()
                || tracker.is_shutting_down()
                || tracker.is_ephemeral_completed()
            {
                assert!(!tracker.can_poll());
            }
            if ephemeral {
                assert!(jobs_started <= 1);
            }
        }
    }

    /// Proves `SlotTrackerCore<3>` deterministically assigns the lowest free slot index in
    /// `0..capacity`, preserves active job slot stability across sibling acquisitions/releases,
    /// guarantees uniqueness of slot indices across all concurrent jobs, and reuses freed slots.
    #[kani::proof]
    #[kani::unwind(6)]
    fn slot_tracker_lowest_slot_reuse_and_exclusivity() {
        let cap_raw: u8 = kani::any();
        kani::assume((1..=3).contains(&cap_raw));
        let cap = Capacity::new(cap_raw).unwrap();
        let cap_usize = cap.as_usize();
        let mut tracker = SlotTrackerCore::<3>::persistent(cap);

        for _step in 0..5_i64 {
            let op: u8 = kani::any();
            kani::assume(op < 2);

            let prev_slots = [
                tracker.job_in_slot(0),
                tracker.job_in_slot(1),
                tracker.job_in_slot(2),
            ];

            if op == 0 {
                // Acquire a fresh job if capacity permits.
                if tracker.can_poll() {
                    let job_id_raw: u8 = kani::any();
                    kani::assume(job_id_raw < 4);
                    let job_id = i64::from(job_id_raw);
                    tracker.begin_poll().unwrap();
                    let was_dup = tracker.contains_job(job_id);
                    let res = tracker.poll_returned_job(job_id);
                    if was_dup {
                        assert!(res == Err(StateError::DuplicateJob { job_id }));
                    } else {
                        let assigned = res.unwrap();
                        assert!(assigned < cap_usize);
                        if cap_usize == 1 {
                            assert!(assigned == 0);
                        }
                        // Deterministic lowest-free-slot invariant: every lower slot was occupied.
                        let mut k = 0;
                        while k < assigned {
                            assert!(prev_slots[k].is_some());
                            k += 1;
                        }
                        assert!(prev_slots[assigned].is_none());
                        // Existing active jobs MUST remain in their exact previous slots.
                        let mut s = 0;
                        while s < cap_usize {
                            if let Some(prev_id) = prev_slots[s] {
                                assert!(tracker.job_in_slot(s) == Some(prev_id));
                                assert!(tracker.slot_of(prev_id) == Some(s));
                            }
                            s += 1;
                        }
                        assert!(tracker.job_in_slot(assigned) == Some(job_id));
                        assert!(tracker.slot_of(job_id) == Some(assigned));
                    }
                }
            } else {
                // Finish a symbolic job ID.
                let finish_id_raw: u8 = kani::any();
                kani::assume(finish_id_raw < 4);
                let finish_id = i64::from(finish_id_raw);
                let prev_slot = tracker.slot_of(finish_id);
                let res = tracker.finish_job(finish_id);
                match prev_slot {
                    Some(freed) => {
                        assert!(res == Ok(freed));
                        assert!(freed < cap_usize);
                        assert!(tracker.job_in_slot(freed).is_none());
                        assert!(tracker.slot_of(finish_id).is_none());
                        // All other active jobs MUST retain their exact slot indices.
                        let mut s = 0;
                        while s < cap_usize {
                            if s != freed {
                                assert!(tracker.job_in_slot(s) == prev_slots[s]);
                            }
                            s += 1;
                        }
                    }
                    None => {
                        assert!(res == Err(StateError::UnknownJob { job_id: finish_id }));
                    }
                }
            }

            // Global slot uniqueness, bounds, and count consistency invariants.
            let mut occupied = 0usize;
            let mut i = 0usize;
            while i < 3 {
                if i >= cap_usize {
                    assert!(tracker.job_in_slot(i).is_none());
                } else if let Some(id_i) = tracker.job_in_slot(i) {
                    occupied += 1;
                    assert!(tracker.slot_of(id_i) == Some(i));
                    assert!(tracker.contains_job(id_i));
                    let mut j = i + 1;
                    while j < cap_usize {
                        assert!(tracker.job_in_slot(j) != Some(id_i));
                        j += 1;
                    }
                }
                i += 1;
            }
            assert!(occupied == tracker.running_count());
        }
    }

    /// Proves `LogQueueState` (the exact state machine backing `LogBatcher`) preserves exact
    /// byte-for-byte FIFO order with zero loss across push/take/ack/compact/429-requeue
    /// sequences, and every emitted chunk satisfies `1..=max_chunk_bytes` and cadence limits.
    #[kani::proof]
    #[kani::unwind(6)]
    fn log_batcher_preserves_bytes_respects_bounds_and_rate_limit() {
        let max_chunk: usize = kani::any();
        kani::assume(max_chunk == 1 || max_chunk == 2);
        let mut state = LogQueueState::with_limits(max_chunk, MIN_LOG_INTERVAL_SECS).unwrap();

        let mut buf = [0u8; 4];
        let mut buf_len: usize = 0;
        let mut pushed = [0u8; 4];
        let mut pushed_len: usize = 0;
        let mut acked = [0u8; 4];
        let mut acked_len: usize = 0;
        let mut in_flight_bytes = [0u8; 2];
        let mut now: u64 = 0;

        for _ in 0..4 {
            let dt: u64 = kani::any();
            kani::assume(dt <= 5);
            now += dt;

            let op: u8 = kani::any();
            kani::assume(op < 4);
            match op {
                0 => {
                    let b: u8 = kani::any();
                    buf[buf_len] = b;
                    buf_len += 1;
                    pushed[pushed_len] = b;
                    pushed_len += 1;
                }
                1 => {
                    if let Some(range) = state.take_chunk_range(buf_len, now) {
                        let len = range.end - range.start;
                        assert!(len >= 1 && len <= max_chunk);
                        assert!(now >= state.next_allowed_send_secs);
                        assert!(state.in_flight_len == len);
                        let mut k = 0;
                        while k < len {
                            in_flight_bytes[k] = buf[range.start + k];
                            k += 1;
                        }
                    }
                }
                2 => {
                    let sent = state.in_flight_len;
                    if let Ok(action) = state.ack_sent(buf_len, now) {
                        let mut k = 0;
                        while k < sent {
                            acked[acked_len] = in_flight_bytes[k];
                            acked_len += 1;
                            k += 1;
                        }
                        match action {
                            CompactAction::Clear => {
                                buf_len = 0;
                            }
                            CompactAction::ShiftFrom(from) => {
                                let remaining = buf_len - from;
                                let mut r = 0;
                                while r < remaining {
                                    buf[r] = buf[from + r];
                                    r += 1;
                                }
                                buf_len = remaining;
                            }
                            CompactAction::None => {}
                        }
                        assert!(state.next_allowed_send_secs == now + MIN_LOG_INTERVAL_SECS);
                    }
                }
                _ => {
                    let retry: u64 = kani::any();
                    kani::assume(retry <= 10);
                    let before_pending = state.total_pending_len(buf_len);
                    if state.requeue_on_rate_limit(now, retry).is_ok() {
                        assert!(state.in_flight_len == 0);
                        assert!(state.total_pending_len(buf_len) == before_pending);
                        let expected_delay = if retry > MIN_LOG_INTERVAL_SECS {
                            retry
                        } else {
                            MIN_LOG_INTERVAL_SECS
                        };
                        assert!(state.next_allowed_send_secs == now + expected_delay);
                    }
                }
            }

            // Byte conservation AND exact FIFO byte-for-byte ordering invariant
            let pending_len = state.total_pending_len(buf_len);
            assert!(acked_len + pending_len == pushed_len);
            let mut i = 0;
            while i < acked_len {
                assert!(acked[i] == pushed[i]);
                i += 1;
            }
            let mut j = 0;
            while j < pending_len {
                assert!(buf[state.head + j] == pushed[acked_len + j]);
                j += 1;
            }
        }
    }

    /// Proves `SessionState` handles `Valid`, pre-expiry renewal window, expired renewal,
    /// `force_cold_start`, 401 unauthorized, and lost polls while preserving the bearer whenever
    /// jobs may still be running.
    #[kani::proof]
    fn session_state_preserves_bearer_on_renewal_and_unauthorized() {
        let mut state = SessionState::with_default_window();
        let init_now = Timestamp::from_unix_secs(1_500_000).unwrap();
        assert!(state.on_unauthorized() == SessionAction::ColdStartNoBearer);
        assert!(state.plan_session_request(init_now, false) == SessionAction::ColdStartNoBearer);
        assert!(state.plan_session_request(init_now, true) == SessionAction::ColdStartNoBearer);

        let expiry: i64 = kani::any();
        kani::assume((1_000_000..2_000_000).contains(&expiry));
        let expiry_ts = Timestamp::from_unix_secs(expiry).unwrap();
        state.install(SessionToken::new(String::from("tok"), expiry_ts));

        // 1. Valid outside the 300s proactive renewal window.
        let valid_lead: i64 = kani::any();
        kani::assume((301..=10_000).contains(&valid_lead));
        let t_valid = Timestamp::from_unix_secs(expiry - valid_lead).unwrap();
        assert!(!state.is_expired(t_valid));
        assert!(!state.needs_renewal(t_valid));
        assert!(state.active_bearer(t_valid).is_some());
        assert!(state.renewal_bearer().is_some());
        assert!(state.plan_session_request(t_valid, false) == SessionAction::Valid);
        assert!(state.plan_session_request(t_valid, true) == SessionAction::ColdStartNoBearer);
        assert!(state.on_unauthorized() == SessionAction::RenewWithBearer);

        // 2. Inside pre-expiry proactive renewal window (1..=300s before expiry).
        let window_lead: i64 = kani::any();
        kani::assume((1..=300).contains(&window_lead));
        let t_window = Timestamp::from_unix_secs(expiry - window_lead).unwrap();
        assert!(!state.is_expired(t_window));
        assert!(state.needs_renewal(t_window));
        assert!(state.active_bearer(t_window).is_some());
        assert!(state.renewal_bearer().is_some());
        assert!(state.plan_session_request(t_window, false) == SessionAction::RenewWithBearer);
        assert!(state.plan_session_request(t_window, true) == SessionAction::ColdStartNoBearer);

        // 3. At or after expiry: renewal and 401 MUST still keep the bearer; force_cold_start overrides.
        let overdue: i64 = kani::any();
        kani::assume((0..=10_000).contains(&overdue));
        let t_expired = Timestamp::from_unix_secs(expiry + overdue).unwrap();
        assert!(state.is_expired(t_expired));
        assert!(state.needs_renewal(t_expired));
        assert!(state.active_bearer(t_expired).is_none());
        assert!(state.renewal_bearer().is_some());
        assert!(state.plan_session_request(t_expired, false) == SessionAction::RenewWithBearer);
        assert!(state.plan_session_request(t_expired, true) == SessionAction::ColdStartNoBearer);
        assert!(state.on_unauthorized() == SessionAction::RenewWithBearer);

        // 4. Lost poll with running jobs > 0 preserves bearer.
        let running: usize = kani::any();
        kani::assume(running >= 1);
        assert!(!state.on_lost_poll(running));
        assert!(state.renewal_bearer().is_some());

        // 5. Lost poll with 0 running jobs clears bearer for cold start.
        assert!(state.on_lost_poll(0));
        assert!(state.renewal_bearer().is_none());
        assert!(state.plan_session_request(t_expired, false) == SessionAction::ColdStartNoBearer);

        // 6. Explicit reset_for_cold_start clears an installed token.
        state.install(SessionToken::new(String::from("tok2"), expiry_ts));
        state.reset_for_cold_start();
        assert!(state.renewal_bearer().is_none());
        assert!(state.plan_session_request(t_valid, false) == SessionAction::ColdStartNoBearer);
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeSet, VecDeque};

    use proptest::collection::vec;
    use proptest::prelude::*;
    use proptest_state_machine::{ReferenceStateMachine, StateMachineTest, prop_state_machine};

    use super::*;

    #[test]
    fn utf8_tail_bounded_preserves_valid_suffix_and_bounds_invalid_bytes() {
        // Exact valid UTF-8 fitting within bound
        assert_eq!(utf8_tail_bounded("hello é 😀".as_bytes(), 64), "hello é 😀");

        // Multi-byte UTF-8 straddling cut boundary: must NOT emit spurious U+FFFD!
        // "😀a" is 5 bytes ([0xF0, 0x9F, 0x98, 0x80, b'a']); tail of max 4 bytes is "a".
        assert_eq!(utf8_tail_bounded("😀a".as_bytes(), 4), "a");
        // "éabc" is 5 bytes; tail of max 4 bytes is "abc".
        assert_eq!(utf8_tail_bounded("éabc".as_bytes(), 4), "abc");
        // "aé" is 3 bytes; tail of max 2 bytes is "é".
        assert_eq!(utf8_tail_bounded("aé".as_bytes(), 2), "é");

        // Invalid UTF-8 bytes expand to 3-byte U+FFFD each, still bounded to <= max_bytes.
        let bad = vec![0xFF; 10];
        let tail = utf8_tail_bounded(&bad, 7);
        assert!(tail.len() <= 7);
        assert_eq!(tail, "\u{FFFD}\u{FFFD}");

        // Edge case: max_bytes < 3 with only invalid bytes -> empty string (never exceeds max_bytes).
        assert_eq!(utf8_tail_bounded(&[0xFF, 0xFE], 2), "");
        assert_eq!(utf8_tail_bounded(b"abc", 0), "");
    }

    proptest! {
        #[test]
        fn utf8_tail_bounded_never_exceeds_max_bytes_and_keeps_exact_valid_suffix(
            raw in vec(any::<u8>(), 0..128),
            max_bytes in 0usize..64,
        ) {
            let out = utf8_tail_bounded(&raw, max_bytes);
            prop_assert!(out.len() <= max_bytes);
            if let Ok(valid) = std::str::from_utf8(&raw) {
                prop_assert!(valid.ends_with(&out));
                if valid.len() <= max_bytes {
                    prop_assert_eq!(out, valid);
                } else {
                    // Must be the longest valid UTF-8 suffix fitting in `max_bytes`.
                    let mut start = valid.len() - max_bytes;
                    while start < valid.len() && !valid.is_char_boundary(start) {
                        start += 1;
                    }
                    prop_assert_eq!(out, &valid[start..]);
                }
            }
        }
    }

    // -------------------------------------------------------------------------
    // proptest-state-machine #1: SlotTracker
    // -------------------------------------------------------------------------

    #[test]
    fn slot_tracker_assigns_lowest_free_slot_deterministically_and_preserves_siblings() {
        // Capacity 1 always assigns slot 0 across sequential jobs.
        let mut single = SlotTracker::persistent(Capacity::ONE);
        for job_id in [10_i64, 20, 30] {
            single.begin_poll().unwrap();
            assert_eq!(single.poll_returned_job(job_id), Ok(0));
            assert_eq!(single.slot_of(job_id), Some(0));
            assert_eq!(single.job_in_slot(0), Some(job_id));
            assert_eq!(single.job_in_slot(1), None);
            assert_eq!(single.finish_job(job_id), Ok(0));
            assert_eq!(single.slot_of(job_id), None);
            assert_eq!(single.job_in_slot(0), None);
        }

        // Capacity 3: fill slots 0, 1, 2; release 1 then 0; next acquisitions reuse 0 then 1
        // while job in slot 2 never moves.
        let mut multi = SlotTracker::persistent(Capacity::new(3).unwrap());
        multi.begin_poll().unwrap();
        assert_eq!(multi.poll_returned_job(100), Ok(0));
        multi.begin_poll().unwrap();
        assert_eq!(multi.poll_returned_job(101), Ok(1));
        multi.begin_poll().unwrap();
        assert_eq!(multi.poll_returned_job(102), Ok(2));

        assert_eq!(multi.finish_job(101), Ok(1));
        assert_eq!(multi.slot_of(100), Some(0));
        assert_eq!(multi.slot_of(101), None);
        assert_eq!(multi.slot_of(102), Some(2));

        assert_eq!(multi.finish_job(100), Ok(0));
        assert_eq!(multi.slot_of(102), Some(2));

        multi.begin_poll().unwrap();
        assert_eq!(multi.poll_returned_job(200), Ok(0));
        multi.begin_poll().unwrap();
        assert_eq!(multi.poll_returned_job(201), Ok(1));
        assert_eq!(multi.slot_of(200), Some(0));
        assert_eq!(multi.slot_of(201), Some(1));
        assert_eq!(multi.slot_of(102), Some(2));
        assert_eq!(multi.job_in_slot(3), None);
    }

    #[derive(Clone, Debug)]
    struct SlotRefState {
        capacity: u8,
        lifecycle: SlotLifecycle,
        slots: Vec<Option<i64>>,
        running: BTreeSet<i64>,
        poll_in_flight: bool,
        shutting_down: bool,
        next_job_id: i64,
        total_started: usize,
    }

    #[derive(Clone, Debug)]
    enum SlotTransition {
        BeginPoll,
        PollIdle,
        PollFail,
        PollJob(i64),
        FinishJob(i64),
        RequestShutdown,
    }

    impl ReferenceStateMachine for SlotRefState {
        type State = Self;
        type Transition = SlotTransition;

        fn init_state() -> BoxedStrategy<Self::State> {
            prop_oneof![
                (1u8..=8).prop_map(|capacity| Self {
                    capacity,
                    lifecycle: SlotLifecycle::Persistent,
                    slots: vec![None; usize::from(capacity)],
                    running: BTreeSet::new(),
                    poll_in_flight: false,
                    shutting_down: false,
                    next_job_id: 1,
                    total_started: 0,
                }),
                Just(Self {
                    capacity: 1,
                    lifecycle: SlotLifecycle::EphemeralActive,
                    slots: vec![None; 1],
                    running: BTreeSet::new(),
                    poll_in_flight: false,
                    shutting_down: false,
                    next_job_id: 1,
                    total_started: 0,
                }),
            ]
            .boxed()
        }

        fn transitions(state: &Self::State) -> BoxedStrategy<Self::Transition> {
            let mut choices: Vec<BoxedStrategy<SlotTransition>> = vec![
                Just(SlotTransition::BeginPoll).boxed(),
                Just(SlotTransition::RequestShutdown).boxed(),
            ];
            if state.poll_in_flight {
                choices.push(Just(SlotTransition::PollIdle).boxed());
                choices.push(Just(SlotTransition::PollFail).boxed());
                choices.push(Just(SlotTransition::PollJob(state.next_job_id)).boxed());
                // Exercise `DuplicateJob` by occasionally reusing an already-running job ID.
                if !state.running.is_empty() {
                    let active_ids: Vec<i64> = state.running.iter().copied().collect();
                    choices.push(
                        prop::sample::select(active_ids)
                            .prop_map(SlotTransition::PollJob)
                            .boxed(),
                    );
                }
            }
            if !state.running.is_empty() {
                let ids: Vec<i64> = state.running.iter().copied().collect();
                choices.push(
                    prop::sample::select(ids)
                        .prop_map(SlotTransition::FinishJob)
                        .boxed(),
                );
            }
            // Also occasionally attempt invalid transitions to verify error handling.
            choices.push(Just(SlotTransition::FinishJob(9999)).boxed());
            proptest::strategy::Union::new(choices).boxed()
        }

        fn apply(mut state: Self::State, transition: &Self::Transition) -> Self::State {
            match *transition {
                SlotTransition::BeginPoll => {
                    let can = !state.poll_in_flight
                        && state.running.len() < usize::from(state.capacity)
                        && !state.shutting_down
                        && !matches!(state.lifecycle, SlotLifecycle::EphemeralCompleted);
                    if can {
                        state.poll_in_flight = true;
                    }
                }
                SlotTransition::PollIdle | SlotTransition::PollFail => {
                    if state.poll_in_flight {
                        state.poll_in_flight = false;
                    }
                }
                SlotTransition::PollJob(id) => {
                    if state.poll_in_flight {
                        state.poll_in_flight = false;
                        if state.running.len() < usize::from(state.capacity)
                            && !state.running.contains(&id)
                            && let Some(free_slot) = state.slots.iter().position(Option::is_none)
                        {
                            state.slots[free_slot] = Some(id);
                            state.running.insert(id);
                            state.next_job_id += 1;
                            state.total_started += 1;
                        }
                    }
                }
                SlotTransition::FinishJob(id) => {
                    if state.running.remove(&id) {
                        if let Some(pos) = state.slots.iter().position(|&s| s == Some(id)) {
                            state.slots[pos] = None;
                        }
                        if matches!(state.lifecycle, SlotLifecycle::EphemeralActive) {
                            state.lifecycle = SlotLifecycle::EphemeralCompleted;
                        }
                    }
                }
                SlotTransition::RequestShutdown => {
                    state.shutting_down = true;
                }
            }
            state
        }
    }

    struct SlotMachine;

    impl StateMachineTest for SlotMachine {
        type SystemUnderTest = SlotTracker;
        type Reference = SlotRefState;

        fn init_test(
            ref_state: &<Self::Reference as ReferenceStateMachine>::State,
        ) -> Self::SystemUnderTest {
            SlotTracker::new(
                Capacity::new(ref_state.capacity).unwrap(),
                !matches!(ref_state.lifecycle, SlotLifecycle::Persistent),
            )
            .unwrap()
        }

        fn apply(
            mut state: Self::SystemUnderTest,
            ref_state: &<Self::Reference as ReferenceStateMachine>::State,
            transition: <Self::Reference as ReferenceStateMachine>::Transition,
        ) -> Self::SystemUnderTest {
            let cap = usize::from(ref_state.capacity);
            match transition {
                SlotTransition::BeginPoll => {
                    let _ = state.begin_poll();
                }
                SlotTransition::PollIdle => {
                    let _ = state.poll_returned_idle();
                }
                SlotTransition::PollFail => {
                    let _ = state.poll_failed();
                }
                SlotTransition::PollJob(id) => {
                    let was_in_flight = state.is_poll_in_flight();
                    let was_dup = state.contains_job(id);
                    let was_full = state.running_count() == cap;
                    let expected_lowest_free = (0..cap).find(|&i| state.job_in_slot(i).is_none());
                    let res = state.poll_returned_job(id);
                    if !was_in_flight {
                        assert_eq!(res, Err(StateError::NoPollInFlight));
                    } else if was_full {
                        assert_eq!(
                            res,
                            Err(StateError::AtCapacity {
                                capacity: ref_state.capacity
                            })
                        );
                    } else if was_dup {
                        assert_eq!(res, Err(StateError::DuplicateJob { job_id: id }));
                    } else {
                        let slot = res.expect("valid poll_returned_job must return a slot index");
                        assert_eq!(Some(slot), expected_lowest_free);
                        assert!(slot < cap);
                        if cap == 1 {
                            assert_eq!(slot, 0);
                        }
                        assert_eq!(state.slot_of(id), Some(slot));
                    }
                }
                SlotTransition::FinishJob(id) => {
                    let prev_slot = state.slot_of(id);
                    let res = state.finish_job(id);
                    match prev_slot {
                        Some(slot) => assert_eq!(res, Ok(slot)),
                        None => assert_eq!(res, Err(StateError::UnknownJob { job_id: id })),
                    }
                }
                SlotTransition::RequestShutdown => {
                    state.request_shutdown();
                }
            }

            let ephemeral_done = matches!(ref_state.lifecycle, SlotLifecycle::EphemeralCompleted);
            let actual_running: BTreeSet<i64> = state.running_jobs().iter().copied().collect();
            assert_eq!(actual_running, ref_state.running);
            assert_eq!(state.is_poll_in_flight(), ref_state.poll_in_flight);
            assert_eq!(state.is_shutting_down(), ref_state.shutting_down);
            assert_eq!(state.is_ephemeral_completed(), ephemeral_done);
            assert!(state.running_count() <= cap);
            assert_eq!(state.job_in_slot(cap), None);
            let mut seen_ids = BTreeSet::new();
            for idx in 0..cap {
                let actual = state.job_in_slot(idx);
                assert_eq!(actual, ref_state.slots[idx]);
                if let Some(job_id) = actual {
                    assert!(
                        seen_ids.insert(job_id),
                        "duplicate job {job_id} across slots"
                    );
                    assert_eq!(state.slot_of(job_id), Some(idx));
                }
            }
            assert_eq!(seen_ids.len(), state.running_count());
            if !matches!(ref_state.lifecycle, SlotLifecycle::Persistent) {
                assert!(ref_state.total_started <= 1);
            }
            let expected_exit = (ref_state.shutting_down || ephemeral_done)
                && ref_state.running.is_empty()
                && !ref_state.poll_in_flight;
            assert_eq!(state.should_exit(), expected_exit);
            state
        }
    }

    // -------------------------------------------------------------------------
    // proptest-state-machine #2: SessionState
    // -------------------------------------------------------------------------

    #[derive(Clone, Debug)]
    struct SessionRefState {
        now: i64,
        window: u64,
        token: Option<(String, i64)>,
        seq: u32,
    }

    #[derive(Clone, Debug)]
    enum SessionTransition {
        AdvanceTime(u32),
        InstallToken(u32),
        Unauthorized,
        LostPoll { running_jobs: usize },
        ColdStartReset,
    }

    impl ReferenceStateMachine for SessionRefState {
        type State = Self;
        type Transition = SessionTransition;

        fn init_state() -> BoxedStrategy<Self::State> {
            (60u64..=600)
                .prop_map(|window| Self {
                    now: 1_700_000_000,
                    window,
                    token: None,
                    seq: 0,
                })
                .boxed()
        }

        fn transitions(_state: &Self::State) -> BoxedStrategy<Self::Transition> {
            prop_oneof![
                (0u32..1800).prop_map(SessionTransition::AdvanceTime),
                (300u32..7200).prop_map(SessionTransition::InstallToken),
                Just(SessionTransition::Unauthorized),
                (0usize..4).prop_map(|running_jobs| SessionTransition::LostPoll { running_jobs }),
                Just(SessionTransition::ColdStartReset),
            ]
            .boxed()
        }

        fn apply(mut state: Self::State, transition: &Self::Transition) -> Self::State {
            match *transition {
                SessionTransition::AdvanceTime(dt) => {
                    state.now += i64::from(dt);
                }
                SessionTransition::InstallToken(ttl) => {
                    state.seq += 1;
                    state.token = Some((format!("tok-{}", state.seq), state.now + i64::from(ttl)));
                }
                SessionTransition::Unauthorized => {}
                SessionTransition::LostPoll { running_jobs } => {
                    if running_jobs == 0 {
                        state.token = None;
                    }
                }
                SessionTransition::ColdStartReset => {
                    state.token = None;
                }
            }
            state
        }
    }

    struct SessionMachine;

    impl StateMachineTest for SessionMachine {
        type SystemUnderTest = (SessionState, i64);
        type Reference = SessionRefState;

        fn init_test(
            ref_state: &<Self::Reference as ReferenceStateMachine>::State,
        ) -> Self::SystemUnderTest {
            (SessionState::new(ref_state.window), ref_state.now)
        }

        fn apply(
            (mut state, mut now): Self::SystemUnderTest,
            ref_state: &<Self::Reference as ReferenceStateMachine>::State,
            transition: <Self::Reference as ReferenceStateMachine>::Transition,
        ) -> Self::SystemUnderTest {
            match transition {
                SessionTransition::AdvanceTime(dt) => {
                    now += i64::from(dt);
                }
                SessionTransition::InstallToken(ttl) => {
                    let (tok, until) = ref_state.token.as_ref().unwrap();
                    assert_eq!(*until, now + i64::from(ttl));
                    state.install(SessionToken::new(
                        tok.clone(),
                        Timestamp::from_unix_secs(*until).unwrap(),
                    ));
                }
                SessionTransition::Unauthorized => {
                    let action = state.on_unauthorized();
                    let expected = if ref_state.token.is_some() {
                        SessionAction::RenewWithBearer
                    } else {
                        SessionAction::ColdStartNoBearer
                    };
                    assert_eq!(action, expected);
                }
                SessionTransition::LostPoll { running_jobs } => {
                    let cleared = state.on_lost_poll(running_jobs);
                    assert_eq!(cleared, running_jobs == 0);
                }
                SessionTransition::ColdStartReset => {
                    state.reset_for_cold_start();
                }
            }

            let ts = Timestamp::from_unix_secs(now).unwrap();
            assert_eq!(
                state.renewal_bearer(),
                ref_state.token.as_ref().map(|(t, _)| t.as_str())
            );
            match &ref_state.token {
                None => {
                    assert!(state.is_expired(ts));
                    assert!(state.needs_renewal(ts));
                    assert!(state.active_bearer(ts).is_none());
                    assert_eq!(
                        state.plan_session_request(ts, false),
                        SessionAction::ColdStartNoBearer
                    );
                }
                Some((tok, until)) => {
                    let expired = now >= *until;
                    let needs = (*until - now) <= i64::try_from(ref_state.window).unwrap();
                    assert_eq!(state.is_expired(ts), expired);
                    assert_eq!(state.needs_renewal(ts), needs);
                    assert_eq!(state.active_bearer(ts), (!expired).then_some(tok.as_str()));
                    assert_eq!(
                        state.plan_session_request(ts, false),
                        if needs {
                            SessionAction::RenewWithBearer
                        } else {
                            SessionAction::Valid
                        }
                    );
                    assert_eq!(
                        state.plan_session_request(ts, true),
                        SessionAction::ColdStartNoBearer
                    );
                }
            }
            (state, now)
        }
    }

    // -------------------------------------------------------------------------
    // proptest-state-machine #3: LogBatcher
    // -------------------------------------------------------------------------

    #[derive(Clone, Debug)]
    struct LogRefState {
        max_chunk: usize,
        now: u64,
        next_allowed: u64,
        all_pushed: Vec<u8>,
        acked: Vec<u8>,
        in_flight: Option<Vec<u8>>,
        pending: VecDeque<u8>,
    }

    #[derive(Clone, Debug)]
    enum LogTransition {
        Advance(u64),
        Push(Vec<u8>),
        TakeChunk,
        AckSent,
        RateLimited(u64),
        TransientError,
    }

    impl ReferenceStateMachine for LogRefState {
        type State = Self;
        type Transition = LogTransition;

        fn init_state() -> BoxedStrategy<Self::State> {
            (4usize..=32)
                .prop_map(|max_chunk| Self {
                    max_chunk,
                    now: 0,
                    next_allowed: 0,
                    all_pushed: Vec::new(),
                    acked: Vec::new(),
                    in_flight: None,
                    pending: VecDeque::new(),
                })
                .boxed()
        }

        fn transitions(state: &Self::State) -> BoxedStrategy<Self::Transition> {
            let mut choices: Vec<BoxedStrategy<LogTransition>> = vec![
                (0u64..=5).prop_map(LogTransition::Advance).boxed(),
                vec(any::<u8>(), 0..=20)
                    .prop_map(LogTransition::Push)
                    .boxed(),
                Just(LogTransition::TakeChunk).boxed(),
            ];
            if state.in_flight.is_some() {
                choices.push(Just(LogTransition::AckSent).boxed());
                choices.push((0u64..=5).prop_map(LogTransition::RateLimited).boxed());
                choices.push(Just(LogTransition::TransientError).boxed());
            }
            proptest::strategy::Union::new(choices).boxed()
        }

        fn apply(mut state: Self::State, transition: &Self::Transition) -> Self::State {
            match transition {
                LogTransition::Advance(dt) => {
                    state.now = state.now.saturating_add(*dt);
                }
                LogTransition::Push(bytes) => {
                    state.all_pushed.extend_from_slice(bytes);
                    state.pending.extend(bytes);
                }
                LogTransition::TakeChunk => {
                    if state.in_flight.is_none()
                        && !state.pending.is_empty()
                        && state.now >= state.next_allowed
                    {
                        let n = state.pending.len().min(state.max_chunk);
                        let chunk: Vec<u8> = state.pending.drain(..n).collect();
                        state.in_flight = Some(chunk);
                    }
                }
                LogTransition::AckSent => {
                    if let Some(chunk) = state.in_flight.take() {
                        state.acked.extend_from_slice(&chunk);
                        state.next_allowed = state.now.saturating_add(MIN_LOG_INTERVAL_SECS);
                    }
                }
                LogTransition::RateLimited(retry_after) => {
                    if let Some(chunk) = state.in_flight.take() {
                        for &b in chunk.iter().rev() {
                            state.pending.push_front(b);
                        }
                        state.next_allowed = state
                            .now
                            .saturating_add((*retry_after).max(MIN_LOG_INTERVAL_SECS));
                    }
                }
                LogTransition::TransientError => {
                    if let Some(chunk) = state.in_flight.take() {
                        for &b in chunk.iter().rev() {
                            state.pending.push_front(b);
                        }
                        state.next_allowed = state.now.saturating_add(MIN_LOG_INTERVAL_SECS);
                    }
                }
            }
            state
        }
    }

    struct LogMachine;

    impl StateMachineTest for LogMachine {
        type SystemUnderTest = (LogBatcher, Vec<u8>, u64);
        type Reference = LogRefState;

        fn init_test(
            ref_state: &<Self::Reference as ReferenceStateMachine>::State,
        ) -> Self::SystemUnderTest {
            (
                LogBatcher::with_limits(ref_state.max_chunk, MIN_LOG_INTERVAL_SECS).unwrap(),
                Vec::new(),
                0,
            )
        }

        fn apply(
            (mut batcher, mut acked, mut now): Self::SystemUnderTest,
            ref_state: &<Self::Reference as ReferenceStateMachine>::State,
            transition: <Self::Reference as ReferenceStateMachine>::Transition,
        ) -> Self::SystemUnderTest {
            match transition {
                LogTransition::Advance(dt) => {
                    now = now.saturating_add(dt);
                }
                LogTransition::Push(bytes) => {
                    batcher.push(&bytes);
                }
                LogTransition::TakeChunk => {
                    if let Some(chunk) = batcher.take_chunk(now) {
                        assert_ne!(chunk, Vec::<u8>::new());
                        assert!(chunk.len() <= ref_state.max_chunk);
                        assert_eq!(Some(&chunk), ref_state.in_flight.as_ref());
                    }
                }
                LogTransition::AckSent => {
                    let expected_chunk = ref_state.acked[acked.len()..].to_vec();
                    batcher.ack_sent(now).unwrap();
                    acked.extend_from_slice(&expected_chunk);
                }
                LogTransition::RateLimited(retry_after) => {
                    batcher.requeue_on_rate_limit(now, retry_after).unwrap();
                }
                LogTransition::TransientError => {
                    batcher.requeue_on_error(now).unwrap();
                }
            }

            assert_eq!(batcher.buffered_len(), ref_state.pending.len());
            assert_eq!(batcher.has_in_flight(), ref_state.in_flight.is_some());
            assert_eq!(batcher.next_allowed_send_secs(), ref_state.next_allowed);

            // Check final result log on a clone preserves UTF-8 bound and exact tail semantics.
            let mut probe = batcher.clone();
            let final_log = probe.take_final_result_log();
            let mut remaining = Vec::new();
            if let Some(chunk) = &ref_state.in_flight {
                remaining.extend_from_slice(chunk);
            }
            remaining.extend(ref_state.pending.iter().copied());
            let mut reconstructed = acked.clone();
            reconstructed.extend_from_slice(&remaining);
            assert_eq!(reconstructed, ref_state.all_pushed);

            match final_log {
                None => assert_eq!(remaining, Vec::<u8>::new()),
                Some(tail) => {
                    assert!(tail.len() <= ref_state.max_chunk);
                    assert_eq!(tail, utf8_tail_bounded(&remaining, ref_state.max_chunk));
                }
            }
            (batcher, acked, now)
        }
    }

    prop_state_machine! {
        #[test]
        fn slot_tracker_state_machine(sequential 1..30 => SlotMachine);

        #[test]
        fn session_state_machine(sequential 1..30 => SessionMachine);

        #[test]
        fn log_batcher_state_machine(sequential 1..30 => LogMachine);
    }
}
