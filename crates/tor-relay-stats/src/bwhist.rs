//! Bandwidth history of a relay.
//!
//! A [`BwHistory`] owns the clock and passes what it is told to each of its components.
//! For now, the only one is the observed bandwidth `ObservedBw`.
//!
//! # Observed bandwidth
//!
//! It holds a read and write bytes counter which is reset every slot of 1 second. At the
//! end of each slot, the value is put into a rolling window of 10 seconds
//! `RollingWindow`. The rate of that window is then put into a rolling daily bandwidth
//! history object `RollingDailyBw` that uses a rolling window of 5 days and only
//! records the max value seen for any 10 seconds.
//!
//! The `observed` bandwidth value for a relay descriptor is computed from it. The spec
//! defines it as _bandwidth-observed_ of the `bandwidth` item:
//! <https://spec.torproject.org/dir-spec/server-descriptor-format.html#item:bandwidth>
//!
//! ## Fast and slow path
//!
//! Noting bytes is the fast path:
//!     - A clock read, and
//!     - An atomic add into the current slot.
//!
//! The slow path runs once per slot (every second) in the first note_* that is called
//! at the start of a new slot. This will advance the slot and update the rolling window
//! and the daily bandwidth history which takes a [`Mutex`].

// TODO(relay): This is meant to also hold the bw history that our extra-info descriptor
// needs. It should also be put in a state file on disk to survive reboot.

use std::ops::{Bound, RangeBounds};
use std::sync::{
    Mutex,
    atomic::{AtomicU64, Ordering},
};

use tor_async_utils::global_rate_limit::IoObserver;
use tor_rtcompat::{DynTimeProvider, SleepProvider as _};
use web_time_compat::{Duration, Instant};

/// Number of seconds in one day.
const SECS_PER_DAY: u64 = Duration::from_hours(24).as_secs();
/// Number of days of the daily rolling window which is the current one and the 5 before
/// it. It is 6 because the current day is always ongoing so covering the past 5 days in
/// full takes one more.
const DAYS_PER_DAILY_WINDOW: u64 = 6;
/// Length in seconds of one slot.
const SECS_PER_SLOT: u64 = 1;
/// Number of slots in the rolling window, that is 10 seconds as per our spec.
const SLOTS_PER_ROLLING_WINDOW: u64 = 10;
/// Length in seconds of the rolling window.
const SECS_PER_ROLLING_WINDOW: u64 = SLOTS_PER_ROLLING_WINDOW * SECS_PER_SLOT;
/// Number of slots in one day. Used to compute for which day a slot is for.
const SLOTS_PER_DAY: u64 = SECS_PER_DAY / SECS_PER_SLOT;

/// Helper: Return the index of `pos` in a ring buffer of `len` entries.
#[inline]
fn ring_idx(pos: u64, len: u64) -> usize {
    (pos % len) as usize
}

/// A value for each direction. This is simply so we never confused both values.
#[derive(Clone, Copy, Debug, Default)]
struct ReadWrite<T> {
    /// The value for what is read.
    read: T,
    /// The value for what is written.
    write: T,
}

impl<T: Ord> ReadWrite<T> {
    /// Return the smaller of the two values.
    fn min(self) -> T {
        self.read.min(self.write)
    }
}

/// The maximums of one day.
#[derive(Clone, Copy, Debug, Default)]
struct DailyMax {
    /// The day for these max value.
    day: u64,
    /// Highest rates of one window, in bytes per second.
    max: ReadWrite<u64>,
}

/// A rolling window of the bytes of the last [`SLOTS_PER_ROLLING_WINDOW`] slots, for one direction.
///
/// Only the slow path of an [`ObservedBw`] changes this.
#[derive(Debug, Default)]
struct RollingWindow {
    /// The bytes of each slot.
    slots: [u64; SLOTS_PER_ROLLING_WINDOW as usize],
    /// The slot we expect next, that is the one after the last one pushed.
    next_slot: u64,
    /// The sum of `slots`.
    total: u64,
}

impl RollingWindow {
    /// Fill the skipped slots given that `slot` is the current slot.
    ///
    /// It computes how many were skipped by looking at the next slot this window is
    /// expecting and sets those to 0.
    fn fill_skipped(&mut self, slot: u64) {
        // If the given slot is 42, the next_slot is 38, it means we skipped 4 of them
        // which we need to set to 0 to have an accurate sum. At most a whole window as
        // after that every slot is empty.
        let n_skipped = slot
            .saturating_sub(self.next_slot)
            .min(SLOTS_PER_ROLLING_WINDOW);
        for skipped_slot in self.next_slot..(self.next_slot + n_skipped) {
            self.set(skipped_slot, 0);
        }
    }

    /// Set the `bytes` of the finished `slot` and return the rate of the window in bytes
    /// per second.
    ///
    /// This function takes care of filling skipped slots.
    fn push(&mut self, slot: u64, bytes: u64) -> u64 {
        // We might have skipped slots since the last push, fill them.
        self.fill_skipped(slot);
        self.set(slot, bytes);
        self.next_slot = slot + 1;
        self.total / SECS_PER_ROLLING_WINDOW
    }

    /// Helper: Set the `bytes` of `slot` and update the total.
    fn set(&mut self, slot: u64, bytes: u64) {
        // Remember, this is a ring buffer so get the array index of that slot number.
        let idx = ring_idx(slot, SLOTS_PER_ROLLING_WINDOW);
        // Remove the slot byte value from the running total as this is an old one.
        self.total = self.total - self.slots[idx] + bytes;
        self.slots[idx] = bytes;
    }
}

/// A rolling daily bandwidth history: one entry per day, for the last
/// [`DAYS_PER_DAILY_WINDOW`] days.
///
/// Only the slow path of an [`ObservedBw`] changes this.
#[derive(Debug, Default)]
struct RollingDailyBw {
    /// The entries.
    entries: [DailyMax; DAYS_PER_DAILY_WINDOW as usize],
}

impl RollingDailyBw {
    /// Helper: Return the day that `slot` is in.
    #[inline]
    fn day_from_slot(slot: u64) -> u64 {
        slot / SLOTS_PER_DAY
    }

    /// Record the `rates` of the window ending at `slot`.
    fn record(&mut self, slot: u64, rates: ReadWrite<u64>) {
        let day = Self::day_from_slot(slot);
        // Here is why this is a ring buffer :)
        let idx = ring_idx(day, DAYS_PER_DAILY_WINDOW);
        let entry = &mut self.entries[idx];
        if entry.day != day {
            // First window of a new day, take over. Remember this is a ring buffer.
            *entry = DailyMax { day, max: rates };
        } else {
            entry.max.read = entry.max.read.max(rates.read);
            entry.max.write = entry.max.write.max(rates.write);
        }
    }

    /// Return the highest rates of the daily window at `now_slot`.
    ///
    /// The current day is left out until it has been observed for more than
    /// `min_observed_slots`.
    fn max_rates(&self, now_slot: u64, min_observed_slots: u64) -> ReadWrite<u64> {
        let today = Self::day_from_slot(now_slot);
        // The window is today and the `DAYS_PER_DAILY_WINDOW - 1` days before it.
        let first = Bound::Included(today.saturating_sub(DAYS_PER_DAILY_WINDOW - 1));
        // Number of slots observed so far in the current day.
        let observed_slots = now_slot % SLOTS_PER_DAY;
        let last = if observed_slots > min_observed_slots {
            Bound::Included(today)
        } else {
            Bound::Excluded(today)
        };
        // Over that range of days, we'll get the max bw values.
        let days_range = (first, last);
        let mut max: ReadWrite<u64> = ReadWrite::default();
        for entry in self.entries.iter().filter(|m| days_range.contains(&m.day)) {
            max.read = max.read.max(entry.max.read);
            max.write = max.write.max(entry.max.write);
        }
        max
    }
}

/// The rolling history that the slow path of an [`ObservedBw`] updates.
#[derive(Debug, Default)]
struct RollingHistory {
    /// The rolling windows of the bytes read and written.
    windows: ReadWrite<RollingWindow>,
    /// The daily rolling window history.
    daily: RollingDailyBw,
}

impl RollingHistory {
    /// Push the `bytes` of the finished `slot` into the rolling windows and record their
    /// rates in the daily history. The max value is kept.
    ///
    /// The rolling windows take care of the slots we skipped, if any.
    fn push(&mut self, slot: u64, bytes: ReadWrite<u64>) {
        let rates = ReadWrite {
            read: self.windows.read.push(slot, bytes.read),
            write: self.windows.write.push(slot, bytes.write),
        };
        self.daily.record(slot, rates);
    }

    /// Return the observed bandwidth in bytes per second at `now_slot`.
    ///
    /// See [`RollingDailyBw::max_rates`] for `min_observed_slots`.
    fn observed(&self, now_slot: u64, min_observed_slots: u64) -> u64 {
        // Taking the minimum is defined in dir-spec.
        // https://spec.torproject.org/dir-spec/server-descriptor-format.html#item:bandwidth.
        self.daily.max_rates(now_slot, min_observed_slots).min()
    }
}

/// The observed bandwidth of a relay. Both directions are accounted for.
///
/// The current slot bandwidth values are kept separate from the rolling history so
/// updating them is lockless as used in the fast path.
///
/// This doesn't know about time. Its functions take the number of seconds elapsed since
/// its creation.
#[derive(Debug, Default)]
struct ObservedBw {
    /// The slot we are in which is counted from the creation.
    current_slot: AtomicU64,
    /// Bytes read and written for the `current_slot`.
    bytes: ReadWrite<AtomicU64>,
    /// The rolling windows and the daily history.
    history: Mutex<RollingHistory>,
    /// The metrics we report.
    #[cfg(feature = "metrics")]
    metrics: ObservedBwMetrics,
}

/// The metrics of an [`ObservedBw`].
#[cfg(feature = "metrics")]
#[derive(Debug)]
struct ObservedBwMetrics {
    /// The observed bandwidth in bytes per second.
    observed: metrics::Gauge,
}

#[cfg(feature = "metrics")]
impl Default for ObservedBwMetrics {
    fn default() -> Self {
        Self {
            observed: metrics::gauge!(
                description: "Observed bandwidth of the relay in bytes per second",
                "arti_relay_stats_observed_bw_bytes_per_second",
            ),
        }
    }
}

impl ObservedBw {
    /// Helper: Return the slot we are in after `elapsed_secs` since the creation.
    #[inline]
    fn slot_from_secs(elapsed_secs: u64) -> u64 {
        elapsed_secs / SECS_PER_SLOT
    }

    /// Note that `n` bytes were read at `elapsed_secs`.
    fn note_read(&self, elapsed_secs: u64, n: u64) {
        self.maybe_advance_slot(elapsed_secs);
        self.bytes.read.fetch_add(n, Ordering::Relaxed);
    }

    /// Note that `n` bytes were written at `elapsed_secs`.
    fn note_written(&self, elapsed_secs: u64, n: u64) {
        self.maybe_advance_slot(elapsed_secs);
        self.bytes.write.fetch_add(n, Ordering::Relaxed);
    }

    /// Return the observed bandwidth in bytes per second at `elapsed_secs`.
    ///
    /// See [`BwHistory::observed`].
    fn observed(&self, elapsed_secs: u64, min_observation: Duration) -> u64 {
        let mut history = self.history.lock().expect("poisoned lock");
        let now_slot = Self::slot_from_secs(elapsed_secs);
        // In case we need to advance, this will give us the most accurate value.
        self.advance_slot(&mut history, now_slot);

        // Number of slots in that duration.
        let min_observed_slots = Self::slot_from_secs(min_observation.as_secs());
        history.observed(now_slot, min_observed_slots)
    }

    /// Maybe advance to the slot of `elapsed_secs` if we are not in it yet.
    ///
    /// There is a small race between a caller checking the current slot here and then
    /// adding its bytes to the counter. Another thread can advance the slot and reset
    /// the counters in between. Which means the bytes of that caller spill over into the
    /// next slot. It shouldn't matter much in practice over time.
    ///
    /// 1. Thread A hits the fast-path on current_slot.
    /// 2. Thread B sees we changed slot, and so go on to advance.
    /// 3. Thread A notes its bytes but in N+1 slot.
    fn maybe_advance_slot(&self, elapsed_secs: u64) {
        let now_slot = Self::slot_from_secs(elapsed_secs);

        // Fast path. We are still in the current slot.
        if self.current_slot.load(Ordering::Relaxed) >= now_slot {
            return;
        }

        // Slow path. Once every `SECS_PER_SLOT`.
        let mut history = self.history.lock().expect("poisoned lock");
        self.advance_slot(&mut history, now_slot);
    }

    /// Advance to `now_slot` if we are not in it yet.
    ///
    /// The given `history` object is safe to update as the caller holds the lock.
    fn advance_slot(&self, history: &mut RollingHistory, now_slot: u64) {
        // Another thread could have advanced before we got the lock hence why we check
        // again so we avoid a double advance. Bail early.
        let current_slot = self.current_slot.load(Ordering::Relaxed);
        if current_slot >= now_slot {
            return;
        }

        // Atomically swap the value and set it back to 0 for the next slot.
        let bytes = ReadWrite {
            read: self.bytes.read.swap(0, Ordering::Relaxed),
            write: self.bytes.write.swap(0, Ordering::Relaxed),
        };
        history.push(current_slot, bytes);
        self.current_slot.store(now_slot, Ordering::Relaxed);

        // Report the latest observed bandwidth value that we have regardless of the min
        // observation so it always report the value from the latest state.
        #[cfg(feature = "metrics")]
        self.metrics
            .observed
            .set(history.observed(now_slot, 0) as f64);
    }
}

/// Bandwidth history of a relay. Both directions are accounted for.
///
/// This can be shared between threads safely. Noting bytes is the fast and cheap path.
/// Once every slot time, it will be slower.
///
/// Calling [`Self::observed`] hits the slow path every time.
#[derive(Debug)]
pub struct BwHistory {
    /// Time provider.
    time: DynTimeProvider,
    /// When this history was created. Monotonic timestamp.
    created_at: Instant,
    /// The observed bandwidth.
    observed: ObservedBw,
}

impl BwHistory {
    /// Return a new empty history starting now.
    pub fn new(time: DynTimeProvider) -> Self {
        let created_at = time.now();
        Self {
            time,
            created_at,
            observed: ObservedBw::default(),
        }
    }

    /// Note that `n` bytes were read.
    pub fn note_read(&self, n: u64) {
        self.observed.note_read(self.elapsed_secs(), n);
    }

    /// Note that `n` bytes were written.
    pub fn note_written(&self, n: u64) {
        self.observed.note_written(self.elapsed_secs(), n);
    }

    /// Return the observed bandwidth in bytes per second.
    ///
    /// This is the minimum value of the read and write peaks, where a peak is the most
    /// bytes transferred in any 10 seconds over a 5 day window.
    ///
    /// The `min_observation` is how long the current day must have been observed before
    /// its value is considered. Until then, only the previous days count. With a value
    /// of one day or more, the current day is never considered.
    ///
    /// Keep in mind that this takes the history lock which will prevent the history
    /// bandwidth from advancing to the next history slot until it is released.
    pub fn observed(&self, min_observation: Duration) -> u64 {
        self.observed.observed(self.elapsed_secs(), min_observation)
    }

    /// Helper: Return the number of seconds since the creation of this history.
    fn elapsed_secs(&self) -> u64 {
        // TODO: Use coarse time for better performance. We just need 1 second level as
        // we bucket over 10 seconds.
        let elapsed = self.time.now().saturating_duration_since(self.created_at);
        elapsed.as_secs()
    }
}

impl IoObserver for BwHistory {
    fn note_read(&self, n: u64) {
        Self::note_read(self, n);
    }

    fn note_written(&self, n: u64) {
        Self::note_written(self, n);
    }
}

#[cfg(test)]
mod test {
    // @@ begin test lint list maintained by maint/add_warning @@
    #![allow(clippy::bool_assert_comparison)]
    #![allow(clippy::clone_on_copy)]
    #![allow(clippy::dbg_macro)]
    #![allow(clippy::mixed_attributes_style)]
    #![allow(clippy::print_stderr)]
    #![allow(clippy::print_stdout)]
    #![allow(clippy::single_char_pattern)]
    #![allow(clippy::unwrap_used)]
    #![allow(clippy::unchecked_time_subtraction)]
    #![allow(clippy::useless_vec)]
    #![allow(clippy::needless_pass_by_value)]
    #![allow(clippy::string_slice)] // See arti#2571
    //! <!-- @@ end test lint list maintained by maint/add_warning @@ -->

    use super::*;

    use tor_rtmock::simple_time::SimpleMockTimeProvider;

    /// Return a new history along with the mock time that drives it.
    fn new_history() -> (SimpleMockTimeProvider, BwHistory) {
        let time = SimpleMockTimeProvider::from_real();
        let history = BwHistory::new(DynTimeProvider::new(time.clone()));
        (time, history)
    }

    /// Note `n` bytes in both directions.
    fn note(history: &BwHistory, n: u64) {
        history.note_read(n);
        history.note_written(n);
    }

    /// Advance the mock time by `secs` seconds.
    fn advance(time: &SimpleMockTimeProvider, secs: u64) {
        time.advance(Duration::from_secs(secs));
    }

    #[test]
    fn empty() {
        let (time, history) = new_history();
        assert_eq!(history.observed(Duration::ZERO), 0);
        advance(&time, SECS_PER_DAY);
        assert_eq!(history.observed(Duration::ZERO), 0);
    }

    #[test]
    fn min_read_write() {
        let (time, history) = new_history();
        history.note_read(1000);
        history.note_written(500);
        advance(&time, 1);
        assert_eq!(history.observed(Duration::ZERO), 50);

        // Only one direction means nothing is observed.
        let (time, history) = new_history();
        history.note_read(1000);
        advance(&time, 1);
        assert_eq!(history.observed(Duration::ZERO), 0);
    }

    #[test]
    fn slot_boundary() {
        let (time, history) = new_history();
        advance(&time, 5);
        note(&history, 1000);
        // We haven't advance the time so current slot is still 0.
        assert_eq!(history.observed(Duration::ZERO), 0);
        advance(&time, 1);
        // We have advanced to next slot, 1000 / 10 (window of 10 secs) is 100B/sec.
        assert_eq!(history.observed(Duration::ZERO), 100);
    }

    #[test]
    fn rolling_window() {
        // 10 seconds of traffic that are not aligned on a multiple of the window.
        let (time, history) = new_history();
        advance(&time, 5);
        for _ in 0..SLOTS_PER_ROLLING_WINDOW {
            note(&history, 100);
            advance(&time, 1);
        }
        assert_eq!(history.observed(Duration::ZERO), 100);
        // The peak is remembered once the window has moved on.
        advance(&time, 30);
        assert_eq!(history.observed(Duration::ZERO), 100);

        // Two bursts within the same window.
        let (time, history) = new_history();
        note(&history, 1000);
        advance(&time, 9);
        note(&history, 1000);
        advance(&time, 1);
        assert_eq!(history.observed(Duration::ZERO), 200);

        // Two bursts that are a window apart don't add up.
        let (time, history) = new_history();
        note(&history, 1000);
        advance(&time, 10);
        note(&history, 1000);
        advance(&time, 1);
        assert_eq!(history.observed(Duration::ZERO), 100);

        // Same with a gap much longer than the window.
        let (time, history) = new_history();
        note(&history, 1000);
        advance(&time, 60 * 60);
        note(&history, 1000);
        advance(&time, 1);
        assert_eq!(history.observed(Duration::ZERO), 100);
    }

    #[test]
    fn fill_skipped() {
        // A gap longer than the window. It is not a multiple of the window so the slot
        // after the gap doesn't reuse the ring entry of the slot before it.
        let (time, history) = new_history();
        note(&history, 1000);
        advance(&time, 15);
        note(&history, 1000);
        advance(&time, 1);
        // Without emptying the skipped slots, both bursts would add up to 200B/sec.
        assert_eq!(history.observed(Duration::ZERO), 100);

        // A gap shorter than the window. Fill the slots 0 to 9 with 100 bytes each.
        let (time, history) = new_history();
        for _ in 0..SLOTS_PER_ROLLING_WINDOW {
            note(&history, 100);
            advance(&time, 1);
        }
        // We are at slot 10, skip to slot 14 and note there.
        advance(&time, 4);
        note(&history, 1000);
        advance(&time, 1);
        // The window is the slots 5 to 14 that is (5 * 100) + 1000 bytes. Without emptying
        // the skipped slots, the slots 0 to 3 would still count giving 190B/sec.
        assert_eq!(history.observed(Duration::ZERO), 150);
    }

    #[test]
    fn min_observation() {
        let (time, history) = new_history();
        note(&history, 1000);
        advance(&time, 60);
        // The current day is not old enough.
        assert_eq!(history.observed(Duration::from_secs(60 * 60)), 0);
        assert_eq!(history.observed(Duration::from_secs(60)), 0);
        assert_eq!(history.observed(Duration::from_secs(59)), 100);

        // Next day, the previous day counts whatever the age of the current one.
        advance(&time, SECS_PER_DAY);
        assert_eq!(history.observed(Duration::from_secs(60 * 60)), 100);
    }

    #[test]
    fn daily_rolling_window() {
        let (time, history) = new_history();
        note(&history, 1000);

        // Still there on the last day of the window.
        advance(&time, (DAYS_PER_DAILY_WINDOW - 1) * SECS_PER_DAY + 1);
        assert_eq!(history.observed(Duration::ZERO), 100);

        // Bye bye the day after.
        advance(&time, SECS_PER_DAY);
        assert_eq!(history.observed(Duration::ZERO), 0);

        // This reuses the entry of the first day.
        note(&history, 500);
        advance(&time, 1);
        assert_eq!(history.observed(Duration::ZERO), 50);
    }
}
