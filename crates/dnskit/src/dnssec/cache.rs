//! The caches of a validator: validated zone and delegation results bounded in number and capped in time, and the
//! memory of recent failures.
//!
//! The library has no clock: every time here is the monotonic `Duration` the caller passes, like the stub resolver's,
//! and for what rests on signatures the Unix time that goes with it.
//!
//! The monotonic time must not go back and must advance with real time: an entry stored at a later monotonic time than
//! the one it is read at was stored by another clock and counts as expired, and a caller that passes the same `now`
//! every time (zero, say) gets entries that never expire by it. A validated entry also carries the Unix time it must
//! be gone by, so that a jump of the wall clock ahead of the monotonic one cannot keep what a signature no longer
//! backs (RFC 4035 5.3.3; RFC 4034 3.1.5 for the expiration).

use std::collections::BTreeMap;
use std::time::Duration;

use crate::wire::Name;

use crate::dnssec::chain::BogusReason;

/// What is known of when an entry was stored and when it goes.
#[derive(Debug, Clone)]
struct Held<V> {
    value: V,
    /// The monotonic time it goes at.
    expires: Duration,
    /// The monotonic time it was stored at.
    stored: Duration,
    /// The Unix time it was stored at, and the Unix time it goes at.
    stored_unix: u64,
    expires_unix: u64,
}

/// A cache of values by name that expire. Bounded: at capacity the entry that expires soonest makes room.
#[derive(Debug, Clone)]
pub(crate) struct TtlCache<V> {
    entries: BTreeMap<Name, Held<V>>,
    capacity: usize,
}

impl<V> TtlCache<V> {
    pub(crate) const fn new(capacity: usize) -> Self {
        Self {
            entries: BTreeMap::new(),
            capacity,
        }
    }

    /// The value and the whole seconds it has left, if it has not expired by `now` and `unix`. An entry stored at a
    /// later monotonic or Unix time than these has not expired but cannot be trusted either, and is not returned.
    pub(crate) fn get(&self, key: &Name, now: Duration, unix: u64) -> Option<(&V, u32)> {
        let e = self.entries.get(key)?;
        if now < e.stored || unix < e.stored_unix {
            return None;
        }
        let left = e.expires.checked_sub(now).filter(|d| !d.is_zero())?;
        let left_unix = e.expires_unix.checked_sub(unix).filter(|s| *s > 0)?;
        let left = left.as_secs().min(left_unix);
        Some((&e.value, u32::try_from(left).unwrap_or(u32::MAX)))
    }

    /// Keep `value` for `ttl` seconds, at most `max`, counted from `now` and from Unix time `unix`. A TTL of zero is
    /// not kept.
    pub(crate) fn insert(
        &mut self,
        key: Name,
        value: V,
        ttl: u32,
        now: Duration,
        unix: u64,
        max: Duration,
    ) {
        let held = Duration::from_secs(u64::from(ttl)).min(max);
        if held.is_zero() || self.capacity == 0 {
            return;
        }
        if !self.entries.contains_key(&key) && self.entries.len() >= self.capacity {
            self.entries
                .retain(|_, e| e.expires > now && e.stored <= now && e.stored_unix <= unix);
        }
        if !self.entries.contains_key(&key) && self.entries.len() >= self.capacity {
            let soonest = self
                .entries
                .iter()
                .min_by_key(|(_, e)| e.expires)
                .map(|(k, _)| k.clone());
            if let Some(k) = soonest {
                self.entries.remove(&k);
            }
        }
        self.entries.insert(
            key,
            Held {
                value,
                expires: now.saturating_add(held),
                stored: now,
                stored_unix: unix,
                expires_unix: unix.saturating_add(held.as_secs()),
            },
        );
    }

    pub(crate) fn clear(&mut self) {
        self.entries.clear();
    }

    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }
}

/// What is remembered of one failure.
#[derive(Debug, Clone)]
struct Remembered {
    reason: BogusReason,
    /// When it was remembered, on the caller's monotonic clock.
    at: Duration,
    expires: Duration,
    held: Duration,
}

/// The memory of validation failures, by question (RFC 9520 3.4, RFC 4035 4.7): while an entry lives the question is
/// not asked again and the same failure is reported. The time grows by doubling with repeated failures, from `first`
/// to at most `max` (RFC 9520 3.2: at least one second, at most five minutes).
#[derive(Debug, Clone)]
pub(crate) struct FailureMemory<K> {
    entries: BTreeMap<K, Remembered>,
    first: Duration,
    max: Duration,
    capacity: usize,
}

impl<K: Ord + Clone> FailureMemory<K> {
    pub(crate) fn new(first: Duration, max: Duration, capacity: usize) -> Self {
        // RFC 9520 3.2 forbids over five minutes; the floor of one second keeps an entry from being a no-op.
        let max = max.min(Duration::from_secs(300));
        let first = first.max(Duration::from_secs(1)).min(max);
        Self {
            entries: BTreeMap::new(),
            first,
            max,
            capacity,
        }
    }

    /// The failure remembered for `key` that has not expired by `now`.
    pub(crate) fn recall(&self, key: &K, now: Duration) -> Option<&BogusReason> {
        self.entries
            .get(key)
            .filter(|r| r.at <= now && now < r.expires)
            .map(|r| &r.reason)
    }

    /// Remember a failure of a validation that began at `started` and ended at `now`. A failure soon after an entry
    /// expired doubles its time; one long after starts again at `first`; one that was under way while the entry
    /// was made does not extend it.
    pub(crate) fn remember(
        &mut self,
        key: K,
        reason: BogusReason,
        started: Duration,
        now: Duration,
    ) {
        if self.capacity == 0 {
            return;
        }
        let held = match self.entries.get(&key).filter(|r| r.at <= started) {
            Some(r) if started < r.expires => r.held,
            Some(r) if started.saturating_sub(r.expires) <= self.max => r.held.saturating_mul(2),
            _ => self.first,
        }
        .min(self.max);
        if !self.entries.contains_key(&key) && self.entries.len() >= self.capacity {
            let oldest = self
                .entries
                .iter()
                .min_by_key(|(_, r)| r.expires)
                .map(|(k, _)| k.clone());
            if let Some(k) = oldest {
                self.entries.remove(&k);
            }
        }
        self.entries.insert(
            key,
            Remembered {
                reason,
                at: now,
                expires: now.saturating_add(held),
                held,
            },
        );
    }

    /// Forget `key`: it validated.
    pub(crate) fn forget(&mut self, key: &K) {
        self.entries.remove(key);
    }

    pub(crate) fn clear(&mut self) {
        self.entries.clear();
    }

    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn n(s: &str) -> Name {
        Name::from_dotted(s).unwrap()
    }

    fn secs(s: u64) -> Duration {
        Duration::from_secs(s)
    }

    #[test]
    fn entries_expire_and_report_the_time_left() {
        let mut c = TtlCache::new(4);
        c.insert(n("a"), 1, 100, secs(10), 10, secs(1000));
        assert_eq!(c.get(&n("A"), secs(10), 10), Some((&1, 100)));
        assert_eq!(c.get(&n("a"), secs(60), 60), Some((&1, 50)));
        assert_eq!(c.get(&n("a"), secs(110), 110), None);
    }

    #[test]
    fn an_entry_is_gone_when_the_unix_time_passes_it_whatever_the_monotonic_clock_says() {
        let mut c = TtlCache::new(4);
        c.insert(n("a"), 1, 100, secs(0), 1000, secs(1000));
        assert_eq!(c.get(&n("a"), secs(10), 1010), Some((&1, 90)));
        // Ten monotonic seconds, five thousand Unix ones.
        assert_eq!(c.get(&n("a"), secs(10), 6000), None);
        // The Unix time before the entry was stored.
        assert_eq!(c.get(&n("a"), secs(10), 900), None);
    }

    /// An entry stored at monotonic zero and Unix time 1000 for a hundred seconds.
    fn held() -> (TtlCache<u8>, Name) {
        let mut c = TtlCache::new(4);
        let k = n("ex.");
        c.insert(k.clone(), 1, 100, secs(0), 1000, secs(1000));
        (c, k)
    }

    #[test]
    fn what_is_left_is_the_lesser_of_the_two_clocks() {
        let (c, k) = held();
        assert_eq!(c.get(&k, secs(10), 1080), Some((&1, 20)));
    }

    #[test]
    fn an_entry_is_gone_at_its_unix_expiry_not_after_it() {
        let (c, k) = held();
        assert_eq!(c.get(&k, secs(10), 1100), None);
    }

    #[test]
    fn an_entry_stored_at_a_later_monotonic_time_is_expired() {
        let mut c = TtlCache::new(4);
        c.insert(n("a"), 1, 100, secs(50), 1000, secs(1000));
        assert!(c.get(&n("a"), secs(50), 1000).is_some());
        assert_eq!(c.get(&n("a"), secs(10), 1000), None);
    }

    #[test]
    fn a_failure_remembered_at_a_later_time_is_not_recalled() {
        let mut m: FailureMemory<u8> = FailureMemory::new(secs(5), secs(300), 8);
        m.remember(1, BogusReason::CnameLoop, secs(100), secs(100));
        assert!(m.recall(&1, secs(101)).is_some());
        assert!(m.recall(&1, secs(50)).is_none());
    }

    #[test]
    fn the_ttl_is_capped_and_zero_is_not_kept() {
        let mut c = TtlCache::new(4);
        c.insert(n("a"), 1, 100_000, secs(0), 0, secs(60));
        assert_eq!(c.get(&n("a"), secs(0), 0), Some((&1, 60)));
        c.insert(n("b"), 2, 0, secs(0), 0, secs(60));
        assert_eq!(c.get(&n("b"), secs(0), 0), None);
        assert_eq!(c.len(), 1);
    }

    #[test]
    fn the_cache_is_bounded_and_drops_the_entry_that_expires_soonest() {
        let mut c = TtlCache::new(2);
        c.insert(n("a"), 1, 50, secs(0), 0, secs(1000));
        c.insert(n("b"), 2, 10, secs(0), 0, secs(1000));
        c.insert(n("c"), 3, 99, secs(1), 1, secs(1000));
        assert_eq!(c.len(), 2);
        assert!(
            c.get(&n("b"), secs(1), 1).is_none(),
            "b expires first and made room"
        );
        assert!(c.get(&n("a"), secs(1), 1).is_some() && c.get(&n("c"), secs(1), 1).is_some());
    }

    #[test]
    fn failures_are_remembered_with_a_doubling_time_up_to_five_minutes() {
        let mut m: FailureMemory<u8> = FailureMemory::new(secs(5), secs(300), 8);
        let why = BogusReason::CnameLoop;
        m.remember(1, why.clone(), secs(0), secs(0));
        assert_eq!(m.recall(&1, secs(4)), Some(&why));
        assert_eq!(m.recall(&1, secs(5)), None);
        // Failing again soon after the entry expired doubles the time.
        m.remember(1, why.clone(), secs(6), secs(6));
        assert!(m.recall(&1, secs(15)).is_some());
        assert!(m.recall(&1, secs(16)).is_none());
        // And never beyond five minutes: 5, 10, 20, 40, 80, 160, then 300 for good.
        let mut m: FailureMemory<u8> = FailureMemory::new(secs(5), secs(300), 8);
        let (mut t, mut times) = (0, Vec::new());
        for _ in 0..9 {
            m.remember(1, why.clone(), secs(t), secs(t));
            let mut end = t;
            while m.recall(&1, secs(end)).is_some() {
                end += 1;
            }
            times.push(end - t);
            t = end + 1;
        }
        assert_eq!(times, vec![5, 10, 20, 40, 80, 160, 300, 300, 300]);
    }

    #[test]
    fn a_failure_long_after_the_last_starts_again() {
        let mut m: FailureMemory<u8> = FailureMemory::new(secs(5), secs(300), 8);
        m.remember(1, BogusReason::CnameLoop, secs(0), secs(0));
        m.remember(1, BogusReason::CnameLoop, secs(1000), secs(1000));
        assert!(m.recall(&1, secs(1004)).is_some());
        assert!(m.recall(&1, secs(1005)).is_none());
    }

    #[test]
    fn success_forgets_the_failure() {
        let mut m: FailureMemory<u8> = FailureMemory::new(secs(5), secs(300), 8);
        m.remember(1, BogusReason::CnameLoop, secs(0), secs(0));
        m.forget(&1);
        assert!(m.recall(&1, secs(1)).is_none());
        assert_eq!(m.len(), 0);
    }

    #[test]
    fn the_floor_is_one_second_and_the_ceiling_five_minutes() {
        let mut m: FailureMemory<u8> = FailureMemory::new(Duration::ZERO, secs(9999), 8);
        m.remember(1, BogusReason::CnameLoop, secs(0), secs(0));
        assert!(m.recall(&1, Duration::from_millis(999)).is_some());
        assert!(m.recall(&1, secs(1)).is_none());
    }
}
