//! The records a continuous query is watching: their lifetimes (RFC 6762 5.2, 10.1, 10.2) in a bounded space.
//!
//! Each record remembers every sender of it, up to eight, and for each how long that sender said it lasts. The record
//! lasts as long as the longest of them, so that one host saying a shorter time, or goodbye, takes back only what it
//! said itself. The one thing the protocol lets any host do to another's records is the cache-flush bit (10.2).

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use super::fair::{Ledger, sender};
use super::{Family, Provenance};
use crate::wire::{Name, Record, Type};

/// How long a goodbye or a cache flush leaves a record (RFC 6762 10.1, 10.2).
const GRACE: Duration = Duration::from_secs(1);
/// The most senders remembered for one record.
const MAX_HOLDERS: usize = 8;
/// The maintenance queries for one lifetime, at 80, 85, 90 and 95 percent of it (RFC 6762 5.2).
const STEPS: u8 = 4;

/// The records of one name and type heard on one interface.
type Key = (Name, u16, u32);

/// What one sender said of one record.
#[derive(Debug, Clone)]
struct Holder {
    provenance: Provenance,
    received: Duration,
    ttl: Duration,
    expires: Duration,
    /// A goodbye or a flush is running out.
    leaving: bool,
}

/// A record in the cache.
#[derive(Debug, Clone)]
pub(super) struct Entry {
    /// Class IN, the cache-flush bit off.
    pub(super) record: Record,
    interface: u32,
    /// Never empty; the first is the one the record is charged to and listed under.
    holders: Vec<Holder>,
    /// It has had more senders than are remembered.
    overflowed: bool,
    protected: bool,
    /// The last sender of it set the cache-flush bit.
    pub(super) unique: bool,
    /// How many maintenance queries have gone for the present lifetime, over IPv4 and over IPv6.
    steps: [u8; 2],
}

impl Entry {
    pub(super) fn provenance(&self) -> Option<Provenance> {
        self.holders.first().map(|h| h.provenance)
    }

    /// The first sender that still holds the record at `now`.
    pub(super) fn provenance_at(&self, now: Duration) -> Option<Provenance> {
        let held = self.holders.iter().find(|h| h.expires > now);
        held.map(|h| h.provenance)
    }

    /// The holder that keeps the record longest.
    fn longest(&self) -> Option<&Holder> {
        self.holders.iter().max_by_key(|h| h.expires)
    }

    pub(super) fn expires(&self) -> Duration {
        self.longest().map_or(Duration::ZERO, |h| h.expires)
    }

    /// The time left and the lifetime it is left of (RFC 6762 7.1); `None` once it is on its way out.
    pub(super) fn remaining(&self, now: Duration) -> Option<(Duration, Duration)> {
        let h = self.longest().filter(|h| !h.leaving)?;
        Some((h.expires.saturating_sub(now), h.ttl))
    }

    /// When the next maintenance query over `family` for this record is due, `jitter` thousandths of its life added.
    pub(super) fn maintenance(&self, jitter: u32, family: Family) -> Option<Duration> {
        let h = self.longest().filter(|h| !h.leaving)?;
        let steps = self.steps[family as usize];
        (steps < STEPS).then(|| {
            let permille = 800 + 50 * u32::from(steps) + jitter;
            h.received + h.ttl * permille / 1000
        })
    }

    /// Count every maintenance query over `family` due by `now` as sent.
    pub(super) fn asked(&mut self, jitter: u32, family: Family, now: Duration) {
        while self.maintenance(jitter, family).is_some_and(|at| at <= now) {
            self.steps[family as usize] += 1;
        }
    }
}

/// A record heard, as the cache takes it in.
pub(super) struct Heard {
    /// Class IN, the cache-flush bit off.
    pub(super) record: Record,
    pub(super) flush: bool,
    /// Zero for a goodbye.
    pub(super) ttl: Duration,
    pub(super) provenance: Provenance,
}

/// A bounded set of records. A full one makes room as [`super::fair`] says.
pub(super) struct Cache {
    /// By number, which is the order of arrival.
    entries: BTreeMap<u64, Entry>,
    sets: BTreeMap<Key, Vec<u64>>,
    ledger: Ledger,
    next: u64,
    limit: usize,
    pub(super) dropped: usize,
}

fn key(record: &Record, interface: u32) -> Key {
    (record.name.clone(), record.rtype().0, interface)
}

/// A record that many hosts share, whatever a sender's cache-flush bit says: the PTR records of DNS-SD (RFC 6762 8.3),
/// on which the bit MUST NOT be set (10.2).
pub(super) fn shared(name: &Name, rtype: Type) -> bool {
    rtype == Type::PTR
        && name
            .labels()
            .any(|l| l.eq_ignore_ascii_case(b"_tcp") || l.eq_ignore_ascii_case(b"_udp"))
}

impl Cache {
    pub(super) fn new(limit: usize) -> Self {
        Self {
            entries: BTreeMap::new(),
            sets: BTreeMap::new(),
            ledger: Ledger::new(limit),
            next: 0,
            limit,
            dropped: 0,
        }
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = &Entry> {
        self.entries.values()
    }

    /// The records of `name` on `interface` of type `qtype`, or of every type for ANY, and its CNAME records.
    pub(super) fn answers<'a>(
        &'a self,
        name: &'a Name,
        qtype: Type,
        interface: u32,
    ) -> impl Iterator<Item = u64> + 'a {
        let any = qtype == Type::ANY;
        let types = if any {
            vec![(0, u16::MAX)]
        } else if qtype == Type::CNAME {
            vec![(qtype.0, qtype.0)]
        } else {
            vec![(qtype.0, qtype.0), (Type::CNAME.0, Type::CNAME.0)]
        };
        types.into_iter().flat_map(move |(low, high)| {
            self.sets
                .range((name.clone(), low, 0)..=(name.clone(), high, u32::MAX))
                .filter(move |(k, _)| k.2 == interface)
                .flat_map(|(_, ids)| ids.iter().copied())
        })
    }

    pub(super) fn get(&self, id: u64) -> Option<&Entry> {
        self.entries.get(&id)
    }

    pub(super) fn get_mut(&mut self, id: u64) -> Option<&mut Entry> {
        self.entries.get_mut(&id)
    }

    /// Change the holders of one entry, keeping the ledger in step. An entry left with none goes.
    fn change(&mut self, id: u64, edit: impl FnOnce(&mut Entry)) {
        let Some(entry) = self.entries.get_mut(&id) else {
            return;
        };
        let before = entry.provenance().map(sender);
        let others = entry.holders.len().saturating_sub(1);
        let expired = entry.expires();
        edit(entry);
        if entry.expires() != expired {
            entry.steps = [0; 2];
        }
        if let Some(before) = before {
            self.ledger.remove(before, id, others);
        }
        match entry.provenance() {
            Some(now) => {
                let others = entry.holders.len() - 1;
                self.ledger.add(sender(now), id, others, entry.protected);
            }
            None => self.forget(id),
        }
    }

    /// Take out an entry that the ledger no longer counts.
    fn forget(&mut self, id: u64) {
        let Some(entry) = self.entries.remove(&id) else {
            return;
        };
        self.ledger.release(entry.protected);
        let key = key(&entry.record, entry.interface);
        if let Some(ids) = self.sets.get_mut(&key) {
            ids.retain(|&other| other != id);
            if ids.is_empty() {
                self.sets.remove(&key);
            }
        }
    }

    fn remove(&mut self, id: u64) {
        self.change(id, |entry| entry.holders.clear());
    }

    /// Drop what has run out, and the senders of a record that have.
    pub(super) fn expire(&mut self, now: Duration) {
        let ids: Vec<u64> = self
            .entries
            .iter()
            .filter(|(_, e)| e.holders.iter().any(|h| h.expires <= now))
            .map(|(&id, _)| id)
            .collect();
        for id in ids {
            self.change(id, |e| e.holders.retain(|h| h.expires > now));
        }
    }

    /// Keep only the records `keep` wants.
    pub(super) fn retain(&mut self, keep: impl Fn(&Record, u32) -> bool) {
        let ids: Vec<u64> = self
            .entries
            .iter()
            .filter(|(_, e)| !e.provenance().is_some_and(|p| keep(&e.record, p.interface)))
            .map(|(&id, _)| id)
            .collect();
        for id in ids {
            self.remove(id);
        }
    }

    /// Take in the records of one message.
    pub(super) fn hear(&mut self, records: Vec<Heard>, now: Duration) {
        // A cache-flush bit (RFC 6762 10.2) ends, in a second, all of its name and type heard more than a second ago,
        // whoever sent it. What this message or another in the last second says stays.
        let mut flushed = BTreeSet::new();
        for heard in &records {
            let record = &heard.record;
            if !heard.flush || shared(&record.name, record.rtype()) {
                continue;
            }
            let key = key(record, heard.provenance.interface);
            if !flushed.insert(key.clone()) {
                continue;
            }
            for id in self.sets.get(&key).cloned().unwrap_or_default() {
                self.change(id, |e| {
                    for h in &mut e.holders {
                        if now.saturating_sub(h.received) > GRACE {
                            h.expires = h.expires.min(now + GRACE);
                            h.leaving = true;
                        }
                    }
                });
            }
        }
        for heard in records {
            self.take(heard, now);
        }
    }

    fn take(&mut self, heard: Heard, now: Duration) {
        let Heard {
            record,
            flush,
            ttl,
            provenance,
        } = heard;
        let from = sender(provenance);
        let have = self
            .sets
            .get(&key(&record, provenance.interface))
            .into_iter()
            .flatten()
            .copied()
            .find(|id| {
                let entry = self.entries.get(id);
                entry.is_some_and(|e| e.record.rdata == record.rdata)
            });
        if ttl.is_zero() {
            if let Some(id) = have {
                self.goodbye(id, provenance, now);
            }
            return;
        }
        let holder = Holder {
            provenance,
            received: now,
            ttl,
            expires: now + ttl,
            leaving: false,
        };
        if let Some(id) = have {
            self.change(id, |e| {
                e.unique = flush;
                if let Some(h) = e.holders.iter_mut().find(|h| sender(h.provenance) == from) {
                    *h = holder;
                } else if e.holders.len() < MAX_HOLDERS {
                    e.holders.push(holder);
                } else {
                    // The one that would let go first gives up its place, never the one the record is charged to.
                    e.overflowed = true;
                    let first = e.holders.iter_mut().skip(1).min_by_key(|h| h.expires);
                    if let Some(h) = first.filter(|h| h.expires < holder.expires) {
                        *h = holder;
                    }
                }
            });
            return;
        }
        if self.entries.len() >= self.limit {
            self.dropped = self.dropped.saturating_add(1);
            let Some(victim) = self.ledger.victim(from) else {
                return;
            };
            self.remove(victim);
        }
        let id = self.next;
        self.next += 1;
        let protected = self.ledger.protect();
        self.ledger.add(from, id, 0, protected);
        self.sets
            .entry(key(&record, provenance.interface))
            .or_default()
            .push(id);
        let entry = Entry {
            record,
            interface: provenance.interface,
            holders: vec![holder],
            overflowed: false,
            protected,
            unique: flush,
            steps: [0; 2],
        };
        self.entries.insert(id, entry);
    }

    /// A TTL of zero (RFC 6762 10.1): the sender takes back what it said, and a record nobody else holds goes in a
    /// second.
    fn goodbye(&mut self, id: u64, from: Provenance, now: Duration) {
        self.change(id, |e| {
            let said = |h: &Holder| sender(h.provenance) == sender(from);
            if e.holders.iter().any(|h| !said(h)) {
                e.holders.retain(|h| !said(h));
            } else if !e.overflowed {
                // Its own word again does not put the end off.
                for h in &mut e.holders {
                    h.expires = h.expires.min(now + GRACE);
                    h.leaving = true;
                }
            }
        });
    }
}
