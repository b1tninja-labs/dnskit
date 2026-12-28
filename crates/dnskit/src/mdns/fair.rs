//! Who holds what of a bounded list, and which entry goes when it is full.
//!
//! Source addresses can be forged, so no rule that only counts entries for each address keeps many addresses from
//! taking the places of one. Half of a list is therefore first come, never evicted; only the other half is shared out.

use core::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use super::Provenance;

/// Who sent something: the address and the interface. The port is 5353 for every message taken in.
pub(super) type Sender = (IpAddr, u32);

pub(super) fn sender(provenance: Provenance) -> Sender {
    (provenance.source.ip(), provenance.interface)
}

/// The entries of one sender: how many, and those that may be evicted.
#[derive(Default)]
struct Held {
    count: usize,
    open: BTreeSet<(Reverse<usize>, u64)>,
}

impl Held {
    /// The entry to go first: one with the fewest other senders, the newest.
    fn victim(&self) -> Option<(Reverse<usize>, u64)> {
        self.open.last().copied()
    }
}

/// The index of a list's entries by sender. Each entry has a number, larger the later it was listed; `others` is how
/// many senders it has beside the one it is charged to.
pub(super) struct Ledger {
    held: BTreeMap<Sender, Held>,
    /// One per sender with an entry that may go, the one to take from last.
    rank: BTreeSet<(usize, Reverse<usize>, u64, Sender)>,
    protected: usize,
    quota: usize,
}

impl Ledger {
    pub(super) fn new(limit: usize) -> Self {
        Self {
            held: BTreeMap::new(),
            rank: BTreeSet::new(),
            protected: 0,
            quota: limit / 2,
        }
    }

    /// Take a protected place for a new entry, if one is free.
    pub(super) fn protect(&mut self) -> bool {
        let free = self.protected < self.quota;
        self.protected += usize::from(free);
        free
    }

    /// Give back the place of a protected entry that left the list.
    pub(super) fn release(&mut self, protected: bool) {
        self.protected = self.protected.saturating_sub(usize::from(protected));
    }

    pub(super) fn add(&mut self, from: Sender, id: u64, others: usize, protected: bool) {
        self.change(from, |held| {
            held.count += 1;
            if !protected {
                held.open.insert((Reverse(others), id));
            }
        });
    }

    pub(super) fn remove(&mut self, from: Sender, id: u64, others: usize) {
        self.change(from, |held| {
            held.count = held.count.saturating_sub(1);
            held.open.remove(&(Reverse(others), id));
        });
    }

    fn change(&mut self, from: Sender, edit: impl FnOnce(&mut Held)) {
        let held = self.held.entry(from).or_default();
        if let Some((others, id)) = held.victim() {
            self.rank.remove(&(held.count, others, id, from));
        }
        edit(held);
        if let Some((others, id)) = held.victim() {
            self.rank.insert((held.count, others, id, from));
        }
        if held.count == 0 {
            self.held.remove(&from);
        }
    }

    /// The entry to drop for a new one from `newcomer`: of the sender that holds the most and has one that may go,
    /// when that leaves it no fewer than `newcomer` then has.
    pub(super) fn victim(&self, newcomer: Sender) -> Option<u64> {
        let mine = self.held.get(&newcomer).map_or(0, |held| held.count);
        let &(count, _, id, _) = self.rank.last()?;
        (count > mine + 1).then_some(id)
    }
}
