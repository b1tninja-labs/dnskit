//! The records of one name and type, from every host that answers.

use std::net::SocketAddr;
use std::time::Duration;

use super::engine::{self, Bounded, Engine, sourced};
use super::{Accepted, Datagram, Error, Ignore, Link, Negative, Options, Outgoing, Provenance};
use crate::wire::{Name, Rdata, Record, Type};

/// The most names a chain of CNAME records is followed through, the one asked for included.
const MAX_ALIASES: usize = 8;

/// A record and where it came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    /// The record, the cache-flush bit taken off its class.
    pub record: Record,
    /// Where it came from.
    pub provenance: Provenance,
}

sourced!(Found);

/// A one-shot query for the records of a name, such as the addresses of `host.local` (RFC 6762 5.1).
pub struct OneShot {
    engine: Engine,
    name: Name,
    qtype: Type,
    found: Bounded<Found>,
    negatives: Bounded<Negative>,
}

impl OneShot {
    /// Prepare the query. Nothing is sent until [`OneShot::start`].
    ///
    /// # Errors
    /// [`Error::NotLinkLocal`] for a name that multicast DNS does not serve, [`Error::NotUtf8`] for a label that is not
    /// UTF-8, [`Error::InvalidQtype`] for 0, OPT, TKEY, TSIG, IXFR and AXFR.
    pub fn new(name: Name, qtype: Type, options: Options) -> Result<Self, Error> {
        engine::askable(&name)?;
        if matches!(qtype.0, 0 | 41 | 249..=252) {
            return Err(Error::InvalidQtype(qtype));
        }
        let mut engine = Engine::new(options);
        engine.add(name.clone(), qtype);
        let found = Bounded::new(engine.max_results());
        let negatives = Bounded::new(engine.max_results());
        Ok(Self {
            engine,
            name,
            qtype,
            found,
            negatives,
        })
    }

    /// The query for each link. Calling it again sends it again.
    pub fn start(&mut self, links: &[Link], now: Duration) -> Vec<Outgoing> {
        self.engine.send_all(links, now)
    }

    /// Take in a datagram. `now` is on the same clock as the one given to [`OneShot::start`].
    ///
    /// # Errors
    /// [`Ignore`] says why the datagram was dropped.
    pub fn receive(&mut self, datagram: &Datagram<'_>, now: Duration) -> Result<Accepted, Ignore> {
        let inbound = self.engine.receive(datagram, now)?;
        Ok(inbound.deliver(|records, from| self.take(records, from)))
    }

    /// Take in the answer to a TCP query [`OneShot::receive`] asked for.
    ///
    /// # Errors
    /// [`Ignore`] says why the message was dropped.
    pub fn receive_tcp(
        &mut self,
        message: &[u8],
        peer: SocketAddr,
        interface: u32,
        now: Duration,
    ) -> Result<(), Ignore> {
        let inbound = self.engine.receive_tcp(message, peer, interface, now)?;
        inbound.deliver(|records, from| self.take(records, from));
        Ok(())
    }

    /// The name asked for and, when a CNAME record was not what was asked for, the targets the CNAME records heard on
    /// `interface` lead to, those in `records` included.
    fn aliases(&self, records: &[Record], interface: u32) -> Vec<Name> {
        let mut names = vec![self.name.clone()];
        if self.qtype == Type::CNAME {
            return names;
        }
        let mut at = 0;
        while let Some(owner) = names.get(at).cloned() {
            let heard = self
                .found
                .items
                .iter()
                .filter(|f| f.provenance.interface == interface)
                .map(|f| &f.record);
            for record in heard.chain(records.iter().filter(|r| r.ttl.get() != 0)) {
                if let Rdata::Cname(target) = &record.rdata {
                    if record.name == owner && names.len() < MAX_ALIASES && !names.contains(target)
                    {
                        names.push(target.clone());
                    }
                }
            }
            at += 1;
        }
        names
    }

    fn take(&mut self, records: &[Record], provenance: Provenance) {
        let names = self.aliases(records, provenance.interface);
        for record in records {
            if record.name == self.name {
                if let Some(negative) = Negative::read(record, provenance) {
                    negative.keep(&mut self.negatives);
                }
            }
            let wanted = self.qtype == Type::ANY
                || record.rtype() == self.qtype
                || record.rtype() == Type::CNAME;
            let withdrawn = record.ttl.get() == 0;
            // A goodbye is read whatever it is for: the CNAME that led there may be gone already.
            if !wanted || !(withdrawn || names.contains(&record.name)) {
                continue;
            }
            let found = Found {
                record: record.clone(),
                provenance,
            };
            self.found.update(found, withdrawn, |a, b| {
                a.provenance.interface == b.provenance.interface
                    && a.record.name == b.record.name
                    && a.record.rdata == b.record.rdata
            });
        }
    }

    /// What was found, in the order it arrived. The same data from a second sender is listed once, under the first.
    /// Unless CNAME was asked for, the records at the target of a CNAME are listed too, under the target's name.
    ///
    /// A goodbye (RFC 6762 10.1) takes back only what its own sender said. When the list is full, a sender that holds
    /// less of it than another takes a place from that other.
    #[must_use]
    pub fn records(&self) -> &[Found] {
        &self.found.items
    }

    /// What NSEC records say the name does not have, in the order it arrived.
    #[must_use]
    pub fn negatives(&self) -> &[Negative] {
        &self.negatives.items
    }

    /// How many records and negative answers were left out because a list was full.
    #[must_use]
    pub fn dropped(&self) -> usize {
        self.found.dropped.saturating_add(self.negatives.dropped)
    }
}
