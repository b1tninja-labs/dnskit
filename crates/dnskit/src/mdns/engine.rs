//! What every lookup shares: the questions it has sent, the checks a message has to pass, and the bounded lists the
//! results are kept in.

use std::net::{IpAddr, SocketAddr, SocketAddrV6};
use std::time::Duration;

use super::fair::{Ledger, sender};
use super::{
    Accepted, Datagram, Error, Family, GROUP_V4, GROUP_V6, Ignore, Link, MAX_DATAGRAM, Options,
    Outgoing, PORT, Protocol, Provenance, SourcePort, Transport, question_class, record_class,
};
use crate::client::SpecialUse;
use crate::wire::{
    Class, EncodeOptions, Header, Message, Name, Opcode, Question, Rcode, Record, Type,
    peek_question,
};

/// The most TCP retries one lookup asks for between two sends of a question, all peers together.
const MAX_RETRIES: usize = 64;
/// The most of them for one peer address.
const MAX_RETRIES_PER_PEER: usize = 4;
/// The most senders remembered for one result beside the first.
const MAX_OTHER_SENDERS: usize = 7;

/// A question and where and when it was last sent.
struct Asked {
    name: Name,
    qtype: Type,
    sent: Vec<(Link, Duration)>,
}

/// A TCP retry asked for. It stays after it is answered, so that the answer does not earn the peer another.
struct Retry {
    peer: IpAddr,
    interface: u32,
    question: usize,
    at: Duration,
    answered: bool,
}

pub(super) struct Engine {
    options: Options,
    asked: Vec<Asked>,
    retries: Vec<Retry>,
}

/// What passed the checks.
pub(super) enum Inbound {
    Response(Message, Provenance),
    Truncated(Outgoing),
}

impl Inbound {
    /// Hand the records to `take` and say what to tell the caller.
    pub(super) fn deliver(self, take: impl FnOnce(&[Record], Provenance)) -> Accepted {
        match self {
            Self::Truncated(query) => Accepted::Truncated(query),
            Self::Response(message, provenance) => {
                take(&records(message), provenance);
                Accepted::Records
            }
        }
    }
}

/// The answer and additional records of class IN, the cache-flush bit taken off.
pub(super) fn records(message: Message) -> Vec<Record> {
    message
        .answers
        .into_iter()
        .chain(message.additional)
        .filter_map(|mut record| {
            let (class, _) = record_class(&record);
            (class == Class::IN && record.rtype() != Type::OPT).then(|| {
                record.class = class;
                record
            })
        })
        .collect()
}

/// Refuse a name that is not asked over multicast, or that is not UTF-8 (RFC 6762 16).
pub(super) fn askable(name: &Name) -> Result<(), Error> {
    if SpecialUse::of(name) != Some(SpecialUse::Local) {
        Err(Error::NotLinkLocal)
    } else if name.labels().any(|l| core::str::from_utf8(l).is_err()) {
        Err(Error::NotUtf8)
    } else {
        Ok(())
    }
}

pub(super) fn family(address: IpAddr) -> Family {
    if address.to_canonical().is_ipv4() {
        Family::V4
    } else {
        Family::V6
    }
}

/// The one place a received message is decoded. The lenient decoding of row `mdns.rdata` belongs here.
pub(super) fn decode(payload: &[u8]) -> Result<Message, Ignore> {
    let message = Message::decode_mdns(payload).map_err(Ignore::Malformed)?;
    // The header's four bits were checked already: an OPT record holds the upper eight (RFC 6762 18.11).
    if message.rcode() == Rcode::NOERROR {
        Ok(message)
    } else {
        Err(Ignore::Rcode)
    }
}

/// QR, OPCODE and RCODE: a message that is not a successful response to a standard query is ignored.
pub(super) fn check_header(payload: &[u8]) -> Result<Header, Ignore> {
    let (header, _) = Header::decode(payload).map_err(Ignore::Malformed)?;
    if !header.qr {
        Err(Ignore::Query)
    } else if header.opcode != Opcode::QUERY {
        Err(Ignore::Opcode)
    } else if header.rcode != Rcode::NOERROR {
        Err(Ignore::Rcode)
    } else {
        Ok(header)
    }
}

impl Engine {
    pub(super) fn new(options: Options) -> Self {
        Self {
            options,
            asked: Vec::new(),
            retries: Vec::new(),
        }
    }

    pub(super) fn max_results(&self) -> usize {
        self.options.max_results
    }

    /// Add a question, to be sent by [`Engine::send`]. One already there is not added again, so that a reply finds
    /// every link it was sent on.
    pub(super) fn add(&mut self, name: Name, qtype: Type) -> usize {
        let same = |a: &Asked| a.qtype == qtype && a.name == name;
        if let Some(index) = self.asked.iter().position(same) {
            return index;
        }
        self.asked.push(Asked {
            name,
            qtype,
            sent: Vec::new(),
        });
        self.asked.len() - 1
    }

    /// Whether `name` and `qtype` have been sent on `interface`.
    pub(super) fn was_asked(&self, name: &Name, qtype: Type, interface: u32) -> bool {
        self.asked.iter().any(|a| {
            a.qtype == qtype
                && a.name == *name
                && a.sent.iter().any(|(l, _)| l.interface == interface)
        })
    }

    /// The links anything has been sent on, on `interface`.
    pub(super) fn links_on(&self, interface: u32) -> Vec<Link> {
        let mut links: Vec<Link> = Vec::new();
        for (link, _) in self.asked.iter().flat_map(|a| &a.sent) {
            if link.interface == interface && !links.contains(link) {
                links.push(*link);
            }
        }
        links
    }

    fn payload(&self, index: usize) -> Option<Vec<u8>> {
        let asked = self.asked.get(index)?;
        let message = Message {
            header: Header {
                id: self.options.id,
                ..Header::default()
            },
            questions: vec![Question {
                name: asked.name.clone(),
                qtype: asked.qtype,
                qclass: Class::IN,
            }],
            ..Message::default()
        };
        Some(message.encode(&EncodeOptions::default()).ok()?.bytes)
    }

    /// The query for one question on each of `links`, remembered as sent at `now`.
    pub(super) fn send(&mut self, index: usize, links: &[Link], now: Duration) -> Vec<Outgoing> {
        let Some(payload) = self.payload(index) else {
            return Vec::new();
        };
        let Some(asked) = self.asked.get_mut(index) else {
            return Vec::new();
        };
        // Asking again allows one more TCP retry for each peer.
        self.retries
            .retain(|r| r.question != index || links.iter().all(|l| l.interface != r.interface));
        links
            .iter()
            .map(|&link| {
                asked.sent.retain(|(l, _)| *l != link);
                asked.sent.push((link, now));
                let destination = match link.family {
                    Family::V4 => SocketAddr::new(GROUP_V4.into(), PORT),
                    Family::V6 => SocketAddrV6::new(GROUP_V6, PORT, 0, link.interface).into(),
                };
                Outgoing {
                    payload: payload.clone(),
                    destination,
                    interface: link.interface,
                    transport: Transport::Udp,
                    source_port: SourcePort::NotMdns,
                }
            })
            .collect()
    }

    /// Send every question.
    pub(super) fn send_all(&mut self, links: &[Link], now: Duration) -> Vec<Outgoing> {
        (0..self.asked.len())
            .flat_map(|i| self.send(i, links, now))
            .collect()
    }

    /// The question a unicast reply repeats: its ID and its one question (RFC 6762 6.7).
    fn matching(&self, header: &Header, question: &Question) -> Option<usize> {
        if header.id != self.options.id || question_class(question).0 != Class::IN {
            return None;
        }
        self.asked
            .iter()
            .position(|a| a.qtype == question.qtype && a.name == question.name)
    }

    pub(super) fn receive(
        &mut self,
        datagram: &Datagram<'_>,
        now: Duration,
    ) -> Result<Inbound, Ignore> {
        if self.asked.iter().all(|a| a.sent.is_empty()) {
            return Err(Ignore::NotStarted);
        }
        if datagram.payload.len() > MAX_DATAGRAM {
            return Err(Ignore::TooLarge);
        }
        if datagram.source.port() != PORT {
            return Err(Ignore::SourcePort);
        }
        let destination = datagram.destination.ip().to_canonical();
        let to_group = destination == IpAddr::V4(GROUP_V4) || destination == IpAddr::V6(GROUP_V6);
        if !to_group {
            let broadcast = matches!(destination, IpAddr::V4(a) if a.is_broadcast());
            if destination.is_multicast() || broadcast {
                return Err(Ignore::Destination);
            }
            let source = datagram.source.ip();
            if !datagram.on_link.iter().any(|p| p.contains(source)) {
                return Err(Ignore::OffLink);
            }
        }
        let header = check_header(datagram.payload)?;
        let provenance = Provenance {
            protocol: Protocol::Mdns,
            source: datagram.source,
            interface: datagram.interface,
        };
        if to_group {
            // The ID, the question section and the AA, TC, RD, RA, Z, AD and CD bits change nothing here.
            let asked_there = self
                .asked
                .iter()
                .flat_map(|a| &a.sent)
                .any(|(l, _)| l.interface == datagram.interface);
            if !asked_there {
                return Err(Ignore::Unsolicited);
            }
            return Ok(Inbound::Response(decode(datagram.payload)?, provenance));
        }
        // A unicast reply has to answer a query this lookup sent, recently, from a port other than 5353.
        if datagram.destination.port() == PORT {
            return Err(Ignore::Unsolicited);
        }
        let question = peek_question(datagram.payload).ok_or(Ignore::Unsolicited)?;
        let index = self
            .matching(&header, &question)
            .ok_or(Ignore::Unsolicited)?;
        let window = self.options.reply_window;
        let via = family(datagram.source.ip());
        let recent = self.asked.get(index).is_some_and(|a| {
            a.sent.iter().any(|&(link, at)| {
                link.interface == datagram.interface
                    && link.family == via
                    && now.saturating_sub(at) <= window
            })
        });
        if !recent {
            return Err(Ignore::Unsolicited);
        }
        if header.tc {
            return self.retry(index, datagram, now).map(Inbound::Truncated);
        }
        Ok(Inbound::Response(decode(datagram.payload)?, provenance))
    }

    /// The TCP query that follows a truncated reply, once for each peer and question.
    fn retry(
        &mut self,
        index: usize,
        datagram: &Datagram<'_>,
        now: Duration,
    ) -> Result<Outgoing, Ignore> {
        // One whose answer would no longer be taken makes room.
        let window = self.options.tcp_window;
        self.retries.retain(|r| now.saturating_sub(r.at) <= window);
        let peer = datagram.source.ip();
        let interface = datagram.interface;
        let of_peer = self.retries.iter().filter(|r| r.peer == peer);
        if self.retries.len() >= MAX_RETRIES
            || of_peer.clone().count() >= MAX_RETRIES_PER_PEER
            || of_peer
                .clone()
                .any(|r| r.interface == interface && r.question == index)
        {
            return Err(Ignore::RetryPending);
        }
        let payload = self.payload(index).ok_or(Ignore::Unsolicited)?;
        self.retries.push(Retry {
            peer,
            interface,
            question: index,
            at: now,
            answered: false,
        });
        let mut destination = datagram.source;
        if let SocketAddr::V6(six) = &mut destination {
            if six.ip().is_unicast_link_local() && six.scope_id() == 0 {
                six.set_scope_id(datagram.interface);
            }
        }
        Ok(Outgoing {
            payload,
            destination,
            interface: datagram.interface,
            transport: Transport::Tcp,
            source_port: SourcePort::NotMdns,
        })
    }

    /// The answer to a TCP query that [`Engine::receive`] asked for.
    pub(super) fn receive_tcp(
        &mut self,
        message: &[u8],
        peer: SocketAddr,
        interface: u32,
        now: Duration,
    ) -> Result<Inbound, Ignore> {
        if message.len() > usize::from(u16::MAX) {
            return Err(Ignore::TooLarge);
        }
        let window = self.options.tcp_window;
        let waiting = |r: &Retry| {
            !r.answered
                && r.peer == peer.ip()
                && r.interface == interface
                && now.saturating_sub(r.at) <= window
        };
        if !self.retries.iter().any(waiting) {
            return Err(Ignore::Unsolicited);
        }
        let header = check_header(message)?;
        let question = peek_question(message).ok_or(Ignore::Unsolicited)?;
        let index = self
            .matching(&header, &question)
            .ok_or(Ignore::Unsolicited)?;
        let retry = self
            .retries
            .iter_mut()
            .find(|r| waiting(r) && r.question == index)
            .ok_or(Ignore::Unsolicited)?;
        let response = decode(message)?;
        retry.answered = true;
        let provenance = Provenance {
            protocol: Protocol::Mdns,
            source: peer,
            interface,
        };
        Ok(Inbound::Response(response, provenance))
    }
}

/// A result that says where it came from.
pub(super) trait Sourced {
    fn provenance(&self) -> Provenance;
    fn set_provenance(&mut self, provenance: Provenance);
}

macro_rules! sourced {
    ($($t:ty),+) => {$(
        impl $crate::mdns::engine::Sourced for $t {
            fn provenance(&self) -> $crate::mdns::Provenance {
                self.provenance
            }
            fn set_provenance(&mut self, provenance: $crate::mdns::Provenance) {
                self.provenance = provenance;
            }
        }
    )+};
}
pub(super) use sourced;

/// What a list remembers of an item beside the item: its number, the senders after the first, and whether it has had
/// more senders than are remembered or holds a protected place.
struct Meta {
    id: u64,
    others: Vec<Provenance>,
    overflowed: bool,
    protected: bool,
}

/// A list that never holds more than its limit, and that no one sender can keep the others out of.
///
/// An item is listed once, under the first sender of it. Later senders are remembered beside it: a goodbye takes back
/// only what its own sender said (RFC 6762 10.1 has the owner of a record send it), and the item goes when no sender is
/// left. An item with more senders than are remembered is not removed by goodbyes, since one that was not may still
/// have it. A full list makes room for a sender that holds fewer items than another by dropping one of that other's,
/// but never one of those in the first half of the limit ([`super::fair`]).
pub(super) struct Bounded<T> {
    pub(super) items: Vec<T>,
    /// In step with `items`, the numbers rising.
    meta: Vec<Meta>,
    ledger: Ledger,
    next: u64,
    limit: usize,
    pub(super) dropped: usize,
}

impl<T: Sourced> Bounded<T> {
    pub(super) fn new(limit: usize) -> Self {
        Self {
            items: Vec::new(),
            meta: Vec::new(),
            ledger: Ledger::new(limit),
            next: 0,
            limit,
            dropped: 0,
        }
    }

    /// Every remembered sender of the item at `index`, the listed one first.
    pub(super) fn senders(&self, index: usize) -> impl Iterator<Item = Provenance> + '_ {
        let first = self.items.get(index).map(Sourced::provenance);
        let others = self.meta.get(index).into_iter().flat_map(|m| &m.others);
        first.into_iter().chain(others.copied())
    }

    /// Add `item` unless `same` finds it there already; with `withdrawn` (a TTL of zero, RFC 6762 10.1) take back
    /// what the sender of `item` said of what `same` finds instead.
    pub(super) fn update(&mut self, item: T, withdrawn: bool, same: impl Fn(&T, &T) -> bool) {
        let from = item.provenance();
        if withdrawn {
            self.withdraw(&item, same);
        } else if let Some(at) = self.items.iter().position(|have| same(have, &item)) {
            let known = self.senders(at).any(|p| sender(p) == sender(from));
            let (Some(have), Some(meta)) = (self.items.get(at), self.meta.get_mut(at)) else {
                return;
            };
            if known {
            } else if meta.others.len() < MAX_OTHER_SENDERS {
                let listed = sender(have.provenance());
                self.ledger.remove(listed, meta.id, meta.others.len());
                meta.others.push(from);
                self.ledger
                    .add(listed, meta.id, meta.others.len(), meta.protected);
            } else {
                meta.overflowed = true;
            }
        } else {
            if self.items.len() >= self.limit {
                self.dropped = self.dropped.saturating_add(1);
                let victim = self.ledger.victim(sender(from));
                let at = victim.and_then(|id| self.meta.binary_search_by_key(&id, |m| m.id).ok());
                let Some(at) = at else {
                    return;
                };
                self.remove(at);
            }
            let meta = Meta {
                id: self.next,
                others: Vec::new(),
                overflowed: false,
                protected: self.ledger.protect(),
            };
            self.next += 1;
            self.ledger.add(sender(from), meta.id, 0, meta.protected);
            self.items.push(item);
            self.meta.push(meta);
        }
    }

    fn remove(&mut self, at: usize) {
        if at >= self.items.len() || at >= self.meta.len() {
            return;
        }
        let item = self.items.remove(at);
        let meta = self.meta.remove(at);
        self.ledger
            .remove(sender(item.provenance()), meta.id, meta.others.len());
        self.ledger.release(meta.protected);
    }

    fn withdraw(&mut self, item: &T, same: impl Fn(&T, &T) -> bool) {
        let from = sender(item.provenance());
        let mut at = 0;
        while let (Some(have), Some(meta)) = (self.items.get_mut(at), self.meta.get_mut(at)) {
            if same(have, item) {
                let listed = sender(have.provenance());
                let before = meta.others.len();
                if listed != from {
                    meta.others.retain(|&p| sender(p) != from);
                } else if !meta.others.is_empty() {
                    have.set_provenance(meta.others.remove(0));
                } else if !meta.overflowed {
                    self.remove(at);
                    continue;
                }
                let now_listed = sender(have.provenance());
                self.ledger.remove(listed, meta.id, before);
                self.ledger
                    .add(now_listed, meta.id, meta.others.len(), meta.protected);
            }
            at += 1;
        }
    }
}
