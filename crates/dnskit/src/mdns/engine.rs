//! What every lookup shares: the questions it has sent, the checks a message has to pass, and the bounded lists the
//! results are kept in.

use std::net::{IpAddr, SocketAddr, SocketAddrV6};
use std::time::Duration;

use super::{
    Accepted, Datagram, Error, Family, GROUP_V4, GROUP_V6, Ignore, Link, MAX_DATAGRAM, Options,
    Outgoing, PORT, Protocol, Provenance, SourcePort, Transport, question_class, record_class,
};
use crate::client::SpecialUse;
use crate::wire::{
    Class, EncodeOptions, Header, Message, Name, Opcode, Question, Rcode, Record, Type,
    peek_question,
};

/// The most TCP retries outstanding at once in one lookup.
const MAX_RETRIES: usize = 16;

/// A question and where and when it was last sent.
struct Asked {
    name: Name,
    qtype: Type,
    sent: Vec<(Link, Duration)>,
}

pub(super) struct Engine {
    options: Options,
    asked: Vec<Asked>,
    /// TCP retries asked for: the peer, the interface and the question.
    retries: Vec<(IpAddr, u32, usize)>,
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

/// Refuse a name that is not asked over multicast.
pub(super) fn link_local(name: &Name) -> Result<(), Error> {
    if SpecialUse::of(name) == Some(SpecialUse::Local) {
        Ok(())
    } else {
        Err(Error::NotLinkLocal)
    }
}

fn family(address: IpAddr) -> Family {
    if address.to_canonical().is_ipv4() {
        Family::V4
    } else {
        Family::V6
    }
}

/// The one place a received message is decoded. The lenient decoding of row `mdns.rdata` belongs here.
fn decode(payload: &[u8]) -> Result<Message, Ignore> {
    Message::decode_mdns(payload).map_err(Ignore::Malformed)
}

/// QR, OPCODE and RCODE: a message that is not a successful response to a standard query is ignored.
fn check_header(payload: &[u8]) -> Result<Header, Ignore> {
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

    /// Add a question, to be sent by [`Engine::send`].
    pub(super) fn add(&mut self, name: Name, qtype: Type) -> usize {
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
        self.retries.retain(|&(_, _, question)| question != index);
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
            return self.retry(index, datagram).map(Inbound::Truncated);
        }
        Ok(Inbound::Response(decode(datagram.payload)?, provenance))
    }

    /// The TCP query that follows a truncated reply, once for each peer and question.
    fn retry(&mut self, index: usize, datagram: &Datagram<'_>) -> Result<Outgoing, Ignore> {
        let key = (datagram.source.ip(), datagram.interface, index);
        if self.retries.len() >= MAX_RETRIES || self.retries.contains(&key) {
            return Err(Ignore::RetryPending);
        }
        let payload = self.payload(index).ok_or(Ignore::Unsolicited)?;
        self.retries.push(key);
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
    ) -> Result<Inbound, Ignore> {
        if message.len() > usize::from(u16::MAX) {
            return Err(Ignore::TooLarge);
        }
        if !self
            .retries
            .iter()
            .any(|&(ip, on, _)| ip == peer.ip() && on == interface)
        {
            return Err(Ignore::Unsolicited);
        }
        let header = check_header(message)?;
        let question = peek_question(message).ok_or(Ignore::Unsolicited)?;
        let index = self
            .matching(&header, &question)
            .ok_or(Ignore::Unsolicited)?;
        let at = self
            .retries
            .iter()
            .position(|&r| r == (peer.ip(), interface, index))
            .ok_or(Ignore::Unsolicited)?;
        let response = decode(message)?;
        self.retries.remove(at);
        let provenance = Provenance {
            protocol: Protocol::Mdns,
            source: peer,
            interface,
        };
        Ok(Inbound::Response(response, provenance))
    }
}

/// A list that never holds more than its limit.
pub(super) struct Bounded<T> {
    pub(super) items: Vec<T>,
    limit: usize,
    pub(super) dropped: usize,
}

impl<T> Bounded<T> {
    pub(super) fn new(limit: usize) -> Self {
        Self {
            items: Vec::new(),
            limit,
            dropped: 0,
        }
    }

    /// Add `item` unless `same` finds it there already; with `withdrawn` (a TTL of zero, RFC 6762 10.1) remove what
    /// `same` finds instead.
    pub(super) fn update(&mut self, item: T, withdrawn: bool, same: impl Fn(&T, &T) -> bool) {
        if withdrawn {
            self.items.retain(|have| !same(have, &item));
        } else if !self.items.iter().any(|have| same(have, &item)) {
            if self.items.len() < self.limit {
                self.items.push(item);
            } else {
                self.dropped = self.dropped.saturating_add(1);
            }
        }
    }
}
