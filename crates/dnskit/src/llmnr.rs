//! LLMNR querying (RFC 4795), sans-I/O, behind the `llmnr` cargo feature, which is off by default (rows `llmnr.query`
//! and `llmnr.accept`). RFC 4795 is Informational.
//!
//! LLMNR is opt-in: nothing here runs unless the caller builds a [`Lookup`], and nothing else in the crate does. There
//! is no responder. The caller owns the sockets, the clock and the randomness, keeps one [`Lookup`] per name, type,
//! address family and interface, and runs this loop:
//!
//! 1. [`Lookup::step`] with the time and a fresh random [`Jitter`] gives [`Step::Wait`], [`Step::Send`] or
//!    [`Step::Done`].
//! 2. For a send, write the bytes to the destination over the stated transport with the stated IPv4 TTL or IPv6 hop
//!    limit, from an address of the interface (RFC 4795 2.5). On TCP, frame them with [`crate::stream::frame`].
//! 3. Pass every message received on the query's socket or connection to [`Lookup::receive`] with its source.
//! 4. Report a TCP connection that failed with [`Lookup::tcp_failed`].
//!
//! Receive datagrams into a buffer of the interface MTU or 9194 octets, whichever is smaller (RFC 4795 2.1). Queries
//! carry no OPT record; one in a reply is read, extended RCODE included.
//!
//! Time is a [`Duration`] since any fixed point the caller likes. The ID should be unpredictable (RFC 4795 2.1.1).
//!
//! # What a result is worth
//!
//! Any host on the link can forge any reply, and an off-link one can too (RFC 4795 5.2). A [`Reply`] is
//! unauthenticated: a hint, never an identity. Keep LLMNR results apart from anything learned from DNS, per interface
//! (RFC 4795 5.4); this module caches nothing.
//!
//! If [`Step::Done`] comes with no [`Lookup::answers`] and no replies, RFC 4795 2.2 has the resolver treat the name as
//! not existing.
//!
//! # Choices where RFC 4795 leaves room
//!
//! * Only single-label names are asked, and reverse names of a unicast address ([`Options::any_name`] lifts this; 3
//!   says SHOULD).
//! * A UDP reply is taken only from port 5355 (2.3 (b) binds the responder to that; a sender rule is not stated), and
//!   a TCP reply only from the port its query went to.
//! * The wait after a reply with C set (2.7, `LLMNR_TIMEOUT + JITTER_INTERVAL`) is measured from the latest send.
//! * A conflict is reported ([`Lookup::conflict`]) and the query with C set is sent only when the caller asks
//!   ([`Lookup::report_conflict`]). This departs from the SHOULD of 4.2 (erratum 851), by owner decision D18.
//! * [`Options::tcp_timeout`] bounds the wait for a TCP reply; RFC 4795 names no figure.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use crate::client::Transport;
use crate::wire::{
    self, Class, EncodeOptions, Header, Message, Name, Opcode, Question, Rcode, Record, Type,
    peek_question,
};

/// The LLMNR port, UDP and TCP (RFC 4795 2).
pub const PORT: u16 = 5355;
/// The IPv4 link-scope multicast address queries go to (RFC 4795 2).
pub const IPV4_GROUP: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 252);
/// The IPv6 link-scope multicast address queries go to (RFC 4795 2).
pub const IPV6_GROUP: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 1, 3);
/// `JITTER_INTERVAL` (RFC 4795 7).
pub const JITTER_INTERVAL: Duration = Duration::from_millis(100);
/// `LLMNR_TIMEOUT` when one value is used on all interfaces (RFC 4795 7), and the default.
pub const TIMEOUT: Duration = Duration::from_secs(1);
/// `LLMNR_TIMEOUT` on IEEE 802 media, including 802.11 (RFC 4795 7).
pub const TIMEOUT_IEEE_802: Duration = Duration::from_millis(100);
/// The most times a query is sent over UDP (RFC 4795 2.7).
pub const MAX_SENDS: u8 = 3;
/// The largest message built here (RFC 4795 2.1: 512 octets when in doubt).
pub const MAX_QUERY_LEN: usize = 512;
/// The IPv4 TTL or IPv6 hop limit for UDP queries (RFC 4795 2.5, RECOMMENDED).
pub const UDP_HOP_LIMIT: u8 = 255;
/// The IPv4 TTL or IPv6 hop limit for TCP queries (RFC 4795 2.5).
pub const TCP_HOP_LIMIT: u8 = 1;
/// The most replies one [`Lookup`] keeps, so that a flood stays bounded (a design value).
pub const MAX_RESPONDERS: usize = 32;

/// A random delay of at most [`JITTER_INTERVAL`] before a transmission (RFC 4795 2.7). The library draws no random
/// numbers: the caller picks the value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Jitter(Duration);

impl Jitter {
    /// No delay.
    pub const ZERO: Self = Self(Duration::ZERO);

    /// `delay`, or `None` if it is longer than [`JITTER_INTERVAL`].
    #[must_use]
    pub fn new(delay: Duration) -> Option<Self> {
        (delay <= JITTER_INTERVAL).then_some(Self(delay))
    }
}

/// Which multicast address a [`Lookup`] uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    /// [`IPV4_GROUP`].
    V4,
    /// [`IPV6_GROUP`].
    V6,
}

/// What the caller may set about a [`Lookup`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Options {
    /// `LLMNR_TIMEOUT` for this interface. Default [`TIMEOUT`].
    pub timeout: Duration,
    /// How long a TCP query may stay unanswered. Default 5 seconds.
    pub tcp_timeout: Duration,
    /// Ask about names of more than one label, which RFC 4795 3 says SHOULD NOT be done without security.
    pub any_name: bool,
    /// Multicast a PTR query for the reverse name of an address instead of sending it to that address over TCP
    /// (RFC 4795 2.4: allowed to an implementation that cannot process ICMP).
    pub multicast_ptr: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            timeout: TIMEOUT,
            tcp_timeout: Duration::from_secs(5),
            any_name: false,
            multicast_ptr: false,
        }
    }
}

/// Why a [`Lookup`] could not be made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// OPT, TSIG and type 0 cannot be asked.
    InvalidQtype(Type),
    /// The name is neither one label nor, for PTR, the reverse name of a unicast address.
    NotSingleLabel,
    /// A timeout in [`Options`] is zero.
    ZeroTimeout,
    /// The wire codec refused the query.
    Wire(wire::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidQtype(t) => write!(f, "type {} cannot be queried", t.0),
            Self::NotSingleLabel => write!(f, "LLMNR is asked about single-label names"),
            Self::ZeroTimeout => write!(f, "a timeout of zero"),
            Self::Wire(e) => write!(f, "wire: {e}"),
        }
    }
}

impl std::error::Error for Error {}

/// Why [`Lookup::receive`] dropped a message. Always data: the lookup goes on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ignored {
    /// The lookup ended without a reply.
    Finished,
    /// No query that this could answer is outstanding.
    NotAsked,
    /// The source is not port 5355 of a unicast address of the right family, or not the address asked.
    WrongPeer,
    /// UDP where the query went over TCP (RFC 4795 2.4).
    WrongTransport,
    /// Fewer than 12 octets.
    ShortHeader,
    /// The ID differs.
    WrongId,
    /// QR is clear.
    NotAResponse,
    /// The OPCODE is not zero.
    WrongOpcode,
    /// The T (tentative) bit is set (RFC 4795 2.1.1).
    Tentative,
    /// A non-zero RCODE in reply to the multicast query (RFC 4795 2.1.1).
    ErrorCode,
    /// It does not decode.
    Malformed,
    /// QDCOUNT is not one (RFC 4795 2.1.1).
    QuestionCount,
    /// QNAME (ASCII case folded), QTYPE or QCLASS differs.
    WrongQuestion,
    /// A reply from this address with this ID is already held (RFC 4795 2.2).
    Duplicate,
    /// [`MAX_RESPONDERS`] replies are already held.
    Full,
}

/// One message to send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transmit {
    /// Where to. A multicast destination has no scope ID: the caller picks the interface.
    pub destination: SocketAddr,
    /// A datagram, or a TCP connection (the bytes are not framed).
    pub transport: Transport,
    /// The IPv4 TTL or IPv6 hop limit to send with.
    pub hop_limit: u8,
    /// The message.
    pub bytes: Vec<u8>,
}

/// What to do now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// Receive until this time, then call [`Lookup::step`] again. It may also be called earlier, after a reply.
    Wait {
        /// The time, on the caller's clock.
        until: Duration,
    },
    /// Send this, then call [`Lookup::step`] again.
    Send(Transmit),
    /// Nothing more will be sent unless a later reply or [`Lookup::report_conflict`] asks for it.
    Done,
}

/// A reply that was accepted. It is unauthenticated: see the module documentation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    /// Where it came from, with the scope ID the caller supplied.
    pub source: SocketAddr,
    /// How it arrived.
    pub transport: Transport,
    /// The C bit: the responder does not hold the name as unique (RFC 4795 2.1.1).
    pub conflict: bool,
    /// TC was set and no TCP reply has replaced this one.
    pub truncated: bool,
    /// The response code; non-zero only for a TCP reply.
    pub rcode: Rcode,
    /// The message. A truncated one that did not decode holds the header and question only. Records in the authority
    /// and additional sections are not answers (RFC 4795 2.9).
    pub message: Message,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TcpState {
    Waiting,
    Due(Duration),
    Sent(Duration),
}

#[derive(Debug, Clone, Copy)]
struct TcpQuery {
    peer: SocketAddr,
    state: TcpState,
}

#[derive(Debug, Clone)]
struct ConflictQuery {
    due: Option<Duration>,
    bytes: Vec<u8>,
}

/// One LLMNR question in progress. See the module documentation for the loop.
#[derive(Debug, Clone)]
pub struct Lookup {
    id: u16,
    question: Question,
    family: Family,
    options: Options,
    query: Vec<u8>,
    /// The address asked over TCP instead of multicasting, for a reverse name.
    unicast: Option<IpAddr>,
    sends: u8,
    due: Option<Duration>,
    sent_at: Duration,
    collect_until: Option<Duration>,
    finished_empty: bool,
    /// How many replies were held when the lookup first had nothing left to do: those are the answer.
    settled: Option<usize>,
    tcp: Vec<TcpQuery>,
    replies: Vec<Reply>,
    conflict_reported: bool,
    conflict_query: Option<ConflictQuery>,
}

fn header(id: u16, conflict: bool) -> Header {
    // `aa` is C. TC, T (`rd`), the reserved bits (`ra`, `z`, `ad`, `cd`) and RCODE stay clear (RFC 4795 2.1.1).
    Header {
        id,
        aa: conflict,
        ..Header::default()
    }
}

fn encode(
    id: u16,
    conflict: bool,
    question: &Question,
    conflicting: Vec<Record>,
) -> Result<Vec<u8>, Error> {
    let message = Message {
        header: header(id, conflict),
        questions: vec![question.clone()],
        answers: Vec::new(),
        authority: Vec::new(),
        additional: conflicting,
    };
    let options = EncodeOptions {
        compress: true,
        max_size: Some(MAX_QUERY_LEN),
    };
    Ok(message.encode(&options).map_err(Error::Wire)?.bytes)
}

/// The unicast address a fully formed `in-addr.arpa` or `ip6.arpa` name stands for.
fn reverse_address(name: &Name) -> Option<IpAddr> {
    let labels: Vec<&[u8]> = name.labels().collect();
    let (rest, top) = labels.split_at_checked(labels.len().checked_sub(2)?)?;
    if !top.get(1)?.eq_ignore_ascii_case(b"arpa") {
        return None;
    }
    let address = if top.first()?.eq_ignore_ascii_case(b"in-addr") && rest.len() == 4 {
        let mut octets = [0u8; 4];
        for (octet, label) in octets.iter_mut().rev().zip(rest) {
            let text = std::str::from_utf8(label).ok()?;
            *octet = text.parse().ok()?;
            if octet.to_string() != text {
                return None;
            }
        }
        IpAddr::V4(Ipv4Addr::from(octets))
    } else if top.first()?.eq_ignore_ascii_case(b"ip6") && rest.len() == 32 {
        let mut value = 0u128;
        for label in rest.iter().rev() {
            let [nibble] = label else { return None };
            value = (value << 4) | u128::from(char::from(*nibble).to_digit(16)?);
        }
        IpAddr::V6(Ipv6Addr::from(value))
    } else {
        return None;
    };
    is_unicast(address).then_some(address)
}

fn decode(header: Header, transport: Transport, bytes: &[u8]) -> Result<Message, Ignored> {
    match Message::decode(bytes) {
        Ok(m) if m.edns().is_ok() => Ok(m),
        // A cut datagram: the question is enough to ask the responder again over TCP.
        _ if header.tc && transport == Transport::Udp => {
            let question = peek_question(bytes).ok_or(Ignored::Malformed)?;
            Ok(Message {
                header,
                questions: vec![question],
                ..Message::default()
            })
        }
        _ => Err(Ignored::Malformed),
    }
}

fn is_unicast(address: IpAddr) -> bool {
    !address.is_multicast()
        && !address.is_unspecified()
        && address != IpAddr::V4(Ipv4Addr::BROADCAST)
}

impl Lookup {
    /// A lookup of `name` and `qtype` in class IN. Nothing is sent until [`Lookup::step`] says so.
    ///
    /// # Errors
    /// See [`Error`].
    pub fn new(
        id: u16,
        name: Name,
        qtype: Type,
        family: Family,
        options: Options,
    ) -> Result<Self, Error> {
        if matches!(qtype, Type::OPT | Type::TSIG) || qtype.0 == 0 {
            return Err(Error::InvalidQtype(qtype));
        }
        if options.timeout.is_zero() || options.tcp_timeout.is_zero() {
            return Err(Error::ZeroTimeout);
        }
        let address = if qtype == Type::PTR {
            reverse_address(&name)
        } else {
            None
        };
        if address.is_none() && !options.any_name && name.labels().count() != 1 {
            return Err(Error::NotSingleLabel);
        }
        let unicast = address.filter(|_| !options.multicast_ptr);
        let question = Question {
            name,
            qtype,
            qclass: Class::IN,
        };
        let query = encode(id, false, &question, Vec::new())?;
        let tcp = unicast
            .map(|ip| TcpQuery {
                peer: SocketAddr::new(ip, PORT),
                state: TcpState::Waiting,
            })
            .into_iter()
            .collect();
        Ok(Self {
            id,
            question,
            family,
            options,
            query,
            unicast,
            sends: 0,
            due: None,
            sent_at: Duration::ZERO,
            collect_until: None,
            finished_empty: false,
            settled: None,
            tcp,
            replies: Vec::new(),
            conflict_reported: false,
            conflict_query: None,
        })
    }

    fn group(&self) -> SocketAddr {
        let ip = match self.family {
            Family::V4 => IpAddr::V4(IPV4_GROUP),
            Family::V6 => IpAddr::V6(IPV6_GROUP),
        };
        SocketAddr::new(ip, PORT)
    }

    fn multicast(&self, bytes: Vec<u8>) -> Step {
        Step::Send(Transmit {
            destination: self.group(),
            transport: Transport::Udp,
            hop_limit: UDP_HOP_LIMIT,
            bytes,
        })
    }

    /// What to do at `now`. `jitter` is used only if this call schedules a transmission: pass a fresh random value
    /// each time.
    pub fn step(&mut self, now: Duration, jitter: Jitter) -> Step {
        let later = now.saturating_add(jitter.0);
        let mut until: Option<Duration> = None;
        let mut wake = |at: Duration| until = Some(until.map_or(at, |u| u.min(at)));

        if let Some(mut conflict) = self.conflict_query.take() {
            let due = *conflict.due.get_or_insert(later);
            if now >= due {
                // Sent once, never again (RFC 4795 2.7).
                return self.multicast(conflict.bytes);
            }
            wake(due);
            self.conflict_query = Some(conflict);
        }

        self.tcp
            .retain(|q| !matches!(q.state, TcpState::Sent(deadline) if now >= deadline));
        for q in &mut self.tcp {
            if q.state == TcpState::Waiting {
                q.state = TcpState::Due(later);
            }
            match q.state {
                TcpState::Due(due) if now >= due => {
                    q.state = TcpState::Sent(now.saturating_add(self.options.tcp_timeout));
                    return Step::Send(Transmit {
                        destination: q.peer,
                        transport: Transport::Tcp,
                        hop_limit: TCP_HOP_LIMIT,
                        bytes: self.query.clone(),
                    });
                }
                TcpState::Due(at) | TcpState::Sent(at) => wake(at),
                TcpState::Waiting => {}
            }
        }

        if self.replies.is_empty() {
            if self.unicast.is_some() {
                self.finished_empty |= self.tcp.is_empty();
            } else if !self.finished_empty {
                let window = self.sent_at.saturating_add(self.options.timeout);
                if self.due.is_none() && (self.sends == 0 || now >= window) {
                    if self.sends < MAX_SENDS {
                        self.due = Some(later);
                    } else {
                        self.finished_empty = true;
                    }
                }
                match self.due {
                    Some(due) if now >= due => {
                        self.due = None;
                        self.sends += 1;
                        self.sent_at = now;
                        return self.multicast(self.query.clone());
                    }
                    Some(due) => wake(due),
                    None if !self.finished_empty => wake(window),
                    None => {}
                }
            }
        } else if let Some(end) = self.collect_until.filter(|end| now < *end) {
            wake(end);
        }

        if until.is_none() {
            self.settled.get_or_insert(self.replies.len());
        }
        until.map_or(Step::Done, |until| Step::Wait { until })
    }

    /// Judge a received message. `source` is its source address and port, scope ID included.
    ///
    /// # Errors
    /// [`Ignored`] says why it was dropped; the lookup is unchanged.
    pub fn receive(
        &mut self,
        source: SocketAddr,
        transport: Transport,
        bytes: &[u8],
    ) -> Result<(), Ignored> {
        if self.finished_empty {
            return Err(Ignored::Finished);
        }
        self.check_peer(source, transport)?;
        let (header, _) = Header::decode(bytes).map_err(|_| Ignored::ShortHeader)?;
        if header.id != self.id {
            return Err(Ignored::WrongId);
        }
        if !header.qr {
            return Err(Ignored::NotAResponse);
        }
        if header.opcode != Opcode::QUERY {
            return Err(Ignored::WrongOpcode);
        }
        // T sits where DNS has RD.
        if header.rd {
            return Err(Ignored::Tentative);
        }
        let message = decode(header, transport, bytes)?;
        let [question] = message.questions.as_slice() else {
            return Err(Ignored::QuestionCount);
        };
        if *question != self.question {
            return Err(Ignored::WrongQuestion);
        }
        let rcode = message.rcode();
        if transport == Transport::Udp && rcode != Rcode::NOERROR {
            return Err(Ignored::ErrorCode);
        }
        self.keep(Reply {
            source,
            transport,
            conflict: header.aa,
            truncated: header.tc,
            rcode,
            message,
        })
    }

    fn check_peer(&self, source: SocketAddr, transport: Transport) -> Result<(), Ignored> {
        let family_ok = match self.unicast {
            Some(ip) => source.ip() == ip,
            None => source.is_ipv4() == (self.family == Family::V4),
        };
        let usable = source.port() == PORT && is_unicast(source.ip());
        match transport {
            Transport::Udp if self.unicast.is_some() => Err(Ignored::WrongTransport),
            Transport::Udp if self.sends == 0 => Err(Ignored::NotAsked),
            Transport::Udp if !usable || !family_ok => Err(Ignored::WrongPeer),
            Transport::Udp => Ok(()),
            Transport::Tcp => {
                let asked = self
                    .tcp
                    .iter()
                    .find(|q| q.peer.ip() == source.ip() && matches!(q.state, TcpState::Sent(_)));
                match asked {
                    // The reply comes on the connection the query opened (RFC 4795 2.4), so from the port asked.
                    Some(q) if q.peer.port() != source.port() => Err(Ignored::WrongPeer),
                    Some(_) => Ok(()),
                    None => Err(Ignored::NotAsked),
                }
            }
        }
    }

    fn keep(&mut self, reply: Reply) -> Result<(), Ignored> {
        let held = self
            .replies
            .iter()
            .position(|r| r.source.ip() == reply.source.ip());
        if reply.transport == Transport::Tcp {
            // The answer to the TCP query replaces the truncated datagram (RFC 4795 2.1.1).
            self.tcp.retain(|q| q.peer.ip() != reply.source.ip());
            match held.and_then(|i| self.replies.get_mut(i)) {
                Some(old) => *old = reply,
                None => self.replies.push(reply),
            }
            return Ok(());
        }
        if held.is_some() {
            return Err(Ignored::Duplicate);
        }
        if self.replies.len() >= MAX_RESPONDERS {
            return Err(Ignored::Full);
        }
        if self.replies.is_empty() && reply.conflict {
            let window = self.options.timeout.saturating_add(JITTER_INTERVAL);
            self.collect_until = Some(self.sent_at.saturating_add(window));
        }
        if reply.truncated && self.settled.is_none() {
            self.tcp.push(TcpQuery {
                peer: reply.source,
                state: TcpState::Waiting,
            });
        }
        self.due = None;
        self.replies.push(reply);
        Ok(())
    }

    /// Say that the TCP query to `address` got no reply: a refused or broken connection, or an ICMP error. For a
    /// reverse name asked of its own address this ends the lookup (RFC 4795 2.4).
    pub fn tcp_failed(&mut self, address: IpAddr) {
        self.tcp.retain(|q| q.peer.ip() != address);
    }

    /// Every reply held, in order of arrival.
    #[must_use]
    pub fn replies(&self) -> &[Reply] {
        &self.replies
    }

    /// The replies that make up the result (RFC 4795 2.2): error replies are left out when there is a good one, and
    /// when any of the rest has C set only those are returned. A reply taken in after [`Lookup::step`] first returned
    /// [`Step::Done`] is not part of the result: it is kept for [`Lookup::conflict`] only (RFC 4795 2.7).
    #[must_use]
    pub fn answering(&self) -> Vec<&Reply> {
        let settled = self.settled.unwrap_or(self.replies.len());
        let mut chosen: Vec<&Reply> = self.replies.iter().take(settled).collect();
        if chosen.iter().any(|r| r.rcode == Rcode::NOERROR) {
            chosen.retain(|r| r.rcode == Rcode::NOERROR);
        }
        if chosen.iter().any(|r| r.conflict) {
            chosen.retain(|r| r.conflict);
        }
        chosen
    }

    /// The answer records of [`Lookup::answering`], each responder's order kept.
    #[must_use]
    pub fn answers(&self) -> Vec<&Record> {
        self.answering()
            .into_iter()
            .flat_map(|r| &r.message.answers)
            .collect()
    }

    /// Whether more than one responder answered and at least one of them holds the name as unique (C clear), which
    /// RFC 4795 4.2 calls a possible conflict. A responder whose TCP reply is an error is still one of them: its
    /// truncated datagram claimed the name (2.1.1), though [`Lookup::answering`] leaves the error out (2.2).
    #[must_use]
    pub fn conflict(&self) -> bool {
        self.replies.len() > 1 && self.replies.iter().any(|r| !r.conflict)
    }

    /// Ask for the conflict notification of RFC 4795 4.2: the same question with C set and the records received in
    /// the additional section, as many as fit 512 octets, multicast once by a later [`Lookup::step`]. Nothing answers
    /// it. `id` is its ID.
    ///
    /// Returns false, and does nothing, if there is no [`Lookup::conflict`] or one was already asked for.
    pub fn report_conflict(&mut self, id: u16) -> bool {
        if self.conflict_reported || !self.conflict() {
            return false;
        }
        let mut records: Vec<Record> = Vec::new();
        for record in self.replies.iter().flat_map(|r| &r.message.answers) {
            // No more than this can fit the query, and the bound keeps the duplicate check linear in the replies.
            if records.len() == MAX_QUERY_LEN / 11 {
                break;
            }
            if record.rtype() != Type::OPT && !records.contains(record) {
                records.push(record.clone());
            }
        }
        let Ok(bytes) = encode(id, true, &self.question, records) else {
            return false;
        };
        self.conflict_reported = true;
        self.conflict_query = Some(ConflictQuery { due: None, bytes });
        true
    }
}
