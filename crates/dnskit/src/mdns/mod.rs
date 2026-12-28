//! Multicast DNS querying (RFC 6762) and DNS-based service discovery (RFC 6763), behind the `mdns` feature.
//!
//! This is the querying side only. There is no responder: nothing here answers, probes, announces or defends a name,
//! and a received query is ignored ([`Ignore::Query`]). The module is sans-I/O like the rest of the crate. The caller
//! owns the sockets, the multicast group membership, the timers and the random numbers:
//!
//! 1. make a lookup: [`OneShot`] for the records of a name, [`Browse`] for the instances of a service, [`Resolve`] for
//!    one instance, [`Types`] for the service types in a domain. Making one sends nothing;
//! 2. call `start` with the [`Link`]s to ask on, and send each [`Outgoing`] from a source port that is **not** 5353
//!    ([`SourcePort`]);
//! 3. give every datagram that arrives to `receive`, as a [`Datagram`]; when it says [`Accepted::Truncated`], send
//!    that query over TCP and give the answer to `receive_tcp` within [`Options::tcp_window`];
//! 4. stop listening when you have waited long enough (RFC 6762 5.1 suggests two or three seconds) and read what was
//!    found.
//!
//! A responder that owns a name says with an NSEC record which types it lacks (RFC 6762 6.1): [`OneShot::negatives`]
//! and [`Resolve::negatives`] give those, as [`Negative`]. Browsing and type enumeration ask for shared records, whose
//! absence is only ever silence.
//!
//! Those are one-shot queries (RFC 6762 5.1): responders reply by unicast, as to an ordinary DNS client. Multicast
//! responses that the caller happens to receive (it joined the group on port 5353) are read too.
//!
//! [`Continuous`] is the other kind (5.2): it keeps watching names, asks again at growing intervals and as records near
//! their end, lists what it knows so that it is not told again (7.1, 7.2), and keeps the records in a cache that honours
//! TTLs, goodbyes (10.1) and the cache-flush bit (10.2). Its queries go from port 5353 and its replies come to it. It
//! follows no CNAME record and reads no NSEC: watch the target of a CNAME as its own question. Records for a name not
//! watched, additional records included, are dropped.
//!
//! **Every result is a hint.** Any host on the link can forge any reply. Each result says where it came from
//! ([`Provenance`]) and none is authenticated: do not send credentials to a discovered host unless the user picks it.
//!
//! What one host can do to another's answers is bounded, by the source address each message came from:
//!
//! - a goodbye (RFC 6762 10.1) takes back only what its sender said itself, and does not remove what has had more
//!   senders than the eight remembered;
//! - a full result list makes room for a sender that holds less of it than another, but what was listed in its first
//!   half is never evicted, however many addresses send;
//! - only the sender of an SRV record can stop the address query for its target;
//! - the address queries of [`Resolve::follow_up`] and the TCP retries are limited for each sender.
//!
//! That is no defence against a host that forges source addresses, which any host on the link can do. It can add
//! false records and addresses, say goodbye or deny a type in the owner's name, answer first so that its message is the
//! one listed, fill a list under many addresses (all of it if it is first, else the half that is shared out, so that
//! a later answer finds no place), keep a record from being said goodbye to by sending it from eight addresses first,
//! and use up the address queries or TCP retries, the queries until
//! `start` is called again. A false CNAME record brings the records of its target into a [`OneShot`] result. In the
//! one-shot lookups a goodbye removes at once and the cache-flush bit is ignored. A host that sends from two addresses
//! has to say goodbye from each it used.
//!
//! In the cache of [`Continuous`] a record lasts as long as the longest any of its senders said, so one host cannot cut
//! short what another said, and a goodbye takes effect a second later. The protocol itself does let any host end
//! another's records there: a response with the cache-flush bit ends every record of that name and type on the
//! interface that was last heard more than a second before (10.2), and its owner gets them back only when it is heard
//! again. The bit is not obeyed on the DNS-SD PTR records, which many hosts share and on which it must not be set.
//! A host can also pause the series of queries for a name and type by answering with the bit, as RFC 6762 5.2 has a
//! querier do, until its record ends (at most [`ContinuousOptions::max_ttl`]); the maintenance queries go on. It can
//! make a watched name be asked once a second with records of very short life, and make each query up to sixteen
//! messages long with many or large records. Past sixteen messages known answers are left out, the largest first.
//! That cache is shared out between senders as the lists are, its first half first come: who is there first can hold
//! that half for as long as it keeps saying so.
//!
//! Names are asked only when they are UTF-8 (RFC 6762 16); that they are precomposed is not checked.
//!
//! What one lookup holds is bounded by [`Options::max_results`], and a datagram over [`MAX_DATAGRAM`] octets is not
//! read.
//!
//! ```
//! use std::time::Duration;
//! use dnskit::mdns::{Browse, Family, Link, Options, ServiceType};
//! use dnskit::wire::Name;
//!
//! let service = ServiceType::new("_ipp._tcp").unwrap();
//! let local = Name::from_dotted("local").unwrap();
//! let mut browse = Browse::new(&service, &local, Options::default()).unwrap();
//! let links = [Link { interface: 2, family: Family::V4 }];
//! let now = Duration::ZERO; // any fixed starting point
//! for query in browse.start(&links, now) {
//!     // send `query.payload` to `query.destination` on `query.interface`, not from port 5353
//!     assert!(!query.source_port.allows(5353));
//! }
//! ```

mod cache;
mod continuous;
mod engine;
mod fair;
mod negative;
mod oneshot;
mod sd;

use core::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use crate::wire::{self, Class, Question, Record, Type};

pub use continuous::{Cached, Continuous, ContinuousOptions};
pub use negative::Negative;
pub use oneshot::{Found, OneShot};
pub use sd::{Address, Browse, FoundType, Instance, Resolve, Server, ServiceType, Text, Types};

/// The multicast DNS port.
pub const PORT: u16 = 5353;
/// The IPv4 link-local multicast group of multicast DNS.
pub const GROUP_V4: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
/// The IPv6 link-local multicast group of multicast DNS.
pub const GROUP_V6: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0xfb);
/// The longest UDP payload read. RFC 6762 17 has no packet, IP and UDP headers included, exceed 9000 octets.
pub const MAX_DATAGRAM: usize = 9000;

/// The top bit of the class field (RFC 6762 18.12, 18.13).
const TOP_BIT: u16 = 0x8000;

/// Split a question's class field into the class (the low 15 bits) and the unicast-response bit (RFC 6762 5.4).
#[must_use]
pub fn question_class(question: &Question) -> (Class, bool) {
    split(question.qclass)
}

/// Split the class field of a record in a response sent to port 5353 into the class and the cache-flush bit (RFC 6762 10.2).
///
/// A pseudo-record (OPT, TKEY, TSIG) is returned as it is, with the bit false: its class field is not a class.
#[must_use]
pub fn record_class(record: &Record) -> (Class, bool) {
    if matches!(record.rtype(), Type::OPT | Type::TSIG) || record.rtype().0 == 249 {
        return (record.class, false);
    }
    split(record.class)
}

fn split(class: Class) -> (Class, bool) {
    (Class(class.0 & !TOP_BIT), class.0 & TOP_BIT != 0)
}

/// Which IP version a query goes over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    /// IPv4, to [`GROUP_V4`].
    V4,
    /// IPv6, to [`GROUP_V6`].
    V6,
}

/// An interface to ask on, and how.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Link {
    /// The caller's number for the interface. It becomes the scope of the IPv6 group address, so use the system's
    /// interface index there.
    pub interface: u32,
    /// The IP version.
    pub family: Family,
}

/// An address prefix that is on-link for an interface: an IPv4 subnet or an IPv6 on-link prefix (RFC 6762 11).
///
/// Nothing is on-link unless the caller says so, `fe80::/64` and `169.254.0.0/16` included.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Prefix {
    address: IpAddr,
    len: u8,
}

impl Prefix {
    /// The prefix of `len` bits of `address`. `None` when `len` is longer than the address.
    #[must_use]
    pub fn new(address: IpAddr, len: u8) -> Option<Self> {
        let bits = if address.is_ipv4() { 32 } else { 128 };
        (len <= bits).then_some(Self { address, len })
    }

    /// Whether `address` is inside the prefix. An IPv4-mapped IPv6 address is read as IPv4.
    #[must_use]
    pub fn contains(&self, address: IpAddr) -> bool {
        match (self.address, address.to_canonical()) {
            (IpAddr::V4(p), IpAddr::V4(a)) => {
                let shift = 32 - u32::from(self.len);
                (u32::from(p) ^ u32::from(a))
                    .checked_shr(shift)
                    .unwrap_or(0)
                    == 0
            }
            (IpAddr::V6(p), IpAddr::V6(a)) => {
                let shift = 128 - u32::from(self.len);
                (u128::from(p) ^ u128::from(a))
                    .checked_shr(shift)
                    .unwrap_or(0)
                    == 0
            }
            _ => false,
        }
    }
}

/// A datagram the caller received, with what its socket knows about it.
#[derive(Debug, Clone, Copy)]
pub struct Datagram<'a> {
    /// The UDP payload.
    pub payload: &'a [u8],
    /// The sender's address and port.
    pub source: SocketAddr,
    /// The destination address in the IP header and the destination port. A socket does not report the address by
    /// default: ask for it (`IP_PKTINFO`, `IPV6_RECVPKTINFO` or the like).
    pub destination: SocketAddr,
    /// The interface it arrived on, numbered as in [`Link::interface`].
    pub interface: u32,
    /// The on-link prefixes of that interface.
    pub on_link: &'a [Prefix],
}

/// How an [`Outgoing`] message travels.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    /// One UDP datagram.
    Udp,
    /// A TCP connection, with the two-octet length prefix ([`crate::stream`]).
    Tcp,
}

/// Which source port an [`Outgoing`] message may leave from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SourcePort {
    /// Any port but 5353: RFC 6762 5.1 has a one-shot query never sent from it, since that says the sender is a full
    /// multicast DNS querier.
    NotMdns,
    /// Port 5353 only: a continuous query is sent from it, and takes its replies on it (RFC 6762 5.2).
    Mdns,
}

impl SourcePort {
    /// Whether a message with this mark may be sent from `port`.
    #[must_use]
    pub const fn allows(self, port: u16) -> bool {
        match self {
            Self::NotMdns => port != PORT,
            Self::Mdns => port == PORT,
        }
    }
}

/// A query for the caller to send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outgoing {
    /// The DNS message, without a TCP length prefix.
    pub payload: Vec<u8>,
    /// Where to send it.
    pub destination: SocketAddr,
    /// The interface to send it on.
    pub interface: u32,
    /// UDP or TCP.
    pub transport: Transport,
    /// The source ports allowed.
    pub source_port: SourcePort,
}

/// The protocol that found a result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Protocol {
    /// Multicast DNS.
    Mdns,
}

/// Where a result came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Provenance {
    /// The protocol.
    pub protocol: Protocol,
    /// The address and port the message came from, as the socket reported it. It can be forged.
    pub source: SocketAddr,
    /// The interface it arrived on.
    pub interface: u32,
}

impl Provenance {
    /// Always false: nothing in this module authenticates anything.
    #[must_use]
    pub const fn is_authenticated(&self) -> bool {
        false
    }
}

/// The choices a lookup takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Options {
    /// The query ID. 0 unless the caller wants otherwise (RFC 6762 18.1).
    pub id: u16,
    /// How long after a query was sent a unicast reply to it is taken. RFC 6762 6 gives two seconds as the example of
    /// a recently sent query.
    pub reply_window: Duration,
    /// How long after a TCP query was asked for ([`Accepted::Truncated`]) its answer is taken.
    pub tcp_window: Duration,
    /// The most results of one kind a lookup keeps. Those past it are counted and left out, one of the sender with
    /// the most of the list going first when the newcomer's sender has less.
    pub max_results: usize,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            id: 0,
            reply_window: Duration::from_secs(2),
            tcp_window: Duration::from_secs(10),
            max_results: 256,
        }
    }
}

/// What `receive` made of a message it took.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Accepted {
    /// Its records were read (there may have been none of interest).
    Records,
    /// A legacy unicast reply had TC set and was not used: send this query over TCP (RFC 6762 18.5).
    Truncated(Outgoing),
}

/// Why `receive` dropped a message. Nothing is ever sent because of one.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Ignore {
    /// The lookup has sent no query yet.
    NotStarted,
    /// Longer than [`MAX_DATAGRAM`] over UDP, or than 65535 octets over TCP.
    TooLarge,
    /// The source port is not 5353 (RFC 6762 6).
    SourcePort,
    /// Sent to a multicast or broadcast address that is not the multicast DNS group.
    Destination,
    /// Sent to a unicast address from a source that is not on-link (RFC 6762 11).
    OffLink,
    /// Not an answer to anything this lookup asked, or not asked recently, or not on that interface.
    Unsolicited,
    /// A query. This library does not respond.
    Query,
    /// An OPCODE other than 0 (RFC 6762 18.3).
    Opcode,
    /// A response code other than 0 (RFC 6762 18.11).
    Rcode,
    /// The message did not decode.
    Malformed(wire::Error),
    /// A TCP retry was already asked for this reply, or too many are outstanding.
    RetryPending,
}

impl fmt::Display for Ignore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotStarted => f.write_str("the lookup has not been started"),
            Self::TooLarge => f.write_str("message too large"),
            Self::SourcePort => f.write_str("source port is not 5353"),
            Self::Destination => f.write_str("sent to another group or to broadcast"),
            Self::OffLink => f.write_str("unicast reply from a source that is not on-link"),
            Self::Unsolicited => f.write_str("answers nothing that was asked"),
            Self::Query => f.write_str("a query, which is not answered"),
            Self::Opcode => f.write_str("OPCODE is not zero"),
            Self::Rcode => f.write_str("RCODE is not zero"),
            Self::Malformed(e) => write!(f, "wire: {e}"),
            Self::RetryPending => f.write_str("no further TCP retry"),
        }
    }
}

impl std::error::Error for Ignore {}

/// Why a lookup could not be made.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The name is not under `local.` or a link-local reverse domain (RFC 6762 3, 4), so it is not asked over
    /// multicast.
    NotLinkLocal,
    /// A type that cannot be asked.
    InvalidQtype(Type),
    /// Not a service type: two labels, the first starting with `_`, the second `_tcp` or `_udp` (RFC 6763 7).
    Service,
    /// Not a service instance name: it has no instance label before the rest.
    Instance,
    /// A label is not UTF-8, which every name in multicast DNS is (RFC 6762 16).
    NotUtf8,
    /// The labels do not make a name.
    Name(wire::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotLinkLocal => f.write_str("not a link-local name"),
            Self::InvalidQtype(t) => write!(f, "type {} cannot be queried", t.0),
            Self::Service => f.write_str("not a service type"),
            Self::Instance => f.write_str("not a service instance name"),
            Self::NotUtf8 => f.write_str("a label is not UTF-8"),
            Self::Name(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<wire::Error> for Error {
    fn from(e: wire::Error) -> Self {
        Self::Name(e)
    }
}
