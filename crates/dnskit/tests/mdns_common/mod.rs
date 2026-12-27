//! Messages and datagrams shared by the `mdns` tests. Everything is built here or written out as bytes; nothing touches
//! a network.

#![allow(dead_code)] // each test file uses its own part

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use dnskit::mdns::{Accepted, Datagram, Family, Link, Outgoing, Prefix};
use dnskit::wire::{Class, EncodeOptions, Header, Message, Name, Rdata, Record, Ttl};

pub const IF: u32 = 7;
pub const NOW: Duration = Duration::from_secs(100);
pub const CACHE_FLUSH: u16 = 0x8000;

pub fn name(s: &str) -> Name {
    Name::from_presentation(s).unwrap()
}

pub fn v4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(a, b, c, d))
}

/// A responder on the link: 192.0.2.20 port 5353.
pub fn peer() -> SocketAddr {
    SocketAddr::new(v4(192, 0, 2, 20), 5353)
}

/// Our own address and the ephemeral port the query left from.
pub fn me() -> SocketAddr {
    SocketAddr::new(v4(192, 0, 2, 9), 49_152)
}

pub fn group4() -> SocketAddr {
    SocketAddr::new(v4(224, 0, 0, 251), 5353)
}

pub fn group6() -> SocketAddr {
    SocketAddr::new(
        IpAddr::V6(Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0xfb)),
        5353,
    )
}

pub fn prefixes() -> Vec<Prefix> {
    vec![Prefix::new(v4(192, 0, 2, 1), 24).unwrap()]
}

pub fn links() -> [Link; 1] {
    [Link {
        interface: IF,
        family: Family::V4,
    }]
}

pub fn record(owner: &str, class: u16, ttl: u32, rdata: Rdata) -> Record {
    Record {
        name: name(owner),
        class: Class(class),
        ttl: Ttl::from_wire(ttl),
        rdata,
    }
}

pub fn a(owner: &str, last: u8) -> Record {
    record(
        owner,
        CACHE_FLUSH | 1,
        120,
        Rdata::A(Ipv4Addr::new(192, 0, 2, last)),
    )
}

/// An NSEC record for `owner` with the next name `next` and `bits` as the octets of its Type Bit Maps field.
pub fn nsec(owner: &str, next: &str, ttl: u32, bits: &[u8]) -> Record {
    let mut data = Vec::new();
    for label in name(next).labels() {
        data.push(u8::try_from(label.len()).unwrap());
        data.extend_from_slice(label);
    }
    data.push(0);
    data.extend_from_slice(bits);
    let rdata = Rdata::Unknown {
        rtype: dnskit::wire::Type(47),
        data,
    };
    record(owner, CACHE_FLUSH | 1, ttl, rdata)
}

/// A response header with AA set and nothing else.
pub fn response_header(id: u16) -> Header {
    Header {
        id,
        qr: true,
        aa: true,
        ..Header::default()
    }
}

pub fn encode(message: &Message) -> Vec<u8> {
    message.encode(&EncodeOptions::default()).unwrap().bytes
}

/// A multicast response: ID 0, no question.
pub fn multicast(answers: Vec<Record>, additional: Vec<Record>) -> Vec<u8> {
    encode(&Message {
        header: response_header(0),
        answers,
        additional,
        ..Message::default()
    })
}

/// A legacy unicast reply to `query`: its ID and question repeated (RFC 6762 6.7).
pub fn legacy(query: &Outgoing, answers: Vec<Record>, additional: Vec<Record>) -> Vec<u8> {
    let asked = Message::decode(&query.payload).unwrap();
    encode(&Message {
        header: response_header(asked.header.id),
        questions: asked.questions,
        answers,
        additional,
        ..Message::default()
    })
}

pub fn datagram<'a>(
    payload: &'a [u8],
    source: SocketAddr,
    destination: SocketAddr,
    on_link: &'a [Prefix],
) -> Datagram<'a> {
    Datagram {
        payload,
        source,
        destination,
        interface: IF,
        on_link,
    }
}

pub fn records_accepted(result: Result<Accepted, dnskit::mdns::Ignore>) {
    assert_eq!(result.ok(), Some(Accepted::Records));
}
