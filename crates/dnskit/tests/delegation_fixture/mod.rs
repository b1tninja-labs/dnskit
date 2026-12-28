//! Shared fixtures for `zone_delegation.rs` and `server_delegation.rs`: a hosting zone that delegates.
#![allow(dead_code)]

use dnskit::wire::{Name, Rdata, Soa, Type};
use dnskit::zone::{Zone, ZoneBuilder, ZoneSet};
use std::net::{Ipv4Addr, Ipv6Addr};

/// The type number of DS (RFC 4034 5). The codec has no structure for it, so it is stored as opaque RDATA.
pub const DS: Type = Type(43);

pub fn n(s: &str) -> Name {
    Name::from_dotted(s).unwrap()
}

pub fn a(o: u8) -> Rdata {
    Rdata::A(Ipv4Addr::new(192, 0, 2, o))
}

pub fn aaaa(o: u16) -> Rdata {
    Rdata::Aaaa(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, o))
}

pub fn ns(target: &str) -> Rdata {
    Rdata::Ns(n(target))
}

pub fn txt(s: &str) -> Rdata {
    Rdata::Txt(vec![s.as_bytes().to_vec()])
}

pub fn ds() -> Rdata {
    Rdata::Unknown {
        rtype: DS,
        data: vec![0x12, 0x34, 8, 2, 1, 2, 3, 4],
    }
}

pub fn soa(origin: &str) -> Rdata {
    Rdata::Soa(Soa {
        mname: n(&format!("ns.{origin}")),
        rname: n(&format!("hostmaster.{origin}")),
        serial: 1,
        refresh: 7200,
        retry: 900,
        expire: 1_209_600,
        minimum: 300,
    })
}

/// A zone with an apex SOA and NS and nothing else.
pub fn plain(origin: &str) -> ZoneBuilder {
    Zone::builder(n(origin))
        .add(n(origin), 3600, soa(origin))
        .add(n(origin), 3600, ns(&format!("ns.{origin}")))
        .add(n(&format!("ns.{origin}")), 3600, a(53))
}

/// `host.test`, delegating: `sub` (signed, in-domain glue), `sib` (name server under `sub`), `far` (name server
/// outside the zone), `lame` (in-domain name server with no glue) and `tok.ns1` (below an empty non-terminal).
pub fn hosting() -> ZoneBuilder {
    plain("host.test")
        .add(n("sub.host.test"), 600, ns("ns1.sub.host.test"))
        .add(n("sub.host.test"), 600, ds())
        .add(n("ns1.sub.host.test"), 600, a(1))
        .add(n("ns1.sub.host.test"), 600, aaaa(1))
        // Addresses below the cut that no NS names: glue all the same, never answered.
        .add(n("hidden.sub.host.test"), 600, a(66))
        .add(n("sib.host.test"), 600, ns("ns1.sub.host.test"))
        .add(n("far.host.test"), 600, ns("ns.provider.example"))
        .add(n("lame.host.test"), 600, ns("ns.lame.host.test"))
        .add(n("tok.ns1.host.test"), 60, ns("a.claims.example"))
        .add(n("www.host.test"), 600, a(80))
        .add(
            n("into.host.test"),
            600,
            Rdata::Cname(n("www.sub.host.test")),
        )
        .add(
            n("host.test"),
            600,
            Rdata::Mx {
                preference: 10,
                exchange: n("hidden.sub.host.test"),
            },
        )
        .enable_delegation()
}

pub fn set_of(zones: impl IntoIterator<Item = Zone>) -> ZoneSet {
    let mut s = ZoneSet::new();
    for z in zones {
        s.insert(z).unwrap();
    }
    s
}
