//! Shared fixtures for `zone_wildcard.rs` and `server_wildcard.rs`: the RFC 4592 2.2.1 example zone.
#![allow(dead_code)]

use dnskit::wire::{Name, Rdata, Soa};
use dnskit::zone::{Zone, ZoneBuilder, ZoneSet};
use std::net::Ipv4Addr;

pub fn n(s: &str) -> Name {
    Name::from_dotted(s).unwrap()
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

pub fn a(o: u8) -> Rdata {
    Rdata::A(Ipv4Addr::new(192, 0, 2, o))
}

pub fn txt(s: &str) -> Rdata {
    Rdata::Txt(vec![s.as_bytes().to_vec()])
}

fn mx(host: &str) -> Rdata {
    Rdata::Mx {
        preference: 10,
        exchange: n(host),
    }
}

fn srv() -> Rdata {
    Rdata::Srv {
        priority: 0,
        weight: 1,
        port: 9,
        target: Name::root(),
    }
}

/// The complete zone of RFC 4592 2.2.1. The two `subdel` NS records are replaced by an A record: delegation is not
/// served (an NS below the apex is refused), and the property under test is only that `subdel.example.` exists.
pub fn rfc_zone_builder() -> ZoneBuilder {
    Zone::builder(n("example"))
        .allow_non_test_origin("RFC 4592 2.2.1 example zone")
        .add(n("example"), 3600, soa("example"))
        .add(n("example"), 3600, Rdata::Ns(n("ns.example.com")))
        .add(n("example"), 3600, Rdata::Ns(n("ns.example.net")))
        .add(n("*.example"), 3600, txt("this is a wildcard"))
        .add(n("*.example"), 3600, mx("host1.example"))
        .add(n("sub.*.example"), 3600, txt("this is not a wildcard"))
        .add(n("host1.example"), 3600, a(1))
        .add(n("_ssh._tcp.host1.example"), 3600, srv())
        .add(n("_ssh._tcp.host2.example"), 3600, srv())
        .add(n("subdel.example"), 3600, a(2))
}

pub fn set_of(z: Zone) -> ZoneSet {
    let mut s = ZoneSet::new();
    s.insert(z).unwrap();
    s
}

pub fn rfc_set() -> ZoneSet {
    set_of(rfc_zone_builder().enable_wildcards().build().unwrap())
}
