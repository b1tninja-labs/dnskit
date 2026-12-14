//! Row `resp.special-use`: `localhost.` and `invalid.` (RFC 6761 6.3, 6.4).

#[path = "lab/mod.rs"]
mod common;

use common::{Req, n, parse, soa, tcp, udp};
use dnskit::server::{Config, Responder};
use dnskit::wire::{Class, Message, Rcode, Rdata, Type};
use dnskit::zone::{Zone, ZoneBuilder, ZoneSet};
use std::net::{Ipv4Addr, Ipv6Addr};

fn responder(zones: Vec<ZoneBuilder>) -> Responder {
    let mut set = ZoneSet::new();
    for z in zones {
        set.insert(z.build().unwrap()).unwrap();
    }
    Responder::new(set, Config::default())
}

fn zone(origin: &str) -> ZoneBuilder {
    Zone::builder(n(origin))
        .allow_non_test_origin("RFC 6761 test")
        .add(n(origin), 60, soa(60))
}

fn ask(r: &Responder, name: &str, t: Type) -> Message {
    parse(&udp(r, &Req::new(name, t)))
}

/// The one answer is the loopback address, owned by the name as it was asked, with nothing beside it.
fn assert_loopback(m: &Message, name: &str, rdata: &Rdata) {
    assert_eq!(m.header.rcode, Rcode::NOERROR, "{name}");
    assert!(!m.header.aa, "{name}: no zone is its authority");
    assert_eq!(m.questions[0].name.as_wire(), n(name).as_wire());
    assert_eq!(m.answers.len(), 1, "{name}");
    let r = &m.answers[0];
    assert_eq!(r.name.as_wire(), n(name).as_wire());
    assert_eq!((r.class, r.ttl.get()), (Class::IN, 0));
    assert_eq!(&r.rdata, rdata, "{name}");
    assert!(m.authority.is_empty() && m.additional.is_empty());
}

fn assert_negative(m: &Message, rcode: Rcode, what: &str) {
    assert_eq!(m.header.rcode, rcode, "{what}");
    assert!(!m.header.aa, "{what}");
    assert!(m.answers.is_empty() && m.authority.is_empty(), "{what}");
}

#[test]
fn resp_special_use_localhost_is_the_loopback_address() {
    // RFC 6761 6.3 items 4 and 5: address queries get the loopback address, all others an immediate negative.
    let r = responder(vec![]);
    let v4 = Rdata::A(Ipv4Addr::LOCALHOST);
    let v6 = Rdata::Aaaa(Ipv6Addr::LOCALHOST);
    for name in ["localhost", "a.b.LocalHost"] {
        assert_loopback(&ask(&r, name, Type::A), name, &v4);
        assert_loopback(&ask(&r, name, Type::AAAA), name, &v6);
        assert_loopback(&parse(&tcp(&r, &Req::new(name, Type::A))), name, &v4);
        for t in [Type::TXT, Type::NS, Type::SOA, Type::MX, Type::ANY] {
            assert_negative(&ask(&r, name, t), Rcode::NOERROR, name);
        }
    }
}

#[test]
fn resp_special_use_invalid_is_nxdomain() {
    // RFC 6761 6.4 items 4 and 5.
    let r = responder(vec![]);
    for name in ["invalid", "x.InValid"] {
        for t in [Type::A, Type::AAAA, Type::TXT, Type::ANY] {
            assert_negative(&ask(&r, name, t), Rcode::NXDOMAIN, name);
        }
    }
}

#[test]
fn resp_special_use_loaded_zones_change_nothing() {
    // RFC 6761 6.3 and 6.4 item 6: the data is fixed by the protocol, whatever local configuration says.
    let other = Rdata::A(Ipv4Addr::new(192, 0, 2, 1));
    let r = responder(vec![
        zone("invalid").add(n("x.invalid"), 60, other.clone()),
        zone("localhost").add(n("localhost"), 60, other),
    ]);
    assert_negative(&ask(&r, "x.invalid", Type::A), Rcode::NXDOMAIN, "invalid");
    assert_negative(&ask(&r, "invalid", Type::SOA), Rcode::NXDOMAIN, "apex");
    assert_loopback(
        &ask(&r, "localhost", Type::A),
        "localhost",
        &Rdata::A(Ipv4Addr::LOCALHOST),
    );
}

#[test]
fn resp_special_use_targets_are_not_followed() {
    let other = Rdata::A(Ipv4Addr::new(192, 0, 2, 1));
    let mx = |exchange: &str| Rdata::Mx {
        preference: 10,
        exchange: n(exchange),
    };
    let r = responder(vec![
        zone("invalid").add(n("x.invalid"), 60, other.clone()),
        zone("localhost").add(n("x.localhost"), 60, other),
        zone("lab.test")
            .add(n("a.lab.test"), 60, Rdata::Cname(n("x.invalid")))
            .add(n("b.lab.test"), 60, Rdata::Cname(n("x.localhost")))
            .add(n("lab.test"), 60, mx("x.invalid"))
            .add(n("lab.test"), 60, mx("x.localhost")),
    ]);
    for name in ["a.lab.test", "b.lab.test"] {
        let m = ask(&r, name, Type::A);
        assert_eq!(m.header.rcode, Rcode::NOERROR, "{name}");
        assert_eq!(m.answers.len(), 1, "{name}: the CNAME alone");
        assert_eq!(m.answers[0].rtype(), Type::CNAME);
    }
    let m = ask(&r, "lab.test", Type::MX);
    assert_eq!(m.answers.len(), 2);
    assert_eq!(m.additional, Vec::new());
}

#[test]
fn resp_special_use_is_the_last_label_of_an_internet_query() {
    let r = responder(vec![]);
    for name in [
        "localhost.example",
        "invalid.test",
        "xlocalhost",
        "notinvalid",
    ] {
        assert_eq!(
            ask(&r, name, Type::A).header.rcode,
            Rcode::REFUSED,
            "{name}"
        );
    }
    for (name, t, class) in [
        ("localhost", Type::A, 3),
        ("x.invalid", Type::A, 3),
        ("localhost", Type::AXFR, 1),
        ("invalid", Type::IXFR, 1),
    ] {
        let m = parse(&udp(&r, &Req::new(name, t).class(class)));
        assert_eq!(m.header.rcode, Rcode::REFUSED, "{name} {t:?} {class}");
    }
}
