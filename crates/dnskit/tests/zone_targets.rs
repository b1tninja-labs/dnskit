//! Row `zone.ns-mx`: load warnings for a missing apex NS and for NS and MX targets (RFC 2181 6.1, 10.3).

#[path = "lab/mod.rs"]
mod common;

use common::{n, soa};
use dnskit::wire::{Name, Rdata, Type};
use dnskit::zone::{Zone, ZoneBuilder, ZoneWarning, ZoneWarningKind};
use std::net::{Ipv4Addr, Ipv6Addr};

fn a() -> Rdata {
    Rdata::A(Ipv4Addr::new(192, 0, 2, 1))
}

fn mx(preference: u16, exchange: &str) -> Rdata {
    Rdata::Mx {
        preference,
        exchange: n(exchange),
    }
}

/// A zone with an SOA and a sound apex NS, so that only what a test adds can warn.
fn base() -> ZoneBuilder {
    Zone::builder(n("lab.test"))
        .add(n("lab.test"), 60, soa(60))
        .add(n("lab.test"), 60, Rdata::Ns(n("ns.lab.test")))
        .add(n("ns.lab.test"), 60, a())
}

fn warnings(b: ZoneBuilder) -> Vec<ZoneWarning> {
    b.build()
        .expect("warnings never stop a load")
        .warnings()
        .to_vec()
}

fn warning(owner: &str, kind: ZoneWarningKind) -> ZoneWarning {
    ZoneWarning {
        owner: n(owner),
        kind,
    }
}

fn alias(rtype: Type, target: &str) -> ZoneWarningKind {
    ZoneWarningKind::TargetIsAlias {
        rtype,
        target: n(target),
    }
}

fn no_address(rtype: Type, target: &str) -> ZoneWarningKind {
    ZoneWarningKind::TargetHasNoAddress {
        rtype,
        target: n(target),
    }
}

#[test]
fn zone_ns_mx_missing_apex_ns() {
    let b = Zone::builder(n("lab.test")).add(n("lab.test"), 60, soa(60));
    assert_eq!(
        warnings(b),
        [warning("lab.test", ZoneWarningKind::MissingApexNs)]
    );
    assert_eq!(warnings(base()), []);
}

#[test]
fn zone_ns_mx_target_is_an_alias() {
    let b = base()
        .add(n("www.lab.test"), 60, Rdata::Cname(n("ns.lab.test")))
        .add(n("mail.lab.test"), 60, mx(10, "WWW.lab.test"))
        .add(n("lab.test"), 60, Rdata::Ns(n("www.lab.test")));
    // Node order; the NS or MX owner is the warning's owner, and names compare without case.
    assert_eq!(
        warnings(b),
        [
            warning("lab.test", alias(Type::NS, "www.lab.test")),
            warning("mail.lab.test", alias(Type::MX, "www.lab.test")),
        ]
    );
}

#[test]
fn zone_ns_mx_target_is_an_alias_by_wildcard() {
    let build = |b: ZoneBuilder| {
        b.add(n("*.w.lab.test"), 60, Rdata::Cname(n("ns.lab.test")))
            .add(n("mail.lab.test"), 60, mx(10, "any.w.lab.test"))
    };
    assert_eq!(
        warnings(build(base().enable_wildcards())),
        [warning("mail.lab.test", alias(Type::MX, "any.w.lab.test"))]
    );
    // Without synthesis the target does not exist, and `*` is an ordinary label.
    assert_eq!(
        warnings(build(base())),
        [
            warning("*.w.lab.test", ZoneWarningKind::WildcardLabel),
            warning("mail.lab.test", no_address(Type::MX, "any.w.lab.test")),
        ]
    );
}

#[test]
fn zone_ns_mx_target_has_no_address() {
    let b = base()
        .add(n("text.lab.test"), 60, Rdata::Txt(vec![b"x".to_vec()]))
        .add(n("leaf.empty.lab.test"), 60, a())
        .add(n("lab.test"), 60, mx(10, "text.lab.test"))
        // One warning for a target named twice by one set.
        .add(n("lab.test"), 60, mx(20, "gone.lab.test"))
        .add(n("lab.test"), 60, mx(30, "gone.lab.test"))
        // An empty non-terminal exists and has no address.
        .add(n("lab.test"), 60, mx(40, "empty.lab.test"))
        // The same target at another owner is its own warning.
        .add(n("mail.lab.test"), 60, mx(10, "gone.lab.test"));
    assert_eq!(
        warnings(b),
        [
            warning("lab.test", no_address(Type::MX, "text.lab.test")),
            warning("lab.test", no_address(Type::MX, "gone.lab.test")),
            warning("lab.test", no_address(Type::MX, "empty.lab.test")),
            warning("mail.lab.test", no_address(Type::MX, "gone.lab.test")),
        ]
    );
}

#[test]
fn zone_ns_mx_targets_that_are_sound_or_unknowable_are_silent() {
    let b = base()
        .enable_wildcards()
        .add(n("v6.lab.test"), 60, Rdata::Aaaa(Ipv6Addr::LOCALHOST))
        .add(n("*.w.lab.test"), 60, a())
        .add(n("lab.test"), 60, mx(10, "v6.lab.test"))
        .add(n("lab.test"), 60, mx(20, "any.w.lab.test"))
        // Outside the zone, label boundaries respected: nothing here can say.
        .add(n("lab.test"), 60, mx(30, "mx.other.test"))
        .add(n("lab.test"), 60, mx(40, "xlab.test"))
        .add(n("lab.test"), 60, Rdata::Ns(n("ns.other.test")))
        // RFC 7505 3: a null MX names no host.
        .add(
            n("nomail.lab.test"),
            60,
            Rdata::Mx {
                preference: 0,
                exchange: Name::root(),
            },
        );
    assert_eq!(warnings(b), []);
    // In the root zone every name is inside, and the null MX is still not a host.
    let root = Zone::builder(Name::root())
        .allow_non_test_origin("root zone test")
        .add(Name::root(), 60, soa(60))
        .add(Name::root(), 60, Rdata::Ns(n("ns.test")))
        .add(n("ns.test"), 60, a())
        .add(
            n("nomail.test"),
            60,
            Rdata::Mx {
                preference: 0,
                exchange: Name::root(),
            },
        );
    assert_eq!(warnings(root), []);
}

#[test]
fn zone_ns_mx_srv_targets_are_judged_too() {
    // RFC 2782: an SRV target has address records and is not an alias; "." says the service is not offered.
    let srv = |target: Name| Rdata::Srv {
        priority: 0,
        weight: 0,
        port: 993,
        target,
    };
    let b = base()
        .add(n("www.lab.test"), 60, Rdata::Cname(n("ns.lab.test")))
        .add(n("_a._tcp.lab.test"), 60, srv(n("www.lab.test")))
        .add(n("_b._tcp.lab.test"), 60, srv(n("gone.lab.test")))
        .add(n("_c._tcp.lab.test"), 60, srv(Name::root()))
        .add(n("_d._tcp.lab.test"), 60, srv(n("ns.lab.test")));
    assert_eq!(
        warnings(b),
        [
            warning("_a._tcp.lab.test", alias(Type::SRV, "www.lab.test")),
            warning("_b._tcp.lab.test", no_address(Type::SRV, "gone.lab.test")),
        ]
    );
}
