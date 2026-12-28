//! Rows zone.delegation, zone.delegation.validate and zone.delegation.set: zone cuts in the model, the lookup and the
//! zone set (RFC 1034 4.2.1, 4.3.2 step 3b; RFC 2181 6.1; RFC 4035 2.4, 2.6, 3.1.4.1; RFC 4592 4.2).

#[path = "delegation_fixture/mod.rs"]
mod fx;

use dnskit::wire::{Class, Rdata, Type};
use dnskit::zone::text::{self, TextErrorKind};
use dnskit::zone::{Lookup, Zone, ZoneBuilder, ZoneErrorKind, ZoneSet, ZoneWarningKind};
use fx::*;

/// A lookup result in a form a table can hold.
fn got(set: &ZoneSet, name: &str, t: Type) -> String {
    let z = |z: &Zone| z.origin().to_string();
    match set.lookup(&n(name), t, Class::IN) {
        Lookup::OutOfZone => "out".to_owned(),
        Lookup::NxDomain(zone) => format!("nx {}", z(zone)),
        Lookup::NoData(zone) => format!("nodata {}", z(zone)),
        Lookup::Answer { zone, .. } => format!("answer {}", z(zone)),
        Lookup::Cname { zone, .. } => format!("cname {}", z(zone)),
        Lookup::Referral { zone, cut } => format!("referral {} {}", z(zone), cut.name()),
    }
}

fn refusal(b: ZoneBuilder) -> (String, Type, ZoneErrorKind) {
    let e = b.build().expect_err("the zone must be refused");
    (e.owner.to_string(), e.rtype, e.kind)
}

#[test]
fn zone_delegation_is_off_unless_asked_for() {
    let b = plain("host.test").add(n("sub.host.test"), 600, ns("ns.provider.example"));
    for b in [b.clone(), b.clone().enable_wildcards()] {
        assert_eq!(refusal(b).2, ZoneErrorKind::DelegationNotSupported);
    }
    let z = b.enable_delegation().build().unwrap();
    assert!(z.delegation_enabled());
    // Without the switch nothing is a cut, and DS is an opaque type like any other.
    let z = plain("host.test")
        .add(n("host.test"), 600, ds())
        .add(n("x.host.test"), 600, ds())
        .add(n("x.host.test"), 600, txt("t"))
        .build()
        .unwrap();
    assert!(!z.delegation_enabled());
    assert!(z.delegation_for(&n("x.host.test")).is_none());
    assert_eq!(got(&set_of([z]), "x.host.test", DS), "answer host.test.");
}

#[test]
fn zone_delegation_cuts_are_found() {
    let z = hosting().build().unwrap();
    let cut = |name: &str| z.delegation_for(&n(name)).map(|c| c.name().to_string());
    for name in [
        "sub.host.test",
        "SUB.Host.TEST",
        "ns1.sub.host.test",
        "nothing.at.all.sub.host.test",
    ] {
        assert_eq!(cut(name).as_deref(), Some("sub.host.test."), "{name}");
    }
    assert_eq!(
        cut("x.tok.ns1.host.test").as_deref(),
        Some("tok.ns1.host.test.")
    );
    for name in [
        "host.test",
        "www.host.test",
        "ns1.host.test",
        "other.ns1.host.test",
        "xsub.host.test",
        "sub.host.test.example",
        "test",
        ".",
    ] {
        assert_eq!(cut(name), None, "{name}");
    }
}

#[test]
fn zone_delegation_validation_refuses_what_a_cut_cannot_hold() {
    let base = || {
        plain("host.test")
            .add(n("sub.host.test"), 600, ns("ns.provider.example"))
            .enable_delegation()
    };
    let at = |owner: &str, rdata: Rdata| refusal(base().add(n(owner), 600, rdata));
    let mx = Rdata::Mx {
        preference: 1,
        exchange: n("mx.example"),
    };
    for (owner, rdata, rtype, kind) in [
        (
            "sub.host.test",
            txt("t"),
            Type::TXT,
            ZoneErrorKind::DataAtDelegation,
        ),
        (
            "SUB.host.test",
            mx.clone(),
            Type::MX,
            ZoneErrorKind::DataAtDelegation,
        ),
        (
            "sub.host.test",
            Rdata::Cname(n("www.host.test")),
            Type::CNAME,
            ZoneErrorKind::CnameWithOtherData,
        ),
        (
            "a.sub.host.test",
            txt("t"),
            Type::TXT,
            ZoneErrorKind::DataBelowDelegation,
        ),
        (
            "a.b.c.sub.host.test",
            mx,
            Type::MX,
            ZoneErrorKind::DataBelowDelegation,
        ),
        (
            "a.sub.host.test",
            Rdata::Cname(n("www.host.test")),
            Type::CNAME,
            ZoneErrorKind::DataBelowDelegation,
        ),
        // A cut below a cut is the child's business.
        (
            "deep.sub.host.test",
            ns("ns.x.example"),
            Type::NS,
            ZoneErrorKind::DataBelowDelegation,
        ),
        (
            "a.sub.host.test",
            ds(),
            DS,
            ZoneErrorKind::DataBelowDelegation,
        ),
        // RFC 4035 2.4: DS is never at an apex, and it belongs to a delegation.
        ("host.test", ds(), DS, ZoneErrorKind::DsNotAtDelegation),
        ("www.host.test", ds(), DS, ZoneErrorKind::DsNotAtDelegation),
    ] {
        // The owner is named in the case the node was first loaded with.
        assert_eq!(
            at(owner, rdata),
            (format!("{}.", owner.to_ascii_lowercase()), rtype, kind),
            "{owner}"
        );
    }
    // Addresses at and below a cut are glue and load.
    base()
        .add(n("sub.host.test"), 600, a(1))
        .add(n("sub.host.test"), 600, aaaa(1))
        .add(n("sub.host.test"), 600, ds())
        .add(n("ns.sub.host.test"), 600, a(2))
        .add(n("*.sub.host.test"), 600, a(3))
        .build()
        .unwrap();
}

#[test]
fn zone_delegation_wildcard_owner_cannot_be_a_cut() {
    let b = plain("host.test")
        .add(n("*.host.test"), 600, ns("ns.provider.example"))
        .enable_delegation();
    assert_eq!(
        refusal(b.clone().enable_wildcards()).2,
        ZoneErrorKind::WildcardDelegation
    );
    // With wildcards off `*` is an ordinary label, so this is an ordinary cut at that one name.
    let s = set_of([b.build().unwrap()]);
    assert_eq!(
        got(&s, "*.host.test", Type::A),
        "referral host.test. *.host.test."
    );
    assert_eq!(got(&s, "x.host.test", Type::A), "nx host.test.");
}

#[test]
fn zone_delegation_lookup() {
    let s = set_of([hosting().build().unwrap()]);
    let sub = "referral host.test. sub.host.test.";
    for (name, t, want) in [
        ("sub.host.test", Type::NS, sub),
        ("sub.host.test", Type::A, sub),
        ("sub.host.test", Type::ANY, sub),
        ("sub.host.test", Type::SOA, sub),
        ("sub.host.test", DS, "answer host.test."),
        ("Sub.HOST.test", DS, "answer host.test."),
        ("ns1.sub.host.test", Type::A, sub),
        ("ns1.sub.host.test", DS, sub),
        ("hidden.sub.host.test", Type::A, sub),
        ("missing.sub.host.test", Type::TXT, sub),
        ("sib.host.test", DS, "nodata host.test."),
        ("host.test", DS, "nodata host.test."),
        ("host.test", Type::NS, "answer host.test."),
        ("www.host.test", Type::A, "answer host.test."),
        ("into.host.test", Type::A, "cname host.test."),
        ("ns1.host.test", Type::A, "nodata host.test."),
        ("nope.host.test", Type::A, "nx host.test."),
        (
            "tok.ns1.host.test",
            Type::A,
            "referral host.test. tok.ns1.host.test.",
        ),
    ] {
        assert_eq!(got(&s, name, t), want, "{name} {t:?}");
    }
    let Lookup::Referral { cut, .. } = s.lookup(&n("a.sub.host.test"), Type::A, Class::IN) else {
        panic!("referral expected");
    };
    assert_eq!(
        cut.rrset(Type::NS).unwrap().rdata(),
        [ns("ns1.sub.host.test")]
    );
    assert_eq!(cut.rrset(DS).unwrap().rdata(), [ds()]);
}

#[test]
fn zone_delegation_deep_names_and_many_cuts() {
    let mut b = plain("host.test").enable_delegation();
    for i in 0..5000 {
        b = b.add(n(&format!("t{i}.host.test")), 60, ns("ns.provider.example"));
    }
    let s = set_of([b.build().unwrap()]);
    // 124 labels and the root: as deep as a name can be under this origin.
    let deep = format!("{}t4999.host.test", "a.".repeat(118));
    assert_eq!(
        got(&s, &deep, Type::A),
        "referral host.test. t4999.host.test."
    );
    let deep = format!("{}t5000.host.test", "a.".repeat(118));
    assert_eq!(got(&s, &deep, Type::A), "nx host.test.");
}

#[test]
fn zone_delegation_stops_wildcard_synthesis() {
    let s = set_of([hosting()
        .enable_wildcards()
        .add(n("*.host.test"), 60, a(7))
        .add(n("*.sub.host.test"), 60, a(8))
        .build()
        .unwrap()]);
    assert_eq!(got(&s, "x.host.test", Type::A), "answer host.test.");
    for name in ["x.sub.host.test", "a.b.sub.host.test", "x.lame.host.test"] {
        assert!(got(&s, name, Type::A).starts_with("referral"), "{name}");
        let z = s.find_zone(&n(name)).unwrap();
        assert!(z.source_of_synthesis(&n(name)).is_none(), "{name}");
    }
}

#[test]
fn zone_delegation_warnings() {
    let z = hosting().build().unwrap();
    let got: Vec<(String, ZoneWarningKind)> = z
        .warnings()
        .iter()
        .map(|w| (w.owner.to_string(), w.kind.clone()))
        .collect();
    // Only the cut whose in-domain name server has no glue: a sibling's glue, a name server outside the zone and an
    // MX target below a cut say nothing.
    assert_eq!(
        got,
        [(
            "lame.host.test.".to_owned(),
            ZoneWarningKind::TargetHasNoAddress {
                rtype: Type::NS,
                target: n("ns.lame.host.test"),
            }
        )]
    );
    // A sibling name server below another cut with no glue is the other delegation's matter; one that the zone
    // itself should hold is still reported.
    let z = plain("host.test")
        .add(n("a.host.test"), 60, ns("ns.b.host.test"))
        .add(n("b.host.test"), 60, ns("ns.provider.example"))
        .add(n("c.host.test"), 60, ns("gone.host.test"))
        .enable_delegation()
        .build()
        .unwrap();
    let owners: Vec<String> = z.warnings().iter().map(|w| w.owner.to_string()).collect();
    assert_eq!(owners, ["c.host.test."]);
}

#[test]
fn zone_delegation_referral_too_large_for_tcp() {
    let mut b = plain("host.test").enable_delegation();
    for i in 0..1500u16 {
        let server = format!("n{i}.sub.host.test");
        b = b
            .add(n("sub.host.test"), 60, ns(&server))
            .add(n(&server), 60, a(1))
            .add(n(&server), 60, aaaa(i));
    }
    assert_eq!(
        refusal(b),
        (
            "sub.host.test.".to_owned(),
            Type::NS,
            ZoneErrorKind::ReferralTooLarge
        )
    );
}

/// `example.test` delegating `cut`, with `others` loaded beside it.
fn parent(cut: &[&str]) -> Zone {
    cut.iter()
        .fold(plain("example.test").enable_delegation(), |b, c| {
            b.add(n(c), 60, ns("ns.provider.example"))
        })
        .add(n("sub.example.test"), 60, a(1))
        .build()
        .unwrap()
}

fn child(origin: &str) -> Zone {
    plain(origin)
        .add(n(&format!("www.{origin}")), 60, a(2))
        .build()
        .unwrap()
}

#[test]
fn zone_delegation_set_parent_and_child() {
    let (p, c) = ("example.test.", "sub.example.test.");
    // The parent delegates: the child answers its names, and the parent answers DS.
    let cut = ["sub.example.test"];
    let delegating = plain("example.test")
        .add(n("sub.example.test"), 60, ns("ns.provider.example"))
        .add(n("sub.example.test"), 60, ds())
        .enable_delegation()
        .build()
        .unwrap();
    let mut s = set_of([delegating, child("sub.example.test")]);
    assert_eq!(
        got(&s, "www.sub.example.test", Type::A),
        format!("answer {c}")
    );
    assert_eq!(
        got(&s, "sub.example.test", Type::SOA),
        format!("answer {c}")
    );
    assert_eq!(got(&s, "sub.example.test", Type::NS), format!("answer {c}"));
    assert_eq!(got(&s, "sub.example.test", DS), format!("answer {p}"));
    assert_eq!(got(&s, "www.sub.example.test", DS), format!("nodata {c}"));
    // A cut without DS: the parent says there is none.
    s.replace(parent(&cut));
    assert_eq!(got(&s, "sub.example.test", DS), format!("nodata {p}"));
    // No cut: the parent answers everything and the child is not consulted.
    s.replace(parent(&[]));
    assert_eq!(got(&s, "www.sub.example.test", Type::A), format!("nx {p}"));
    assert_eq!(got(&s, "sub.example.test", Type::A), format!("answer {p}"));
    assert_eq!(got(&s, "sub.example.test", DS), format!("nodata {p}"));
    assert_eq!(
        s.find_zone(&n("www.sub.example.test")).unwrap().origin(),
        &n(p)
    );
    // Delegation not enabled in the parent: nearest origin, as before.
    s.replace(plain("example.test").build().unwrap());
    assert_eq!(
        got(&s, "www.sub.example.test", Type::A),
        format!("answer {c}")
    );
    assert_eq!(got(&s, "sub.example.test", DS), format!("nodata {c}"));
    // Without the parent the child is as ever.
    s.replace(parent(&cut));
    s.remove(&n("example.test"));
    assert_eq!(got(&s, "sub.example.test", DS), format!("nodata {c}"));
    // Without the child the parent refers.
    s.insert(parent(&cut)).unwrap();
    s.remove(&n("sub.example.test"));
    assert_eq!(
        got(&s, "www.sub.example.test", Type::A),
        format!("referral {p} sub.example.test.")
    );
}

#[test]
fn zone_delegation_set_grandchildren() {
    let (top, middle, leaf) = (
        "example.test.",
        "sub.example.test.",
        "deep.sub.example.test.",
    );
    let q = "www.deep.sub.example.test";
    let mid = |cut: bool| {
        let mut b = plain("sub.example.test").enable_delegation();
        if cut {
            b = b.add(n("deep.sub.example.test"), 60, ns("ns.provider.example"));
        }
        b.build().unwrap()
    };
    // A chain of cuts: each zone answers its own.
    let mut s = set_of([
        parent(&["sub.example.test"]),
        mid(true),
        child("deep.sub.example.test"),
    ]);
    assert_eq!(got(&s, q, Type::A), format!("answer {leaf}"));
    assert_eq!(
        got(&s, "deep.sub.example.test", DS),
        format!("nodata {middle}")
    );
    // The middle zone takes its cut away: the grandchild is hidden.
    s.replace(mid(false));
    assert_eq!(got(&s, q, Type::A), format!("nx {middle}"));
    // The middle zone is gone, and the parent's cut covers the grandchild: it is served, or its own name servers
    // would be referred back here for ever. DS belongs to the zone in between, so it is referred.
    s.remove(&n("sub.example.test"));
    assert_eq!(got(&s, q, Type::A), format!("answer {leaf}"));
    assert_eq!(
        got(&s, "deep.sub.example.test", DS),
        format!("referral {top} sub.example.test.")
    );
    // No cut at all in the parent: neither child is consulted.
    s.replace(parent(&[]));
    s.insert(mid(true)).unwrap();
    assert_eq!(got(&s, q, Type::A), format!("nx {top}"));
    // The parent delegates only the grandchild's name: the unlisted middle zone stays hidden and does not get in
    // the way.
    s.replace(parent(&["deep.sub.example.test"]));
    assert_eq!(got(&s, q, Type::A), format!("answer {leaf}"));
    assert_eq!(
        got(&s, "www.sub.example.test", Type::A),
        format!("nx {top}")
    );
    assert_eq!(
        got(&s, "deep.sub.example.test", DS),
        format!("nodata {top}")
    );
    // A middle zone without delegation hides nothing below it.
    s.replace(parent(&["sub.example.test"]));
    s.replace(plain("sub.example.test").build().unwrap());
    assert_eq!(got(&s, q, Type::A), format!("answer {leaf}"));
}

#[test]
fn zone_delegation_text() {
    let file =
        b"$ORIGIN host.test.\n$TTL 600\n@ IN SOA ns admin 1 1 1 1 60\n@ NS ns\nns A 192.0.2.53\n\
        sub NS ns1.sub\nsub TYPE43 \\# 8 1234 0802 0102 0304\nns1.sub A 192.0.2.1\n";
    let z = text::parse_with(file, None, ZoneBuilder::enable_delegation).unwrap();
    assert!(z.delegation_enabled() && z.warnings().is_empty());
    assert_eq!(got(&set_of([z]), "sub.host.test", DS), "answer host.test.");
    let e = text::parse(file).unwrap_err();
    assert_eq!(e.line, 6);
    assert!(
        matches!(e.kind, TextErrorKind::Zone(z) if z.kind == ZoneErrorKind::DelegationNotSupported)
    );
    let mut bad = file.to_vec();
    bad.extend_from_slice(b"www.sub TXT no\n");
    let e = text::parse_with(&bad, None, ZoneBuilder::enable_delegation).unwrap_err();
    assert_eq!(e.line, 9);
    assert!(
        matches!(e.kind, TextErrorKind::Zone(z) if z.kind == ZoneErrorKind::DataBelowDelegation)
    );
}
