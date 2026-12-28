//! Row zone.wildcard at the zone level (RFC 4592): opt-in synthesis, closest encloser, source of synthesis,
//! existence rules, load-time refusals. The responder side is in `server_wildcard.rs`.

#[path = "zone_wildcard_fixture/mod.rs"]
mod fx;

use dnskit::wire::{Class, Rdata, Type};
use dnskit::zone::{Lookup, Zone, ZoneErrorKind, ZoneWarningKind};
use fx::{a, n, rfc_set, rfc_zone_builder, set_of, soa, txt};

#[derive(Debug, PartialEq)]
enum Want {
    Answer(Type),
    NoData,
    NxDomain,
}

fn got(l: Lookup<'_>) -> Want {
    match l {
        Lookup::Answer { rrset, .. } => Want::Answer(rrset.rtype()),
        Lookup::Cname { .. } => panic!("unexpected CNAME"),
        Lookup::NoData(_) => Want::NoData,
        Lookup::NxDomain(_) => Want::NxDomain,
        Lookup::OutOfZone => panic!("out of zone"),
        Lookup::Referral { .. } => panic!("unexpected referral"),
    }
}

#[test]
fn zone_wildcard_rfc4592_2_2_1_table() {
    let set = rfc_set();
    // (QNAME, QTYPE, expectation). The first three are "synthesized" (RFC 4592 2.2.1), the rest "not synthesized":
    // those that name an existing node get NODATA, those that fall off the tree below an encloser without a `*`
    // child get NXDOMAIN (the delegation case, host.subdel.example., is NXDOMAIN here because v1 has no cuts).
    let table = [
        ("host3.example", Type::MX, Want::Answer(Type::MX)),
        ("host3.example", Type::A, Want::NoData),
        ("foo.bar.example", Type::TXT, Want::Answer(Type::TXT)),
        ("host1.example", Type::MX, Want::NoData),
        ("sub.*.example", Type::MX, Want::NoData),
        ("_telnet._tcp.host1.example", Type(33), Want::NxDomain),
        ("host.subdel.example", Type::A, Want::NxDomain),
        ("ghost.*.example", Type::MX, Want::NxDomain),
    ];
    for (qname, qtype, want) in table {
        assert_eq!(
            got(set.lookup(&n(qname), qtype, Class::IN)),
            want,
            "{qname} {qtype:?}"
        );
    }
}

#[test]
fn zone_wildcard_rfc4592_3_3_2_closest_encloser_chart() {
    let z = rfc_zone_builder().enable_wildcards().build().unwrap();
    // QNAME, closest encloser, whether a source of synthesis exists (RFC 4592 3.3.2).
    let chart = [
        ("host3.example", "example.", true),
        ("_telnet._tcp.host1.example", "_tcp.host1.example.", false),
        ("_dns._udp.host2.example", "host2.example.", false),
        ("_telnet._tcp.host3.example", "example.", true),
        ("_chat._udp.host3.example", "example.", true),
        ("foobar.*.example", "*.example.", false),
    ];
    for (qname, ce, source) in chart {
        let q = n(qname);
        assert_eq!(
            z.closest_encloser(&q).unwrap().name().to_string(),
            ce,
            "{qname}"
        );
        let src = z.source_of_synthesis(&q);
        assert_eq!(src.is_some(), source, "{qname}");
        if let Some(s) = src {
            assert_eq!(s.name().to_string(), "*.example.");
        }
    }
}

#[test]
fn zone_wildcard_off_is_todays_behaviour() {
    // Without the flag `*` is an ordinary label with the warning, and nothing is synthesised.
    let z = rfc_zone_builder().build().unwrap();
    assert!(!z.wildcards_enabled());
    assert!(z.source_of_synthesis(&n("host3.example")).is_none());
    let count = z
        .warnings()
        .iter()
        .filter(|w| w.kind == ZoneWarningKind::WildcardLabel)
        .count();
    assert_eq!(count, 2, "*.example and sub.*.example");
    let set = set_of(z);
    assert_eq!(
        got(set.lookup(&n("host3.example"), Type::MX, Class::IN)),
        Want::NxDomain
    );
    assert_eq!(
        got(set.lookup(&n("*.example"), Type::MX, Class::IN)),
        Want::Answer(Type::MX)
    );
}

#[test]
fn zone_wildcard_warning_only_for_non_leftmost_star() {
    // RFC 4592 2.1.1: only a leftmost `*` is a wildcard owner; `sub.*.example.` stays an ordinary name with the note.
    let z = rfc_zone_builder().enable_wildcards().build().unwrap();
    assert!(z.wildcards_enabled());
    let owners: Vec<String> = z
        .warnings()
        .iter()
        .filter(|w| w.kind == ZoneWarningKind::WildcardLabel)
        .map(|w| w.owner.to_string())
        .collect();
    assert_eq!(owners, ["sub.*.example."]);
}

#[test]
fn zone_wildcard_query_star_is_a_literal_name() {
    // RFC 4592 2.3: `*` in a query name only matches the `*` node.
    let set = rfc_set();
    assert_eq!(
        got(set.lookup(&n("*.example"), Type::TXT, Class::IN)),
        Want::Answer(Type::TXT)
    );
    // `*.nowhere.example` does not exist, closest encloser example., source *.example. synthesises for it.
    assert_eq!(
        got(set.lookup(&n("*.nowhere.example"), Type::TXT, Class::IN)),
        Want::Answer(Type::TXT)
    );
    // `*.*.example` does not exist and *.example. is its closest encloser: no source.
    assert_eq!(
        got(set.lookup(&n("*.*.example"), Type::TXT, Class::IN)),
        Want::NxDomain
    );
}

#[test]
fn zone_wildcard_is_case_insensitive() {
    let set = rfc_set();
    assert_eq!(
        got(set.lookup(&n("HOST3.Example"), Type::MX, Class::IN)),
        Want::Answer(Type::MX)
    );
    assert_eq!(
        got(set.lookup(&n("HOST1.EXAMPLE"), Type::MX, Class::IN)),
        Want::NoData
    );
}

#[test]
fn zone_wildcard_empty_non_terminal_suppresses_synthesis() {
    // _tcp.host1.example. exists only as an ancestor of _ssh._tcp.host1.example. (RFC 4592 2.2.2, 2.2.3).
    let set = rfc_set();
    assert_eq!(
        got(set.lookup(&n("_tcp.host1.example"), Type::TXT, Class::IN)),
        Want::NoData
    );
    // The wildcard's own descendant sub.*.example. makes *.example. exist even with no data of its own.
    let z = Zone::builder(n("example"))
        .allow_non_test_origin("t")
        .enable_wildcards()
        .add(n("example"), 60, soa("example"))
        .add(n("sub.*.example"), 60, txt("x"))
        .build()
        .unwrap();
    let set = set_of(z);
    // *.example. is an empty non-terminal source: NODATA, not NXDOMAIN (RFC 4592 4.9).
    assert_eq!(
        got(set.lookup(&n("anything.example"), Type::A, Class::IN)),
        Want::NoData
    );
    assert_eq!(
        got(set.lookup(&n("x.sub.*.example"), Type::A, Class::IN)),
        Want::NxDomain
    );
}

#[test]
fn zone_wildcard_wildcard_only_zone() {
    let z = Zone::builder(n("only.test"))
        .enable_wildcards()
        .add(n("only.test"), 60, soa("only.test"))
        .add(n("*.only.test"), 60, a(7))
        .build()
        .unwrap();
    let set = set_of(z);
    for q in ["x.only.test", "a.b.c.only.test", "*.only.test"] {
        assert_eq!(
            got(set.lookup(&n(q), Type::A, Class::IN)),
            Want::Answer(Type::A),
            "{q}"
        );
    }
    // The apex exists and has no A: NODATA, the wildcard never answers for its own parent.
    assert_eq!(
        got(set.lookup(&n("only.test"), Type::A, Class::IN)),
        Want::NoData
    );
    // Types the wildcard lacks are NODATA, not NXDOMAIN.
    assert_eq!(
        got(set.lookup(&n("x.only.test"), Type::AAAA, Class::IN)),
        Want::NoData
    );
}

#[test]
fn zone_wildcard_apex_and_star_star() {
    // `*.*.zone` only: a.b.zone has closest encloser zone and source *.zone, which is an empty non-terminal.
    let z = Zone::builder(n("z.test"))
        .enable_wildcards()
        .add(n("z.test"), 60, soa("z.test"))
        .add(n("*.*.z.test"), 60, a(8))
        .build()
        .unwrap();
    let set = set_of(z);
    assert_eq!(
        got(set.lookup(&n("a.b.z.test"), Type::A, Class::IN)),
        Want::NoData
    );
    // x.*.z.test. has closest encloser *.z.test. and source *.*.z.test.
    assert_eq!(
        got(set.lookup(&n("x.*.z.test"), Type::A, Class::IN)),
        Want::Answer(Type::A)
    );
    assert_eq!(
        got(set.lookup(&n("x.y.*.z.test"), Type::A, Class::IN)),
        Want::Answer(Type::A)
    );
    // Both wildcards: *.zone covers one-label names, *.*.zone covers those under a `*` node.
    let z = Zone::builder(n("z.test"))
        .enable_wildcards()
        .add(n("z.test"), 60, soa("z.test"))
        .add(n("*.z.test"), 60, a(9))
        .add(n("*.*.z.test"), 60, a(8))
        .build()
        .unwrap();
    let set = set_of(z);
    assert_eq!(
        got(set.lookup(&n("a.z.test"), Type::A, Class::IN)),
        Want::Answer(Type::A)
    );
    // a.b.z.test. has closest encloser z.test. (b.z.test. does not exist), so the source is *.z.test., not *.*.
    assert_eq!(
        got(set.lookup(&n("a.b.z.test"), Type::A, Class::IN)),
        Want::Answer(Type::A)
    );
    assert_eq!(
        got(set.lookup(&n("x.*.z.test"), Type::A, Class::IN)),
        Want::Answer(Type::A)
    );
    // A wildcard directly under a one-label origin.
    let z = Zone::builder(n("test"))
        .allow_non_test_origin("t")
        .enable_wildcards()
        .add(n("test"), 60, soa("test"))
        .add(n("*.test"), 60, a(9))
        .build()
        .unwrap();
    assert!(z.source_of_synthesis(&n("deep.er.test")).is_some());
}

#[test]
fn zone_wildcard_very_deep_query_name() {
    let set = rfc_set();
    // 110 one-octet labels: 220 octets plus `example.`.
    let deep = format!("{}example", "a.".repeat(110));
    assert_eq!(
        got(set.lookup(&n(&deep), Type::TXT, Class::IN)),
        Want::Answer(Type::TXT)
    );
}

#[test]
fn zone_wildcard_refusals_at_load() {
    // RFC 4592 4.1, 4.2: no SOA and no NS at a wildcard owner (both are refused below the apex).
    let base = || {
        Zone::builder(n("example"))
            .allow_non_test_origin("t")
            .enable_wildcards()
            .add(n("example"), 60, soa("example"))
    };
    let e = base()
        .add(n("*.example"), 60, soa("example"))
        .build()
        .unwrap_err();
    assert_eq!(e.kind, ZoneErrorKind::SoaNotAtApex);
    let e = base()
        .add(n("*.example"), 60, Rdata::Ns(n("ns.example")))
        .build()
        .unwrap_err();
    assert_eq!(e.kind, ZoneErrorKind::DelegationNotSupported);
    // A CNAME at a wildcard follows the ordinary CNAME rules.
    let e = base()
        .add(n("*.example"), 60, Rdata::Cname(n("t.example")))
        .add(n("*.example"), 60, a(1))
        .build()
        .unwrap_err();
    assert_eq!(e.kind, ZoneErrorKind::CnameWithOtherData);
    let e = base()
        .add(n("*.example"), 60, Rdata::Cname(n("t.example")))
        .add(n("*.example"), 60, Rdata::Cname(n("u.example")))
        .build()
        .unwrap_err();
    assert_eq!(e.kind, ZoneErrorKind::MultipleCname);
    // RRset TTL rules are unchanged at a wildcard.
    let e = base()
        .add(n("*.example"), 60, a(1))
        .add(n("*.example"), 61, a(2))
        .build()
        .unwrap_err();
    assert!(matches!(e.kind, ZoneErrorKind::TtlMismatch { .. }));
}
