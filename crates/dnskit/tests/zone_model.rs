//! Rows zone.model, zone.validate, zone.ttl.rrset, zone.ent, zone.lookup, zone.lab-domain (no I/O; the zone API only).

#[path = "lab/mod.rs"]
mod common;

use common::{lab_zone, n, soa};
use dnskit::wire::{Class, Rdata, Ttl, Type};
use dnskit::zone::{
    Lookup, Zone, ZoneError, ZoneErrorKind, ZoneSet, ZoneWarningKind, under_test_tld,
};
use std::net::Ipv4Addr;

fn a(o: u8) -> Rdata {
    Rdata::A(Ipv4Addr::new(192, 0, 2, o))
}

fn base() -> dnskit::zone::ZoneBuilder {
    Zone::builder(n("lab.test")).add(n("lab.test"), 3600, soa(300))
}

fn err(b: dnskit::zone::ZoneBuilder) -> ZoneError {
    b.build().expect_err("zone must be refused")
}

fn set() -> ZoneSet {
    let mut s = ZoneSet::new();
    s.insert(lab_zone()).unwrap();
    s
}

#[test]
fn zone_model() {
    // RFC 4343 4.2 / RFC 1034 4.3.2: names compare case-insensitively, the loaded case is kept.
    let z = lab_zone();
    let node = z.node(&n("mixedcase.LAB.test")).expect("folded lookup");
    assert_eq!(node.name().as_wire(), n("MixedCase.lab.test").as_wire());
    assert!(
        node.name().exact_eq(&n("MixedCase.lab.test")),
        "original case kept"
    );
    assert_eq!(z.origin().to_string(), "lab.test.");
    let (soa, ttl) = z.soa();
    assert_eq!((soa.minimum, ttl.get()), (300, 3600));
    // An RRset holds its records in load order under one TTL.
    let multi = z
        .node(&n("multi.lab.test"))
        .unwrap()
        .rrset(Type::A)
        .unwrap();
    assert_eq!(multi.rdata(), &[a(11), a(12), a(13)]);
    assert_eq!(multi.ttl(), Ttl::new(120).unwrap());
    assert_eq!(multi.rtype(), Type::A);
    // The model is immutable: the only way in is the builder, and a built Zone exposes only shared references.
    assert!(z.node(&n("nowhere.lab.test")).is_none());
}

#[test]
fn zone_model_nearest_zone_wins() {
    // RFC 1034 4.3.2 step 2: the zone whose origin is the nearest ancestor of QNAME.
    let child = Zone::builder(n("sub.lab.test"))
        .add(n("sub.lab.test"), 60, soa(60))
        .add(n("h.sub.lab.test"), 60, a(1))
        .build()
        .unwrap();
    let mut s = set();
    s.insert(child).unwrap();
    assert_eq!(
        s.find_zone(&n("h.SUB.lab.test"))
            .unwrap()
            .origin()
            .to_string(),
        "sub.lab.test."
    );
    assert_eq!(
        s.find_zone(&n("a-only.lab.test"))
            .unwrap()
            .origin()
            .to_string(),
        "lab.test."
    );
    assert!(s.find_zone(&n("lab.example")).is_none());
    assert!(s.find_zone(&n("test")).is_none());
    assert!(
        s.find_zone(&n("xlab.test")).is_none(),
        "label boundary, not suffix bytes"
    );
    // The same origin twice, in another case, is refused.
    let dup = Zone::builder(n("LAB.test"))
        .add(n("LAB.test"), 1, soa(1))
        .build()
        .unwrap();
    assert_eq!(s.insert(dup).unwrap_err().0.to_string(), "LAB.test.");
    assert_eq!(s.len(), 2);
}

#[test]
fn zone_validate() {
    // Each refusal names the owner and the type (zone.validate).
    let no_soa = err(Zone::builder(n("lab.test")).add(n("x.lab.test"), 1, a(1)));
    assert_eq!(
        (no_soa.owner.to_string(), no_soa.rtype, no_soa.kind),
        ("lab.test.".into(), Type::SOA, ZoneErrorKind::MissingSoa)
    );

    let two_soa = err(base().add(n("lab.test"), 3600, soa(301)));
    assert_eq!(
        (two_soa.owner.to_string(), two_soa.rtype, two_soa.kind),
        ("lab.test.".into(), Type::SOA, ZoneErrorKind::MultipleSoa)
    );

    let soa_below = err(base().add(n("x.lab.test"), 3600, soa(1)));
    assert_eq!(
        (soa_below.owner.to_string(), soa_below.kind),
        ("x.lab.test.".into(), ZoneErrorKind::SoaNotAtApex)
    );

    let cname_mix = err(base()
        .add(n("c.lab.test"), 60, Rdata::Cname(n("a.lab.test")))
        .add(n("c.lab.test"), 60, a(1)));
    assert_eq!(
        (
            cname_mix.owner.to_string(),
            cname_mix.rtype,
            cname_mix.kind.clone()
        ),
        (
            "c.lab.test.".into(),
            Type::CNAME,
            ZoneErrorKind::CnameWithOtherData
        )
    );
    // Order must not matter.
    let cname_mix2 = err(base().add(n("c.lab.test"), 60, a(1)).add(
        n("c.lab.test"),
        60,
        Rdata::Cname(n("a.lab.test")),
    ));
    assert_eq!(cname_mix2.kind, ZoneErrorKind::CnameWithOtherData);
    // The message names owner and type.
    assert!(cname_mix.to_string().contains("c.lab.test."));
    assert!(cname_mix.to_string().contains("CNAME"));

    let two_cname = err(base()
        .add(n("c.lab.test"), 60, Rdata::Cname(n("a.lab.test")))
        .add(n("c.lab.test"), 60, Rdata::Cname(n("b.lab.test"))));
    assert_eq!(
        (two_cname.rtype, two_cname.kind),
        (Type::CNAME, ZoneErrorKind::MultipleCname)
    );

    let outside = err(base().add(n("x.other.test"), 60, a(1)));
    assert_eq!(
        (outside.owner.to_string(), outside.rtype, outside.kind),
        ("x.other.test.".into(), Type::A, ZoneErrorKind::OutOfZone)
    );
    // A name that merely ends in the same octets as the origin is outside it.
    assert_eq!(
        err(base().add(n("xlab.test"), 60, a(1))).kind,
        ZoneErrorKind::OutOfZone
    );

    // A single label whose octets spell the origin's wire form ends with the same bytes but is not below it.
    let sneaky = dnskit::wire::Name::from_labels([&b"labtest"[..]]).unwrap();
    assert_eq!(
        err(base().add(sneaky.clone(), 60, a(1))).kind,
        ZoneErrorKind::OutOfZone
    );
    let mut s = set();
    assert!(s.find_zone(&sneaky).is_none());
    s.insert(
        Zone::builder(n("other.test"))
            .add(n("other.test"), 1, soa(1))
            .build()
            .unwrap(),
    )
    .unwrap();

    let deleg = err(base().add(n("child.lab.test"), 60, Rdata::Ns(n("ns.child.lab.test"))));
    assert_eq!(
        (deleg.owner.to_string(), deleg.rtype, deleg.kind),
        (
            "child.lab.test.".into(),
            Type::NS,
            ZoneErrorKind::DelegationNotSupported
        )
    );

    let dup = err(base()
        .add(n("h.lab.test"), 60, a(1))
        .add(n("H.lab.test"), 60, a(1)));
    assert_eq!(
        (dup.rtype, dup.kind),
        (Type::A, ZoneErrorKind::DuplicateRecord)
    );

    // RFC 2181 8: a TTL with the top bit set is refused, 2147483647 is the last good value.
    let big = err(base().add(n("h.lab.test"), 0x8000_0000, a(1)));
    assert_eq!(big.kind, ZoneErrorKind::TtlOutOfRange(0x8000_0000));
    assert!(
        base()
            .add(n("h.lab.test"), 0x7fff_ffff, a(1))
            .build()
            .is_ok()
    );
}

#[test]
fn zone_validate_unstorable_types() {
    // OPT and meta types cannot be stored.
    let opt = err(base().add(n("h.lab.test"), 1, Rdata::Opt(vec![])));
    assert_eq!(
        (opt.rtype, opt.kind),
        (Type::OPT, ZoneErrorKind::InvalidType)
    );
    let axfr = err(base().add(
        n("h.lab.test"),
        1,
        Rdata::Unknown {
            rtype: Type::AXFR,
            data: vec![],
        },
    ));
    assert_eq!(axfr.kind, ZoneErrorKind::InvalidType);
    // An opaque payload for a type the codec structures would bypass the checks above.
    let sneaky = err(base().add(
        n("h.lab.test"),
        1,
        Rdata::Unknown {
            rtype: Type::SOA,
            data: vec![0],
        },
    ));
    assert_eq!(sneaky.kind, ZoneErrorKind::InvalidType);
}

#[test]
fn zone_validate_says_what_is_wrong_with_rdata() {
    // RFC 1035 3.3.14 and 3.3: one or more character-strings, each of at most 255 octets; MB has one name, MINFO two.
    let names = |rtype, count| Rdata::Names {
        rtype,
        names: vec![n("x.lab.test"); count],
    };
    for (rdata, what) in [
        (Rdata::Txt(vec![]), "TXT record with no character-strings"),
        (
            Rdata::Txt(vec![b"a".to_vec(), vec![b'x'; 256]]),
            "character-string longer than 255 octets",
        ),
        (names(Type::MB, 0), "wrong number of names for the type"),
        (names(Type::MINFO, 1), "wrong number of names for the type"),
        (names(Type::TXT, 1), "not a type whose RDATA is names"),
    ] {
        let e = err(base().add(n("h.lab.test"), 1, rdata.clone()));
        assert_eq!(e.kind, ZoneErrorKind::BadRdata(what), "{rdata:?}");
        assert!(e.to_string().contains(what), "{e}");
    }
    let good = base()
        .add(
            n("h.lab.test"),
            1,
            Rdata::Txt(vec![vec![b'x'; 255], vec![]]),
        )
        .add(n("h.lab.test"), 1, names(Type::MINFO, 2));
    assert!(good.build().is_ok());
}

#[test]
fn zone_validate_refused_type_ranges() {
    // RFC 6895 3.1: 0 and 65535 are reserved and 128 to 255 are for query and meta types, which RFC 3597 2 does not
    // count as unknown types. OPT (41) is only found inside a message.
    let add = |t: u16| {
        base().add(
            n("h.lab.test"),
            1,
            Rdata::Unknown {
                rtype: Type(t),
                data: vec![1],
            },
        )
    };
    for t in [0, 41, 128, 129, 200, 248, 249, 255, 65535] {
        assert_eq!(err(add(t)).kind, ZoneErrorKind::InvalidType, "type {t}");
    }
    for t in [40, 42, 127, 256, 65280, 65534] {
        assert!(add(t).build().is_ok(), "type {t}");
    }
}

#[test]
fn zone_validate_obsolete_and_unserved_types() {
    // RFC 1123 6.1.3.6: a name server MUST NOT load MD or MF, typed or opaque. RFC 6672: DNAME (39) would be served
    // without its substitution, so it is refused too.
    for rtype in [Type::MD, Type::MF] {
        let typed = base().add(
            n("h.lab.test"),
            1,
            Rdata::Names {
                rtype,
                names: vec![n("a.lab.test")],
            },
        );
        assert_eq!(err(typed).kind, ZoneErrorKind::InvalidType, "{rtype:?}");
    }
    for t in [3, 4, 39] {
        let opaque = base().add(
            n("h.lab.test"),
            1,
            Rdata::Unknown {
                rtype: Type(t),
                data: vec![0],
            },
        );
        assert_eq!(err(opaque).kind, ZoneErrorKind::InvalidType, "type {t}");
    }
}

#[test]
fn zone_unknown_rdata_compared_by_bytes() {
    // RFC 3597 6: unknown RDATA is equal only octet for octet. Two records that differ in ASCII case (which would be
    // one name if the octets were read as a name) or by a trailing zero are distinct; identical octets are one record.
    let rd = |data: &[u8]| Rdata::Unknown {
        rtype: Type(0xFF00),
        data: data.to_vec(),
    };
    let octets: [&[u8]; 3] = [
        b"\x03www\x04test\x00",
        b"\x03WWW\x04test\x00",
        b"\x03www\x04test\x00\x00",
    ];
    let mut b = base();
    for data in octets {
        b = b.add(n("u.lab.test"), 60, rd(data));
    }
    let z = b.clone().build().unwrap();
    let set = z
        .node(&n("u.lab.test"))
        .unwrap()
        .rrset(Type(0xFF00))
        .unwrap();
    assert_eq!(set.rdata(), octets.map(rd));
    for data in octets {
        let dup = err(b.clone().add(n("u.lab.test"), 60, rd(data)));
        assert_eq!(dup.kind, ZoneErrorKind::DuplicateRecord, "{data:?}");
    }
}

#[test]
fn zone_validate_warnings_are_not_errors() {
    // RFC 2181 11: unusual labels are legal, so they warn and the zone loads.
    let z = base()
        .add(n("lab.test"), 60, Rdata::Ns(n("ns.other.test")))
        .add(n("*.lab.test"), 60, a(1))
        .add(
            dnskit::wire::Name::from_labels([&b"sp ace"[..], b"lab", b"test"]).unwrap(),
            60,
            a(2),
        )
        .add(n("_dmarc.lab.test"), 60, a(3))
        .build()
        .unwrap();
    let kinds: Vec<_> = z
        .warnings()
        .iter()
        .map(|w| (w.owner.to_string(), w.kind.clone()))
        .collect();
    assert!(kinds.contains(&("*.lab.test.".into(), ZoneWarningKind::WildcardLabel)));
    assert!(kinds.contains(&("sp\\032ace.lab.test.".into(), ZoneWarningKind::UnusualLabel)));
    assert_eq!(
        kinds.len(),
        2,
        "underscore and hyphen are ordinary: {kinds:?}"
    );
    // D10: the wildcard is an ordinary label, nothing is synthesised.
    let s = {
        let mut s = ZoneSet::new();
        s.insert(z).unwrap();
        s
    };
    assert!(matches!(
        s.lookup(&n("other.lab.test"), Type::A, Class::IN),
        Lookup::NxDomain(_)
    ));
}

#[test]
fn zone_ttl_rrset() {
    // RFC 2181 5.2: differing TTLs inside one RRset are refused, never minimised.
    let e = err(base()
        .add(n("h.lab.test"), 60, a(1))
        .add(n("h.lab.test"), 61, a(2)));
    assert_eq!(
        (e.owner.to_string(), e.rtype, e.kind),
        (
            "h.lab.test.".into(),
            Type::A,
            ZoneErrorKind::TtlMismatch {
                existing: 60,
                found: 61
            }
        )
    );
    // Different types at one name may differ.
    assert!(
        base()
            .add(n("h.lab.test"), 60, a(1))
            .add(n("h.lab.test"), 61, Rdata::Txt(vec![b"x".to_vec()]))
            .build()
            .is_ok()
    );
}

#[test]
fn zone_ent() {
    // RFC 4592 2.2.2: a.b.c.lab.test is loaded, so b.c.lab.test and c.lab.test exist without owning data.
    let s = set();
    let z = s.find_zone(&n("c.lab.test")).unwrap();
    for ent in ["c.lab.test", "b.c.lab.test", "a.b.c.lab.test"] {
        let node = z
            .node(&n(ent))
            .unwrap_or_else(|| panic!("{ent} must exist"));
        assert_eq!(node.rrsets().count(), 0, "{ent} is empty");
        assert!(matches!(
            s.lookup(&n(ent), Type::A, Class::IN),
            Lookup::NoData(_)
        ));
    }
    // A name beside them that is not an ancestor still does not exist; nor does one below a leaf.
    assert!(matches!(
        s.lookup(&n("d.c.lab.test"), Type::A, Class::IN),
        Lookup::NxDomain(_)
    ));
    assert!(matches!(
        s.lookup(&n("x.leaf.a.b.c.lab.test"), Type::A, Class::IN),
        Lookup::NxDomain(_)
    ));
    // The origin is never an empty non-terminal: it holds the SOA.
    assert!(z.node(&n("lab.test")).unwrap().rrset(Type::SOA).is_some());
}

#[test]
fn zone_lookup() {
    let s = set();
    let q = |name: &str, t: Type| s.lookup(&n(name), t, Class::IN);
    assert!(matches!(
        q("A-ONLY.lab.test", Type::A),
        Lookup::Answer { rrset, .. } if rrset.rdata() == [a(10)]
    ));
    assert!(matches!(
        q("a-only.lab.test", Type::AAAA),
        Lookup::NoData(_)
    ));
    assert!(
        matches!(q("nope.lab.test", Type::A), Lookup::NxDomain(z) if z.origin().to_string() == "lab.test.")
    );
    assert!(matches!(
        q("a-only.example.test", Type::A),
        Lookup::OutOfZone
    ));
    assert!(matches!(q("alias.lab.test", Type::A), Lookup::Cname { .. }));
    // Asking for the CNAME itself is an answer, not a redirect.
    assert!(matches!(
        q("alias.lab.test", Type::CNAME),
        Lookup::Answer { .. }
    ));
    // The apex answers SOA and NS.
    assert!(matches!(q("lab.test", Type::SOA), Lookup::Answer { .. }));
    assert!(matches!(q("LAB.TEST", Type::NS), Lookup::Answer { .. }));
    // Only class IN is loaded.
    assert!(matches!(
        s.lookup(&n("a-only.lab.test"), Type::A, Class::CH),
        Lookup::OutOfZone
    ));
    // Pure: the same inputs give the same variant twice.
    assert!(matches!(q("nope.lab.test", Type::A), Lookup::NxDomain(_)));
}

#[test]
fn zone_negative_ttl_is_the_smaller_of_soa_ttl_and_minimum() {
    let low_ttl = Zone::builder(n("lab.test"))
        .add(n("lab.test"), 60, soa(900))
        .build()
        .unwrap();
    assert_eq!(low_ttl.negative_ttl().get(), 60);
    let low_min = Zone::builder(n("lab.test"))
        .add(n("lab.test"), 3600, soa(300))
        .build()
        .unwrap();
    assert_eq!(low_min.negative_ttl().get(), 300);
    // A MINIMUM with the top bit set cannot push the emitted TTL out of range.
    let huge = Zone::builder(n("lab.test"))
        .add(n("lab.test"), 3600, soa(u32::MAX))
        .build()
        .unwrap();
    assert_eq!(huge.negative_ttl().get(), 3600);
}

#[test]
fn zone_lab_domain() {
    // RFC 2606 2 / RFC 6761 6.2: the lab zones used here live under .test and raise no warning.
    assert!(under_test_tld(&n("lab.test")));
    assert!(under_test_tld(&n("A.B.TEST")));
    assert!(under_test_tld(&n("test")));
    assert!(!under_test_tld(&n("lab.example")));
    assert!(!under_test_tld(&n("test.example")));
    assert!(!under_test_tld(&n("contest")));
    assert!(!under_test_tld(&dnskit::wire::Name::root()));
    let z = lab_zone();
    assert!(z.warnings().is_empty(), "{:?}", z.warnings());
    for node in z.nodes() {
        assert!(
            under_test_tld(node.name()),
            "{} is not under .test",
            node.name()
        );
    }
    // Outside .test is a warning, not an error, and an explicit reason silences it.
    // The NS, outside the zone, keeps the `zone.ns-mx` warnings out of the count.
    let ns = || Rdata::Ns(n("ns.lab.test"));
    let real = Zone::builder(n("lab.example"))
        .add(n("lab.example"), 60, soa(60))
        .add(n("lab.example"), 60, ns())
        .build()
        .unwrap();
    assert_eq!(real.warnings().len(), 1);
    assert_eq!(
        real.warnings()[0].kind,
        ZoneWarningKind::OriginOutsideTestTld
    );
    let ok = Zone::builder(n("lab.example"))
        .add(n("lab.example"), 60, soa(60))
        .add(n("lab.example"), 60, ns())
        .allow_non_test_origin("the lab owns this name")
        .build()
        .unwrap();
    assert_eq!(ok.warnings().len(), 0);
}

/// `count` distinct A records at one owner.
fn many_a(owner: &str, count: u32) -> dnskit::zone::ZoneBuilder {
    let mut b = base();
    for i in 0..count {
        b = b.add(n(owner), 60, Rdata::A(Ipv4Addr::from(0x0a00_0000 + i)));
    }
    b
}

#[test]
fn zone_validate_refuses_an_rrset_too_large_for_a_tcp_message() {
    // 5000 A records are about 80 KB: no TCP message can carry the RRset, and TC over TCP has no retry path.
    let e = err(many_a("big.lab.test", 5000));
    assert_eq!(e.kind, ZoneErrorKind::RrsetTooLarge);
    assert_eq!(e.owner, n("big.lab.test"));
    assert_eq!(e.rtype, Type::A);
    // A large set that fits is accepted: 3000 A records are about 48 KB.
    many_a("ok.lab.test", 3000).build().unwrap();
}

#[test]
fn zone_validate_calls_oversized_opaque_rdata_too_large() {
    // SIG and NXT hold names, so their opaque RDATA is rewritten and measured before it is stored.
    for rtype in [Type(24), Type(30), Type(1000)] {
        let data = vec![0; usize::from(u16::MAX) + 1];
        let e = err(base().add(n("big.lab.test"), 60, Rdata::Unknown { rtype, data }));
        assert_eq!(e.kind, ZoneErrorKind::RrsetTooLarge, "TYPE{}", rtype.0);
    }
}

#[test]
fn zone_validate_duplicate_check_is_not_quadratic() {
    // 60000 records at one owner (below the text loader's cap): a pairwise comparison takes minutes in a debug
    // build; an ordered index takes well under a second. The bound has a tenfold margin.
    let start = std::time::Instant::now();
    let e = err(many_a("big.lab.test", 60_000));
    // Over the size limit, but every record passed the duplicate check first, so the time is that check's.
    assert_eq!(e.kind, ZoneErrorKind::RrsetTooLarge);
    assert!(
        start.elapsed() < std::time::Duration::from_secs(5),
        "{:?}",
        start.elapsed()
    );
    // And a real duplicate in a big set is still found.
    let mut b = base();
    for i in 0..3000u32 {
        b = b.add(n("d.lab.test"), 60, Rdata::A(Ipv4Addr::from(i)));
    }
    let e = err(b.add(n("d.lab.test"), 60, Rdata::A(Ipv4Addr::from(7))));
    assert_eq!(e.kind, ZoneErrorKind::DuplicateRecord);
}

#[test]
fn rrset_size_limit_sits_between_the_message_slack_and_the_wire_maximum() {
    // Pins `MAX_RRSET_WIRE_LEN` (65535 - 2048): one record of unknown type whose whole message is about 64 KB is over
    // the limit but would still fit a TCP message on its own. If the slack were removed this load would succeed.
    let owner = n("big.lab.test");
    let over = vec![0u8; 64_000];
    let e = err(base().add(
        owner.clone(),
        60,
        Rdata::Unknown {
            rtype: Type(731),
            data: over,
        },
    ));
    assert_eq!(e.kind, ZoneErrorKind::RrsetTooLarge);
    // and a record of 63,000 octets is under the limit and loads.
    let under = vec![0u8; 63_000];
    base()
        .add(
            owner,
            60,
            Rdata::Unknown {
                rtype: Type(731),
                data: under,
            },
        )
        .build()
        .unwrap();
}

#[test]
fn zone_refuses_more_nodes_than_the_cap() {
    // `MAX_NODES` owners load; one more is refused, and so is a zone whose empty non-terminals push it over.
    let cap = dnskit::zone::MAX_NODES;
    let mut b = base();
    for i in 0..cap - 1 {
        b = b.add(n(&format!("h{i}.lab.test")), 60, a(1));
    }
    let z = b.clone().build().expect("a full zone loads");
    assert_eq!(z.nodes().count(), cap);
    let e = err(b.add(n("extra.lab.test"), 60, a(1)));
    assert_eq!(e.kind, ZoneErrorKind::TooManyNodes);
    // One deep owner adds an empty non-terminal per label above it, which the cap counts too.
    let mut b = base();
    for i in 0..cap - 3 {
        b = b.add(n(&format!("h{i}.lab.test")), 60, a(1));
    }
    b.clone().add(n("a.b.lab.test"), 60, a(1)).build().unwrap();
    let e = err(b.add(n("a.b.c.d.lab.test"), 60, a(1)));
    assert_eq!(e.kind, ZoneErrorKind::TooManyNodes);
}

#[test]
fn deep_owners_load_with_every_ancestor_present() {
    // Pins the walk that stops at the first ancestor already present: every empty non-terminal still exists.
    let z = base()
        .add(n("a.b.c.d.lab.test"), 60, a(1))
        .add(n("x.b.c.d.lab.test"), 60, a(2))
        .add(n("b.c.d.lab.test"), 60, a(3))
        .build()
        .unwrap();
    for name in ["c.d.lab.test", "d.lab.test", "b.c.d.lab.test"] {
        assert!(z.node(&n(name)).is_some(), "{name}");
    }
}

#[test]
fn deep_owners_sharing_a_long_chain_load_in_linear_time() {
    // 40000 owners 100 labels deep under one chain, against 40000 flat owners, each built and timed in this test so
    // that a loaded machine slows both alike. Walking every ancestor of every owner is millions of name builds, and
    // compressing a size check that fits without it is quadratic in the labels: either makes the deep zone dozens of
    // times slower than the flat one, where it is three or four times slower.
    let timed = |tail: &str| {
        let mut b = base();
        for i in 0..40_000 {
            b = b.add(n(&format!("h{i}{tail}.lab.test")), 60, a(1));
        }
        let start = std::time::Instant::now();
        b.build().unwrap();
        start.elapsed()
    };
    let chain = vec!["l"; 100].join(".");
    let flat = timed("");
    let deep = timed(&format!(".{chain}"));
    assert!(
        deep < flat * 9 + std::time::Duration::from_millis(500),
        "deep {deep:?} against flat {flat:?}"
    );
}

#[test]
fn rrset_that_fits_only_compressed_is_still_accepted() {
    // The size check tries the uncompressed encoding first, which is an upper bound; a set that fits only once the
    // names are compressed must still load. 400 MX records whose targets share a 200-octet owner suffix are about
    // 100 KB uncompressed and under 10 KB compressed.
    let suffix = ["abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz0"; 3].join(".");
    let owner = format!("{suffix}.lab.test");
    let mut b = base();
    for i in 0..400u16 {
        b = b.add(
            n(&owner),
            60,
            Rdata::Mx {
                preference: i,
                exchange: n(&format!("m{i}.{owner}")),
            },
        );
    }
    b.build().expect("compressed, the set fits one message");
}

#[test]
fn zone_warnings_follow_load_order_not_name_order() {
    // Owner warnings are reported in the order the owners were first loaded, not sorted by name.
    let z = base()
        .add(n("z!.lab.test"), 60, a(1))
        .add(n("a!.lab.test"), 60, a(2))
        .add(n("z!.lab.test"), 60, a(3))
        .build()
        .unwrap();
    let owners: Vec<String> = z
        .warnings()
        .iter()
        .filter(|w| w.kind == ZoneWarningKind::UnusualLabel)
        .map(|w| w.owner.to_string())
        .collect();
    assert_eq!(owners, ["z!.lab.test.", "a!.lab.test."]);
}

#[test]
fn zone_set_replaces_and_removes_one_zone() {
    let other = |host: u8| {
        Zone::builder(n("other.test"))
            .add(n("other.test"), 60, soa(60))
            .add(n("h.other.test"), 60, a(host))
            .build()
            .unwrap()
    };
    let mut s = set();
    assert!(s.replace(other(1)).is_none(), "a new origin is added");
    let before = s.clone();
    let old = s.replace(other(2)).expect("the zone it replaced");
    let host = |z: &Zone| {
        z.node(&n("h.other.test"))
            .unwrap()
            .rrset(Type::A)
            .unwrap()
            .rdata()[0]
            .clone()
    };
    assert_eq!(host(&old), a(1));
    assert_eq!(host(s.find_zone(&n("h.other.test")).unwrap()), a(2));
    assert_eq!(
        host(before.find_zone(&n("h.other.test")).unwrap()),
        a(1),
        "a clone is not changed"
    );
    assert_eq!(s.len(), 2);
    // Removing matches the origin case-insensitively, and only the origin itself.
    assert!(s.remove(&n("h.other.test")).is_none());
    assert_eq!(host(&s.remove(&n("OTHER.test")).unwrap()), a(2));
    assert!(s.find_zone(&n("h.other.test")).is_none());
    assert!(s.find_zone(&n("lab.test")).is_some());
    assert!(s.remove(&n("other.test")).is_none());
}

#[test]
fn zone_set_of_a_responder_can_be_changed_in_place() {
    use dnskit::server::{Config, Responder};
    let mut responder = Responder::new(set(), Config::default());
    responder.zones_mut().remove(&n("lab.test")).unwrap();
    assert!(responder.zones().is_empty());
}
