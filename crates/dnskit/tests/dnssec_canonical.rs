//! Canonical name order, canonical RDATA and the data an RRSIG signs (RFC 4034 6, RFC 6840 5.1, RFC 3597 7).

#![cfg(feature = "dnssec")]

#[path = "dnssec_common/mod.rs"]
mod common;

use core::cmp::Ordering;
use std::net::Ipv4Addr;

use common::{name, record, unknown};
use dnskit::dnssec::{
    CanonicalError, Rrsig, canonical_name_cmp, canonical_rdata, canonical_rrset, signed_data,
    signing_owner, types,
};
use dnskit::wire::{Class, Name, Rdata, Soa, Type};

fn pres(s: &str) -> Name {
    Name::from_presentation(s).expect("presentation name")
}

/// The wire form of a dotted name, lowercase.
fn wire(s: &str) -> Vec<u8> {
    name(s).as_wire().to_ascii_lowercase()
}

#[test]
fn rfc_4034_6_1_example_is_in_canonical_order() {
    // The nine names of RFC 4034 6.1, in the order the RFC lists them.
    let names = [
        pres("example"),
        pres("a.example"),
        pres("yljkjljk.a.example"),
        pres("Z.a.example"),
        pres("zABC.a.EXAMPLE"),
        pres("z.example"),
        pres("\\001.z.example"),
        pres("*.z.example"),
        pres("\\200.z.example"),
    ];
    for (i, a) in names.iter().enumerate() {
        assert_eq!(canonical_name_cmp(a, a), Ordering::Equal);
        for b in &names[i + 1..] {
            assert_eq!(canonical_name_cmp(a, b), Ordering::Less, "{a} < {b}");
            assert_eq!(canonical_name_cmp(b, a), Ordering::Greater, "{b} > {a}");
        }
    }
    // Sorting a shuffled copy restores the order.
    let mut shuffled: Vec<&Name> = [8, 3, 0, 6, 1, 7, 4, 2, 5]
        .iter()
        .map(|&i| &names[i])
        .collect();
    shuffled.sort_by(|a, b| canonical_name_cmp(a, b));
    for (got, want) in shuffled.iter().zip(&names) {
        assert!(got.exact_eq(want), "{got} vs {want}");
    }
}

#[test]
fn canonical_name_order_folds_case_and_puts_the_root_first() {
    assert_eq!(
        canonical_name_cmp(&name("zABC.a.EXAMPLE"), &name("zabc.A.example")),
        Ordering::Equal
    );
    assert_eq!(
        canonical_name_cmp(&Name::root(), &name("a")),
        Ordering::Less
    );
    assert_eq!(
        canonical_name_cmp(&name("a"), &Name::root()),
        Ordering::Greater
    );
    // Labels are ordered from the right: a.b sorts after z.a because b follows a.
    assert_eq!(
        canonical_name_cmp(&name("a.b"), &name("z.a")),
        Ordering::Greater
    );
    // The plain `Ord` of `Name` is not this order: it compares the wire form left to right.
    assert_eq!(name("a.b").cmp(&name("z.a")), Ordering::Less);
}

fn rdata_of(r: &Rdata) -> Vec<u8> {
    canonical_rdata(r).expect("canonical")
}

#[test]
fn names_in_the_listed_types_are_lowercased() {
    // MX.
    let mx = Rdata::Mx {
        preference: 10,
        exchange: name("MAIL.Example.COM"),
    };
    let mut want = vec![0, 10];
    want.extend(wire("mail.example.com"));
    assert_eq!(rdata_of(&mx), want);
    // NS, CNAME, PTR.
    for r in [
        Rdata::Ns(name("NS1.Example")),
        Rdata::Cname(name("NS1.Example")),
        Rdata::Ptr(name("NS1.Example")),
    ] {
        assert_eq!(rdata_of(&r), wire("ns1.example"));
    }
    // SOA: both names, the five numbers as they are.
    let soa = Rdata::Soa(Soa {
        mname: name("NS1.Example"),
        rname: name("Bugs.X.W.Example"),
        serial: 0x0102_0304,
        refresh: 1,
        retry: 2,
        expire: 3,
        minimum: 4,
    });
    let mut want = wire("ns1.example");
    want.extend(wire("bugs.x.w.example"));
    want.extend_from_slice(&[1, 2, 3, 4, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4]);
    assert_eq!(rdata_of(&soa), want);
    // SRV, typed.
    let srv = Rdata::Srv {
        priority: 1,
        weight: 2,
        port: 443,
        target: name("Host.Example"),
    };
    let mut want = vec![0, 1, 0, 2, 1, 0xbb];
    want.extend(wire("host.example"));
    assert_eq!(rdata_of(&srv), want);
    // MINFO and the other name-only types of RFC 1035.
    let minfo = Rdata::Names {
        rtype: Type::MINFO,
        names: vec![name("A.Example"), name("B.Example")],
    };
    let mut want = wire("a.example");
    want.extend(wire("b.example"));
    assert_eq!(rdata_of(&minfo), want);
}

#[test]
fn opaque_types_with_names_are_walked() {
    let upper = Name::from_dotted("Host.EXAMPLE").expect("name");
    let lower = wire("host.example");
    let cat = |parts: &[&[u8]]| parts.concat();
    // RP: two names. AFSDB, RT, KX: a number and a name. PX: a number and two names. DNAME: a name. NXT: a name and a
    // bit map that must not be touched, uppercase letters in it or not.
    let cases: Vec<(u16, Vec<u8>, Vec<u8>)> = vec![
        (
            17,
            cat(&[upper.as_wire(), upper.as_wire()]),
            cat(&[&lower, &lower]),
        ),
        (
            18,
            cat(&[&[0, 1], upper.as_wire()]),
            cat(&[&[0, 1], &lower]),
        ),
        (
            21,
            cat(&[&[0, 1], upper.as_wire()]),
            cat(&[&[0, 1], &lower]),
        ),
        (
            36,
            cat(&[&[0, 1], upper.as_wire()]),
            cat(&[&[0, 1], &lower]),
        ),
        (
            26,
            cat(&[&[0, 1], upper.as_wire(), upper.as_wire()]),
            cat(&[&[0, 1], &lower, &lower]),
        ),
        (39, upper.as_wire().to_vec(), lower.clone()),
        (30, cat(&[upper.as_wire(), b"ABC"]), cat(&[&lower, b"ABC"])),
    ];
    for (rtype, data, want) in cases {
        assert_eq!(rdata_of(&unknown(Type(rtype), data)), want, "type {rtype}");
    }
    // SIG and RRSIG: 18 octets, the signer's name, then a signature in which `ABC` stays.
    for rtype in [24u16, 46] {
        let data = cat(&[&[0xAB; 18], upper.as_wire(), b"ABC"]);
        let want = cat(&[&[0xAB; 18], &lower, b"ABC"]);
        assert_eq!(rdata_of(&unknown(Type(rtype), data)), want, "type {rtype}");
    }
    // NAPTR: order and preference, three character-strings that keep their case, the replacement name.
    let data = cat(&[
        &[0, 1, 0, 2],
        &[1, b'U'],
        &[3, b'S', b'I', b'P'],
        &[2, b'A', b'B'],
        upper.as_wire(),
    ]);
    let want = cat(&[
        &[0, 1, 0, 2],
        &[1, b'U'],
        &[3, b'S', b'I', b'P'],
        &[2, b'A', b'B'],
        &lower,
    ]);
    assert_eq!(rdata_of(&unknown(Type(35), data)), want);
    // A6 (RFC 2874 3.1.1): prefix length 64 means an 8-octet suffix and then the prefix name; prefix 0 has no name;
    // prefix 128 has no suffix.
    let a6 = cat(&[&[64], &[0xAA; 8], upper.as_wire()]);
    assert_eq!(
        rdata_of(&unknown(Type(38), a6)),
        cat(&[&[64], &[0xAA; 8], &lower])
    );
    let a6_whole = cat(&[&[0], &[0xAA; 16]]);
    assert_eq!(rdata_of(&unknown(Type(38), a6_whole.clone())), a6_whole);
    let a6_none = cat(&[&[128], upper.as_wire()]);
    assert_eq!(
        rdata_of(&unknown(Type(38), a6_none)),
        cat(&[&[128], &lower])
    );
    // A6 with a prefix of 3: 125 bits of suffix make 16 octets.
    let a6_odd = cat(&[&[3], &[0xAA; 16], upper.as_wire()]);
    assert_eq!(
        rdata_of(&unknown(Type(38), a6_odd)),
        cat(&[&[3], &[0xAA; 16], &lower])
    );
}

#[test]
fn nsec_keeps_its_next_name_and_other_types_are_left_alone() {
    // RFC 6840 5.1: the next name of an NSEC is not lowercased.
    let nsec = [vec![4, b'H', b'o', b'S', b't', 0], vec![0, 1, 0x40]].concat();
    assert_eq!(rdata_of(&unknown(types::NSEC, nsec.clone())), nsec);
    // HINFO has no name (RFC 6840 5.1); TXT, TLSA, DNSKEY, DS, NSEC3 and a type nobody knows are opaque.
    let bytes = vec![3, b'A', b'B', b'C', 2, b'D', b'E'];
    assert_eq!(rdata_of(&unknown(Type::HINFO, bytes.clone())), bytes);
    assert_eq!(rdata_of(&unknown(Type(99), bytes.clone())), bytes);
    assert_eq!(rdata_of(&unknown(types::DNSKEY, bytes.clone())), bytes);
    assert_eq!(rdata_of(&unknown(types::DS, bytes.clone())), bytes);
    assert_eq!(rdata_of(&unknown(types::NSEC3, bytes.clone())), bytes);
    assert_eq!(
        rdata_of(&Rdata::Txt(vec![b"ABC".to_vec(), b"DE".to_vec()])),
        bytes
    );
    let tlsa = Rdata::Tlsa {
        usage: 3,
        selector: 1,
        matching: 1,
        data: b"ABC".to_vec(),
    };
    assert_eq!(rdata_of(&tlsa), [3, 1, 1, b'A', b'B', b'C']);
    assert_eq!(
        rdata_of(&Rdata::A(Ipv4Addr::new(192, 0, 2, 1))),
        [192, 0, 2, 1]
    );
}

#[test]
fn rdata_that_does_not_fit_its_layout_is_refused() {
    let upper = name("Host.EXAMPLE");
    let bad = |rtype: u16, data: Vec<u8>| {
        assert_eq!(
            canonical_rdata(&unknown(Type(rtype), data)),
            Err(CanonicalError::MalformedRdata(Type(rtype))),
            "type {rtype}"
        );
    };
    bad(18, vec![0]);
    bad(18, [&[0u8, 1][..], upper.as_wire(), &[9]].concat());
    bad(17, upper.as_wire().to_vec());
    bad(35, vec![0, 1, 0, 2, 9, b'a']);
    bad(38, vec![]);
    bad(38, vec![200, 1]);
    bad(38, vec![129, 1, 2, 3]);
    bad(38, vec![64, 1, 2]);
    // A compression pointer is no name here.
    bad(39, vec![0xc0, 0x0c]);
    bad(46, vec![0; 10]);
    assert_eq!(
        canonical_rdata(&Rdata::Opt(vec![])),
        Err(CanonicalError::PseudoRecord)
    );
}

#[test]
fn an_rrset_is_sorted_and_deduplicated() {
    let a = |o: [u8; 4]| record("www.example", 60, Rdata::A(Ipv4Addr::from(o)));
    let set = canonical_rrset(&[
        a([192, 0, 2, 9]),
        a([10, 0, 0, 1]),
        a([192, 0, 2, 9]),
        a([192, 0, 2, 1]),
    ])
    .expect("rrset");
    assert_eq!(
        set.rdata,
        vec![vec![10, 0, 0, 1], vec![192, 0, 2, 1], vec![192, 0, 2, 9]]
    );
    assert_eq!(set.owner, wire("www.example"));
    assert_eq!(set.rtype, Type::A);
    assert_eq!(set.class, Class::IN);
    // Octets are unsigned: 0x80 follows 0x7f.
    let set = canonical_rrset(&[
        record("x.example", 1, unknown(Type(99), vec![0x80])),
        record("x.example", 1, unknown(Type(99), vec![0x7f, 0xff])),
    ])
    .expect("rrset");
    assert_eq!(set.rdata, vec![vec![0x7f, 0xff], vec![0x80]]);
    // The absence of an octet sorts before a zero octet (RFC 4034 6.3).
    let set = canonical_rrset(&[
        record("x.example", 1, unknown(Type(99), vec![1, 0])),
        record("x.example", 1, unknown(Type(99), vec![1])),
    ])
    .expect("rrset");
    assert_eq!(set.rdata, vec![vec![1], vec![1, 0]]);
    // Two records that differ only in the case of a name are one record once lowercased.
    let set = canonical_rrset(&[
        record("x.example", 1, Rdata::Ns(name("NS.Example"))),
        record("x.example", 1, Rdata::Ns(name("ns.example"))),
    ])
    .expect("rrset");
    assert_eq!(set.rdata.len(), 1);
}

#[test]
fn an_rrset_must_be_one_set() {
    let a = |o: &str, t: u32| record(o, t, Rdata::A(Ipv4Addr::new(192, 0, 2, 1)));
    assert_eq!(canonical_rrset(&[]), Err(CanonicalError::Empty));
    assert_eq!(
        canonical_rrset(&[a("a.example", 1), a("b.example", 1)]),
        Err(CanonicalError::Mixed)
    );
    // The owner's case does not matter, the TTL does not matter.
    assert!(canonical_rrset(&[a("a.example", 1), a("A.EXAMPLE", 2)]).is_ok());
    let mut other_class = a("a.example", 1);
    other_class.class = Class::CH;
    assert_eq!(
        canonical_rrset(&[a("a.example", 1), other_class]),
        Err(CanonicalError::Mixed)
    );
    let aaaa = record(
        "a.example",
        1,
        Rdata::Aaaa("2001:db8::1".parse().expect("addr")),
    );
    assert_eq!(
        canonical_rrset(&[a("a.example", 1), aaaa]),
        Err(CanonicalError::Mixed)
    );
}

#[test]
fn the_signing_owner_follows_the_labels_field() {
    let own = |s: &str, labels: u8| signing_owner(&name(s), labels);
    // Equal counts: the owner, lowercased.
    assert_eq!(own("WWW.Example.COM", 3), Ok(wire("www.example.com")));
    // Fewer: `*.` and the rightmost labels (RFC 4035 5.3.2).
    assert_eq!(own("a.z.w.Example", 2), Ok(wire("*.w.example")));
    assert_eq!(own("a.example", 1), Ok(wire("*.example")));
    assert_eq!(own("a.example", 0), Ok(vec![1, b'*', 0]));
    // A wildcard owner with its wildcard label not counted (RFC 4034 3.1.3): the same name back.
    assert_eq!(own("*.w.example", 2), Ok(wire("*.w.example")));
    // More: the RRSIG may not be used for this RRset.
    assert_eq!(own("w.example", 3), Err(CanonicalError::LabelsExceedOwner));
    assert_eq!(signing_owner(&Name::root(), 0), Ok(vec![0]));
    assert_eq!(
        signing_owner(&Name::root(), 1),
        Err(CanonicalError::LabelsExceedOwner)
    );
}

fn rrsig(type_covered: Type, labels: u8) -> Rrsig {
    Rrsig {
        type_covered,
        algorithm: 5,
        labels,
        original_ttl: 86400,
        expiration: 0x0102_0304,
        inception: 0x0506_0708,
        key_tag: 0x090a,
        signer: name("Example.COM"),
        signature: vec![0xee; 4],
    }
}

#[test]
fn signed_data_is_the_rrsig_rdata_and_each_record() {
    // The received records carry a decremented TTL and mixed case; the data uses the RRSIG's original TTL.
    let records = [
        record(
            "Host.Example.COM",
            120,
            Rdata::A(Ipv4Addr::new(192, 0, 2, 2)),
        ),
        record(
            "host.example.com",
            100,
            Rdata::A(Ipv4Addr::new(192, 0, 2, 1)),
        ),
    ];
    let got = signed_data(&rrsig(Type::A, 3), &records).expect("signed data");
    let owner = wire("host.example.com");
    let mut want = vec![
        0, 1, 5, 3, 0, 1, 0x51, 0x80, 1, 2, 3, 4, 5, 6, 7, 8, 9, 0x0a,
    ];
    want.extend(wire("example.com"));
    for last in [1u8, 2] {
        want.extend(&owner);
        want.extend_from_slice(&[0, 1, 0, 1, 0, 1, 0x51, 0x80, 0, 4, 192, 0, 2, last]);
    }
    assert_eq!(got, want);
}

#[test]
fn signed_data_of_a_wildcard_expansion_names_the_wildcard() {
    let records = [record(
        "a.z.w.example",
        5,
        Rdata::A(Ipv4Addr::new(192, 0, 2, 1)),
    )];
    let got = signed_data(&rrsig(Type::A, 2), &records).expect("signed data");
    let star = wire("*.w.example");
    assert!(
        got.windows(star.len()).any(|w| w == star.as_slice()),
        "the signed owner is the wildcard"
    );
    assert!(
        !got.windows(4).any(|w| w == b"\x01a\x01z"),
        "the received owner is not signed"
    );
}

#[test]
fn signed_data_refuses_what_the_rrsig_does_not_cover() {
    let records = [record(
        "a.example",
        5,
        Rdata::A(Ipv4Addr::new(192, 0, 2, 1)),
    )];
    assert_eq!(
        signed_data(&rrsig(Type::MX, 2), &records),
        Err(CanonicalError::TypeCovered)
    );
    assert_eq!(
        signed_data(&rrsig(Type::A, 3), &records),
        Err(CanonicalError::LabelsExceedOwner)
    );
    assert_eq!(
        signed_data(&rrsig(Type::A, 2), &[]),
        Err(CanonicalError::Empty)
    );
}
