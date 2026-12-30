//! A record a resolver repeats is one record (RFC 2181 5, RFC 4034 6.3): the signature is checked over one copy, so
//! the answer holds one.

#![cfg(feature = "dnssec")]

#[path = "dnssec_common/mod.rs"]
mod common;

use common::name;
use common::net::validator;
use common::signer::{Alg, DNAME, SIGN_NOW, World, ZoneBuilder, anchor_dnskey, ask, message};
use dnskit::dnssec::{Security, Validated};
use dnskit::wire::{Rdata, Record, Ttl, Type};

/// Ask `zone`'s signed or unsigned child for `rtype` at `owner`, the answer's records of that type first edited.
fn repeated(
    owner: &str,
    rtype: Type,
    signed: bool,
    edit: impl FnOnce(&mut Vec<Record>),
) -> Validated {
    let child = if signed {
        ZoneBuilder::new("ex.net", Alg::EcdsaP256, 61)
    } else {
        ZoneBuilder::unsigned("ex.net")
    };
    let child = child
        .a("www.ex.net", [192, 0, 2, 1])
        .a("www.ex.net", [192, 0, 2, 2])
        .add(
            "mail.ex.net",
            Rdata::Mx {
                preference: 10,
                exchange: name("mx.ex.net"),
            },
        )
        .build();
    let net_zone = ZoneBuilder::new("net", Alg::EcdsaP256, 62);
    let net_zone = if signed {
        net_zone.delegate(&child)
    } else {
        net_zone.delegate_insecure("ex.net")
    };
    let w = World::new().with(net_zone.build()).with(child);
    let mut net = w.net(&[]);
    let mut v = validator(anchor_dnskey(w.zone("net")));
    let mut m = message(&net, owner, rtype);
    edit(&mut m.answers);
    net.put(&m);
    ask(&mut net, &mut v, owner, rtype, SIGN_NOW).unwrap()
}

/// Append a copy of each record of `rtype`, with the TTL `ttl`.
fn copy_all(records: &mut Vec<Record>, rtype: Type, ttl: u32) {
    let copies: Vec<Record> = records
        .iter()
        .filter(|r| r.rtype() == rtype)
        .cloned()
        .collect();
    assert!(!copies.is_empty(), "no {rtype:?} record to copy");
    for mut r in copies {
        r.ttl = Ttl::from_wire(ttl);
        records.push(r);
    }
}

fn addresses(v: &Validated) -> Vec<Rdata> {
    v.records.iter().map(|r| r.rdata.clone()).collect()
}

const BOTH: [Rdata; 2] = [
    Rdata::A(std::net::Ipv4Addr::new(192, 0, 2, 1)),
    Rdata::A(std::net::Ipv4Addr::new(192, 0, 2, 2)),
];

#[test]
fn a_repeated_record_of_a_secure_answer_is_returned_once() {
    let got = repeated("www.ex.net", Type::A, true, |a| copy_all(a, Type::A, 3600));
    assert_eq!(got.security, Security::Secure);
    assert_eq!(addresses(&got), BOTH);
}

#[test]
fn a_repeated_record_of_an_insecure_answer_is_returned_once() {
    let got = repeated("www.ex.net", Type::A, false, |a| copy_all(a, Type::A, 3600));
    assert!(
        matches!(got.security, Security::Insecure(_)),
        "{:?}",
        got.security
    );
    assert_eq!(addresses(&got), BOTH);
}

#[test]
fn a_repeat_with_another_ttl_is_still_a_repeat_and_the_lowest_ttl_holds() {
    for signed in [true, false] {
        let got = repeated("www.ex.net", Type::A, signed, |a| copy_all(a, Type::A, 7));
        assert_eq!(addresses(&got), BOTH, "signed: {signed}");
        assert!(
            got.records.iter().all(|r| r.ttl.get() <= 7),
            "{:?}",
            got.records
        );
    }
}

#[test]
fn a_repeat_in_another_case_of_the_owner_or_a_name_in_the_data_is_a_repeat() {
    for signed in [true, false] {
        let got = repeated("mail.ex.net", Type::MX, signed, |a| {
            let mut r = a.iter().find(|r| r.rtype() == Type::MX).unwrap().clone();
            r.name = name("MAIL.ex.net");
            r.rdata = Rdata::Mx {
                preference: 10,
                exchange: name("MX.EX.net"),
            };
            a.push(r);
        });
        assert_eq!(got.security == Security::Secure, signed);
        assert_eq!(got.records.len(), 1, "signed: {signed}, {:?}", got.records);
        // The first copy is the one kept.
        assert_eq!(
            got.records[0].name.to_string(),
            name("mail.ex.net").to_string()
        );
    }
}

/// `net.` signed, `ex.net.` with a CNAME `alias` to `www` and a DNAME at `d` onto `ex.net.`. Ask for the address of
/// `owner`, every record of `rtype` in the answer sent twice.
fn repeated_alias(owner: &str, rtype: Type, signed: bool) -> Validated {
    let child = if signed {
        ZoneBuilder::new("ex.net", Alg::EcdsaP256, 61)
    } else {
        ZoneBuilder::unsigned("ex.net")
    };
    let child = child
        .a("www.ex.net", [192, 0, 2, 1])
        .add("alias.ex.net", Rdata::Cname(name("www.ex.net")))
        .dname("d.ex.net", "ex.net")
        .build();
    let net_zone = ZoneBuilder::new("net", Alg::EcdsaP256, 62);
    let net_zone = if signed {
        net_zone.delegate(&child)
    } else {
        net_zone.delegate_insecure("ex.net")
    };
    let w = World::new().with(net_zone.build()).with(child);
    let mut net = w.net(&[owner]);
    let mut v = validator(anchor_dnskey(w.zone("net")));
    let mut m = message(&net, owner, Type::A);
    copy_all(&mut m.answers, rtype, 3600);
    net.put(&m);
    ask(&mut net, &mut v, owner, Type::A, SIGN_NOW).unwrap()
}

fn types(v: &Validated) -> Vec<Type> {
    v.records.iter().map(Record::rtype).collect()
}

#[test]
fn a_repeated_cname_is_one_link() {
    for signed in [true, false] {
        let got = repeated_alias("alias.ex.net", Type::CNAME, signed);
        assert_eq!(got.security == Security::Secure, signed);
        assert_eq!(types(&got), [Type::CNAME, Type::A], "signed: {signed}");
    }
}

#[test]
fn a_repeated_dname_or_synthesised_cname_is_one_redirection() {
    for signed in [true, false] {
        for repeat in [DNAME, Type::CNAME] {
            let got = repeated_alias("www.d.ex.net", repeat, signed);
            assert_eq!(got.security == Security::Secure, signed);
            assert_eq!(
                types(&got),
                [DNAME, Type::CNAME, Type::A],
                "signed: {signed}, {repeat:?}"
            );
        }
    }
}
