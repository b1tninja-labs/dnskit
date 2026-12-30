//! Answers that span records or zones, over zones made by the test signer: a CNAME chain across a signed and an unsigned
//! zone (the weakest link decides), an ANY query (every RRset must verify, RFC 6840 4.2) and a signed DNAME.

#![cfg(feature = "dnssec")]

#[path = "dnssec_common/mod.rs"]
mod common;

use common::name;
use common::net::validator;
use common::signer::{
    Alg, SIGN_NOW, World, ZoneBuilder, anchor_dnskey, ask, edit_rrsigs, message, strip_rrsigs,
};
use dnskit::dnssec::{AnswerKind, BogusReason, InsecureReason, Security, ValidationError};
use dnskit::wire::{Rdata, Type};

/// `net.` signed, `ex.net.` and `ex2.net.` signed below it, `plain.net.` an unsigned delegation.
fn world() -> World {
    let ex = ZoneBuilder::new("ex.net", Alg::EcdsaP256, 51)
        .a("www.ex.net", [192, 0, 2, 1])
        .txt("www.ex.net", "hello")
        .cname("to-plain.ex.net", "host.plain.net")
        .cname("to-ex2.ex.net", "host.ex2.net")
        .build();
    let ex2 = ZoneBuilder::new("ex2.net", Alg::Ed25519, 52)
        .a("host.ex2.net", [192, 0, 2, 3])
        .build();
    let plain = ZoneBuilder::unsigned("plain.net")
        .a("host.plain.net", [198, 51, 100, 7])
        .cname("to-ex.plain.net", "www.ex.net")
        .build();
    let net = ZoneBuilder::new("net", Alg::EcdsaP384, 50)
        .delegate(&ex)
        .delegate(&ex2)
        .delegate(&plain)
        .build();
    World::new().with(net).with(ex).with(ex2).with(plain)
}

fn bogus(r: Result<dnskit::dnssec::Validated, ValidationError>) -> BogusReason {
    match r {
        Err(ValidationError::Bogus(b)) => b,
        other => panic!("expected Bogus, got {other:?}"),
    }
}

#[test]
fn a_cname_chain_between_two_signed_zones_is_secure() {
    let w = world();
    let mut net = w.net(&[]);
    let mut v = validator(anchor_dnskey(w.zone("net")));
    let got = ask(&mut net, &mut v, "to-ex2.ex.net", Type::A, SIGN_NOW).unwrap();
    assert_eq!(got.security, Security::Secure);
    assert_eq!(got.final_name, name("host.ex2.net"));
    assert_eq!(got.records.len(), 2);
}

#[test]
fn a_chain_from_a_signed_zone_into_an_unsigned_one_is_insecure() {
    let w = world();
    let mut net = w.net(&[]);
    let mut v = validator(anchor_dnskey(w.zone("net")));
    let got = ask(&mut net, &mut v, "to-plain.ex.net", Type::A, SIGN_NOW).unwrap();
    assert_eq!(
        got.security,
        Security::Insecure(InsecureReason::InsecureDelegation {
            at: name("plain.net")
        })
    );
    assert_eq!(got.final_name, name("host.plain.net"));
    let kinds: Vec<Type> = got
        .records
        .iter()
        .map(dnskit::wire::Record::rtype)
        .collect();
    assert_eq!(kinds, vec![Type::CNAME, Type::A]);
}

#[test]
fn a_chain_from_an_unsigned_zone_into_a_signed_one_is_insecure_too() {
    let w = world();
    let mut net = w.net(&[]);
    let mut v = validator(anchor_dnskey(w.zone("net")));
    let got = ask(&mut net, &mut v, "to-ex.plain.net", Type::A, SIGN_NOW).unwrap();
    assert_eq!(
        got.security,
        Security::Insecure(InsecureReason::InsecureDelegation {
            at: name("plain.net")
        })
    );
    assert_eq!(got.final_name, name("www.ex.net"));
    assert_eq!(got.records.len(), 2);
}

#[test]
fn a_bad_signature_anywhere_in_a_chain_makes_it_bogus_whatever_the_other_links_are() {
    let w = world();
    let mut net = w.net(&[]);
    let mut m = message(&net, "to-plain.ex.net", Type::A);
    edit_rrsigs(&mut m.answers, Type::CNAME, |s| {
        let last = s.signature.len() - 1;
        s.signature[last] ^= 1;
    });
    net.put(&m);
    let mut v = validator(anchor_dnskey(w.zone("net")));
    let r = ask(&mut net, &mut v, "to-plain.ex.net", Type::A, SIGN_NOW);
    assert!(matches!(
        bogus(r),
        BogusReason::SignatureInvalid {
            rtype: Type::CNAME,
            ..
        }
    ));
}

#[test]
fn an_any_answer_is_secure_when_every_rrset_verifies() {
    let w = world();
    let mut net = w.net(&[]);
    let mut v = validator(anchor_dnskey(w.zone("net")));
    let got = ask(&mut net, &mut v, "www.ex.net", Type::ANY, SIGN_NOW).unwrap();
    assert_eq!(got.security, Security::Secure);
    assert_eq!(got.kind, AnswerKind::Positive);
    let mut kinds: Vec<u16> = got.records.iter().map(|r| r.rtype().0).collect();
    kinds.sort_unstable();
    assert_eq!(kinds, vec![Type::A.0, Type::TXT.0]);
}

#[test]
fn an_any_answer_is_bogus_when_one_rrset_does_not_verify() {
    let w = world();
    let mut net = w.net(&[]);
    let mut m = message(&net, "www.ex.net", Type::ANY);
    edit_rrsigs(&mut m.answers, Type::TXT, |s| {
        let last = s.signature.len() - 1;
        s.signature[last] ^= 1;
    });
    net.put(&m);
    let mut v = validator(anchor_dnskey(w.zone("net")));
    let r = ask(&mut net, &mut v, "www.ex.net", Type::ANY, SIGN_NOW);
    assert!(matches!(
        bogus(r),
        BogusReason::SignatureInvalid {
            rtype: Type::TXT,
            ..
        }
    ));
    // One RRset with no signature at all, in a signed zone, is as bad.
    let mut m = message(&net, "www.ex.net", Type::ANY);
    strip_rrsigs(&mut m.answers, Type::A);
    net.put(&m);
    v.forget();
    let r = ask(&mut net, &mut v, "www.ex.net", Type::ANY, SIGN_NOW);
    assert!(matches!(bogus(r), BogusReason::UnsignedInSecureZone { .. }));
}

#[test]
fn a_signed_dname_and_its_synthesised_cname_validate() {
    // RFC 6672 5.3.1: the DNAME is signed and the CNAME made from it is not; checking the DNAME and that the CNAME was
    // made from it is enough. The target is then asked for and validated in its own right.
    let ex = ZoneBuilder::new("ex.net", Alg::EcdsaP256, 53)
        .dname("d.ex.net", "target.ex.net")
        .a("www.target.ex.net", [192, 0, 2, 5])
        .build();
    let w = World::new().with(ex);
    let mut net = w.net(&["www.d.ex.net"]);
    let mut v = validator(anchor_dnskey(w.zone("ex.net")));
    let got = ask(&mut net, &mut v, "www.d.ex.net", Type::A, SIGN_NOW).unwrap();
    assert_eq!(got.security, Security::Secure);
    assert_eq!(got.final_name, name("www.target.ex.net"));
    assert!(got.records.iter().any(|r| r.rtype() == Type::A));
}

/// `ex.net.` with a DNAME at `d.ex.net.`, asked for `www.d.ex.net.`: the answer holds the signed DNAME and the CNAME the
/// server made from it, which nothing signs (RFC 6672 5.3.1).
fn dname_world() -> World {
    World::new().with(
        ZoneBuilder::new("ex.net", Alg::EcdsaP256, 53)
            .dname("d.ex.net", "target.ex.net")
            .a("www.target.ex.net", [192, 0, 2, 5])
            .a("www.other.ex.net", [192, 0, 2, 6])
            .build(),
    )
}

#[test]
fn a_dname_answer_carries_a_signed_dname_and_an_unsigned_cname() {
    // The shape the tests below change: the CNAME has no RRSIG, and the answer is Secure all the same.
    let w = dname_world();
    let net = w.net(&["www.d.ex.net"]);
    let m = message(&net, "www.d.ex.net", Type::A);
    assert!(m.answers.iter().any(|r| r.rtype() == Type::CNAME));
    assert!(!m.answers.iter().any(|r| {
        r.rtype() == dnskit::dnssec::types::RRSIG
            && dnskit::dnssec::Rrsig::from_rdata(&r.rdata)
                .is_ok_and(|s| s.type_covered == Type::CNAME)
    }));
    let mut net = net;
    let mut v = validator(anchor_dnskey(w.zone("ex.net")));
    let got = ask(&mut net, &mut v, "www.d.ex.net", Type::A, SIGN_NOW).unwrap();
    assert_eq!(got.security, Security::Secure);
}

#[test]
fn a_cname_that_is_not_what_the_signed_dname_implies_is_bogus() {
    let w = dname_world();
    let mut net = w.net(&["www.d.ex.net"]);
    let mut m = message(&net, "www.d.ex.net", Type::A);
    for r in &mut m.answers {
        if let Rdata::Cname(t) = &mut r.rdata {
            *t = name("www.other.ex.net");
        }
    }
    net.put(&m);
    let mut v = validator(anchor_dnskey(w.zone("ex.net")));
    let r = ask(&mut net, &mut v, "www.d.ex.net", Type::A, SIGN_NOW);
    assert!(matches!(bogus(r), BogusReason::DnameMismatch { .. }));
}

#[test]
fn a_dname_with_a_bad_signature_is_bogus_whatever_its_cname_says() {
    let w = dname_world();
    let mut net = w.net(&["www.d.ex.net"]);
    let mut m = message(&net, "www.d.ex.net", Type::A);
    edit_rrsigs(&mut m.answers, common::signer::DNAME, |s| {
        let last = s.signature.len() - 1;
        s.signature[last] ^= 1;
    });
    net.put(&m);
    let mut v = validator(anchor_dnskey(w.zone("ex.net")));
    let r = ask(&mut net, &mut v, "www.d.ex.net", Type::A, SIGN_NOW);
    assert!(matches!(
        bogus(r),
        BogusReason::SignatureInvalid {
            rtype: common::signer::DNAME,
            ..
        }
    ));
}
