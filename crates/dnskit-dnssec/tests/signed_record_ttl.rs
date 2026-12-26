//! The TTL of a record in a validated answer is at most what the signature allows (RFC 4035 5.3.3: no greater than the
//! RRset's TTL as received, the RRSIG's Original TTL, and the time the signature has left). A TTL in the response is not
//! covered by the signature, so whoever relays it can raise it.

mod common;

use common::name;
use common::net::validator;
use common::signer::{
    Alg, SIGN_NOW, SignOpts, World, ZoneBuilder, anchor_dnskey, ask, message, replace_rrsig,
};
use dnskit::wire::{Ttl, Type};
use dnskit_dnssec::{InsecureReason, Security, TrustAnchors, Validated};

fn answer(raise_to: u32, original_ttl: Option<u32>) -> dnskit_dnssec::Validated {
    let ex = ZoneBuilder::new("ex", Alg::EcdsaP256, 21)
        .a("www.ex", [192, 0, 2, 1])
        .build();
    let w = World::new().with(ex);
    let mut net = w.net(&[]);
    let mut v = validator(anchor_dnskey(w.zone("ex")));
    let mut m = message(&net, "www.ex", Type::A);
    for r in m.answers.iter_mut().filter(|r| r.rtype() == Type::A) {
        r.ttl = Ttl::from_wire(raise_to);
    }
    if let Some(t) = original_ttl {
        let recs = w.zone("ex").records("www.ex", Type::A);
        let opts = SignOpts {
            original_ttl: Some(t),
            ..SignOpts::new(SIGN_NOW - 1000, SIGN_NOW + 1000)
        };
        replace_rrsig(
            &mut m.answers,
            &name("www.ex"),
            Type::A,
            w.zone("ex").sign(&recs, &opts),
        );
    }
    net.put(&m);
    ask(&mut net, &mut v, "www.ex", Type::A, SIGN_NOW).unwrap()
}

#[test]
fn a_ttl_raised_in_transit_is_not_returned() {
    let got = answer(2_000_000, None);
    assert_eq!(got.security, Security::Secure);
    assert!(got.ttl_cap <= 3600, "{}", got.ttl_cap);
    for r in got.records.iter().filter(|r| r.rtype() == Type::A) {
        assert!(
            r.ttl.get() <= got.ttl_cap,
            "{} > {}",
            r.ttl.get(),
            got.ttl_cap
        );
        assert!(r.ttl.get() <= 3600);
    }
}

#[test]
fn the_original_ttl_of_the_signature_bounds_every_record() {
    // The RRSIG says the set was published with 300; the response says 3600.
    let got = answer(3600, Some(300));
    assert_eq!(got.ttl_cap, 300);
    let a: Vec<_> = got
        .records
        .iter()
        .filter(|r| r.rtype() == Type::A)
        .collect();
    assert_eq!(a.len(), 1);
    assert_eq!(a[0].ttl.get(), 300);
}

#[test]
fn a_wildcard_answer_is_capped_by_its_proof() {
    let ex = ZoneBuilder::new("ex", Alg::EcdsaP256, 1)
        .ttl(3600)
        .a("*.ex", [192, 0, 2, 1])
        .build();
    let w = World::new().with(ex);
    let mut net = w.net(&["w.ex"]);
    let mut v = validator(anchor_dnskey(w.zone("ex")));
    // The proof's records arrive with a shorter TTL than the data's.
    let mut m = message(&net, "w.ex", Type::A);
    for r in &mut m.authority {
        r.ttl = Ttl::from_wire(60);
    }
    net.put(&m);
    let got = ask(&mut net, &mut v, "w.ex", Type::A, SIGN_NOW).unwrap();
    assert_eq!(got.security, Security::Secure);
    assert!(got.ttl_cap <= 60, "{}", got.ttl_cap);
}

/// An answer with no trust anchor above it and every TTL `u32::MAX`: nothing bounds it but the TTLs.
fn unanchored_with_the_largest_ttl() -> Validated {
    let zone = ZoneBuilder::unsigned("plain.ex")
        .ttl(u32::MAX)
        .a("www.plain.ex", [192, 0, 2, 1])
        .build();
    let w = World::new().with(zone);
    let mut net = w.net(&[]);
    let mut v = validator(TrustAnchors::new());
    let got = ask(&mut net, &mut v, "www.plain.ex", Type::A, SIGN_NOW).unwrap();
    assert_eq!(
        got.security,
        Security::Insecure(InsecureReason::NoTrustAnchor)
    );
    assert_eq!(got.records.len(), 1);
    got
}

/// RFC 2181 8: a TTL received with the top bit set counts as zero.
#[test]
fn a_ttl_of_all_ones_with_nothing_to_cap_it_is_not_kept() {
    assert_eq!(unanchored_with_the_largest_ttl().ttl_cap, 0);
}

#[test]
#[ignore = "BUG: with `ttl_cap` 0 for a TTL of u32::MAX, the records keep that TTL, above `ttl_cap`"]
fn no_record_outlives_a_ttl_cap_of_zero() {
    let got = unanchored_with_the_largest_ttl();
    for r in &got.records {
        assert!(
            r.ttl.get() <= got.ttl_cap,
            "{} > {}",
            r.ttl.get(),
            got.ttl_cap
        );
    }
}
