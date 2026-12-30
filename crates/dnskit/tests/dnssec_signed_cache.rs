//! What the validator keeps between questions, over zones made by the test signer, on virtual time: nothing outlives
//! its signatures when the Unix time the caller passes jumps ahead of the monotonic one, and nothing stored by a
//! later monotonic time than the present one is believed.

#![cfg(feature = "dnssec")]

#[path = "dnssec_common/mod.rs"]
mod common;

use common::name;
use common::net::{Net, secs, validator};
use common::signer::{
    Alg, SIGN_NOW, World, Zone, ZoneBuilder, anchor_dnskey, edit_rrsigs, message,
};
use dnskit::dnssec::{
    BogusReason, InsecureReason, KeyTrustFailure, Security, SignatureProblem, ValidationError,
    Validator,
};
use dnskit::wire::Type;

fn at(
    net: &mut Net,
    v: &mut Validator,
    qname: &str,
    qtype: Type,
    now: u64,
    unix: u32,
) -> Result<dnskit::dnssec::Validated, ValidationError> {
    let mut val = v
        .validate(name(qname), qtype, secs(now), u64::from(unix))
        .unwrap();
    net.run(v, &mut val, secs(now)).0
}

fn bogus(r: Result<dnskit::dnssec::Validated, ValidationError>) -> BogusReason {
    match r {
        Err(ValidationError::Bogus(b)) => b,
        other => panic!("expected Bogus, got {other:?}"),
    }
}

fn keys_expiring() -> World {
    let z = ZoneBuilder::new("ex.net", Alg::EcdsaP256, 74)
        .a("www.ex.net", [192, 0, 2, 3])
        .key_validity(SIGN_NOW - 100, SIGN_NOW + 1000)
        .build();
    World::new().with(z)
}

#[test]
fn a_cached_key_is_not_used_once_the_unix_time_passes_its_signature() {
    // The monotonic clock moved 10 s and the Unix time 5000 s (a clock step). The DNSKEY signature ended at +1000 s:
    // a validator that kept the keys must say what a fresh one does.
    let w = keys_expiring();
    let mut v = validator(anchor_dnskey(w.zone("ex.net")));
    let mut net = w.net(&[]);
    let got = at(&mut net, &mut v, "www.ex.net", Type::A, 0, SIGN_NOW).unwrap();
    assert_eq!(got.security, Security::Secure);
    let later = SIGN_NOW + 5000;
    let cached = at(&mut net, &mut v, "www.ex.net", Type::A, 10, later);
    let mut fresh = validator(anchor_dnskey(w.zone("ex.net")));
    let want = at(&mut net, &mut fresh, "www.ex.net", Type::A, 0, later);
    let BogusReason::DnskeyUntrusted {
        why: KeyTrustFailure::SelfSignatureInvalid(error),
        ..
    } = bogus(want)
    else {
        panic!("the keys are expired");
    };
    assert_eq!(error.problems(), vec![&SignatureProblem::Expired]);
    assert!(
        matches!(
            bogus(cached),
            BogusReason::DnskeyUntrusted {
                why: KeyTrustFailure::SelfSignatureInvalid(_),
                ..
            }
        ),
        "a cached validator agrees with a fresh one"
    );
}

#[test]
fn the_caches_are_dropped_when_the_monotonic_clock_goes_back() {
    // An entry stored at 100 s is not good at 50 s: the caller's clock is not the one it was stored by. The question
    // is asked again.
    let w = keys_expiring();
    let mut v = validator(anchor_dnskey(w.zone("ex.net")));
    let mut net = w.net(&[]);
    at(&mut net, &mut v, "www.ex.net", Type::A, 100, SIGN_NOW).unwrap();
    let asked = net.asked.len();
    at(&mut net, &mut v, "www.ex.net", Type::A, 101, SIGN_NOW + 1).unwrap();
    assert_eq!(
        net.asked.len(),
        asked + 1,
        "only the answer, the keys cached"
    );
    let asked = net.asked.len();
    at(&mut net, &mut v, "www.ex.net", Type::A, 50, SIGN_NOW + 2).unwrap();
    assert_eq!(net.asked.len(), asked + 2, "the answer and the keys again");
}

#[test]
fn a_remembered_failure_is_not_held_against_a_clock_that_went_back() {
    let w = keys_expiring();
    let mut v = validator(anchor_dnskey(w.zone("ex.net")));
    let mut net = w.net(&[]);
    let mut m = message(&net, "www.ex.net", Type::A);
    edit_rrsigs(&mut m.answers, Type::A, |s| {
        let last = s.signature.len() - 1;
        s.signature[last] ^= 1;
    });
    net.put(&m);
    assert!(at(&mut net, &mut v, "www.ex.net", Type::A, 100, SIGN_NOW).is_err());
    let asked = net.asked.len();
    assert!(at(&mut net, &mut v, "www.ex.net", Type::A, 101, SIGN_NOW).is_err());
    assert_eq!(net.asked.len(), asked, "remembered, not asked again");
    assert!(at(&mut net, &mut v, "www.ex.net", Type::A, 10, SIGN_NOW).is_err());
    assert!(
        net.asked.len() > asked,
        "asked again: the entry came from a later time"
    );
}

#[test]
fn a_zone_rebuilt_from_an_aged_ds_does_not_outlive_the_ds_signature() {
    // The DS RRset of `ex.net.` is signed until SIGN_NOW+1000 and the child's keys until +500. At 600 s the zone has
    // expired and is rebuilt from the cached DS, which has 400 s left; the new entry must not be given the DS's whole
    // original lifetime, which would carry it past the signature's end.
    let ex = |keys_until: u32| {
        ZoneBuilder::new("ex.net", Alg::EcdsaP256, 72)
            .a("www.ex.net", [192, 0, 2, 2])
            .key_validity(SIGN_NOW - 100, keys_until)
            .build()
    };
    let parent = |child: &Zone| {
        ZoneBuilder::new("net", Alg::EcdsaP384, 73)
            .data_validity(SIGN_NOW - 100, SIGN_NOW + 1000)
            .delegate(child)
            .build()
    };
    let (short, long) = (ex(SIGN_NOW + 500), ex(SIGN_NOW + 100_000));
    let w1 = World::new().with(parent(&short)).with(short);
    let w2 = World::new().with(parent(&long)).with(long);
    let mut v = validator(anchor_dnskey(w1.zone("net")));
    let mut net = w1.net(&[]);
    assert_eq!(
        at(&mut net, &mut v, "www.ex.net", Type::A, 0, SIGN_NOW)
            .unwrap()
            .security,
        Security::Secure
    );
    let mut net = w2.net(&[]);
    let got = at(&mut net, &mut v, "www.ex.net", Type::A, 600, SIGN_NOW + 600).unwrap();
    assert_eq!(got.security, Security::Secure);
    assert!(got.ttl_cap <= 400, "{}", got.ttl_cap);
    // The DS signature ended at 1000 s. Nothing at 1100 s may rest on it.
    let r = at(
        &mut net,
        &mut v,
        "www.ex.net",
        Type::A,
        1100,
        SIGN_NOW + 1100,
    );
    assert!(
        matches!(bogus(r), BogusReason::DsInvalid { .. }),
        "the expired DS is not used from the cache"
    );
}

fn sig_zone() -> Zone {
    ZoneBuilder::new("sig.net", Alg::EcdsaP256, 71)
        .a("www.sig.net", [192, 0, 2, 1])
        .build()
}

#[test]
fn an_insecure_zone_is_kept_no_longer_than_the_proof_that_made_it_so() {
    // `sig.net.` is signed but `net.` (every TTL 60) has no DS for it: Insecure. A minute later the parent has
    // published the DS, and the validator must not go on believing the old proof for a day.
    let sig = sig_zone();
    let without = ZoneBuilder::new("net", Alg::EcdsaP384, 70)
        .ttl(60)
        .delegate_insecure("sig.net")
        .build();
    let with = ZoneBuilder::new("net", Alg::EcdsaP384, 70)
        .ttl(60)
        .delegate(&sig)
        .build();
    let anchors = anchor_dnskey(&with);
    let first = World::new().with(without).with(sig_zone());
    let second = World::new().with(with).with(sig_zone());
    let mut v = validator(anchors);
    let mut net = first.net(&[]);
    let got = at(&mut net, &mut v, "www.sig.net", Type::A, 0, SIGN_NOW).unwrap();
    assert_eq!(
        got.security,
        Security::Insecure(InsecureReason::InsecureDelegation {
            at: name("sig.net")
        })
    );
    let mut net = second.net(&[]);
    let got = at(
        &mut net,
        &mut v,
        "www.sig.net",
        Type::A,
        100,
        SIGN_NOW + 100,
    )
    .unwrap();
    assert_eq!(got.security, Security::Secure);
}

/// [`at`] with the two clocks moved together, `after` seconds past the start.
fn after(
    net: &mut Net,
    v: &mut Validator,
    qname: &str,
    qtype: Type,
    after: u32,
) -> Result<dnskit::dnssec::Validated, ValidationError> {
    at(net, v, qname, qtype, u64::from(after), SIGN_NOW + after)
}

#[test]
fn a_cached_zone_gives_only_the_time_it_has_left() {
    let ex = ZoneBuilder::new("ex", Alg::EcdsaP256, 1)
        .ttl(3600)
        .key_validity(SIGN_NOW - 86_400, SIGN_NOW + 600)
        .a("www.ex", [192, 0, 2, 1])
        .a("two.ex", [192, 0, 2, 2])
        .build();
    let w = World::new().with(ex);
    let mut net = w.net(&[]);
    let mut v = validator(anchor_dnskey(w.zone("ex")));
    assert_eq!(
        after(&mut net, &mut v, "www.ex", Type::A, 0)
            .unwrap()
            .ttl_cap,
        600
    );
    let ttl = after(&mut net, &mut v, "two.ex", Type::A, 500)
        .unwrap()
        .ttl_cap;
    assert!(ttl <= 100, "{ttl}");
}

#[test]
fn a_cached_insecure_delegation_gives_only_the_time_it_has_left() {
    let sub = ZoneBuilder::unsigned("plain.ex")
        .ttl(100_000)
        .a("www.plain.ex", [192, 0, 2, 1])
        .a("two.plain.ex", [192, 0, 2, 2])
        .build();
    let ex = ZoneBuilder::new("ex", Alg::EcdsaP256, 1)
        .ttl(600)
        .delegate(&sub)
        .build();
    let w = World::new().with(ex).with(sub);
    let mut net = w.net(&[]);
    let mut v = validator(anchor_dnskey(w.zone("ex")));
    after(&mut net, &mut v, "www.plain.ex", Type::A, 0).unwrap();
    let ttl = after(&mut net, &mut v, "two.plain.ex", Type::A, 500)
        .unwrap()
        .ttl_cap;
    assert!(ttl <= 100, "{ttl}");
}

#[test]
fn a_cached_empty_non_terminal_gives_only_the_time_it_has_left() {
    let sub = ZoneBuilder::unsigned("a.b.ex")
        .ttl(100_000)
        .a("www.a.b.ex", [192, 0, 2, 1])
        .build();
    let ex = ZoneBuilder::new("ex", Alg::EcdsaP256, 1)
        .ttl(600)
        .a("x.b.ex", [192, 0, 2, 3])
        .delegate(&sub)
        .build();
    let w = World::new().with(ex).with(sub);
    let mut net = w.net(&["b.ex"]);
    let mut v = validator(anchor_dnskey(w.zone("ex")));
    let mut m = message(&net, "x.b.ex", Type::A);
    m.answers
        .retain(|r| r.rtype() != dnskit::dnssec::types::RRSIG);
    net.put(&m);
    // The proof that `b.ex` is no delegation lives 200 s, less than anything above it.
    let mut m = message(&net, "b.ex", dnskit::dnssec::types::DS);
    for r in &mut m.authority {
        r.ttl = dnskit::wire::Ttl::from_wire(200);
    }
    net.put(&m);
    assert!(after(&mut net, &mut v, "x.b.ex", Type::A, 0).is_err());
    let ttl = after(&mut net, &mut v, "www.a.b.ex", Type::A, 100)
        .unwrap()
        .ttl_cap;
    assert!(ttl <= 100, "{ttl}");
}
