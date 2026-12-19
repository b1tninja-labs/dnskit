//! What the validator keeps between questions, over zones made by the test signer, on virtual time: nothing outlives
//! its signatures when the Unix time the caller passes jumps ahead of the monotonic one, and nothing stored by a
//! later monotonic time than the present one is believed.

mod common;

use common::name;
use common::net::{Net, secs, validator};
use common::signer::{Alg, SIGN_NOW, World, ZoneBuilder, anchor_dnskey, edit_rrsigs, message};
use dnskit::wire::Type;
use dnskit_dnssec::{
    BogusReason, KeyTrustFailure, Security, SignatureProblem, ValidationError, Validator,
};

fn at(
    net: &mut Net,
    v: &mut Validator,
    qname: &str,
    qtype: Type,
    now: u64,
    unix: u32,
) -> Result<dnskit_dnssec::Validated, ValidationError> {
    let mut val = v
        .validate(name(qname), qtype, secs(now), u64::from(unix))
        .unwrap();
    net.run(v, &mut val, secs(now)).0
}

fn bogus(r: Result<dnskit_dnssec::Validated, ValidationError>) -> BogusReason {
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
