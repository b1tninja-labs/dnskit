//! NSEC3 records whose iteration count is more than the hash budget can pay for even once (`DenialConfig::hash_budget`,
//! 16384 by default): nothing can be hashed, so nothing can be checked against the name. RFC 9276 3.2 lets a resolver
//! call a response with a high count insecure once the signature has verified, and RFC 5155 8 says what a proof is: a
//! signed NSEC3 record that has nothing to do with the name proves nothing. So such a record stands for a denial only
//! where no other zone can be the one that holds the name: at the zone's own apex. Below it, a delegation that could
//! not be seen would hand the name to a child whose answer is Secure, and the unprovable proof would hide it.

#![cfg(feature = "dnssec")]

#[path = "dnssec_common/mod.rs"]
mod common;

use common::name;
use common::net::validator;
use common::signer::{Alg, Chain, SIGN_NOW, World, ZoneBuilder, anchor_dnskey, ask};
use dnskit::dnssec::{AnswerKind, BogusReason, InsecureReason, Security, ValidationError};
use dnskit::wire::{Rcode, Type};

const HIGH: u16 = 20_000;

fn parent_and_child() -> World {
    let child = ZoneBuilder::new("d.ex", Alg::EcdsaP256, 32)
        .chain(Chain::nsec3(0, &[]))
        .a("www.d.ex", [192, 0, 2, 7])
        .build();
    let ex = ZoneBuilder::new("ex", Alg::EcdsaP256, 31)
        .chain(Chain::nsec3(HIGH, &[0x5a]))
        .a("www.ex", [192, 0, 2, 1])
        .delegate(&child)
        .build();
    World::new().with(ex).with(child)
}

#[test]
fn a_parents_unaffordable_nsec3_does_not_deny_a_name_of_a_secure_child() {
    let w = parent_and_child();
    let mut net = w.net(&[]);
    // The child answers truthfully: a name error, proved with its own NSEC3 records (zero iterations).
    let mut honest = w.zone("d.ex").answer(&name("nx.d.ex"), Type::A);
    honest.header.id = 0;
    net.put(&honest);
    let mut v = validator(anchor_dnskey(w.zone("ex")));
    let got = ask(&mut net, &mut v, "nx.d.ex", Type::A, SIGN_NOW).unwrap();
    assert_eq!(
        (got.kind, got.security),
        (AnswerKind::NxDomain, Security::Secure)
    );
    // A resolver that replays the parent's signed NSEC3 records and SOA as the answer for the same question.
    let mut forged = w.zone("ex").answer(&name("nx.ex"), Type::A);
    forged.header.id = 0;
    forged.header.rcode = Rcode::NXDOMAIN;
    forged.questions[0].name = name("nx.d.ex");
    net.put(&forged);
    let mut v = validator(anchor_dnskey(w.zone("ex")));
    let got = ask(&mut net, &mut v, "nx.d.ex", Type::A, SIGN_NOW);
    assert!(
        matches!(
            got,
            Err(ValidationError::Bogus(BogusReason::DenialProof { .. }))
        ),
        "{got:?}"
    );
}

#[test]
fn a_zone_with_an_unaffordable_count_is_insecure_at_its_apex() {
    let w = parent_and_child();
    let mut net = w.net(&[]);
    let mut v = validator(anchor_dnskey(w.zone("ex")));
    let got = ask(&mut net, &mut v, "ex", Type::AAAA, SIGN_NOW).unwrap();
    assert_eq!(got.kind, AnswerKind::NoData);
    assert_eq!(
        got.security,
        Security::Insecure(InsecureReason::Nsec3Iterations)
    );
}

#[test]
fn below_the_apex_an_unaffordable_count_proves_nothing() {
    // No delegation can be ruled out without hashing, so the name error is refused, not called Insecure.
    let w = parent_and_child();
    let mut net = w.net(&["nx.ex"]);
    let mut v = validator(anchor_dnskey(w.zone("ex")));
    let got = ask(&mut net, &mut v, "nx.ex", Type::A, SIGN_NOW);
    assert!(
        matches!(
            got,
            Err(ValidationError::Bogus(BogusReason::DenialProof { .. }))
        ),
        "{got:?}"
    );
}

#[test]
fn a_wildcard_expansion_under_an_unaffordable_count_is_not_proved() {
    // The expanded name is below the apex, so the proof that no closer name exists cannot be tied to it.
    let ex = ZoneBuilder::new("ex", Alg::EcdsaP256, 31)
        .chain(Chain::nsec3(HIGH, &[0x5a]))
        .a("*.w.ex", [192, 0, 2, 9])
        .build();
    let w = World::new().with(ex);
    let mut net = w.net(&["a.w.ex"]);
    let mut v = validator(anchor_dnskey(w.zone("ex")));
    let got = ask(&mut net, &mut v, "a.w.ex", Type::A, SIGN_NOW);
    assert!(
        matches!(
            got,
            Err(ValidationError::Bogus(BogusReason::WildcardWithoutProof))
        ),
        "{got:?}"
    );
}
