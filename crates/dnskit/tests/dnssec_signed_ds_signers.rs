//! A DS answer with more than one RRSIG over it: any one that verifies, from the right signer, is enough (RFC 4035
//! 5.3.3: the validator tries the keys and signatures until one succeeds; RFC 6840 5.4: one valid signature suffices).
//! And the signers that are looked up for it, or for any RRset, are each tried once and at most `max_rrsigs` of them.

#![cfg(feature = "dnssec")]

#[path = "dnssec_common/mod.rs"]
mod common;

use common::net::{Net, validator, validator_with};
use common::signer::{Alg, Chain, SIGN_NOW, World, ZoneBuilder, anchor_dnskey, ask, message};
use common::{name, rrsig_record};
use dnskit::dnssec::{Rrsig, Security, Validator, ValidatorConfig, types};
use dnskit::wire::Type;

fn delegated(chain: Chain) -> (common::net::Net, Validator) {
    let sub = ZoneBuilder::new("a.b.ex", Alg::EcdsaP256, 22)
        .a("www.a.b.ex", [198, 51, 100, 1])
        .build();
    let ex = ZoneBuilder::new("ex", Alg::EcdsaP256, 21)
        .chain(chain)
        .a("www.ex", [192, 0, 2, 1])
        .delegate(&sub)
        .build();
    let w = World::new().with(ex).with(sub);
    let net = w.net(&["www.a.b.ex", "b.ex", "a.b.ex"]);
    let v = validator(anchor_dnskey(w.zone("ex")));
    (net, v)
}

#[test]
fn an_rrsig_with_another_enclosing_signer_in_front_does_not_decide_a_ds() {
    for chain in [Chain::Nsec, Chain::nsec3(0, &[]), Chain::nsec3(100, &[1])] {
        let (mut net, mut v) = delegated(chain);
        let mut m = message(&net, "a.b.ex", types::DS);
        let genuine = m
            .answers
            .iter()
            .find(|r| r.rtype() == types::RRSIG)
            .cloned()
            .expect("the DS has a signature");
        // The same signature under the name of the empty non-terminal `b.ex`: enclosing the owner, and no zone.
        let mut fake = Rrsig::from_rdata(&genuine.rdata).unwrap();
        fake.signer = name("b.ex");
        m.answers.insert(0, rrsig_record("a.b.ex", 3600, &fake));
        net.put(&m);
        let got = ask(&mut net, &mut v, "www.a.b.ex", Type::A, SIGN_NOW)
            .unwrap_or_else(|e| panic!("the genuine signature is still there: {e}"));
        assert_eq!(got.security, Security::Secure);
    }
}

/// How the lookup of the fake signer's zone goes wrong.
#[derive(Clone, Copy, Debug)]
enum Spoil {
    /// Nothing answers the DS question for `b.ex`.
    Unanswered,
    /// The answer to it has nothing in it.
    Stripped,
}

fn spoil_b(net: &mut common::net::Net, how: Spoil) {
    match how {
        Spoil::Unanswered => net.remove("b.ex", types::DS),
        Spoil::Stripped => {
            let mut m = message(net, "b.ex", types::DS);
            m.answers.clear();
            m.authority.clear();
            net.put(&m);
        }
    }
}

#[test]
fn a_fake_signer_whose_zone_cannot_be_looked_up_does_not_decide_a_ds() {
    for how in [Spoil::Unanswered, Spoil::Stripped] {
        for chain in [Chain::Nsec, Chain::nsec3(0, &[])] {
            let (mut net, mut v) = delegated(chain);
            let mut m = message(&net, "a.b.ex", types::DS);
            let genuine = m
                .answers
                .iter()
                .find(|r| r.rtype() == types::RRSIG)
                .cloned()
                .expect("the DS has a signature");
            let mut fake = Rrsig::from_rdata(&genuine.rdata).unwrap();
            fake.signer = name("b.ex");
            m.answers.insert(0, rrsig_record("a.b.ex", 3600, &fake));
            net.put(&m);
            spoil_b(&mut net, how);
            let got = ask(&mut net, &mut v, "www.a.b.ex", Type::A, SIGN_NOW)
                .unwrap_or_else(|e| panic!("{how:?}: the genuine signature is still there: {e}"));
            assert_eq!(got.security, Security::Secure, "{how:?}");
        }
    }
}

#[test]
fn a_fake_signer_whose_zone_cannot_be_looked_up_does_not_decide_an_rrset() {
    for how in [Spoil::Unanswered, Spoil::Stripped] {
        let (mut net, mut v) = delegated(Chain::Nsec);
        let mut m = message(&net, "www.a.b.ex", Type::A);
        let genuine = m
            .answers
            .iter()
            .find(|r| r.rtype() == types::RRSIG)
            .cloned()
            .expect("the A has a signature");
        let mut fake = Rrsig::from_rdata(&genuine.rdata).unwrap();
        fake.signer = name("b.ex");
        m.answers.insert(0, rrsig_record("www.a.b.ex", 3600, &fake));
        net.put(&m);
        spoil_b(&mut net, how);
        let got = ask(&mut net, &mut v, "www.a.b.ex", Type::A, SIGN_NOW)
            .unwrap_or_else(|e| panic!("{how:?}: the genuine signature is still there: {e}"));
        assert_eq!(got.security, Security::Secure, "{how:?}");
    }
}

fn delegated_nsec() -> (Net, World) {
    let sub = ZoneBuilder::new("a.b.ex", Alg::EcdsaP256, 22)
        .a("www.a.b.ex", [198, 51, 100, 1])
        .build();
    let ex = ZoneBuilder::new("ex", Alg::EcdsaP256, 21)
        .delegate(&sub)
        .build();
    let w = World::new().with(ex).with(sub);
    (w.net(&["www.a.b.ex", "b.ex", "a.b.ex"]), w)
}

/// Under `max_rrsigs` 1, the genuine RRSIG over `owner` and then one naming the signer `b.ex`: was `b.ex` looked up?
fn second_signer_looked_up(owner: &str, rtype: Type) -> bool {
    let (mut net, w) = delegated_nsec();
    let mut config = ValidatorConfig::default();
    config.policy.limits.max_rrsigs = 1;
    let mut v = validator_with(anchor_dnskey(w.zone("ex")), config);
    let mut m = message(&net, owner, rtype);
    let genuine = m
        .answers
        .iter()
        .find(|r| r.rtype() == types::RRSIG)
        .cloned()
        .unwrap();
    let mut fake = Rrsig::from_rdata(&genuine.rdata).unwrap();
    fake.signer = name("b.ex");
    m.answers.push(rrsig_record(owner, 3600, &fake));
    net.put(&m);
    let r = ask(&mut net, &mut v, "www.a.b.ex", Type::A, SIGN_NOW);
    assert!(r.is_err(), "two RRSIGs are over the limit of one: {r:?}");
    net.asked.iter().any(|k| k.0 == "b.ex.")
}

#[test]
fn no_more_signers_of_an_rrset_than_max_rrsigs_are_looked_up() {
    assert!(!second_signer_looked_up("www.a.b.ex", Type::A));
}

#[test]
fn no_more_signers_of_a_ds_than_max_rrsigs_are_looked_up() {
    assert!(!second_signer_looked_up("a.b.ex", types::DS));
}

/// `ex` > `b.ex` > `a.b.ex`, all signed.
fn three_zones() -> World {
    let leaf = ZoneBuilder::new("a.b.ex", Alg::EcdsaP256, 3)
        .a("www.a.b.ex", [192, 0, 2, 9])
        .build();
    let mid = ZoneBuilder::new("b.ex", Alg::EcdsaP256, 2)
        .delegate(&leaf)
        .build();
    let ex = ZoneBuilder::new("ex", Alg::EcdsaP256, 1)
        .a("www.ex", [192, 0, 2, 1])
        .delegate(&mid)
        .build();
    World::new().with(ex).with(mid).with(leaf)
}

/// Two copies of an RRSIG of `ex` that does not verify, in front of the genuine one over `owner`: the signer `ex` is
/// tried once, so the validation needs `budget` signature checks and no more.
fn repeated_signer(owner: &str, rtype: Type, budget: usize) {
    let w = three_zones();
    let mut net = w.net(&[]);
    let mut config = ValidatorConfig::default();
    config.policy.limits.max_verifications = budget;
    let mut v = validator_with(anchor_dnskey(w.zone("ex")), config);
    let donor = message(&net, "www.ex", Type::A);
    let donor = donor
        .answers
        .iter()
        .find(|r| r.rtype() == types::RRSIG)
        .unwrap();
    let mut fake = Rrsig::from_rdata(&donor.rdata).unwrap();
    fake.type_covered = rtype;
    fake.labels = u8::try_from(owner.split('.').count()).unwrap();
    let mut m = message(&net, owner, rtype);
    for _ in 0..2 {
        m.answers.insert(0, rrsig_record(owner, 3600, &fake));
    }
    net.put(&m);
    let got = ask(&mut net, &mut v, "www.a.b.ex", Type::A, SIGN_NOW);
    assert_eq!(
        got.as_ref().map(|v| v.security.clone()).ok(),
        Some(Security::Secure),
        "{got:?}"
    );
}

#[test]
fn a_repeated_signer_of_an_rrset_is_tried_once() {
    repeated_signer("www.a.b.ex", Type::A, 16);
}

#[test]
fn a_repeated_signer_of_a_ds_is_tried_once() {
    repeated_signer("a.b.ex", types::DS, 12);
}

#[test]
fn a_ds_signature_that_fails_under_one_parent_does_not_hide_one_that_verifies_under_another() {
    let w = three_zones();
    let mut net = w.net(&[]);
    let mut v = validator(anchor_dnskey(w.zone("ex")));
    let mut m = message(&net, "a.b.ex", types::DS);
    let genuine = m
        .answers
        .iter()
        .find(|r| r.rtype() == types::RRSIG)
        .cloned()
        .unwrap();
    let mut fake = Rrsig::from_rdata(&genuine.rdata).unwrap();
    fake.signer = name("ex");
    m.answers.insert(0, rrsig_record("a.b.ex", 3600, &fake));
    net.put(&m);
    let got = ask(&mut net, &mut v, "www.a.b.ex", Type::A, SIGN_NOW).unwrap();
    assert_eq!(got.security, Security::Secure);
}
