//! A DS answer with more than one RRSIG over it: any one that verifies, from the right signer, is enough (RFC 4035
//! 5.3.3: the validator tries the keys and signatures until one succeeds; RFC 6840 5.4: one valid signature suffices).

mod common;

use common::net::validator;
use common::signer::{Alg, Chain, SIGN_NOW, World, ZoneBuilder, anchor_dnskey, ask, message};
use common::{name, rrsig_record};
use dnskit::wire::Type;
use dnskit_dnssec::{Rrsig, Security, Validator, types};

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
