//! Zones signed by the test signer (`tests/dnssec_common/signer.rs`) with the algorithms no capture covers: ECDSA P-384 (14),
//! Ed25519 (15) and Ed448 (16), authenticated through a DS record from a trust anchor, the way a chain from the root
//! is. The signer is checked by what the validator makes of it, so each test starts from a secure answer and breaks one
//! thing.

#![cfg(feature = "dnssec")]

#[path = "dnssec_common/mod.rs"]
mod common;

use common::net::validator;
use common::signer::{Alg, SIGN_NOW, World, ZoneBuilder, anchor_dnskey, anchor_ds, ask, message};
use dnskit::dnssec::{AnswerKind, Security, types};
use dnskit::wire::Type;

/// `net.` signed with `parent`, `ex.net.` signed with `child` and delegated to with a DS record.
fn world(parent: Alg, child: Alg) -> World {
    let ex = ZoneBuilder::new("ex.net", child, 11)
        .a("www.ex.net", [192, 0, 2, 1])
        .txt("www.ex.net", "hello")
        .build();
    let net = ZoneBuilder::new("net", parent, 7).delegate(&ex).build();
    World::new().with(net).with(ex)
}

#[test]
fn every_algorithm_validates_secure_through_a_ds_from_an_anchor() {
    for (parent, child) in [
        (Alg::EcdsaP256, Alg::EcdsaP384),
        (Alg::EcdsaP256, Alg::Ed25519),
        (Alg::EcdsaP256, Alg::Ed448),
        (Alg::EcdsaP384, Alg::EcdsaP256),
        (Alg::Ed25519, Alg::Ed448),
        (Alg::Ed448, Alg::Ed25519),
    ] {
        let w = world(parent, child);
        let mut net = w.net(&[]);
        let mut v = validator(anchor_dnskey(w.zone("net")));
        let got = ask(&mut net, &mut v, "www.ex.net", Type::A, SIGN_NOW)
            .unwrap_or_else(|e| panic!("{parent:?} over {child:?}: {e}"));
        assert_eq!(got.security, Security::Secure, "{parent:?} over {child:?}");
        assert_eq!(got.kind, AnswerKind::Positive);
        assert_eq!(got.records.len(), 1);
        // The answer, DNSKEY ex.net, DS ex.net and DNSKEY net.
        assert_eq!(got.queries, 4);
        assert_eq!(net.unanswered.len(), 0);
    }
}

#[test]
fn a_ds_anchor_and_a_dnskey_anchor_both_authenticate_the_zone_keys() {
    for alg in [Alg::EcdsaP384, Alg::Ed25519, Alg::Ed448] {
        let w = world(alg, alg);
        for anchors in [anchor_ds(w.zone("net")), anchor_dnskey(w.zone("net"))] {
            let mut net = w.net(&[]);
            let mut v = validator(anchors);
            let got = ask(&mut net, &mut v, "www.ex.net", Type::TXT, SIGN_NOW).unwrap();
            assert_eq!(got.security, Security::Secure, "{alg:?}");
        }
    }
}

#[test]
fn the_anchor_zone_itself_validates_with_each_algorithm() {
    for alg in [Alg::EcdsaP384, Alg::Ed25519, Alg::Ed448] {
        let w = world(alg, alg);
        let mut net = w.net(&[]);
        let mut v = validator(anchor_ds(w.zone("net")));
        let got = ask(&mut net, &mut v, "net", types::DNSKEY, SIGN_NOW).unwrap();
        assert_eq!(got.security, Security::Secure);
        // The ZSK and the KSK.
        assert_eq!(got.records.len(), 2);
    }
}

#[test]
fn a_flipped_bit_in_a_signature_of_each_algorithm_is_bogus() {
    for alg in [Alg::EcdsaP384, Alg::Ed25519, Alg::Ed448] {
        let w = world(Alg::EcdsaP256, alg);
        let mut net = w.net(&[]);
        let mut m = message(&net, "www.ex.net", Type::A);
        for r in &mut m.answers {
            if let dnskit::wire::Rdata::Unknown { data, .. } = &mut r.rdata {
                let last = data.len() - 1;
                data[last] ^= 1;
            }
        }
        net.put(&m);
        let mut v = validator(anchor_dnskey(w.zone("net")));
        let r = ask(&mut net, &mut v, "www.ex.net", Type::A, SIGN_NOW);
        assert!(
            matches!(
                r,
                Err(dnskit::dnssec::ValidationError::Bogus(
                    dnskit::dnssec::BogusReason::SignatureInvalid { rtype: Type::A, .. }
                ))
            ),
            "{alg:?}: {r:?}"
        );
    }
}

#[test]
fn the_signer_makes_the_same_bytes_every_time() {
    let a = world(Alg::EcdsaP384, Alg::Ed448);
    let b = world(Alg::EcdsaP384, Alg::Ed448);
    let (na, nb) = (a.net(&[]), b.net(&[]));
    for (name, t) in [
        ("www.ex.net", Type::A),
        ("ex.net", types::DNSKEY),
        ("ex.net", types::DS),
    ] {
        assert_eq!(na.answer_for(name, t), nb.answer_for(name, t));
    }
}
