//! A response with its signatures removed, in a zone whose NSEC3 records are over the iteration limit. The DS of the
//! asked name is proved absent by a record that matches a name that is no delegation (RFC 6840 4.4: such a record must
//! not stand for an unsigned delegation), so the answer is Bogus, as it is in a zone with few iterations or with NSEC
//! (RFC 4035 5: a missing signature is not "no authentication information exists").

#![cfg(feature = "dnssec")]

#[path = "dnssec_common/mod.rs"]
mod common;

use common::net::validator;
use common::signer::{Alg, Chain, SIGN_NOW, World, ZoneBuilder, anchor_dnskey, ask, message};
use dnskit::dnssec::{AnswerKind, BogusReason, InsecureReason, Security, ValidationError, types};
use dnskit::wire::{Message, Rdata, Type};

fn world(chain: Chain) -> World {
    let ex = ZoneBuilder::new("ex", Alg::EcdsaP256, 21)
        .chain(chain)
        .a("www.ex", [192, 0, 2, 1])
        .a("a.b.c.ex", [192, 0, 2, 2])
        .build();
    World::new().with(ex)
}

fn strip(m: &mut Message) {
    m.answers.retain(|r| r.rtype() != types::RRSIG);
    m.authority.retain(|r| r.rtype() != types::RRSIG);
}

fn is_bogus<T: core::fmt::Debug>(r: &Result<T, ValidationError>) -> bool {
    matches!(r, Err(ValidationError::Bogus(_)))
}

/// Counts from over the limit of 50 up to the largest the hash budget affords.
const COUNTS: [u16; 4] = [51, 100, 500, 5460];

#[test]
fn a_stripped_positive_answer_is_bogus_at_any_iteration_count() {
    for iterations in [0, 10, 50].into_iter().chain(COUNTS) {
        let w = world(Chain::nsec3(iterations, &[0x01]));
        let mut net = w.net(&["nx.ex"]);
        let mut v = validator(anchor_dnskey(w.zone("ex")));
        let mut m = message(&net, "www.ex", Type::A);
        strip(&mut m);
        net.put(&m);
        let r = ask(&mut net, &mut v, "www.ex", Type::A, SIGN_NOW);
        assert!(
            is_bogus(&r),
            "{iterations}: a stripped answer is not Insecure"
        );
    }
}

#[test]
fn a_forged_unsigned_answer_is_bogus_at_any_iteration_count() {
    for iterations in [0, 10, 50].into_iter().chain(COUNTS) {
        let w = world(Chain::nsec3(iterations, &[0x01]));
        let mut net = w.net(&[]);
        let mut v = validator(anchor_dnskey(w.zone("ex")));
        let mut m = message(&net, "www.ex", Type::A);
        strip(&mut m);
        for r in &mut m.answers {
            r.rdata = Rdata::A([6, 6, 6, 6].into());
        }
        net.put(&m);
        let r = ask(&mut net, &mut v, "www.ex", Type::A, SIGN_NOW);
        assert!(is_bogus(&r), "{iterations}: forged data is not Insecure");
    }
}

#[test]
fn a_stripped_no_data_or_name_error_is_bogus_at_any_iteration_count() {
    for iterations in [0, 10, 50].into_iter().chain(COUNTS) {
        for (qname, qtype) in [("www.ex", Type::AAAA), ("nx.ex", Type::A)] {
            let w = world(Chain::nsec3(iterations, &[0x01]));
            let mut net = w.net(&["nx.ex"]);
            let mut v = validator(anchor_dnskey(w.zone("ex")));
            let mut m = message(&net, qname, qtype);
            strip(&mut m);
            net.put(&m);
            let r = ask(&mut net, &mut v, qname, qtype, SIGN_NOW);
            assert!(is_bogus(&r), "{iterations}: {qname} {qtype:?}");
        }
    }
}

#[test]
fn the_honest_answers_stay_as_they_were_over_the_limit() {
    for iterations in COUNTS {
        let w = world(Chain::nsec3(iterations, &[0x01]));
        let mut net = w.net(&["nx.ex"]);
        let mut v = validator(anchor_dnskey(w.zone("ex")));
        // A positive answer needs no NSEC3 of its own: the DS walk proves the names are no delegations.
        let got = ask(&mut net, &mut v, "www.ex", Type::A, SIGN_NOW).unwrap();
        assert_eq!(got.security, Security::Secure, "{iterations}");
        assert_eq!(got.kind, AnswerKind::Positive, "{iterations}");
        // A denial in the zone is the one RFC 9276 3.2 lets a validator answer as insecure.
        let got = ask(&mut net, &mut v, "nx.ex", Type::A, SIGN_NOW).unwrap();
        assert_eq!(
            got.security,
            Security::Insecure(InsecureReason::Nsec3Iterations),
            "{iterations}"
        );
    }
}

#[test]
fn a_delegation_that_is_really_insecure_is_still_insecure_over_the_limit() {
    for iterations in COUNTS {
        let ins = ZoneBuilder::unsigned("ins.ex")
            .a("www.ins.ex", [198, 51, 100, 7])
            .build();
        let ex = ZoneBuilder::new("ex", Alg::EcdsaP256, 21)
            .chain(Chain::nsec3(iterations, &[0x5a]))
            .a("www.ex", [192, 0, 2, 1])
            .delegate(&ins)
            .build();
        let w = World::new().with(ex).with(ins);
        let mut net = w.net(&[]);
        let mut v = validator(anchor_dnskey(w.zone("ex")));
        let got = ask(&mut net, &mut v, "www.ins.ex", Type::A, SIGN_NOW).unwrap();
        assert_eq!(
            got.security,
            Security::Insecure(InsecureReason::Nsec3Iterations),
            "{iterations}"
        );
    }
}

#[test]
fn a_count_that_cannot_be_hashed_at_all_still_fails_closed() {
    for iterations in [16_384u16, 20_000] {
        let w = world(Chain::nsec3(iterations, &[0x01]));
        let mut net = w.net(&["nx.ex"]);
        let mut v = validator(anchor_dnskey(w.zone("ex")));
        let mut m = message(&net, "www.ex", Type::A);
        strip(&mut m);
        net.put(&m);
        let r = ask(&mut net, &mut v, "www.ex", Type::A, SIGN_NOW);
        assert!(
            matches!(
                r,
                Err(ValidationError::Bogus(BogusReason::DenialProof { .. }))
            ),
            "{iterations}: {r:?}"
        );
    }
}

#[test]
fn a_stripped_wildcard_expansion_is_bogus_over_the_iteration_limit() {
    for iterations in [10, 100] {
        let ex = ZoneBuilder::new("ex", Alg::EcdsaP256, 1)
            .chain(Chain::nsec3(iterations, &[1]))
            .a("*.ex", [192, 0, 2, 1])
            .build();
        let w = World::new().with(ex);
        let mut net = w.net(&["w.ex"]);
        let mut v = validator(anchor_dnskey(w.zone("ex")));
        let mut m = message(&net, "w.ex", Type::A);
        m.answers.retain(|r| r.rtype() != types::RRSIG);
        net.put(&m);
        let r = ask(&mut net, &mut v, "w.ex", Type::A, SIGN_NOW);
        assert!(is_bogus(&r), "{iterations}: {r:?}");
    }
}
