//! NSEC3 zones made by the test signer: iterations and salts the capture does not have, the iteration limit, the
//! wildcard proofs of RFC 5155 7.2.5 and 7.2.6, and Opt-Out (RFC 5155 6, 7.2.4). Each zone is anchored by its own key.

#![cfg(feature = "dnssec")]

#[path = "dnssec_common/mod.rs"]
mod common;

use common::name;
use common::net::validator;
use common::signer::{
    Alg, Chain, SIGN_NOW, World, ZoneBuilder, anchor_dnskey, ask, edit_rrsigs, message,
};
use dnskit::dnssec::{
    AnswerKind, BogusReason, InsecureReason, Security, ValidationError, Validator, types,
};
use dnskit::wire::Type;

fn zone(chain: Chain) -> World {
    let ex = ZoneBuilder::new("ex", Alg::EcdsaP256, 21)
        .chain(chain)
        .a("www.ex", [192, 0, 2, 1])
        .a("a.b.c.ex", [192, 0, 2, 2])
        .a("*.w.ex", [192, 0, 2, 9])
        .build();
    World::new().with(ex)
}

fn setup(chain: Chain, extra: &[&str]) -> (World, common::net::Net, Validator) {
    let w = zone(chain);
    let mut names = vec!["nx.ex", "nx.www.ex", "a.b.d.c.ex", "a.z.w.ex"];
    names.extend_from_slice(extra);
    let net = w.net(&names);
    let v = validator(anchor_dnskey(w.zone("ex")));
    (w, net, v)
}

fn bogus(r: Result<dnskit::dnssec::Validated, ValidationError>) -> BogusReason {
    match r {
        Err(ValidationError::Bogus(b)) => b,
        other => panic!("expected Bogus, got {other:?}"),
    }
}

#[test]
fn every_kind_of_answer_is_secure_with_iterations_and_a_salt() {
    for (iterations, salt) in [
        (0u16, &[][..]),
        (1, &[0xaa][..]),
        (10, &[0xab, 0xcd][..]),
        (50, &[1, 2, 3, 4, 5, 6, 7, 8][..]),
    ] {
        let what = format!("{iterations} iterations, salt {salt:02x?}");
        let (_w, mut net, mut v) = setup(Chain::nsec3(iterations, salt), &[]);
        let mut secure = |qname: &str, qtype: Type, kind: AnswerKind, records: usize| {
            let got = ask(&mut net, &mut v, qname, qtype, SIGN_NOW)
                .unwrap_or_else(|e| panic!("{what}: {qname} {qtype:?}: {e}"));
            assert_eq!(got.security, Security::Secure, "{what}: {qname}");
            assert_eq!(got.kind, kind, "{what}: {qname}");
            assert_eq!(got.records.len(), records, "{what}: {qname}");
        };
        secure("www.ex", Type::A, AnswerKind::Positive, 1);
        // The name exists and has no AAAA: the NSEC3 that matches it says so.
        secure("www.ex", Type::AAAA, AnswerKind::NoData, 0);
        // An empty non-terminal has an NSEC3 with an empty bit map (RFC 5155 7.2.3, 6840 6.4).
        secure("b.c.ex", Type::A, AnswerKind::NoData, 0);
        // A name error: the closest encloser, the next closer name and the wildcard (RFC 5155 7.2.2).
        secure("nx.ex", Type::A, AnswerKind::NxDomain, 0);
        secure("nx.www.ex", Type::A, AnswerKind::NxDomain, 0);
        secure("a.b.d.c.ex", Type::A, AnswerKind::NxDomain, 0);
    }
}

#[test]
fn a_wildcard_answer_and_a_wildcard_no_data_are_proved_with_nsec3() {
    let (_w, mut net, mut v) = setup(Chain::nsec3(10, &[0xab, 0xcd]), &["a.z.w.ex"]);
    // RFC 5155 7.2.6: the answer is signed with the wildcard's name, and the NSEC3 that covers the next closer name
    // (z.w.ex) shows nothing closer exists.
    let got = ask(&mut net, &mut v, "a.z.w.ex", Type::A, SIGN_NOW).unwrap();
    assert_eq!(got.security, Security::Secure);
    assert_eq!(got.kind, AnswerKind::Positive);
    assert_eq!(got.records.len(), 1);
    assert_eq!(got.records[0].name, name("a.z.w.ex"));
    // RFC 5155 7.2.5: no AAAA at the wildcard: the closest encloser, the next closer name and the wildcard's own NSEC3.
    let got = ask(&mut net, &mut v, "a.z.w.ex", Type::AAAA, SIGN_NOW).unwrap();
    assert_eq!(got.security, Security::Secure);
    assert_eq!(got.kind, AnswerKind::NoData);
    // The wildcard's own name is not a name that matches it: w.ex is an empty non-terminal.
    let got = ask(&mut net, &mut v, "w.ex", Type::A, SIGN_NOW).unwrap();
    assert_eq!(got.kind, AnswerKind::NoData);
}

#[test]
fn a_wildcard_answer_without_the_covering_nsec3_is_bogus() {
    let (_w, mut net, mut v) = setup(Chain::nsec3(10, &[0xab, 0xcd]), &["a.z.w.ex"]);
    let mut m = message(&net, "a.z.w.ex", Type::A);
    m.authority
        .retain(|r| r.rtype() != types::NSEC3 && r.rtype() != types::RRSIG);
    net.put(&m);
    let r = ask(&mut net, &mut v, "a.z.w.ex", Type::A, SIGN_NOW);
    assert_eq!(bogus(r), BogusReason::WildcardWithoutProof);
}

#[test]
fn a_wildcard_answer_with_an_nsec3_that_covers_something_else_is_bogus() {
    let (_w, mut net, mut v) = setup(Chain::nsec3(10, &[0xab, 0xcd]), &["a.z.w.ex"]);
    // The NSEC3 that matches www.ex proves www.ex exists, not that z.w.ex does not.
    let other = message(&net, "www.ex", Type::AAAA);
    let mut m = message(&net, "a.z.w.ex", Type::A);
    m.authority = other.authority;
    net.put(&m);
    let r = ask(&mut net, &mut v, "a.z.w.ex", Type::A, SIGN_NOW);
    assert_eq!(bogus(r), BogusReason::WildcardWithoutProof);
}

#[test]
fn an_nsec3_over_the_iteration_limit_makes_a_denial_insecure_not_bogus() {
    // The limit is 50 (RFC 9276 3.2 leaves the number to the validator): 50 proves, 51 does not.
    let (_w, mut net, mut v) = setup(Chain::nsec3(50, &[0x01]), &[]);
    let got = ask(&mut net, &mut v, "nx.ex", Type::A, SIGN_NOW).unwrap();
    assert_eq!(got.security, Security::Secure);
    for iterations in [51, 100, 500] {
        let (_w, mut net, mut v) = setup(Chain::nsec3(iterations, &[0x01]), &[]);
        let want = Security::Insecure(InsecureReason::Nsec3Iterations);
        let got = ask(&mut net, &mut v, "nx.ex", Type::A, SIGN_NOW).unwrap();
        assert_eq!(got.security, want, "{iterations}");
        assert_eq!(got.kind, AnswerKind::NxDomain, "{iterations}");
        let got = ask(&mut net, &mut v, "www.ex", Type::AAAA, SIGN_NOW).unwrap();
        assert_eq!(got.security, want, "{iterations}");
        assert_eq!(got.kind, AnswerKind::NoData, "{iterations}");
        // A positive answer needs no NSEC3, so the count does not matter.
        let got = ask(&mut net, &mut v, "www.ex", Type::A, SIGN_NOW).unwrap();
        assert_eq!(got.security, Security::Secure, "{iterations}");
    }
}

#[test]
fn an_nsec3_over_the_limit_must_still_have_a_good_signature() {
    // RFC 9276 3.2: a validator that returns insecure for too many iterations MUST validate the NSEC3 signature first.
    let (_w, mut net, mut v) = setup(Chain::nsec3(100, &[0x01]), &[]);
    let mut m = message(&net, "nx.ex", Type::A);
    edit_rrsigs(&mut m.authority, types::NSEC3, |s| {
        let last = s.signature.len() - 1;
        s.signature[last] ^= 0x01;
    });
    net.put(&m);
    let r = ask(&mut net, &mut v, "nx.ex", Type::A, SIGN_NOW);
    assert!(
        matches!(bogus(r), BogusReason::DenialProof { .. }),
        "an unverified NSEC3 proves nothing"
    );
}

fn delegated(chain: Chain) -> World {
    let sub = ZoneBuilder::unsigned("sub.ex")
        .a("www.sub.ex", [198, 51, 100, 1])
        .build();
    let ex = ZoneBuilder::new("ex", Alg::EcdsaP256, 21)
        .chain(chain)
        .a("www.ex", [192, 0, 2, 1])
        .delegate(&sub)
        .build();
    World::new().with(ex).with(sub)
}

fn ask_delegated(chain: Chain, qname: &str, qtype: Type) -> dnskit::dnssec::Validated {
    let w = delegated(chain);
    let mut net = w.net(&["nx.ex"]);
    let mut v = validator(anchor_dnskey(w.zone("ex")));
    ask(&mut net, &mut v, qname, qtype, SIGN_NOW).unwrap()
}

#[test]
fn an_insecure_delegation_is_proved_by_its_nsec3() {
    let got = ask_delegated(Chain::nsec3(5, &[0xee]), "www.sub.ex", Type::A);
    assert_eq!(got.kind, AnswerKind::Positive);
    assert_eq!(got.records.len(), 1);
    assert_eq!(
        got.security,
        Security::Insecure(InsecureReason::InsecureDelegation { at: name("sub.ex") })
    );
}

#[test]
fn an_opt_out_span_over_an_insecure_delegation_is_insecure_and_never_secure() {
    // With Opt-Out the delegation has no NSEC3 of its own; the record that covers its hash says so (RFC 5155 6, 7.2.4),
    // and a proof that rests on an Opt-Out span cannot be Secure (RFC 5155 9.2).
    let got = ask_delegated(Chain::nsec3_opt_out(5, &[0xee]), "www.sub.ex", Type::A);
    assert_eq!(got.kind, AnswerKind::Positive);
    assert_eq!(
        got.security,
        Security::Insecure(InsecureReason::OptOut { at: name("sub.ex") })
    );
    // The same zone still proves what it can securely.
    let got = ask_delegated(Chain::nsec3_opt_out(5, &[0xee]), "www.ex", Type::A);
    assert_eq!(got.security, Security::Secure);
    let got = ask_delegated(Chain::nsec3_opt_out(5, &[0xee]), "www.ex", Type::AAAA);
    assert_eq!(got.security, Security::Secure);
    assert_eq!(got.kind, AnswerKind::NoData);
}

#[test]
fn a_name_error_under_an_opt_out_span_is_insecure() {
    // An Opt-Out NSEC3 does not say the names it spans are absent: they may be unsigned delegations (RFC 5155 6).
    let got = ask_delegated(Chain::nsec3_opt_out(5, &[0xee]), "nx.ex", Type::A);
    assert_eq!(got.kind, AnswerKind::NxDomain);
    assert_eq!(
        got.security,
        Security::Insecure(InsecureReason::OptOut { at: name("nx.ex") })
    );
}

#[test]
fn the_opt_out_flag_is_what_makes_the_difference() {
    // The same zone without Opt-Out proves the same name error Secure.
    let got = ask_delegated(Chain::nsec3(5, &[0xee]), "nx.ex", Type::A);
    assert_eq!(got.kind, AnswerKind::NxDomain);
    assert_eq!(got.security, Security::Secure);
}

/// `ex.` with NSEC3 records of `iterations`, a signed child `sub.ex.` that has a DS and an unsigned one `ins.ex.`.
fn high_iteration_world(iterations: u16) -> World {
    let sub = ZoneBuilder::new("sub.ex", Alg::EcdsaP256, 22)
        .a("www.sub.ex", [192, 0, 2, 7])
        .build();
    let ins = ZoneBuilder::unsigned("ins.ex")
        .a("www.ins.ex", [198, 51, 100, 7])
        .build();
    let ex = ZoneBuilder::new("ex", Alg::EcdsaP256, 21)
        .chain(Chain::nsec3(iterations, &[0x5a]))
        .a("www.ex", [192, 0, 2, 1])
        .delegate(&sub)
        .delegate(&ins)
        .build();
    World::new().with(ex).with(sub).with(ins)
}

#[test]
fn an_nsec3_over_the_limit_that_has_nothing_to_do_with_the_name_does_not_strip_a_ds() {
    // RFC 9276 3.2 lets an insecure answer stand for a proof the validator will not compute; it does not let any signed
    // NSEC3 of the zone stand for the absence of a DS. A resolver that strips the DS of the secure `sub.ex.` and
    // sends the NSEC3 of `www.ex.` instead must not turn the zone's secure delegation Insecure.
    let w = high_iteration_world(100);
    let mut net = w.net(&[]);
    let mut v = validator(anchor_dnskey(w.zone("ex")));
    let got = ask(&mut net, &mut v, "www.sub.ex", Type::A, SIGN_NOW).unwrap();
    assert_eq!(got.security, Security::Secure);
    let unrelated = message(&net, "www.ex", Type::AAAA);
    let mut m = message(&net, "sub.ex", types::DS);
    m.answers.clear();
    m.authority = unrelated.authority;
    net.put(&m);
    v.forget();
    let r = ask(&mut net, &mut v, "www.sub.ex", Type::A, SIGN_NOW);
    assert!(
        matches!(bogus(r), BogusReason::DenialProof { .. }),
        "an NSEC3 of other names proves nothing"
    );
}

#[test]
fn a_real_insecure_delegation_under_high_iterations_is_still_insecure() {
    for iterations in [51, 100, 500] {
        let w = high_iteration_world(iterations);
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
fn a_ds_proof_too_costly_to_check_is_bogus_and_another_denial_is_insecure() {
    // 20000 iterations are over the hash budget of one proof: nothing can be related to the name. A denial of data at
    // the apex is Insecure, since no other zone can hold the name. Below it, and for a DS proof, which decides whether
    // a secure child stays secure, it fails closed (RFC 9276 3.2 allows SERVFAIL): a delegation could be hiding a
    // Secure child (see `signed_nsec3_unaffordable.rs`).
    let w = high_iteration_world(20_000);
    let mut net = w.net(&["nx.ex"]);
    let mut v = validator(anchor_dnskey(w.zone("ex")));
    let got = ask(&mut net, &mut v, "ex", Type::AAAA, SIGN_NOW).unwrap();
    assert_eq!(
        got.security,
        Security::Insecure(InsecureReason::Nsec3Iterations)
    );
    let r = ask(&mut net, &mut v, "nx.ex", Type::A, SIGN_NOW);
    assert!(matches!(bogus(r), BogusReason::DenialProof { .. }));
    let r = ask(&mut net, &mut v, "www.ins.ex", Type::A, SIGN_NOW);
    assert!(matches!(bogus(r), BogusReason::DenialProof { .. }));
}
