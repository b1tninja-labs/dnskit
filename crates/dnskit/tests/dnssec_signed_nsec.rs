//! NSEC zones made by the test signer, with the algorithms no capture has: the proofs of RFC 4035 3.1.3, and the rule
//! of RFC 4035 5.4 that an NSEC whose RRSIG says it was synthesised from a wildcard proves nothing.

#![cfg(feature = "dnssec")]

#[path = "dnssec_common/mod.rs"]
mod common;

use common::name;
use common::net::{Net, validator};
use common::signer::{
    Alg, SIGN_NOW, SignOpts, World, ZoneBuilder, anchor_dnskey, ask, message, nlabels,
    replace_rrsig,
};
use dnskit::dnssec::{
    AnswerKind, BogusReason, InsecureReason, Security, ValidationError, Validator, types,
};
use dnskit::wire::Type;

fn world(alg: Alg) -> World {
    let sub = ZoneBuilder::unsigned("sub.ex")
        .a("www.sub.ex", [198, 51, 100, 1])
        .build();
    let ex = ZoneBuilder::new("ex", alg, 31)
        .a("www.ex", [192, 0, 2, 1])
        .a("a.b.c.ex", [192, 0, 2, 2])
        .a("*.w.ex", [192, 0, 2, 9])
        .delegate(&sub)
        .build();
    World::new().with(ex).with(sub)
}

fn setup(alg: Alg) -> (World, Net, Validator) {
    let w = world(alg);
    let net = w.net(&["nx.ex", "nx.www.ex", "a.b.d.c.ex", "a.z.w.ex", "zz.ex"]);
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
fn every_kind_of_answer_is_secure_in_a_zone_of_each_algorithm() {
    for alg in [Alg::EcdsaP256, Alg::EcdsaP384, Alg::Ed25519, Alg::Ed448] {
        let (_w, mut net, mut v) = setup(alg);
        let mut secure = |qname: &str, qtype: Type, kind: AnswerKind, records: usize| {
            let got = ask(&mut net, &mut v, qname, qtype, SIGN_NOW)
                .unwrap_or_else(|e| panic!("{alg:?}: {qname} {qtype:?}: {e}"));
            assert_eq!(got.security, Security::Secure, "{alg:?}: {qname} {qtype:?}");
            assert_eq!(got.kind, kind, "{alg:?}: {qname} {qtype:?}");
            assert_eq!(got.records.len(), records, "{alg:?}: {qname} {qtype:?}");
        };
        secure("www.ex", Type::A, AnswerKind::Positive, 1);
        secure("www.ex", Type::AAAA, AnswerKind::NoData, 0);
        // The apex has an NSEC of its own too, with the SOA, NS and DNSKEY bits.
        secure("ex", Type::MX, AnswerKind::NoData, 0);
        // Names no NSEC owns: the covering NSEC and the one that covers the wildcard (RFC 4035 3.1.3.2).
        secure("nx.ex", Type::A, AnswerKind::NxDomain, 0);
        // After the last name of the zone, the last NSEC wraps to the apex (RFC 4034 4.1.1).
        secure("zz.ex", Type::A, AnswerKind::NxDomain, 0);
        // The wildcard expanded, and the wildcard with no data of the type (RFC 4035 3.1.3.3, 3.1.3.4).
        secure("a.z.w.ex", Type::A, AnswerKind::Positive, 1);
        secure("a.z.w.ex", Type::AAAA, AnswerKind::NoData, 0);
    }
}

#[test]
fn an_empty_non_terminal_is_no_data_not_a_name_error() {
    // c.ex and b.c.ex hold nothing and exist because a.b.c.ex does (RFC 4035 3.1.3.2, RFC 9824 3.2).
    let (_w, mut net, mut v) = setup(Alg::EcdsaP256);
    let got = ask(&mut net, &mut v, "b.c.ex", Type::A, SIGN_NOW).unwrap();
    assert_eq!(got.security, Security::Secure);
    assert_eq!(got.kind, AnswerKind::NoData);
}

#[test]
fn an_insecure_delegation_is_proved_by_the_nsec_that_has_ns_and_no_ds() {
    let (_w, mut net, mut v) = setup(Alg::Ed25519);
    let got = ask(&mut net, &mut v, "www.sub.ex", Type::A, SIGN_NOW).unwrap();
    assert_eq!(got.kind, AnswerKind::Positive);
    assert_eq!(
        got.security,
        Security::Insecure(InsecureReason::InsecureDelegation { at: name("sub.ex") })
    );
}

#[test]
fn a_name_error_with_one_nsec_missing_is_bogus() {
    // nx.ex needs the NSEC that covers it and the NSEC that covers *.ex: here two different records.
    for victim in ["ex", "a.b.c.ex"] {
        let (_w, mut net, mut v) = setup(Alg::EcdsaP256);
        let mut m = message(&net, "nx.ex", Type::A);
        let before = m.authority.len();
        m.authority.retain(|r| r.name != name(victim));
        assert!(m.authority.len() < before, "{victim} was in the proof");
        net.put(&m);
        let r = ask(&mut net, &mut v, "nx.ex", Type::A, SIGN_NOW);
        assert!(
            matches!(bogus(r), BogusReason::DenialProof { .. }),
            "without the NSEC of {victim}"
        );
    }
}

#[test]
fn a_wildcard_answer_without_its_nsec_is_bogus() {
    let (_w, mut net, mut v) = setup(Alg::EcdsaP384);
    let mut m = message(&net, "a.z.w.ex", Type::A);
    m.authority
        .retain(|r| r.rtype() != types::NSEC && r.rtype() != types::RRSIG);
    net.put(&m);
    let r = ask(&mut net, &mut v, "a.z.w.ex", Type::A, SIGN_NOW);
    assert_eq!(bogus(r), BogusReason::WildcardWithoutProof);
}

/// Sign the NSEC at `owner` as if it had been made from a wildcard: with a Labels field one short of its owner's.
fn resign_as_wildcard_expanded(w: &World, m: &mut dnskit::wire::Message, owner: &str) {
    let zone = w.zone("ex");
    let owner = name(owner);
    let link = zone
        .chain
        .iter()
        .find(|l| l.name == owner)
        .expect("an NSEC at the owner");
    let opts = SignOpts {
        labels: Some(u8::try_from(nlabels(&owner) - 1).unwrap()),
        ..SignOpts::new(SIGN_NOW - 1000, SIGN_NOW + 1000)
    };
    let sig = zone.sign(&link.set.records, &opts);
    replace_rrsig(&mut m.authority, &owner, types::NSEC, sig);
}

#[test]
fn an_nsec_signed_as_a_wildcard_expansion_is_dropped() {
    // RFC 4035 5.4: an NSEC whose owner has more labels than its RRSIG's Labels field was synthesised from a wildcard
    // and says nothing about the name it was made for. It verifies, and is still not used.
    for victim in ["a.b.c.ex", "ex"] {
        let (w, mut net, mut v) = setup(Alg::EcdsaP256);
        let mut m = message(&net, "nx.ex", Type::A);
        resign_as_wildcard_expanded(&w, &mut m, victim);
        net.put(&m);
        let r = ask(&mut net, &mut v, "nx.ex", Type::A, SIGN_NOW);
        let reason = bogus(r);
        assert!(
            matches!(reason, BogusReason::DenialProof { .. }),
            "{victim}: {reason:?}"
        );
    }
}

#[test]
fn the_same_nsec_signed_with_the_right_labels_is_used() {
    let (w, mut net, mut v) = setup(Alg::EcdsaP256);
    let mut m = message(&net, "nx.ex", Type::A);
    let zone = w.zone("ex");
    let owner = name("a.b.c.ex");
    let link = zone.chain.iter().find(|l| l.name == owner).unwrap();
    let sig = zone.sign(
        &link.set.records,
        &SignOpts::new(SIGN_NOW - 1000, SIGN_NOW + 1000),
    );
    replace_rrsig(&mut m.authority, &owner, types::NSEC, sig);
    net.put(&m);
    let got = ask(&mut net, &mut v, "nx.ex", Type::A, SIGN_NOW).unwrap();
    assert_eq!(got.security, Security::Secure);
    assert_eq!(got.kind, AnswerKind::NxDomain);
}

#[test]
fn the_wildcard_owned_nsec_has_one_label_less_and_is_not_a_wildcard_expansion() {
    // The NSEC at `*.w.ex` has four labels counting `*` and an RRSIG Labels field of 2: the `*` does not count
    // (RFC 4034 3.1.3), so the record is used. A wildcard NODATA depends on it.
    let (w, mut net, mut v) = setup(Alg::EcdsaP256);
    let zone = w.zone("ex");
    let wild = name("*.w.ex");
    let link = zone.chain.iter().find(|l| l.name == wild).unwrap();
    let sig = dnskit::dnssec::Rrsig::from_rdata(&link.set.sigs[0].rdata).unwrap();
    assert_eq!(usize::from(sig.labels), nlabels(&wild) - 1);
    let got = ask(&mut net, &mut v, "a.z.w.ex", Type::AAAA, SIGN_NOW).unwrap();
    assert_eq!(got.security, Security::Secure);
    assert_eq!(got.kind, AnswerKind::NoData);
}
