//! Who may sign what: a signer or proof zone above the deepest trust anchor is outside what the anchor vouches for,
//! and a DS RRset is signed by the parent, never by the zone it describes (RFC 4035 5.2, RFC 4035 5.3.1).
//! `net.` delegates to `ex.net.` and that to `sub.ex.net.`, all signed by the test signer.

#![cfg(feature = "dnssec")]

#[path = "dnssec_common/mod.rs"]
mod common;

use common::name;
use common::net::{Net, validator};
use common::signer::{
    Alg, SIGN_NOW, SignOpts, World, Zone, ZoneBuilder, anchor_dnskey, ask, edit_rrsigs, message,
    replace_rrsig,
};
use dnskit::dnssec::{
    AnswerKind, BogusReason, Policy, Rrsig, Security, SignatureProblem, TrustAnchors,
    ValidationError, Validator, types, verify_rrset,
};
use dnskit::wire::{Record, Type};

fn world() -> World {
    let sub = ZoneBuilder::new("sub.ex.net", Alg::EcdsaP256, 62)
        .a("www.sub.ex.net", [192, 0, 2, 9])
        .build();
    let ex = ZoneBuilder::new("ex.net", Alg::EcdsaP256, 61)
        .a("www.ex.net", [192, 0, 2, 1])
        .delegate(&sub)
        .build();
    let net = ZoneBuilder::new("net", Alg::EcdsaP384, 60)
        .delegate(&ex)
        .build();
    World::new().with(net).with(ex).with(sub)
}

/// The only anchor is at `ex.net.`: `net.` is above it and no key of `net.` is trusted.
fn setup(w: &World) -> (Net, Validator) {
    (w.net(&[]), validator(anchor_dnskey(w.zone("ex.net"))))
}

fn bogus(r: Result<dnskit::dnssec::Validated, ValidationError>) -> BogusReason {
    match r {
        Err(ValidationError::Bogus(b)) => b,
        other => panic!("expected Bogus, got {other:?}"),
    }
}

/// The SOA and its RRSIG of `records` made to come from `zone`, as a forger above the anchor would send them.
fn claim_soa_zone(records: &mut [Record], zone: &str) {
    for r in records.iter_mut() {
        let covers_soa = r.rtype() == types::RRSIG
            && Rrsig::from_rdata(&r.rdata).is_ok_and(|s| s.type_covered == Type::SOA);
        if r.rtype() == Type::SOA || covers_soa {
            r.name = name(zone);
        }
    }
    edit_rrsigs(records, Type::SOA, |s| s.signer = name(zone));
}

#[test]
fn the_plain_chain_under_a_nested_anchor_is_secure() {
    let w = world();
    let (mut net, mut v) = setup(&w);
    let got = ask(&mut net, &mut v, "www.sub.ex.net", Type::A, SIGN_NOW).unwrap();
    assert_eq!(got.security, Security::Secure);
    let got = ask(&mut net, &mut v, "www.ex.net", Type::AAAA, SIGN_NOW).unwrap();
    assert_eq!(
        (got.kind, got.security),
        (AnswerKind::NoData, Security::Secure)
    );
}

#[test]
fn a_signer_above_the_anchor_cannot_downgrade_forged_data() {
    // Only `ex.net.` is anchored. An answer for `www.ex.net` whose RRSIG names `net.` as the signer, with a garbage
    // signature, would be Insecure (no anchor at `net.`) and its forged records accepted: the owner is under an
    // anchored zone, so only that zone or one below it may sign (RFC 4035 5.3.1 with RFC 4035 4.3).
    let w = world();
    let (mut net, mut v) = setup(&w);
    let mut m = message(&net, "www.ex.net", Type::A);
    edit_rrsigs(&mut m.answers, Type::A, |s| {
        s.signer = name("net");
        s.signature = vec![0; s.signature.len()];
    });
    net.put(&m);
    let r = ask(&mut net, &mut v, "www.ex.net", Type::A, SIGN_NOW);
    assert_eq!(
        bogus(r),
        BogusReason::SignerNotEnclosing {
            owner: name("www.ex.net")
        }
    );
}

#[test]
fn a_nodata_proved_by_a_zone_above_the_anchor_is_bogus() {
    // `www.ex.net AAAA` is NODATA. The SOA and its RRSIG are made to come from `net.`, above the anchor.
    let w = world();
    let (mut net, mut v) = setup(&w);
    let mut m = message(&net, "www.ex.net", Type::AAAA);
    claim_soa_zone(&mut m.authority, "net");
    net.put(&m);
    let r = ask(&mut net, &mut v, "www.ex.net", Type::AAAA, SIGN_NOW);
    assert_eq!(
        bogus(r),
        BogusReason::SignerNotEnclosing {
            owner: name("www.ex.net")
        }
    );
}

#[test]
fn a_no_ds_proof_from_a_zone_above_the_anchor_is_bogus() {
    // `sub.ex.net` has a DS; the resolver strips it and sends a no-data proof that claims to be `net.`'s.
    let w = world();
    let (mut net, mut v) = setup(&w);
    let mut forged = message(&net, "www.ex.net", Type::AAAA);
    claim_soa_zone(&mut forged.authority, "net");
    let mut m = message(&net, "sub.ex.net", types::DS);
    m.answers.clear();
    m.authority = forged.authority;
    net.put(&m);
    let r = ask(&mut net, &mut v, "www.sub.ex.net", Type::A, SIGN_NOW);
    assert_eq!(
        bogus(r),
        BogusReason::SignerNotEnclosing {
            owner: name("sub.ex.net")
        }
    );
}

#[test]
fn a_ds_above_the_only_anchor_is_outside_it_and_not_a_downgrade_of_anything_below() {
    // Asked for the DS of the anchored zone itself, the parent that holds it is above the anchor: nothing vouches
    // for it, so the answer is Insecure and not Bogus, as for any name above the anchors.
    let w = world();
    let (mut net, mut v) = setup(&w);
    let got = ask(&mut net, &mut v, "ex.net", types::DS, SIGN_NOW).unwrap();
    assert!(matches!(got.security, Security::Insecure(_)), "{got:?}");
}

fn ds_signed_by_the_child(w: &World) -> (Net, Validator) {
    // The zone is anchored by its own key, so its signature over the DS would verify.
    let (mut net, v) = (w.net(&[]), validator(anchor_dnskey(w.zone("ex.net"))));
    let mut m = message(&net, "ex.net", types::DS);
    let set: Vec<Record> = m
        .answers
        .iter()
        .filter(|r| r.rtype() == types::DS)
        .cloned()
        .collect();
    // The child's own apex key signs the DS RRset, with the child as the signer.
    let opts = SignOpts::new(SIGN_NOW - 100, SIGN_NOW + 100_000);
    let sig = w.zone("ex.net").sign(&set, &opts);
    replace_rrsig(&mut m.answers, &name("ex.net"), types::DS, sig);
    net.put(&m);
    (net, v)
}

#[test]
fn a_ds_asked_for_directly_is_secure_from_the_parent() {
    let w = world();
    let (mut net, mut v) = (w.net(&[]), validator(anchor_dnskey(w.zone("net"))));
    let got = ask(&mut net, &mut v, "ex.net", types::DS, SIGN_NOW).unwrap();
    assert_eq!(got.security, Security::Secure);
}

#[test]
fn a_ds_signed_by_the_zone_it_describes_is_bogus() {
    // RFC 4035 5.2: the DS RRset of a zone is in the parent and is signed by the parent's keys. An RRSIG whose signer
    // is the child verifies with the child's keys, which the DS is what authenticates.
    let w = world();
    let (mut net, mut v) = ds_signed_by_the_child(&w);
    let r = ask(&mut net, &mut v, "ex.net", types::DS, SIGN_NOW);
    assert_eq!(
        bogus(r),
        BogusReason::SignerNotEnclosing {
            owner: name("ex.net")
        }
    );
}

#[test]
fn verify_rrset_refuses_a_ds_signed_by_its_own_owner() {
    // RFC 4035 5.2: the signer of a DS RRset is the parent, so it is never the owner.
    let w = world();
    let net = w.net(&[]);
    let m = message(&net, "ex.net", types::DS);
    let set: Vec<Record> = m
        .answers
        .iter()
        .filter(|r| r.rtype() == types::DS)
        .cloned()
        .collect();
    let zone = w.zone("ex.net");
    let sig = zone.sign(&set, &SignOpts::new(SIGN_NOW - 100, SIGN_NOW + 100_000));
    let keys = zone.records("ex.net", types::DNSKEY);
    let err =
        verify_rrset(&set, &[sig], &keys, u64::from(SIGN_NOW), &Policy::default()).unwrap_err();
    assert_eq!(err.problems(), vec![&SignatureProblem::SignerNotEnclosing]);
}

fn ecdsa(apex: &str, seed: u64) -> ZoneBuilder {
    ZoneBuilder::new(apex, Alg::EcdsaP256, seed)
}

#[test]
fn a_ds_signed_by_its_own_zone_is_bogus_on_the_way_down_the_chain() {
    let sub = ecdsa("sub.ex", 2).a("www.sub.ex", [192, 0, 2, 9]).build();
    let ex = ecdsa("ex", 1).delegate(&sub).build();
    let w = World::new().with(ex).with(sub);
    let mut net = w.net(&[]);
    let mut v = validator(anchor_dnskey(w.zone("ex")));
    let mut m = message(&net, "sub.ex", types::DS);
    edit_rrsigs(&mut m.answers, types::DS, |s| s.signer = name("sub.ex"));
    net.put(&m);
    let r = ask(&mut net, &mut v, "www.sub.ex", Type::A, SIGN_NOW);
    assert!(matches!(r, Err(ValidationError::Bogus(_))), "{r:?}");
}

#[test]
fn a_ds_signer_above_the_anchor_cannot_make_the_child_insecure() {
    let leaf = ecdsa("leaf.sub.ex", 3)
        .a("www.leaf.sub.ex", [192, 0, 2, 9])
        .build();
    let sub = ecdsa("sub.ex", 2).delegate(&leaf).build();
    let ex = ecdsa("ex", 1).delegate(&sub).build();
    let w = World::new().with(ex).with(sub).with(leaf);
    let mut net = w.net(&[]);
    let mut v = validator(anchor_dnskey(w.zone("sub.ex")));
    let mut m = message(&net, "leaf.sub.ex", types::DS);
    edit_rrsigs(&mut m.answers, types::DS, |s| {
        s.signer = name("ex");
        s.signature = vec![0; s.signature.len()];
    });
    net.put(&m);
    let r = ask(&mut net, &mut v, "www.leaf.sub.ex", Type::A, SIGN_NOW);
    assert!(matches!(r, Err(ValidationError::Bogus(_))), "{r:?}");
}

/// `sub.ex` is anchored by itself while `ex` delegates it without a DS; with `wrong_key` the child anchor is stale.
fn anchored_island(wrong_key: bool) -> (World, TrustAnchors) {
    let sub = ecdsa("sub.ex", 2).a("www.sub.ex", [192, 0, 2, 9]).build();
    let ex = ecdsa("ex", 1).delegate_insecure("sub.ex").build();
    let other = ecdsa("sub.ex", 77).build();
    let mut anchors = anchor_dnskey(&ex);
    let key: &Zone = if wrong_key { &other } else { &sub };
    anchors.push_dnskey(name("sub.ex"), key.ksk_dnskey());
    (World::new().with(ex).with(sub), anchors)
}

#[test]
fn the_parents_no_ds_answer_for_an_anchored_child_is_secure() {
    let (w, anchors) = anchored_island(false);
    let mut net = w.net(&[]);
    let mut v = validator(anchors);
    let got = ask(&mut net, &mut v, "sub.ex", types::DS, SIGN_NOW).unwrap();
    assert_eq!(
        (got.kind, got.security),
        (AnswerKind::NoData, Security::Secure)
    );
}

#[test]
fn a_stale_anchor_below_an_insecure_delegation_is_reported_as_the_anchor_failure() {
    let (w, anchors) = anchored_island(true);
    let mut net = w.net(&[]);
    let mut v = validator(anchors);
    let r = ask(&mut net, &mut v, "www.sub.ex", Type::A, SIGN_NOW);
    assert!(
        matches!(
            r,
            Err(ValidationError::Bogus(BogusReason::DnskeyUntrusted { .. }))
        ),
        "{r:?}"
    );
}
