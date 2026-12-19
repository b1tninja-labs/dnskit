//! Who may sign what: a signer or proof zone above the deepest trust anchor is outside what the anchor vouches for,
//! and a DS RRset is signed by the parent, never by the zone it describes (RFC 4035 5.2, RFC 4035 5.3.1).
//! `net.` delegates to `ex.net.` and that to `sub.ex.net.`, all signed by the test signer.

mod common;

use common::name;
use common::net::{Net, validator};
use common::signer::{Alg, SIGN_NOW, World, ZoneBuilder, anchor_dnskey, ask, edit_rrsigs, message};
use dnskit::wire::{Record, Type};
use dnskit_dnssec::{AnswerKind, BogusReason, Rrsig, Security, ValidationError, Validator, types};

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

fn bogus(r: Result<dnskit_dnssec::Validated, ValidationError>) -> BogusReason {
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
