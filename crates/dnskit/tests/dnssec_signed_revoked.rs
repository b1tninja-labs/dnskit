//! Revoked DNSKEYs (RFC 5011 2.1): a key with the REVOKE bit set must not be used as a trust anchor or for any other
//! purpose except to validate its own revocation, which this validator does not track. So a revoked key is never
//! matched by a DS or an anchor and never verifies an RRSIG. The key tag of a revoked key differs from the key's tag
//! before the bit was set, since the flags are part of the RDATA (RFC 5011 2.1, RFC 4034 appendix B).

#![cfg(feature = "dnssec")]

#[path = "dnssec_common/mod.rs"]
mod common;

use common::net::{Net, validator};
use common::signer::{
    Alg, REVOKE, SIGN_NOW, World, Zone, ZoneBuilder, anchor_dnskey, anchor_ds, ask,
};
use dnskit::dnssec::{
    BogusReason, KeyTrustFailure, Security, SignatureProblem, ValidationError, Validator,
};
use dnskit::wire::Type;

fn child(ksk_revoked: bool, zsk_revoked: bool) -> Zone {
    ZoneBuilder::new("ex.net", Alg::EcdsaP256, 41)
        .revoked(ksk_revoked, zsk_revoked)
        .a("www.ex.net", [192, 0, 2, 1])
        .build()
}

fn world(child: Zone) -> World {
    let net = ZoneBuilder::new("net", Alg::EcdsaP256, 40)
        .delegate(&child)
        .build();
    World::new().with(net).with(child)
}

fn setup(w: &World) -> (Net, Validator) {
    (w.net(&[]), validator(anchor_dnskey(w.zone("net"))))
}

fn bogus(r: Result<dnskit::dnssec::Validated, ValidationError>) -> BogusReason {
    match r {
        Err(ValidationError::Bogus(b)) => b,
        other => panic!("expected Bogus, got {other:?}"),
    }
}

fn ask_a(w: &World) -> Result<dnskit::dnssec::Validated, ValidationError> {
    let (mut net, mut v) = setup(w);
    ask(&mut net, &mut v, "www.ex.net", Type::A, SIGN_NOW)
}

#[test]
fn the_signer_sets_the_revoke_bit_and_the_tag_follows_the_flags() {
    let plain = child(false, false);
    let revoked = child(true, true);
    assert_eq!(revoked.ksk_dnskey().flags, 0x0101 | REVOKE);
    assert_eq!(revoked.zsk_dnskey().flags, 0x0100 | REVOKE);
    assert_eq!(plain.ksk_dnskey().flags, 257);
    // The same seed makes the same key material: only the flags, and so the tag, differ.
    assert_eq!(
        plain.ksk_dnskey().public_key,
        revoked.ksk_dnskey().public_key
    );
    assert_ne!(plain.ksk_dnskey().key_tag(), revoked.ksk_dnskey().key_tag());
    // And the control: without the bit the chain is Secure.
    let got = ask_a(&world(plain)).unwrap();
    assert_eq!(got.security, Security::Secure);
}

#[test]
fn a_ds_of_a_revoked_key_does_not_authenticate_the_zone() {
    // The parent publishes the DS of the revoked KSK, and the revoked KSK signs the DNSKEY RRset. A revoked key must
    // not be used for anything but its own revocation (RFC 5011 2.1).
    let w = world(child(true, false));
    let reason = bogus(ask_a(&w));
    assert!(
        matches!(
            reason,
            BogusReason::DnskeyUntrusted {
                why: KeyTrustFailure::NoKeyMatchesDs,
                ..
            }
        ),
        "{reason:?}"
    );
}

#[test]
fn a_revoked_dnskey_anchor_is_not_a_trust_anchor() {
    let c = child(true, false);
    let w = world(c);
    let mut net = w.net(&[]);
    let mut v = validator(anchor_dnskey(w.zone("ex.net")));
    let reason = bogus(ask(&mut net, &mut v, "www.ex.net", Type::A, SIGN_NOW));
    assert!(
        matches!(
            reason,
            BogusReason::DnskeyUntrusted {
                why: KeyTrustFailure::AnchorKeyAbsent,
                ..
            }
        ),
        "{reason:?}"
    );
}

#[test]
fn a_ds_anchor_of_a_revoked_key_is_not_a_trust_anchor() {
    let w = world(child(true, false));
    let mut net = w.net(&[]);
    let mut v = validator(anchor_ds(w.zone("ex.net")));
    let reason = bogus(ask(&mut net, &mut v, "www.ex.net", Type::A, SIGN_NOW));
    assert!(
        matches!(
            reason,
            BogusReason::DnskeyUntrusted {
                why: KeyTrustFailure::NoKeyMatchesDs,
                ..
            }
        ),
        "{reason:?}"
    );
}

#[test]
fn a_revoked_zone_signing_key_does_not_verify_data() {
    // The KSK is in order, so the DNSKEY RRset is authenticated; the ZSK that signs the data has the REVOKE bit.
    let w = world(child(false, true));
    let reason = bogus(ask_a(&w));
    let BogusReason::SignatureInvalid { rtype, error, .. } = &reason else {
        panic!("{reason:?}");
    };
    assert_eq!(*rtype, Type::A);
    let problems = error.problems();
    assert!(
        !problems.is_empty()
            && problems
                .iter()
                .all(|p| **p == SignatureProblem::NoMatchingKey),
        "{problems:?}"
    );
}
