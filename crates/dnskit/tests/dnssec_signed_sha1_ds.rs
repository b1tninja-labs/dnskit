//! A SHA-1 DS beside a SHA-256 DS (RFC 4509 section 3: validators SHOULD ignore SHA-1 DS RRs if SHA-256 DS RRs are
//! present in the DS RRset). The RFC speaks of the RRset, not of a key, so with two KSKs, one of them named only by a
//! SHA-1 DS, the zone cannot be entered through that one while `Policy::ignore_sha1_ds_when_stronger` is on (the
//! default). With it off every usable DS counts. RFC 9904 section 4 has validators implement SHA-1 DS digests (MUST)
//! and recommends using them, which is why the SHOULD is a setting and not a fixed rule.

#![cfg(feature = "dnssec")]

#[path = "dnssec_common/mod.rs"]
mod common;

use common::name;
use common::net::{validator, validator_with};
use common::signer::{
    Alg, SIGN_NOW, SignOpts, SigningKey, World, ZoneBuilder, anchor_dnskey, ask, message,
};
use dnskit::dnssec::{
    BogusReason, Ds, KeyTrustFailure, Rrsig, Security, SignatureProblem, ValidationError,
    ValidatorConfig, ds_digest, signed_data, types,
};
use dnskit::wire::Type;

const SHA1: u8 = 1;
const SHA256: u8 = 2;

/// `ex.net.` with a second KSK `b`: its DNSKEY RRset is {zsk, ksk a, ksk b}, signed by the keys in `signers` (0 is
/// `a`, 1 is `b`), under a parent whose DS RRset holds a DS of `a` with digest type `ds_a` and one of `b` with `ds_b`.
fn two_ksks(
    signers: &[usize],
    ds_a: &[u8],
    ds_b: &[u8],
    ignore_sha1: bool,
) -> Result<dnskit::dnssec::Validated, ValidationError> {
    let child = ZoneBuilder::new("ex.net", Alg::EcdsaP256, 41)
        .a("www.ex.net", [192, 0, 2, 1])
        .build();
    let b = SigningKey::generate(Alg::EcdsaP256, 257, 4242);
    let a_key = child.ksk_dnskey();
    let ds_of = |d: &dnskit::dnssec::Dnskey, digest_type: u8| Ds {
        key_tag: d.key_tag(),
        algorithm: d.algorithm,
        digest_type,
        digest: ds_digest(&name("ex.net"), d, digest_type).unwrap(),
    };
    let mut parent = ZoneBuilder::new("net", Alg::EcdsaP256, 40).delegate_insecure("ex.net");
    for &t in ds_a {
        parent = parent.ds("ex.net", &ds_of(&a_key, t));
    }
    for &t in ds_b {
        parent = parent.ds("ex.net", &ds_of(&b.dnskey, t));
    }
    let w = World::new().with(parent.build()).with(child);
    let mut net = w.net(&[]);
    let zone = w.zone("ex.net");
    let set = vec![
        common::dnskey_record("ex.net", 3600, &zone.zsk_dnskey()),
        common::dnskey_record("ex.net", 3600, &a_key),
        common::dnskey_record("ex.net", 3600, &b.dnskey),
    ];
    let mut m = message(&net, "ex.net", types::DNSKEY);
    m.answers
        .retain(|r| r.rtype() != types::DNSKEY && r.rtype() != types::RRSIG);
    m.answers.extend(set.clone());
    for &signer in signers {
        let sig = if signer == 0 {
            zone.sign(
                &set,
                &SignOpts {
                    ksk: true,
                    ..SignOpts::new(SIGN_NOW - 1000, SIGN_NOW + 1000)
                },
            )
        } else {
            let mut sig = Rrsig {
                type_covered: types::DNSKEY,
                algorithm: b.dnskey.algorithm,
                labels: 2,
                original_ttl: 3600,
                expiration: SIGN_NOW + 1000,
                inception: SIGN_NOW - 1000,
                key_tag: b.key_tag(),
                signer: name("ex.net"),
                signature: vec![],
            };
            sig.signature = b.sign(&signed_data(&sig, &set).unwrap());
            common::rrsig_record("ex.net", 3600, &sig)
        };
        m.answers.push(sig);
    }
    net.put(&m);
    let mut config = ValidatorConfig::default();
    config.policy.ignore_sha1_ds_when_stronger = ignore_sha1;
    let mut v = validator_with(anchor_dnskey(w.zone("net")), config);
    ask(&mut net, &mut v, "www.ex.net", Type::A, SIGN_NOW)
}

fn secure(r: Result<dnskit::dnssec::Validated, ValidationError>) {
    assert_eq!(r.expect("a validated answer").security, Security::Secure);
}

fn no_key_matches(r: Result<dnskit::dnssec::Validated, ValidationError>) {
    let Err(ValidationError::Bogus(BogusReason::DnskeyUntrusted {
        why: KeyTrustFailure::SelfSignatureInvalid(error),
        ..
    })) = r
    else {
        panic!("expected the keys to be untrusted, got {r:?}");
    };
    assert_eq!(error.problems(), vec![&SignatureProblem::NoMatchingKey]);
}

#[test]
fn the_default_ignores_sha1_ds_records_when_sha256_ones_are_present() {
    assert!(
        dnskit::dnssec::Policy::default().ignore_sha1_ds_when_stronger,
        "RFC 4509 3 is a SHOULD and the default follows it"
    );
    assert!(
        validator(anchor_dnskey(
            &ZoneBuilder::new("ex.net", Alg::EcdsaP256, 41).build()
        ))
        .config()
        .policy
        .ignore_sha1_ds_when_stronger
    );
}

#[test]
fn a_key_named_only_by_a_sha1_ds_cannot_sign_the_keys_beside_a_sha256_ds_of_another() {
    // `a` has a SHA-1 DS, `b` a SHA-256 DS, and the DNSKEY RRset is signed by `a` alone: the SHA-1 DS is ignored, so
    // nothing names `a` and the signature has no key.
    no_key_matches(two_ksks(&[0], &[SHA1], &[SHA256], true));
}

#[test]
fn with_the_setting_off_that_key_is_usable() {
    secure(two_ksks(&[0], &[SHA1], &[SHA256], false));
}

#[test]
fn the_key_with_the_sha256_ds_works_under_both_settings() {
    secure(two_ksks(&[1], &[SHA1], &[SHA256], true));
    secure(two_ksks(&[1], &[SHA1], &[SHA256], false));
}

#[test]
fn a_lone_sha1_ds_is_used_under_both_settings() {
    secure(two_ksks(&[0], &[SHA1], &[], true));
    secure(two_ksks(&[0], &[SHA1], &[], false));
}

#[test]
fn a_key_with_both_digests_is_used_under_both_settings() {
    // The usual case during a digest rollover: both DS records name the same key.
    secure(two_ksks(&[0], &[SHA1, SHA256], &[], true));
    secure(two_ksks(&[0], &[SHA1, SHA256], &[], false));
}
