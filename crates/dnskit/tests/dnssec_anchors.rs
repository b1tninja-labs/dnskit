//! The built-in root anchors against the root DNSKEY RRset captured on the day they were taken from IANA.

#![cfg(feature = "dnssec")]

#[path = "dnssec_common/mod.rs"]
mod common;

use common::capture::keys_of;
use common::name;
use dnskit::client::stub::{Policy as StubPolicy, StubResolver};
use dnskit::dnssec::{
    Dnskey, Ds, Policy, ROOT_ANCHORS_RETRIEVED, TrustAnchor, TrustAnchors, Validator,
    ValidatorConfig, ValidatorError, ds_digest, root_anchors,
};

#[test]
fn each_built_in_root_ds_names_a_captured_key_signing_key() {
    let anchors = root_anchors();
    assert_eq!(anchors.as_slice().len(), 2);
    let keys = keys_of("root_dnskey");
    for anchor in anchors.as_slice() {
        let TrustAnchor::Ds { zone, ds } = anchor else {
            panic!("the built-in anchors are DS records");
        };
        assert!(zone.is_root());
        let key = keys
            .iter()
            .find(|k| k.key_tag() == ds.key_tag)
            .unwrap_or_else(|| panic!("no captured root key has tag {}", ds.key_tag));
        assert!(key.is_sep() && key.is_zone_key());
        assert_eq!(key.algorithm, ds.algorithm);
        assert_eq!(
            ds_digest(&name("."), key, ds.digest_type).as_deref(),
            Some(ds.digest.as_slice()),
            "digest of key {}",
            ds.key_tag
        );
        assert!(ds.matches(&name("."), key));
    }
}

#[test]
fn the_built_in_set_is_for_the_root_and_dated() {
    let anchors = root_anchors();
    assert_eq!(anchors.at(&name(".")).len(), 2);
    assert_eq!(
        anchors.deepest_at_or_above(&name("www.example.com")),
        Some(name("."))
    );
    assert_eq!(ROOT_ANCHORS_RETRIEVED, "2026-12-19");
}

fn build(anchors: TrustAnchors, config: ValidatorConfig) -> Result<Validator, ValidatorError> {
    let stub = StubResolver::new(StubPolicy::default(), 1).unwrap();
    Validator::new(stub, anchors, config)
}

fn ds(algorithm: u8, digest_type: u8) -> Ds {
    Ds {
        key_tag: 1,
        algorithm,
        digest_type,
        digest: vec![0; 32],
    }
}

#[test]
fn an_anchor_nothing_here_can_use_is_refused_not_taken_for_an_insecure_zone() {
    // A DS anchor with an algorithm or digest type this validator does not support would make the whole zone Insecure
    // (RFC 6840 5.2), silently: for an anchor the operator chose that fails open. It is an error instead.
    for (what, d) in [
        ("GOST", ds(12, 2)),
        ("unassigned algorithm", ds(100, 2)),
        ("GOST digest", ds(13, 3)),
        ("RSASHA1 with SHA-1 off", ds(5, 2)),
    ] {
        let mut anchors = TrustAnchors::new();
        anchors.push_ds(name("example"), d);
        assert_eq!(
            build(anchors.clone(), ValidatorConfig::default()).unwrap_err(),
            ValidatorError::UnusableAnchor,
            "{what}"
        );
        assert_eq!(
            anchors.unusable_zones(&Policy::default()),
            vec![name("example")],
            "{what}"
        );
    }
    let mut anchors = TrustAnchors::new();
    anchors.push_dnskey(
        name("example"),
        Dnskey {
            flags: 257,
            protocol: 3,
            algorithm: 100,
            public_key: vec![1, 2, 3],
        },
    );
    assert_eq!(
        build(anchors, ValidatorConfig::default()).unwrap_err(),
        ValidatorError::UnusableAnchor
    );
}

#[test]
fn an_anchor_set_with_one_usable_anchor_per_zone_is_accepted() {
    // A zone may carry an anchor for a key of a later algorithm beside the one in use, as the root does in a rollover.
    let mut anchors = TrustAnchors::new();
    anchors.push_ds(name("example"), ds(12, 2));
    anchors.push_ds(name("example"), ds(13, 2));
    anchors.push_ds(name("other"), ds(8, 1));
    assert!(build(anchors, ValidatorConfig::default()).is_ok());
    assert!(build(root_anchors(), ValidatorConfig::default()).is_ok());
    assert!(build(TrustAnchors::new(), ValidatorConfig::default()).is_ok());
    // With SHA-1 signatures allowed, RSASHA1 is usable.
    let mut anchors = TrustAnchors::new();
    anchors.push_ds(name("example"), ds(5, 2));
    let mut config = ValidatorConfig::default();
    config.policy.allow_sha1_signatures = true;
    assert!(build(anchors, config).is_ok());
}
