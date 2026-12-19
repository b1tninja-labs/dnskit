//! The built-in root anchors against the root DNSKEY RRset captured on the day they were taken from IANA.

mod common;

use common::capture::keys_of;
use common::name;
use dnskit_dnssec::{ROOT_ANCHORS_RETRIEVED, TrustAnchor, ds_digest, root_anchors};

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
