//! The chain of trust over captured responses: a DNSKEY RRset authenticated by a DS set or an anchor, and the ways
//! that fails. Every time is pinned to the capture date.

#![cfg(feature = "dnssec")]

#[path = "dnssec_common/mod.rs"]
mod common;

use common::capture::{CAPTURE_TIME, answers, ds_of, keys_of, rrsigs_covering};
use common::name;
use dnskit::dnssec::{
    BogusReason, Budget, Ds, InsecureReason, KeyTrust, KeyTrustFailure, LimitKind, Policy,
    SignatureProblem, TrustAnchors, VerifyError, ZoneStatus, root_anchors, types,
    validate_dnskey_set,
};
use dnskit::wire::Type;

fn budget() -> Budget {
    Budget::new(64, 32)
}

fn check(zone: &str, fixture: &str, trust: &KeyTrust, now: u64) -> ZoneStatus {
    validate_dnskey_set(
        &name(zone),
        &answers(fixture),
        trust,
        now,
        &Policy::default(),
        &mut budget(),
    )
}

fn anchors_of(set: &TrustAnchors, zone: &str) -> KeyTrust {
    KeyTrust::from_anchors(&set.at(&name(zone)))
}

fn secure(s: &ZoneStatus) -> &dnskit::dnssec::SecureZone {
    match s {
        ZoneStatus::Secure(z) => z,
        other => panic!("expected Secure, got {other:?}"),
    }
}

#[test]
fn the_root_keys_are_authenticated_by_the_built_in_anchors() {
    let status = check(
        ".",
        "root_dnskey",
        &anchors_of(&root_anchors(), "."),
        CAPTURE_TIME,
    );
    let zone = secure(&status);
    assert_eq!(
        zone.keys.len(),
        3,
        "the ZSK and both KSKs are authenticated"
    );
    // The DNSKEY set's RRSIG expires 2026-12-31; the cap is the time left, under the 172800 TTL.
    assert!(zone.ttl_cap > 0 && zone.ttl_cap <= 172_800);
}

#[test]
fn the_com_keys_are_authenticated_by_the_ds_from_the_root() {
    let status = check(
        "com",
        "com_dnskey",
        &KeyTrust::from_ds(ds_of("com_ds")),
        CAPTURE_TIME,
    );
    assert_eq!(secure(&status).keys.len(), 2);
}

#[test]
fn example_com_is_authenticated_by_its_ds_and_the_rrsig_by_the_ksk() {
    let status = check(
        "example.com",
        "examplecom_dnskey",
        &KeyTrust::from_ds(ds_of("examplecom_ds")),
        CAPTURE_TIME,
    );
    assert_eq!(secure(&status).keys.len(), 4);
}

#[test]
fn org_is_authenticated_with_two_ksks_and_two_zsks_in_the_set() {
    let status = check(
        "org",
        "org_dnskey",
        &KeyTrust::from_ds(ds_of("org_ds")),
        CAPTURE_TIME,
    );
    assert_eq!(secure(&status).keys.len(), 4);
}

#[test]
fn a_ds_that_matches_no_key_is_bogus() {
    // dnssec-failed.org's DS names tag 42069; the set has 32784 and 50719.
    let status = check(
        "dnssec-failed.org",
        "dnssecfailed_dnskey_cd",
        &KeyTrust::from_ds(ds_of("dnssecfailed_ds")),
        CAPTURE_TIME,
    );
    assert_eq!(
        status,
        ZoneStatus::Bogus(BogusReason::DnskeyUntrusted {
            zone: name("dnssec-failed.org"),
            why: KeyTrustFailure::NoKeyMatchesDs,
        })
    );
}

#[test]
fn a_ds_whose_digest_is_wrong_is_bogus() {
    let mut ds = ds_of("com_ds");
    let last = ds[0].digest.len() - 1;
    ds[0].digest[last] ^= 1;
    let status = check("com", "com_dnskey", &KeyTrust::from_ds(ds), CAPTURE_TIME);
    assert!(matches!(
        status,
        ZoneStatus::Bogus(BogusReason::DnskeyUntrusted {
            why: KeyTrustFailure::NoKeyMatchesDs,
            ..
        })
    ));
}

#[test]
fn the_ds_of_another_zone_does_not_authenticate_the_keys() {
    // The DS digest covers the owner name: example.com's DS is not cloudflare.com's, though both use key 2371.
    let status = check(
        "cloudflare.com",
        "cloudflare_dnskey",
        &KeyTrust::from_ds(ds_of("examplecom_ds")),
        CAPTURE_TIME,
    );
    assert!(matches!(
        status,
        ZoneStatus::Bogus(BogusReason::DnskeyUntrusted {
            why: KeyTrustFailure::NoKeyMatchesDs,
            ..
        })
    ));
}

#[test]
fn a_dnskey_anchor_authenticates_the_set_it_signed() {
    let mut anchors = TrustAnchors::new();
    let ksk = keys_of("cloudflare_dnskey")
        .into_iter()
        .find(dnskit::dnssec::Dnskey::is_sep)
        .unwrap();
    anchors.push_dnskey(name("cloudflare.com"), ksk);
    let status = check(
        "cloudflare.com",
        "cloudflare_dnskey",
        &anchors_of(&anchors, "cloudflare.com"),
        CAPTURE_TIME,
    );
    assert_eq!(secure(&status).keys.len(), 2);
}

#[test]
fn an_anchor_key_the_zone_does_not_present_is_bogus() {
    let mut anchors = TrustAnchors::new();
    let other = keys_of("verisign_dnskey")
        .into_iter()
        .find(dnskit::dnssec::Dnskey::is_sep)
        .unwrap();
    anchors.push_dnskey(name("cloudflare.com"), other);
    let status = check(
        "cloudflare.com",
        "cloudflare_dnskey",
        &anchors_of(&anchors, "cloudflare.com"),
        CAPTURE_TIME,
    );
    assert_eq!(
        status,
        ZoneStatus::Bogus(BogusReason::DnskeyUntrusted {
            zone: name("cloudflare.com"),
            why: KeyTrustFailure::AnchorKeyAbsent,
        })
    );
}

#[test]
fn an_anchor_that_is_a_zsk_does_not_authenticate_a_set_it_did_not_sign() {
    // The ZSK 34505 is in the set, but the DNSKEY RRset is signed by the KSK only.
    let mut anchors = TrustAnchors::new();
    let zsk = keys_of("cloudflare_dnskey")
        .into_iter()
        .find(|k| !k.is_sep())
        .unwrap();
    anchors.push_dnskey(name("cloudflare.com"), zsk);
    let status = check(
        "cloudflare.com",
        "cloudflare_dnskey",
        &anchors_of(&anchors, "cloudflare.com"),
        CAPTURE_TIME,
    );
    let ZoneStatus::Bogus(BogusReason::DnskeyUntrusted {
        why: KeyTrustFailure::SelfSignatureInvalid(VerifyError::NoValidSignature(f)),
        ..
    }) = status
    else {
        panic!("expected a failed self-signature, got {status:?}");
    };
    assert!(
        f.iter()
            .all(|f| f.problem == SignatureProblem::NoMatchingKey)
    );
}

#[test]
fn a_ds_with_no_usable_algorithm_leaves_the_zone_insecure() {
    // Algorithm 12 (GOST) is never supported; a DS naming it authenticates nothing (RFC 6840 5.2).
    let ds = vec![Ds {
        key_tag: 1,
        algorithm: 12,
        digest_type: 2,
        digest: vec![0; 32],
    }];
    let status = check("com", "com_dnskey", &KeyTrust::from_ds(ds), CAPTURE_TIME);
    assert_eq!(status, ZoneStatus::Insecure(InsecureReason::NoSupportedDs));
}

#[test]
fn a_ds_set_of_sha1_algorithms_is_insecure_unless_the_policy_allows_them() {
    let ds = vec![Ds {
        key_tag: 1,
        algorithm: 5,
        digest_type: 1,
        digest: vec![0; 20],
    }];
    let status = check("com", "com_dnskey", &KeyTrust::from_ds(ds), CAPTURE_TIME);
    assert_eq!(status, ZoneStatus::Insecure(InsecureReason::NoSupportedDs));
}

#[test]
fn no_trust_at_all_is_insecure_with_the_reason() {
    let status = check("com", "com_dnskey", &KeyTrust::default(), CAPTURE_TIME);
    assert_eq!(status, ZoneStatus::Insecure(InsecureReason::NoTrustAnchor));
}

#[test]
fn the_validity_interval_of_the_self_signature_decides() {
    let trust = KeyTrust::from_ds(ds_of("com_ds"));
    let sig = rrsigs_covering(&answers("com_dnskey"), types::DNSKEY)
        .pop()
        .unwrap();
    let (inception, expiration) = (u64::from(sig.inception), u64::from(sig.expiration));
    assert!(check("com", "com_dnskey", &trust, expiration).is_secure());
    assert!(check("com", "com_dnskey", &trust, inception).is_secure());
    let late = check("com", "com_dnskey", &trust, expiration + 1);
    let early = check("com", "com_dnskey", &trust, inception - 1);
    for (status, problem) in [
        (late, SignatureProblem::Expired),
        (early, SignatureProblem::NotYetValid),
    ] {
        let ZoneStatus::Bogus(BogusReason::DnskeyUntrusted {
            why: KeyTrustFailure::SelfSignatureInvalid(e),
            ..
        }) = status
        else {
            panic!("expected Bogus, got {status:?}");
        };
        assert_eq!(e.problems(), vec![&problem]);
    }
}

#[test]
fn a_response_without_the_dnskey_set_is_bogus() {
    let status = validate_dnskey_set(
        &name("com"),
        &answers("com_ds"),
        &KeyTrust::from_ds(ds_of("com_ds")),
        CAPTURE_TIME,
        &Policy::default(),
        &mut budget(),
    );
    assert_eq!(
        status,
        ZoneStatus::Bogus(BogusReason::DnskeyMissing { zone: name("com") })
    );
}

#[test]
fn the_verification_budget_is_summed_across_calls() {
    let trust = KeyTrust::from_ds(ds_of("com_ds"));
    let mut budget = Budget::new(64, 1);
    let first = validate_dnskey_set(
        &name("com"),
        &answers("com_dnskey"),
        &trust,
        CAPTURE_TIME,
        &Policy::default(),
        &mut budget,
    );
    assert!(first.is_secure());
    assert_eq!(budget.verifications_left(), 0);
    let second = validate_dnskey_set(
        &name("com"),
        &answers("com_dnskey"),
        &trust,
        CAPTURE_TIME,
        &Policy::default(),
        &mut budget,
    );
    assert_eq!(
        second,
        ZoneStatus::Bogus(BogusReason::Limit(LimitKind::Verifications))
    );
}

#[test]
fn the_query_budget_runs_out() {
    let mut budget = Budget::new(2, 32);
    assert_eq!(budget.charge_query(), Ok(()));
    assert_eq!(budget.charge_query(), Ok(()));
    assert_eq!(budget.charge_query(), Err(LimitKind::Queries));
    assert_eq!(budget.queries_left(), 0);
}

#[test]
fn nested_anchors_accept_any_success() {
    use dnskit::dnssec::combine_any_success;
    let ok = check(
        "com",
        "com_dnskey",
        &KeyTrust::from_ds(ds_of("com_ds")),
        CAPTURE_TIME,
    );
    let bad = ZoneStatus::Bogus(BogusReason::WildcardWithoutProof);
    let insecure = ZoneStatus::Insecure(InsecureReason::NoSupportedDs);
    assert!(
        combine_any_success(vec![bad.clone(), ok])
            .unwrap()
            .is_secure()
    );
    assert_eq!(
        combine_any_success(vec![insecure.clone(), bad.clone()]),
        Some(bad)
    );
    assert_eq!(combine_any_success(vec![insecure.clone()]), Some(insecure));
    assert_eq!(combine_any_success(vec![]), None);
    let _ = Type::A;
}
