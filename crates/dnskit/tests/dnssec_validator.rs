//! The whole validator against a scripted network built from the captured responses of `tests/dnssec_fixtures`: the chain
//! from the root, a zone anchored by its own key, CNAME chains, and every way an answer fails. Time is virtual and the
//! Unix time is pinned to the capture date.
//!
//! Anything that needs an NSEC or NSEC3 proof runs in `src/validator_tests.rs`, against a stand-in for the proofs of
//! stage 4. Here the validator has none, so such an answer must come out Bogus.

#![cfg(feature = "dnssec")]

#[path = "dnssec_common/mod.rs"]
mod common;

use std::time::Duration;

use common::capture::{CAPTURE_TIME, keys_of, message};
use common::name;
use common::net::{Net, key, secs, validator, validator_with};
use dnskit::client::stub::{Policy, StubResolver, TcpUse};
use dnskit::dnssec::{
    AnswerKind, BogusReason, InsecureReason, KeyTrustFailure, LimitKind, Security, TrustAnchors,
    ValidationError, Validator, ValidatorConfig, ValidatorError, root_anchors, types,
};
use dnskit::wire::{EncodeOptions, Rdata, Type};

fn ksk_anchor(zone: &str, fixture: &str) -> TrustAnchors {
    let mut anchors = TrustAnchors::new();
    let ksk = keys_of(fixture)
        .into_iter()
        .find(dnskit::dnssec::Dnskey::is_sep)
        .unwrap();
    anchors.push_dnskey(name(zone), ksk);
    anchors
}

fn ask(
    net: &mut Net,
    v: &mut Validator,
    qname: &str,
    qtype: Type,
    now: Duration,
    unix: u64,
) -> Result<dnskit::dnssec::Validated, ValidationError> {
    let mut validation = v.validate(name(qname), qtype, now, unix).unwrap();
    net.run(v, &mut validation, now).0
}

fn bogus(r: Result<dnskit::dnssec::Validated, ValidationError>) -> BogusReason {
    match r {
        Err(ValidationError::Bogus(b)) => b,
        other => panic!("expected Bogus, got {other:?}"),
    }
}

#[test]
fn a_chain_from_the_root_through_com_to_example_com_is_secure() {
    let mut net = Net::captured();
    let mut v = validator(root_anchors());
    let got = ask(
        &mut net,
        &mut v,
        "example.com",
        types::DNSKEY,
        secs(0),
        CAPTURE_TIME,
    )
    .unwrap();
    assert_eq!(got.security, Security::Secure);
    assert_eq!(got.kind, AnswerKind::Positive);
    assert_eq!(got.records.len(), 4, "the four DNSKEYs of example.com");
    // The answer, DS example.com, DS com, DNSKEY . and DNSKEY com: the DNSKEY of example.com is the answer itself.
    assert_eq!(got.queries, 5);
    assert_eq!(net.asked_for(types::DS), 2);
    assert_eq!(net.asked_for(types::DNSKEY), 3);
    assert_eq!(net.unanswered.len(), 0);
    assert!(got.ttl_cap > 0 && got.ttl_cap <= 3600);
}

#[test]
fn a_second_question_in_the_same_zones_is_answered_from_the_caches() {
    let mut net = Net::captured();
    let mut v = validator(root_anchors());
    let first = ask(
        &mut net,
        &mut v,
        "example.com",
        types::DNSKEY,
        secs(0),
        CAPTURE_TIME,
    )
    .unwrap();
    assert_eq!(first.queries, 5);
    let (zones, delegations, failures) = v.cache_sizes();
    assert_eq!((zones, delegations, failures), (3, 2, 0));
    // The answer is asked again, and nothing else: the keys of the zones above are cached.
    let again = ask(
        &mut net,
        &mut v,
        "example.com",
        types::DNSKEY,
        secs(10),
        CAPTURE_TIME + 10,
    )
    .unwrap();
    assert_eq!(again.security, Security::Secure);
    assert_eq!(again.queries, 1);
    assert_eq!(net.asked.len(), 6);
}

#[test]
fn the_caches_expire_with_the_ttl_of_what_they_hold() {
    let mut net = Net::captured();
    let mut v = validator(root_anchors());
    ask(
        &mut net,
        &mut v,
        "example.com",
        types::DNSKEY,
        secs(0),
        CAPTURE_TIME,
    )
    .unwrap();
    // DS example.com has TTL 86400 and example.com's DNSKEY 3600, so the zone is kept for an hour at most; the
    // question is asked again after that with the chain rebuilt from the stored entries that remain.
    let later = 3601;
    let again = ask(
        &mut net,
        &mut v,
        "example.com",
        types::DNSKEY,
        secs(later),
        CAPTURE_TIME + later,
    )
    .unwrap();
    assert_eq!(again.security, Security::Secure);
    assert!(
        again.queries > 1,
        "the zone expired and was authenticated again"
    );
}

#[test]
fn a_zone_anchored_by_its_own_key_answers_securely() {
    let mut net = Net::captured();
    let mut v = validator(ksk_anchor("cloudflare.com", "cloudflare_dnskey"));
    let got = ask(
        &mut net,
        &mut v,
        "cloudflare.com",
        Type::A,
        secs(0),
        CAPTURE_TIME,
    )
    .unwrap();
    assert_eq!(got.security, Security::Secure);
    assert_eq!(got.records.len(), 2);
    assert_eq!(got.queries, 2);
    // The TTL is capped by the A RRset's 300 seconds.
    assert_eq!(got.ttl_cap, 300);
}

#[test]
fn rsa_signed_answers_validate_too() {
    let mut net = Net::captured();
    let mut v = validator(ksk_anchor("verisign.com", "verisign_dnskey"));
    let got = ask(
        &mut net,
        &mut v,
        "verisign.com",
        Type::A,
        secs(0),
        CAPTURE_TIME,
    )
    .unwrap();
    assert_eq!(got.security, Security::Secure);
    assert_eq!(got.records.len(), 3);
}

#[test]
fn a_cname_and_its_target_are_each_validated() {
    let mut net = Net::captured();
    let mut v = validator(ksk_anchor("dnsviz.net", "dnsviz_dnskey"));
    let got = ask(
        &mut net,
        &mut v,
        "www.dnsviz.net",
        Type::A,
        secs(0),
        CAPTURE_TIME,
    )
    .unwrap();
    assert_eq!(got.security, Security::Secure);
    assert_eq!(got.final_name, name("dnsviz.net"));
    let kinds: Vec<Type> = got
        .records
        .iter()
        .map(dnskit::wire::Record::rtype)
        .collect();
    assert_eq!(kinds, vec![Type::CNAME, Type::A]);
}

#[test]
fn a_tampered_address_is_bogus() {
    let mut net = Net::captured();
    let mut m = message("cloudflare_a");
    for r in &mut m.answers {
        if let Rdata::A(a) = &mut r.rdata {
            *a = std::net::Ipv4Addr::new(192, 0, 2, 66);
        }
    }
    net.put(&m);
    let mut v = validator(ksk_anchor("cloudflare.com", "cloudflare_dnskey"));
    let r = ask(
        &mut net,
        &mut v,
        "cloudflare.com",
        Type::A,
        secs(0),
        CAPTURE_TIME,
    );
    assert!(matches!(
        bogus(r),
        BogusReason::SignatureInvalid { rtype: Type::A, .. }
    ));
}

#[test]
fn an_answer_after_its_signatures_expired_is_bogus() {
    let mut net = Net::captured();
    let mut v = validator(ksk_anchor("cloudflare.com", "cloudflare_dnskey"));
    // The A RRset expired 2026-12-20T15:40Z; the DNSKEY set is good to 2027-01-30.
    let late = CAPTURE_TIME + 2 * 86_400;
    let r = ask(&mut net, &mut v, "cloudflare.com", Type::A, secs(0), late);
    assert!(matches!(
        bogus(r),
        BogusReason::SignatureInvalid { rtype: Type::A, .. }
    ));
}

#[test]
fn an_answer_stripped_of_its_signatures_in_a_secure_zone_is_bogus() {
    let mut net = Net::captured();
    let mut m = message("cloudflare_a");
    m.answers.retain(|r| r.rtype() != types::RRSIG);
    net.put(&m);
    let mut v = validator(ksk_anchor("cloudflare.com", "cloudflare_dnskey"));
    let r = ask(
        &mut net,
        &mut v,
        "cloudflare.com",
        Type::A,
        secs(0),
        CAPTURE_TIME,
    );
    assert_eq!(
        bogus(r),
        BogusReason::UnsignedInSecureZone {
            zone: name("cloudflare.com")
        }
    );
}

#[test]
fn a_ds_that_matches_no_key_is_bogus_all_the_way_up() {
    let mut net = Net::captured();
    let mut v = validator(root_anchors());
    let r = ask(
        &mut net,
        &mut v,
        "dnssec-failed.org",
        Type::A,
        secs(0),
        CAPTURE_TIME,
    );
    assert_eq!(
        bogus(r),
        BogusReason::DnskeyUntrusted {
            zone: name("dnssec-failed.org"),
            why: KeyTrustFailure::NoKeyMatchesDs,
        }
    );
}

#[test]
fn without_an_anchor_everything_is_insecure() {
    let mut net = Net::captured();
    let mut v = validator(TrustAnchors::new());
    let got = ask(
        &mut net,
        &mut v,
        "cloudflare.com",
        Type::A,
        secs(0),
        CAPTURE_TIME,
    )
    .unwrap();
    assert_eq!(
        got.security,
        Security::Insecure(InsecureReason::NoTrustAnchor)
    );
    assert_eq!(got.records.len(), 2);
    assert_eq!(got.queries, 1);
}

#[test]
fn a_bogus_answer_is_remembered_and_not_asked_again_until_it_expires() {
    let mut net = Net::captured();
    let mut v = validator(root_anchors());
    let first = ask(
        &mut net,
        &mut v,
        "dnssec-failed.org",
        Type::A,
        secs(0),
        CAPTURE_TIME,
    );
    let reason = bogus(first);
    let asked = net.asked.len();
    assert_eq!(v.cache_sizes().2, 1);
    // Four seconds later: the same failure, and nothing sent.
    let second = ask(
        &mut net,
        &mut v,
        "dnssec-failed.org",
        Type::A,
        secs(4),
        CAPTURE_TIME + 4,
    );
    assert_eq!(bogus(second), BogusReason::Remembered(Box::new(reason)));
    assert_eq!(net.asked.len(), asked);
    // Six seconds later it is asked again, and fails again, now for ten seconds.
    let third = ask(
        &mut net,
        &mut v,
        "dnssec-failed.org",
        Type::A,
        secs(6),
        CAPTURE_TIME + 6,
    );
    assert!(!matches!(bogus(third), BogusReason::Remembered(_)));
    assert!(net.asked.len() > asked);
    let fourth = ask(
        &mut net,
        &mut v,
        "dnssec-failed.org",
        Type::A,
        secs(15),
        CAPTURE_TIME + 15,
    );
    assert!(matches!(bogus(fourth), BogusReason::Remembered(_)));
    let fifth = ask(
        &mut net,
        &mut v,
        "dnssec-failed.org",
        Type::A,
        secs(17),
        CAPTURE_TIME + 17,
    );
    assert!(!matches!(bogus(fifth), BogusReason::Remembered(_)));
}

#[test]
fn a_failed_question_is_forgotten_when_it_succeeds() {
    let mut net = Net::captured();
    let mut m = message("cloudflare_a");
    let good = m.clone();
    for r in &mut m.answers {
        if let Rdata::A(a) = &mut r.rdata {
            *a = std::net::Ipv4Addr::new(192, 0, 2, 66);
        }
    }
    net.put(&m);
    let mut v = validator(ksk_anchor("cloudflare.com", "cloudflare_dnskey"));
    let bad = ask(
        &mut net,
        &mut v,
        "cloudflare.com",
        Type::A,
        secs(0),
        CAPTURE_TIME,
    );
    assert!(bad.is_err());
    assert_eq!(v.cache_sizes().2, 1);
    net.put(&good);
    let ok = ask(
        &mut net,
        &mut v,
        "cloudflare.com",
        Type::A,
        secs(6),
        CAPTURE_TIME + 6,
    );
    assert!(ok.is_ok());
    assert_eq!(v.cache_sizes().2, 0);
}

#[test]
fn the_query_budget_is_a_bogus_reason() {
    let mut net = Net::captured();
    let mut config = ValidatorConfig::default();
    config.max_queries = 3;
    let mut v = validator_with(root_anchors(), config);
    let r = ask(
        &mut net,
        &mut v,
        "example.com",
        types::DNSKEY,
        secs(0),
        CAPTURE_TIME,
    );
    assert_eq!(bogus(r), BogusReason::Limit(LimitKind::Queries));
}

#[test]
fn a_lookup_nothing_answers_is_indeterminate_not_bogus() {
    let mut net = Net::captured();
    net.remove("com", types::DNSKEY);
    let mut v = validator(root_anchors());
    let mut validation = v
        .validate(name("example.com"), types::DNSKEY, secs(0), CAPTURE_TIME)
        .unwrap();
    let (r, _) = net.run(&mut v, &mut validation, secs(0));
    assert!(matches!(r, Err(ValidationError::Indeterminate(_))), "{r:?}");
    assert!(net.unanswered.contains(&key(&name("com"), types::DNSKEY)));
    // An indeterminate result is not remembered as a failure of the data.
    assert_eq!(v.cache_sizes().2, 0);
}

#[test]
fn a_wildcard_answer_is_secure_with_its_proof_and_bogus_without_it() {
    // The wildcard CNAME of dnsviz.net needs the proof that no closer name exists: the NSEC in the Authority section.
    let qname = "x7q9zz-nonexistent.dnsviz.net";
    let mut net = Net::captured();
    let mut v = validator(ksk_anchor("dnsviz.net", "dnsviz_dnskey"));
    let got = ask(&mut net, &mut v, qname, Type::A, secs(0), CAPTURE_TIME).unwrap();
    assert_eq!(got.security, Security::Secure);
    // Without the NSEC the same reply proves nothing about closer names.
    let mut m = dnskit::wire::Message::decode(&net.answer_for(qname, Type::A)).unwrap();
    m.authority
        .retain(|r| r.rtype() != types::NSEC && r.rtype() != types::RRSIG);
    net.put(&m);
    v.forget();
    let r = ask(&mut net, &mut v, qname, Type::A, secs(0), CAPTURE_TIME);
    assert_eq!(bogus(r), BogusReason::WildcardWithoutProof);
}

#[test]
fn the_questions_a_validator_cannot_use_are_refused() {
    let mut v = validator(root_anchors());
    // NXNAME is never asked (RFC 9824 3.5).
    assert!(
        v.validate(name("a.example"), Type(128), secs(0), 0)
            .is_err()
    );
    // A policy without TCP or without OPT is refused when the validator is built.
    let no_tcp = Policy {
        tcp: TcpUse::Never,
        ..Policy::default()
    };
    let stub = StubResolver::new(no_tcp, 1).unwrap();
    assert_eq!(
        Validator::new(stub, TrustAnchors::new(), ValidatorConfig::default()).unwrap_err(),
        ValidatorError::NoTcp
    );
    let no_opt = Policy {
        edns_payload: None,
        ..Policy::default()
    };
    let stub = StubResolver::new(no_opt, 1).unwrap();
    assert_eq!(
        Validator::new(stub, TrustAnchors::new(), ValidatorConfig::default()).unwrap_err(),
        ValidatorError::NoEdns
    );
}

#[test]
fn every_query_has_do_and_cd() {
    let mut net = Net::captured();
    let mut v = validator(ksk_anchor("cloudflare.com", "cloudflare_dnskey"));
    let mut validation = v
        .validate(name("cloudflare.com"), Type::A, secs(0), CAPTURE_TIME)
        .unwrap();
    let dnskit::dnssec::ValStep::Send { message, .. } = validation.step(&mut v, secs(0), 1) else {
        panic!("a send");
    };
    let q = dnskit::wire::Message::decode(&message).unwrap();
    assert!(q.header.cd);
    assert!(q.edns().unwrap().expect("OPT").dnssec_ok());
    let _ = (&mut net, EncodeOptions::default());
}
