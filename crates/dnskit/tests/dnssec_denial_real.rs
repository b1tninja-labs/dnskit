//! Denial of existence in responses captured from the live DNS on 2026-12-19 (`tests/dnssec_fixtures/fixtures-denial.md`):
//! each NSEC or NSEC3 RRset is verified against the zone's DNSKEYs at the capture time, then the proof is decided.

#![cfg(feature = "dnssec")]

#[path = "dnssec_denial_support/mod.rs"]
mod denial_support;

use denial_support::*;
use dnskit::dnssec::denial::{
    Denial, DenialConfig, DenialRecord, InvalidProof, ProofKind, prove_denial, prove_no_ds,
    prove_wildcard_answer, select_denial_records,
};
use dnskit::dnssec::{Policy, VerifyError, types, verify_rrset};
use dnskit::wire::Type;

macro_rules! fixture {
    ($name:literal) => {
        include_str!(concat!("dnssec_fixtures/denial_", $name, ".hex"))
    };
}

fn cfg() -> DenialConfig {
    DenialConfig::default()
}

fn invalid(r: InvalidProof) -> Denial {
    Denial::Invalid(r)
}

#[test]
fn isc_org_name_error_with_nsec() {
    // x7q9zz-nonexistent.isc.org: www2 -> zimbra covers the name; the apex NSEC covers the wildcard.
    let zone = n("isc.org.");
    let keys = dnskeys(fixture!("isc_dnskey"));
    let msg = message(fixture!("isc_nxdomain_nsec"));
    let recs = verified_denial(&msg.authority, &zone, &keys);
    assert_eq!(recs.len(), 2);
    let q = n("x7q9zz-nonexistent.isc.org.");
    assert_eq!(
        prove_denial(&zone, &q, Type::A, &recs, &cfg()),
        Denial::Proven(ProofKind::NxDomain)
    );
    // The same records prove it for any type.
    assert_eq!(
        prove_denial(&zone, &q, Type::AAAA, &recs, &cfg()),
        Denial::Proven(ProofKind::NxDomain)
    );
    // Only the covering record: the wildcard at isc.org is not denied.
    let www2 = pick(&recs, &["www2.isc.org."]);
    assert_eq!(
        prove_denial(&zone, &q, Type::A, &www2, &cfg()),
        invalid(InvalidProof::NoWildcardDenial)
    );
    // Only the apex record: it does not cover the name.
    let apex = pick(&recs, &["isc.org."]);
    assert_eq!(
        prove_denial(&zone, &q, Type::A, &apex, &cfg()),
        invalid(InvalidProof::NotCovered)
    );
    // A name the apex record's gap does hold is covered by the wrong record.
    assert_eq!(
        prove_denial(&zone, &n("zzz.isc.org."), Type::A, &recs, &cfg()),
        invalid(InvalidProof::NotCovered)
    );
}

#[test]
fn isc_org_no_data_with_nsec() {
    let zone = n("isc.org.");
    let keys = dnskeys(fixture!("isc_dnskey"));
    let msg = message(fixture!("isc_nodata_nsec"));
    let recs = verified_denial(&msg.authority, &zone, &keys);
    assert_eq!(
        prove_denial(&zone, &n("isc.org."), Type::HINFO, &recs, &cfg()),
        Denial::Proven(ProofKind::NoData)
    );
    // The apex has SOA: it has no DS from the parent side, and a record for A would be a contradiction.
    assert_eq!(
        prove_denial(&zone, &n("isc.org."), Type::A, &recs, &cfg()),
        invalid(InvalidProof::TypePresent)
    );
    assert_eq!(
        prove_no_ds(&zone, &n("isc.org."), &recs, &cfg()),
        invalid(InvalidProof::DsFromChild)
    );
    // The record belongs to the apex and proves nothing about the name below it.
    assert_eq!(
        prove_denial(&zone, &n("www.isc.org."), Type::HINFO, &recs, &cfg()),
        invalid(InvalidProof::NotCovered)
    );
}

#[test]
fn signatures_are_checked_at_the_capture_time_and_expire_after() {
    // The proof functions do not verify; the caller does, with the clock it chooses. These signatures run out in 2027.
    let zone = n("isc.org.");
    let keys = dnskeys(fixture!("isc_dnskey"));
    let msg = message(fixture!("isc_nodata_nsec"));
    let rrsigs: Vec<_> = msg
        .authority
        .iter()
        .filter(|r| r.rdata.rtype() == types::RRSIG)
        .cloned()
        .collect();
    let nsec: Vec<_> = msg
        .authority
        .iter()
        .filter(|r| r.rdata.rtype() == types::NSEC)
        .cloned()
        .collect();
    // After the signatures expire.
    let later = CAPTURE_TIME + 60 * 86_400;
    assert!(matches!(
        verify_rrset(&nsec, &rrsigs, &keys, later, &Policy::default()),
        Err(VerifyError::NoValidSignature(_))
    ));
    assert!(verify_rrset(&nsec, &rrsigs, &keys, CAPTURE_TIME, &Policy::default()).is_ok());
    assert_eq!(zone, n("isc.org."));
}

#[test]
fn debian_org_name_error_with_nsec3() {
    // NSEC3 with SHA-1, zero iterations, no salt, no Opt-Out.
    let zone = n("debian.org.");
    let keys = dnskeys(fixture!("debian_dnskey"));
    let msg = message(fixture!("debian_nxdomain_nsec3"));
    let recs = verified_denial(&msg.authority, &zone, &keys);
    assert_eq!(recs.len(), 3);
    let q = n("x7q9zz-nonexistent.debian.org.");
    assert_eq!(
        prove_denial(&zone, &q, Type::A, &recs, &cfg()),
        Denial::Proven(ProofKind::NxDomain)
    );
    // Any one of the three records missing breaks it.
    for skip in 0..recs.len() {
        let rest: Vec<DenialRecord> = recs
            .iter()
            .enumerate()
            .filter(|(i, _)| *i != skip)
            .map(|(_, r)| r.clone())
            .collect();
        let d = prove_denial(&zone, &q, Type::A, &rest, &cfg());
        assert!(
            matches!(d, Denial::Invalid(_)),
            "without record {skip}: {d:?}"
        );
    }
}

#[test]
fn debian_org_no_data_with_nsec3() {
    let zone = n("debian.org.");
    let keys = dnskeys(fixture!("debian_dnskey"));
    let msg = message(fixture!("debian_nodata_nsec3"));
    let recs = verified_denial(&msg.authority, &zone, &keys);
    assert_eq!(recs.len(), 1);
    assert_eq!(
        prove_denial(&zone, &n("debian.org."), Type::HINFO, &recs, &cfg()),
        Denial::Proven(ProofKind::NoData)
    );
    assert_eq!(
        prove_denial(&zone, &n("debian.org."), Type::A, &recs, &cfg()),
        invalid(InvalidProof::TypePresent)
    );
    // The record is the apex's, so it does not match another name, and one record has no closest encloser for it.
    assert_eq!(
        prove_denial(&zone, &n("www.debian.org."), Type::HINFO, &recs, &cfg()),
        invalid(InvalidProof::NextCloserNotCovered)
    );
}

#[test]
fn com_name_error_is_opt_out() {
    // The .com zone has Opt-Out NSEC3 records: a name error is valid but not Secure (RFC 5155 section 9.2).
    let zone = n("com.");
    let keys = dnskeys(fixture!("com_dnskey"));
    let msg = message(fixture!("com_nxdomain_nsec3_optout"));
    let recs = verified_denial(&msg.authority, &zone, &keys);
    assert_eq!(recs.len(), 3);
    let q = n("x7q9zz-nonexistent.com.");
    assert_eq!(
        prove_denial(&zone, &q, Type::A, &recs, &cfg()),
        Denial::OptOut(ProofKind::NxDomain)
    );
    // The same response as a DS probe: the name might be an insecure delegation.
    assert_eq!(
        prove_no_ds(&zone, &q, &recs, &cfg()),
        Denial::OptOut(ProofKind::InsecureDelegation)
    );
}

#[test]
fn google_com_has_no_ds_under_an_opt_out_span() {
    let zone = n("com.");
    let keys = dnskeys(fixture!("com_dnskey"));
    let msg = message(fixture!("google_ds_insecure"));
    let recs = verified_denial(&msg.authority, &zone, &keys);
    assert_eq!(recs.len(), 2);
    let d = prove_no_ds(&zone, &n("google.com."), &recs, &cfg());
    assert_eq!(d, Denial::OptOut(ProofKind::InsecureDelegation));
    assert!(!d.is_proven());
}

#[test]
fn ao_has_no_ds_with_an_nsec_at_the_delegation() {
    // The root zone's NSEC at ao. has NS and no DS, SOA or CNAME: an unsigned delegation (RFC 6840 section 4.4).
    let zone = n(".");
    let keys = dnskeys(fixture!("root_dnskey"));
    let msg = message(fixture!("ao_ds_insecure"));
    let recs = verified_denial(&msg.authority, &zone, &keys);
    assert_eq!(recs.len(), 1);
    assert_eq!(
        prove_no_ds(&zone, &n("ao."), &recs, &cfg()),
        Denial::Proven(ProofKind::InsecureDelegation)
    );
    // It is the parent's record, so it denies nothing else at or below ao.
    assert_eq!(
        prove_denial(&zone, &n("ao."), Type::A, &recs, &cfg()),
        invalid(InvalidProof::AncestorDelegation)
    );
    assert_eq!(
        prove_denial(&zone, &n("www.ao."), Type::A, &recs, &cfg()),
        invalid(InvalidProof::AncestorDelegation)
    );
    // And it is not a proof for another delegation.
    assert_eq!(
        prove_no_ds(&zone, &n("aq."), &recs, &cfg()),
        invalid(InvalidProof::NotCovered)
    );
}

#[test]
fn the_root_name_error_with_nsec() {
    let zone = n(".");
    let keys = dnskeys(fixture!("root_dnskey"));
    let msg = message(fixture!("root_nxdomain_nsec"));
    let recs = verified_denial(&msg.authority, &zone, &keys);
    assert_eq!(
        prove_denial(&zone, &n("x7q9zz-nonexistent."), Type::A, &recs, &cfg()),
        Denial::Proven(ProofKind::NxDomain)
    );
}

#[test]
fn dnsviz_net_wildcard_expansion() {
    // x7q9zz-nonexistent.dnsviz.net has a CNAME from `*.dnsviz.net`: the RRSIG's Labels is 2 and the owner has 3.
    let zone = n("dnsviz.net.");
    let keys = dnskeys(fixture!("dnsviz_dnskey"));
    let msg = message(fixture!("dnsviz_wildcard_cname"));
    let owner = n("x7q9zz-nonexistent.dnsviz.net.");
    let cname: Vec<_> = msg
        .answers
        .iter()
        .filter(|r| r.name == owner && r.rdata.rtype() == Type::CNAME)
        .cloned()
        .collect();
    let rrsigs: Vec<_> = msg
        .answers
        .iter()
        .filter(|r| r.name == owner && r.rdata.rtype() == types::RRSIG)
        .cloned()
        .collect();
    let v =
        verify_rrset(&cname, &rrsigs, &keys, CAPTURE_TIME, &Policy::default()).expect("verifies");
    assert!(v.wildcard_expanded);
    let labels = {
        let dnskit::wire::Rdata::Unknown { data, .. } = &rrsigs[v.rrsig_index].rdata else {
            panic!("RRSIG")
        };
        dnskit::dnssec::Rrsig::from_bytes(data)
            .expect("RRSIG")
            .labels
    };
    assert_eq!(labels, 2);
    let recs = verified_denial(&msg.authority, &zone, &keys);
    assert_eq!(recs.len(), 1);
    assert_eq!(
        prove_wildcard_answer(&zone, &owner, labels, &recs, &cfg()),
        Denial::Proven(ProofKind::WildcardAnswer)
    );
    // Without the proof there is none, and a Labels field that is the whole name is no expansion.
    assert_eq!(
        prove_wildcard_answer(&zone, &owner, labels, &[], &cfg()),
        invalid(InvalidProof::NoRecords)
    );
    assert_eq!(
        prove_wildcard_answer(&zone, &owner, 3, &recs, &cfg()),
        invalid(InvalidProof::NotAWildcardExpansion)
    );
    // The NSEC runs from www to the apex, so it covers names that sort after `www`, and not those before it.
    assert_eq!(
        prove_wildcard_answer(&zone, &n("zzz.dnsviz.net."), 2, &recs, &cfg()),
        Denial::Proven(ProofKind::WildcardAnswer)
    );
    assert_eq!(
        prove_wildcard_answer(&zone, &n("a.dnsviz.net."), 2, &recs, &cfg()),
        invalid(InvalidProof::NotCovered)
    );
    // The next closer name is the one below the closest encloser: the second label from the right here.
    assert_eq!(
        prove_wildcard_answer(&zone, &n("a.b.dnsviz.net."), 2, &recs, &cfg()),
        invalid(InvalidProof::NotCovered)
    );
}

#[test]
fn select_denial_records_picks_what_to_verify() {
    let zone = n("debian.org.");
    let msg = message(fixture!("debian_nxdomain_nsec3"));
    let picked = select_denial_records(&msg.authority, &zone, &cfg()).expect("records");
    // Three NSEC3 records; the SOA and the RRSIGs are not picked.
    assert_eq!(picked.len(), 3);
    for p in &picked {
        assert_eq!(msg.authority[p.index].rdata.rtype(), types::NSEC3);
        assert_eq!(msg.authority[p.index].name, p.owner);
    }
    // Another zone's records are not picked.
    assert_eq!(
        select_denial_records(&msg.authority, &n("ubuntu.com."), &cfg()),
        Err(InvalidProof::NoRecords)
    );
    // A cap on how many.
    let mut small = cfg();
    small.max_records = 2;
    assert_eq!(
        select_denial_records(&msg.authority, &zone, &small),
        Err(InvalidProof::TooManyRecords)
    );
}

#[test]
fn nsec_and_nsec3_in_one_section_are_not_picked_together() {
    let nsec = message(fixture!("isc_nodata_nsec"));
    let nsec3 = message(fixture!("debian_nodata_nsec3"));
    // Give the NSEC3 record the NSEC record's zone: the section holds both kinds.
    let mut section = nsec.authority.clone();
    let mut other = nsec3.authority.clone();
    for r in &mut other {
        if r.rdata.rtype() == types::NSEC3 {
            r.name = n("hhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhh.isc.org.");
        }
    }
    section.append(&mut other);
    assert_eq!(
        select_denial_records(&section, &n("isc.org."), &cfg()),
        Err(InvalidProof::MixedFamilies)
    );
}

#[test]
fn the_wrong_zone_is_not_a_proof() {
    // Records of isc.org do not prove anything about a name in another zone.
    let zone = n("isc.org.");
    let keys = dnskeys(fixture!("isc_dnskey"));
    let msg = message(fixture!("isc_nxdomain_nsec"));
    let recs = verified_denial(&msg.authority, &zone, &keys);
    assert_eq!(
        prove_denial(
            &n("debian.org."),
            &n("x.debian.org."),
            Type::A,
            &recs,
            &cfg()
        ),
        invalid(InvalidProof::NoUsableRecords)
    );
}
