//! NSEC denial of existence: the zone and responses of RFC 4035 appendices A and B, the compact answers of RFC 9824,
//! and the refusals RFC 6840 section 4 asks for.

#![cfg(feature = "dnssec")]

#[path = "dnssec_denial_support/mod.rs"]
mod denial_support;

use denial_support::*;
use dnskit::dnssec::denial::{
    Denial, DenialConfig, InvalidProof, ProofKind, nsec_covers, prove_denial, prove_no_ds,
    prove_wildcard_answer,
};
use dnskit::dnssec::types;
use dnskit::wire::Type;

fn cfg() -> DenialConfig {
    DenialConfig::default()
}

fn deny(
    zone: &str,
    qname: &str,
    qtype: u16,
    recs: &[dnskit::dnssec::denial::DenialRecord],
) -> Denial {
    prove_denial(&n(zone), &n(qname), Type(qtype), recs, &cfg())
}

fn invalid(r: InvalidProof) -> Denial {
    Denial::Invalid(r)
}

#[test]
fn rfc4034_6_1_order_decides_covering() {
    // RFC 4034 6.1 paragraph 4: this is the canonical order. Every name strictly between two others is covered by an
    // NSEC from the first to the last, and a wrapping NSEC from the last to the first covers the rest.
    let list = [
        "example.",
        "a.example.",
        "yljkjljk.a.example.",
        "Z.a.example.",
        "zABC.a.EXAMPLE.",
        "z.example.",
        "\\001.z.example.",
        "*.z.example.",
        "\\200.z.example.",
    ]
    .map(n);
    for i in 0..list.len() {
        for k in i + 1..list.len() {
            for (j, name) in list.iter().enumerate() {
                let inside = i < j && j < k;
                assert_eq!(nsec_covers(&list[i], &list[k], name), inside, "{i} {j} {k}");
                // The other way round the ring.
                assert_eq!(
                    nsec_covers(&list[k], &list[i], name),
                    j > k || j < i,
                    "wrap {k} {j} {i}"
                );
            }
        }
    }
}

#[test]
fn a_one_name_chain_covers_everything_but_its_owner() {
    let apex = n("example.");
    assert!(nsec_covers(&apex, &apex, &n("a.example.")));
    assert!(nsec_covers(&apex, &apex, &n("zz.example.")));
    assert!(!nsec_covers(&apex, &apex, &apex));
}

#[test]
fn rfc4035_b2_name_error() {
    let zone = rfc4035_zone();
    let recs = pick(&zone, &["b.example.", "example."]);
    assert_eq!(
        deny("example.", "ml.example.", A, &recs),
        Denial::Proven(ProofKind::NxDomain)
    );
}

#[test]
fn a_name_error_needs_the_wildcard_denied() {
    let zone = rfc4035_zone();
    // Without the NSEC that covers `*.example`.
    assert_eq!(
        deny("example.", "ml.example.", A, &pick(&zone, &["b.example."])),
        invalid(InvalidProof::NoWildcardDenial)
    );
    // With one that does not.
    let wrong = [pick(&zone, &["b.example."]), pick(&zone, &["*.w.example."])].concat();
    assert_eq!(
        deny("example.", "ml.example.", A, &wrong),
        invalid(InvalidProof::NoWildcardDenial)
    );
    // Without the NSEC that covers the name.
    assert_eq!(
        deny("example.", "ml.example.", A, &pick(&zone, &["example."])),
        invalid(InvalidProof::NotCovered)
    );
}

#[test]
fn a_covering_record_that_does_not_cover_is_refused() {
    let zone = rfc4035_zone();
    // `ai.example` to `b.example` is not the gap `ml.example` is in.
    let recs = pick(&zone, &["ai.example.", "example."]);
    assert_eq!(
        deny("example.", "ml.example.", A, &recs),
        invalid(InvalidProof::NotCovered)
    );
}

#[test]
fn the_last_nsec_wraps_to_the_apex() {
    let zone = rfc4035_zone();
    let both = pick(&zone, &["xx.example.", "example."]);
    assert_eq!(
        deny("example.", "zz.example.", A, &both),
        Denial::Proven(ProofKind::NxDomain)
    );
    // The wildcard `*.example` sorts before `xx.example`, so the wrapping record does not cover it.
    assert_eq!(
        deny("example.", "zz.example.", A, &pick(&zone, &["xx.example."])),
        invalid(InvalidProof::NoWildcardDenial)
    );
}

#[test]
fn a_name_equal_to_the_next_name_is_not_covered() {
    let zone = rfc4035_zone();
    // `example. -> a.example.` does not cover `a.example`.
    assert_eq!(
        deny("example.", "a.example.", MX, &pick(&zone, &["example."])),
        invalid(InvalidProof::NotCovered)
    );
}

#[test]
fn rfc4035_b3_no_data() {
    let zone = rfc4035_zone();
    let recs = pick(&zone, &["ns1.example."]);
    assert_eq!(
        deny("example.", "ns1.example.", MX, &recs),
        Denial::Proven(ProofKind::NoData)
    );
    // The type that is there.
    assert_eq!(
        deny("example.", "ns1.example.", A, &recs),
        invalid(InvalidProof::TypePresent)
    );
    // A different owner does not match.
    assert_eq!(
        deny(
            "example.",
            "ns1.example.",
            MX,
            &pick(&zone, &["ns2.example."])
        ),
        invalid(InvalidProof::NotCovered)
    );
}

#[test]
fn the_cname_bit_is_checked_as_well_as_the_type() {
    // RFC 6840 4.3: stripping a CNAME must not turn the answer into no data.
    let recs = [nsec("ns1.example.", "ns2.example.", &[CNAME, RRSIG, NSEC])];
    assert_eq!(
        deny("example.", "ns1.example.", A, &recs),
        invalid(InvalidProof::CnamePresent)
    );
}

#[test]
fn the_nsec_and_rrsig_bits_are_ignored() {
    // RFC 4035 5.4: a validated NSEC proves itself and its RRSIG whatever the bits say.
    let recs = [nsec("ns1.example.", "ns2.example.", &[A])];
    assert_eq!(
        deny("example.", "ns1.example.", MX, &recs),
        Denial::Proven(ProofKind::NoData)
    );
}

#[test]
fn types_that_are_never_denied_by_name_are_refused() {
    let zone = rfc4035_zone();
    let recs = pick(&zone, &["ns1.example."]);
    for t in [0, NSEC, RRSIG, NXNAME, 251, 252, 253, 254, 41] {
        assert_eq!(
            deny("example.", "ns1.example.", t, &recs),
            invalid(InvalidProof::UnsupportedType),
            "type {t}"
        );
    }
}

#[test]
fn any_is_denied_only_where_nothing_is() {
    let zone = rfc4035_zone();
    let recs = pick(&zone, &["ns1.example."]);
    assert_eq!(
        deny("example.", "ns1.example.", 255, &recs),
        invalid(InvalidProof::TypePresent)
    );
    let ent = [nsec("e.example.", "z.example.", &[RRSIG, NSEC])];
    assert_eq!(
        deny("example.", "e.example.", 255, &ent),
        Denial::Proven(ProofKind::NoDataEmptyNonTerminal)
    );
}

#[test]
fn rfc4035_b7_wildcard_no_data() {
    let zone = rfc4035_zone();
    let recs = pick(&zone, &["x.y.w.example.", "*.w.example."]);
    assert_eq!(
        deny("example.", "a.z.w.example.", AAAA, &recs),
        Denial::Proven(ProofKind::WildcardNoData)
    );
    // The wildcard has the type: the answer was a wildcard answer, not no data.
    assert_eq!(
        deny("example.", "a.z.w.example.", MX, &recs),
        invalid(InvalidProof::WildcardExists)
    );
}

#[test]
fn a_wildcard_no_data_proof_needs_the_wildcard_record() {
    let zone = rfc4035_zone();
    // The second record's owner is not the wildcard.
    let recs = [
        pick(&zone, &["x.y.w.example."]),
        vec![nsec("x.w.example.", "x.y.w.example.", &[MX, RRSIG, NSEC])],
    ]
    .concat();
    assert_eq!(
        deny("example.", "a.z.w.example.", AAAA, &recs),
        invalid(InvalidProof::NoWildcardDenial)
    );
}

#[test]
fn a_wildcard_cname_is_refused_as_no_data() {
    let zone = rfc4035_zone();
    let recs = [
        pick(&zone, &["x.y.w.example."]),
        vec![nsec("*.w.example.", "x.w.example.", &[CNAME, RRSIG, NSEC])],
    ]
    .concat();
    assert_eq!(
        deny("example.", "a.z.w.example.", AAAA, &recs),
        invalid(InvalidProof::CnamePresent)
    );
}

#[test]
fn an_nsec_whose_rrsig_says_wildcard_expansion_is_set_aside() {
    // RFC 4035 5.4: the Labels field must be the owner's label count for the record to prove anything.
    let zone = rfc4035_zone();
    let mut recs = pick(&zone, &["x.y.w.example.", "*.w.example."]);
    recs[1] = nsec_l("*.w.example.", "x.w.example.", &[MX, RRSIG, NSEC], 3);
    assert_eq!(
        deny("example.", "a.z.w.example.", AAAA, &recs),
        invalid(InvalidProof::RrsigLabels)
    );
    // Only wildcard-expanded records at all.
    let one = [nsec_l("ns1.example.", "ns2.example.", &[A], 1)];
    assert_eq!(
        deny("example.", "ns1.example.", MX, &one),
        invalid(InvalidProof::RrsigLabels)
    );
}

#[test]
fn a_record_that_is_not_a_chain_link_is_set_aside() {
    // `x.example -> b.example` goes backwards and does not end at the apex.
    let recs = [nsec("x.example.", "b.example.", &[A])];
    assert_eq!(
        deny("example.", "y.example.", A, &recs),
        invalid(InvalidProof::NoUsableRecords)
    );
    // A record from another zone.
    let recs = [nsec("a.other.", "b.other.", &[A])];
    assert_eq!(
        deny("example.", "a.example.", A, &recs),
        invalid(InvalidProof::NoUsableRecords)
    );
}

#[test]
fn an_empty_non_terminal_is_no_data() {
    // The zone has a.b.c.example, so b.c.example exists and has no NSEC of its own (RFC 4035 3.1.3.2).
    let recs = [nsec("c.example.", "a.b.c.example.", &[A, RRSIG, NSEC])];
    assert_eq!(
        deny("example.", "b.c.example.", A, &recs),
        Denial::Proven(ProofKind::NoDataEmptyNonTerminal)
    );
}

#[test]
fn ancestor_delegation_records_deny_nothing_below_the_cut() {
    // RFC 6840 4.1. The b.example NSEC has NS and no SOA: it is the parent's.
    let zone = rfc4035_zone();
    let recs = pick(&zone, &["b.example.", "example."]);
    assert_eq!(
        deny("example.", "www.b.example.", A, &recs),
        invalid(InvalidProof::AncestorDelegation)
    );
    // Nor any type at the cut except DS.
    assert_eq!(
        deny("example.", "b.example.", A, &pick(&zone, &["b.example."])),
        invalid(InvalidProof::AncestorDelegation)
    );
}

#[test]
fn the_closest_encloser_may_be_found_from_the_next_name() {
    // The gap runs from a.example to x.c.example; m.c.example shares c.example with the end, not with the start, so the
    // wildcard to deny is *.c.example, which the same record covers.
    let recs = [nsec("a.example.", "x.c.example.", &[A, RRSIG, NSEC])];
    assert_eq!(
        deny("example.", "m.c.example.", A, &recs),
        Denial::Proven(ProofKind::NxDomain)
    );
}

#[test]
fn the_soa_bit_makes_a_record_the_zones_own() {
    // NS with SOA is an apex, not the parent side of a cut: RFC 6840 4.1 does not apply.
    let apex = [nsec("sub.example.", "t.example.", &[NS, SOA, RRSIG, NSEC])];
    assert_eq!(
        deny("example.", "sub.example.", A, &apex),
        Denial::Proven(ProofKind::NoData)
    );
}

#[test]
fn a_dname_record_denies_nothing_below_it() {
    // RFC 6840 4.1, RFC 6672 5.3.4.1.
    let dname = nsec(
        "bar.example.com.",
        "dub.example.com.",
        &[A, DNAME, RRSIG, NSEC],
    );
    assert_eq!(
        deny(
            "example.com.",
            "foo.bar.example.com.",
            A,
            std::slice::from_ref(&dname)
        ),
        invalid(InvalidProof::DnameAbove)
    );
    // A name that is not below it is an ordinary name error (RFC 6672 5.3.4.2).
    let apex = nsec("example.com.", "bar.example.com.", &[NS, SOA, RRSIG, NSEC]);
    assert_eq!(
        deny(
            "example.com.",
            "cee.example.com.",
            A,
            &[dname.clone(), apex]
        ),
        Denial::Proven(ProofKind::NxDomain)
    );
    // And the DNAME owner itself is no data for a type it lacks.
    assert_eq!(
        deny("example.com.", "bar.example.com.", AAAA, &[dname]),
        Denial::Proven(ProofKind::NoData)
    );
}

#[test]
fn rfc4035_b5_an_insecure_delegation() {
    let zone = rfc4035_zone();
    let recs = pick(&zone, &["b.example."]);
    let d = prove_no_ds(&n("example."), &n("b.example."), &recs, &cfg());
    assert_eq!(d, Denial::Proven(ProofKind::InsecureDelegation));
    // The same through prove_denial.
    assert_eq!(deny("example.", "b.example.", DS, &recs), d);
}

#[test]
fn a_ds_proof_checks_ns_ds_soa_and_cname() {
    let ds = |types: &[u16]| {
        let rec = [nsec("b.example.", "ns1.example.", types)];
        prove_no_ds(&n("example."), &n("b.example."), &rec, &cfg())
    };
    assert_eq!(
        ds(&[NS, RRSIG, NSEC]),
        Denial::Proven(ProofKind::InsecureDelegation)
    );
    // No NS: the name is not a delegation (RFC 6840 4.4).
    assert_eq!(
        ds(&[RRSIG, NSEC, A]),
        Denial::Proven(ProofKind::NoDelegation)
    );
    // SOA: the child's own NSEC (RFC 4035 5.2).
    assert_eq!(
        ds(&[NS, SOA, RRSIG, NSEC]),
        invalid(InvalidProof::DsFromChild)
    );
    // DS: it exists.
    assert_eq!(
        ds(&[NS, DS, RRSIG, NSEC]),
        invalid(InvalidProof::TypePresent)
    );
    assert_eq!(
        ds(&[NS, CNAME, RRSIG, NSEC]),
        invalid(InvalidProof::CnamePresent)
    );
}

#[test]
fn rfc4035_b8_a_ds_proof_from_the_child_apex() {
    let zone = rfc4035_zone();
    let recs = pick(&zone, &["example."]);
    assert_eq!(
        prove_no_ds(&n("example."), &n("example."), &recs, &cfg()),
        invalid(InvalidProof::DsFromChild)
    );
}

#[test]
fn a_ds_probe_of_a_missing_name_is_a_name_error() {
    let zone = rfc4035_zone();
    let recs = pick(&zone, &["b.example.", "example."]);
    assert_eq!(
        prove_no_ds(&n("example."), &n("ml.example."), &recs, &cfg()),
        Denial::Proven(ProofKind::NxDomain)
    );
}

#[test]
fn rfc9824_compact_denial_is_no_data() {
    // CD-1: a nonexistent name answered with an NSEC at the name and the NXNAME bit.
    let compact = nsec(
        "a.example.com.",
        "\\000.a.example.com.",
        &[RRSIG, NSEC, NXNAME],
    );
    assert_eq!(
        deny(
            "example.com.",
            "a.example.com.",
            A,
            std::slice::from_ref(&compact)
        ),
        Denial::Proven(ProofKind::CompactNxName)
    );
    // CD-3 and CD-4.
    let cname = nsec(
        "a.example.com.",
        "\\000.a.example.com.",
        &[CNAME, RRSIG, NSEC, NXNAME],
    );
    assert_eq!(
        deny("example.com.", "a.example.com.", A, &[cname]),
        invalid(InvalidProof::CnamePresent)
    );
    let has_a = nsec("a.example.com.", "\\000.a.example.com.", &[A, RRSIG, NSEC]);
    assert_eq!(
        deny("example.com.", "a.example.com.", A, &[has_a]),
        invalid(InvalidProof::TypePresent)
    );
    // CD-6: an empty non-terminal, without NXNAME.
    let ent = nsec("a.example.com.", "\\000.a.example.com.", &[RRSIG, NSEC]);
    assert_eq!(
        deny("example.com.", "a.example.com.", A, &[ent]),
        Denial::Proven(ProofKind::NoDataEmptyNonTerminal)
    );
    // CD-7: an unsigned referral, next name `sub\000`.
    let referral = nsec(
        "sub.example.com.",
        "sub\\000.example.com.",
        &[NS, RRSIG, NSEC],
    );
    assert_eq!(
        prove_no_ds(
            &n("example.com."),
            &n("sub.example.com."),
            &[referral],
            &cfg()
        ),
        Denial::Proven(ProofKind::InsecureDelegation)
    );
}

#[test]
fn rfc4035_b6_a_wildcard_answer() {
    let zone = rfc4035_zone();
    let recs = pick(&zone, &["x.y.w.example."]);
    // PA-2: a.z.w.example, RRSIG Labels 2.
    assert_eq!(
        prove_wildcard_answer(&n("example."), &n("a.z.w.example."), 2, &recs, &cfg()),
        Denial::Proven(ProofKind::WildcardAnswer)
    );
}

#[test]
fn a_wildcard_answer_needs_the_next_closer_name_covered() {
    let zone = rfc4035_zone();
    let z = n("example.");
    let q = n("a.z.w.example.");
    // PA-3: nothing.
    assert_eq!(
        prove_wildcard_answer(&z, &q, 2, &[], &cfg()),
        invalid(InvalidProof::NoRecords)
    );
    // PA-4: `*.w.example -> x.w.example` ends before `z.w.example`.
    let wrong = pick(&zone, &["*.w.example."]);
    assert_eq!(
        prove_wildcard_answer(&z, &q, 2, &wrong, &cfg()),
        invalid(InvalidProof::NotCovered)
    );
    // PA-5: Labels above the name's label count.
    let right = pick(&zone, &["x.y.w.example."]);
    assert_eq!(
        prove_wildcard_answer(&z, &q, 5, &right, &cfg()),
        invalid(InvalidProof::NotAWildcardExpansion)
    );
    assert_eq!(
        prove_wildcard_answer(&z, &q, 4, &right, &cfg()),
        invalid(InvalidProof::NotAWildcardExpansion)
    );
    // Labels under the zone's own.
    assert_eq!(
        prove_wildcard_answer(&z, &q, 0, &right, &cfg()),
        invalid(InvalidProof::NotAWildcardExpansion)
    );
}

#[test]
fn a_wildcard_answer_is_refused_when_the_next_closer_name_exists() {
    let z = n("example.");
    let q = n("a.z.w.example.");
    // z.w.example is an NSEC owner: it exists.
    let matched = [nsec("z.w.example.", "zz.example.", &[A, RRSIG, NSEC])];
    assert_eq!(
        prove_wildcard_answer(&z, &q, 2, &matched, &cfg()),
        invalid(InvalidProof::NameExists)
    );
    // z.w.example exists as an empty non-terminal: the next name is below it.
    let ent = [nsec("y.w.example.", "b.z.w.example.", &[A, RRSIG, NSEC])];
    assert_eq!(
        prove_wildcard_answer(&z, &q, 2, &ent, &cfg()),
        invalid(InvalidProof::NameExists)
    );
}

#[test]
fn names_outside_the_zone_are_refused() {
    let zone = rfc4035_zone();
    assert_eq!(
        deny("example.", "a.other.", A, &pick(&zone, &["example."])),
        invalid(InvalidProof::NameOutsideZone)
    );
    assert_eq!(
        prove_wildcard_answer(&n("example."), &n("a.other."), 1, &[], &cfg()),
        invalid(InvalidProof::NameOutsideZone)
    );
}

#[test]
fn the_number_of_records_is_bounded() {
    let zone = rfc4035_zone();
    let mut small = DenialConfig::default();
    small.max_records = 2;
    assert_eq!(
        prove_denial(&n("example."), &n("ml.example."), types::DS, &zone, &small),
        invalid(InvalidProof::TooManyRecords)
    );
    assert_eq!(
        deny("example.", "ml.example.", A, &[]),
        invalid(InvalidProof::NoRecords)
    );
}

#[test]
fn case_does_not_matter() {
    let zone = rfc4035_zone();
    let recs = pick(&zone, &["b.example.", "example."]);
    assert_eq!(
        deny("EXAMPLE.", "ML.Example.", A, &recs),
        Denial::Proven(ProofKind::NxDomain)
    );
}

/// What `records` give in this order and reversed.
fn both_orders<T>(
    records: &[dnskit::dnssec::denial::DenialRecord],
    ask: impl Fn(&[dnskit::dnssec::denial::DenialRecord]) -> T,
) -> (T, T) {
    let mut reversed = records.to_vec();
    reversed.reverse();
    (ask(records), ask(&reversed))
}

#[test]
fn the_order_of_two_overlapping_chains_does_not_decide_the_verdict() {
    // A record from before `ab.example.` and `x.b.example.` were added, still within its signature's validity, beside
    // one from after: both are genuinely signed, at different owners, and both cover `b.example.`. One says the name does
    // not exist, the other that it is an empty non-terminal.
    let records = [
        nsec("example.", "a.example.", &[NS, SOA, RRSIG, NSEC, DNSKEY]),
        nsec("a.example.", "c.example.", &[A, RRSIG, NSEC]),
        nsec("ab.example.", "x.b.example.", &[A, RRSIG, NSEC]),
    ];
    let (one, two) = both_orders(&records, |r| deny("example.", "b.example.", A, r));
    assert_eq!(one, two);
    let (one, two) = both_orders(&records, |r| {
        prove_wildcard_answer(&n("example."), &n("b.example."), 1, r, &cfg())
    });
    assert_eq!(one, two);
}

#[test]
fn the_order_of_two_records_at_one_owner_does_not_decide_the_verdict() {
    // Only the zone's own signer can make an NSEC RRset of two records, since one signature covers the set.
    let records = [
        nsec("a.example.", "c.example.", &[A, RRSIG, NSEC]),
        nsec("a.example.", "c.example.", &[HINFO, RRSIG, NSEC]),
    ];
    let (one, two) = both_orders(&records, |r| deny("example.", "a.example.", A, r));
    assert_eq!(one, two);
    let records = [
        nsec("a.example.", "c.example.", &[A, RRSIG, NSEC]),
        nsec("a.example.", "x.b.example.", &[A, RRSIG, NSEC]),
        nsec("example.", "a.example.", &[NS, SOA, RRSIG, NSEC, DNSKEY]),
    ];
    let (one, two) = both_orders(&records, |r| deny("example.", "b.example.", A, r));
    assert_eq!(one, two);
}
