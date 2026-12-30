//! NSEC3 denial of existence: the zone of RFC 5155 appendix A with the responses of appendix B, the examples of RFC
//! 7129 section 5.5, and the refusals RFC 5155 section 8, RFC 6840 section 4 and RFC 9276 ask for.

#![cfg(feature = "dnssec")]

#[path = "dnssec_denial_support/mod.rs"]
mod denial_support;

use denial_support::*;
use dnskit::dnssec::denial::{
    Denial, DenialConfig, DenialRecord, InvalidProof, ProofKind, prove_denial,
    prove_denial_for_response, prove_no_ds, prove_wildcard_answer,
};
use dnskit::wire::{Rcode, Type};

fn cfg() -> DenialConfig {
    DenialConfig::default()
}

fn deny(zone: &str, qname: &str, qtype: u16, recs: &[DenialRecord]) -> Denial {
    prove_denial(&n(zone), &n(qname), Type(qtype), recs, &cfg())
}

fn invalid(r: InvalidProof) -> Denial {
    Denial::Invalid(r)
}

#[test]
fn the_rfc5155_appendix_a_chain_is_a_ring() {
    // A check on the test data: every record's next hash is the next record's owner, and the last wraps.
    let zone = rfc5155_zone(1);
    for (i, r) in zone.iter().enumerate() {
        let (DenialRecord::Nsec3(a), DenialRecord::Nsec3(b)) = (r, &zone[(i + 1) % zone.len()])
        else {
            panic!("NSEC3 records");
        };
        let owner =
            dnskit::dnssec::denial::base32hex_decode(b.owner.labels().next().expect("label"))
                .expect("hash");
        assert_eq!(a.rdata.next_hashed, owner, "record {i}");
    }
}

#[test]
fn rfc5155_b1_name_error_is_opt_out() {
    // The records of the example have the Opt-Out flag set: the next closer name c.x.w.example sits in a span that may
    // hide an insecure delegation, so the proof is valid and never Secure (RFC 5155 section 9.2).
    let zone = rfc5155_zone(1);
    let recs = pick3(&zone, &["0p9m", "b4um", "35mt"]);
    assert_eq!(
        deny("example.", "a.c.x.w.example.", A, &recs),
        Denial::OptOut(ProofKind::NxDomain)
    );
}

#[test]
fn rfc5155_b1_name_error_without_opt_out_is_secure() {
    let zone = rfc5155_zone(0);
    let recs = pick3(&zone, &["0p9m", "b4um", "35mt"]);
    assert_eq!(
        deny("example.", "a.c.x.w.example.", A, &recs),
        Denial::Proven(ProofKind::NxDomain)
    );
}

#[test]
fn a_name_error_needs_each_of_its_three_records() {
    let zone = rfc5155_zone(0);
    let q = "a.c.x.w.example.";
    // No record denies the wildcard at the closest encloser (RFC 5155 section 8.4).
    assert_eq!(
        deny("example.", q, A, &pick3(&zone, &["0p9m", "b4um"])),
        invalid(InvalidProof::NoWildcardDenial)
    );
    // No record covers the next closer name: x.w.example matches with nothing covering c.x.w.example (section 8.3).
    assert_eq!(
        deny("example.", q, A, &pick3(&zone, &["b4um", "35mt"])),
        invalid(InvalidProof::NextCloserNotCovered)
    );
    // The closest encloser x.w.example has no record; the walk goes on to example, whose next closer name
    // w.example is not covered.
    assert_eq!(
        deny("example.", q, A, &pick3(&zone, &["0p9m", "35mt"])),
        invalid(InvalidProof::NextCloserNotCovered)
    );
    // Nothing matches any ancestor.
    assert_eq!(
        deny("example.", q, A, &pick3(&zone, &["35mt", "2t7b"])),
        invalid(InvalidProof::NoClosestEncloser)
    );
}

#[test]
fn with_opt_out_the_wildcard_record_may_be_left_out() {
    // RFC 5155 erratum 3441: a no data answer for a name below an insecure delegation carries only the closest provable
    // encloser proof, and its next closer cover must have Opt-Out set.
    let opt = rfc5155_zone(1);
    assert_eq!(
        deny(
            "example.",
            "a.c.x.w.example.",
            A,
            &pick3(&opt, &["0p9m", "b4um"])
        ),
        Denial::OptOut(ProofKind::NoData)
    );
}

fn deny_rc(rcode: Rcode, cfg: &DenialConfig, qtype: u16, recs: &[DenialRecord]) -> Denial {
    prove_denial_for_response(
        &n("example."),
        &n("a.c.x.w.example."),
        Type(qtype),
        rcode,
        recs,
        cfg,
    )
}

#[test]
fn a_name_error_under_opt_out_needs_the_wildcard_record() {
    // RFC 5155 section 8.4: a name error MUST show the NSEC3 that covers the wildcard at the closest encloser, Opt-Out
    // or not.
    let opt = rfc5155_zone(1);
    let without = pick3(&opt, &["0p9m", "b4um"]);
    assert_eq!(
        deny_rc(Rcode::NXDOMAIN, &cfg(), A, &without),
        invalid(InvalidProof::NoWildcardDenial)
    );
    // The complete proof is what it was: Insecure, never Secure.
    let full = pick3(&opt, &["0p9m", "b4um", "35mt"]);
    assert_eq!(
        deny_rc(Rcode::NXDOMAIN, &cfg(), A, &full),
        Denial::OptOut(ProofKind::NxDomain)
    );
    let plain = rfc5155_zone(0);
    assert_eq!(
        deny_rc(
            Rcode::NXDOMAIN,
            &cfg(),
            A,
            &pick3(&plain, &["0p9m", "b4um", "35mt"])
        ),
        Denial::Proven(ProofKind::NxDomain)
    );
}

#[test]
fn a_no_data_under_opt_out_may_leave_the_wildcard_record_out() {
    // Erratum 3441 of RFC 5155 (7.2.3, 8.5): an empty non-terminal derived from an insecure delegation under an Opt-Out
    // span is a no data answer with the closest provable encloser proof and the Opt-Out cover.
    let opt = rfc5155_zone(1);
    let without = pick3(&opt, &["0p9m", "b4um"]);
    assert_eq!(
        deny_rc(Rcode::NOERROR, &cfg(), A, &without),
        Denial::OptOut(ProofKind::NoData)
    );
    // Without Opt-Out the wildcard record is always needed, whatever the code.
    let plain = rfc5155_zone(0);
    for rcode in [Rcode::NOERROR, Rcode::NXDOMAIN] {
        assert_eq!(
            deny_rc(rcode, &cfg(), A, &pick3(&plain, &["0p9m", "b4um"])),
            invalid(InvalidProof::NoWildcardDenial),
            "{rcode:?}"
        );
    }
}

#[test]
fn the_wildcard_record_of_a_name_error_under_opt_out_can_be_waived() {
    let mut relaxed = cfg();
    assert!(
        relaxed.name_error_needs_wildcard_proof,
        "the default is the RFC"
    );
    relaxed.name_error_needs_wildcard_proof = false;
    let opt = rfc5155_zone(1);
    assert_eq!(
        deny_rc(
            Rcode::NXDOMAIN,
            &relaxed,
            A,
            &pick3(&opt, &["0p9m", "b4um"])
        ),
        Denial::OptOut(ProofKind::NoData)
    );
    // Not for a zone without Opt-Out.
    let plain = rfc5155_zone(0);
    assert_eq!(
        deny_rc(
            Rcode::NXDOMAIN,
            &relaxed,
            A,
            &pick3(&plain, &["0p9m", "b4um"])
        ),
        invalid(InvalidProof::NoWildcardDenial)
    );
}

#[test]
fn the_closest_encloser_may_not_be_a_parent_side_record() {
    // RFC 5155 section 8.3 last paragraph.
    let zone = rfc5155_zone(0);
    let q = "a.c.x.w.example.";
    let dname = edit3(&pick3(&zone, &["0p9m", "b4um", "35mt"]), "b4um", |r| {
        r.rdata.types = bitmap(&[MX, DNAME, RRSIG]);
    });
    assert_eq!(
        deny("example.", q, A, &dname),
        invalid(InvalidProof::DnameAbove)
    );
    let delegation = edit3(&pick3(&zone, &["0p9m", "b4um", "35mt"]), "b4um", |r| {
        r.rdata.types = bitmap(&[NS, RRSIG]);
    });
    assert_eq!(
        deny("example.", q, A, &delegation),
        invalid(InvalidProof::AncestorDelegation)
    );
    // NS with SOA is the zone's own apex, as in the record for `example`.
    let apex = edit3(&pick3(&zone, &["0p9m", "b4um", "35mt"]), "b4um", |r| {
        r.rdata.types = bitmap(&[NS, SOA, RRSIG]);
    });
    assert_eq!(
        deny("example.", q, A, &apex),
        Denial::Proven(ProofKind::NxDomain)
    );
}

#[test]
fn rfc5155_b2_no_data() {
    let zone = rfc5155_zone(1);
    let recs = pick3(&zone, &["2t7b"]);
    assert_eq!(
        deny("example.", "ns1.example.", MX, &recs),
        Denial::Proven(ProofKind::NoData)
    );
    assert_eq!(
        deny("example.", "ns1.example.", A, &recs),
        invalid(InvalidProof::TypePresent)
    );
    let cname = edit3(&recs, "2t7b", |r| r.rdata.types = bitmap(&[CNAME, RRSIG]));
    assert_eq!(
        deny("example.", "ns1.example.", MX, &cname),
        invalid(InvalidProof::CnamePresent)
    );
    // A record of another name is no match, and no closest encloser proof is to be found in one record.
    assert_eq!(
        deny("example.", "ns1.example.", MX, &pick3(&zone, &["2vpt"])),
        invalid(InvalidProof::NoClosestEncloser)
    );
}

#[test]
fn rfc5155_b2_1_an_empty_non_terminal_is_no_data() {
    let zone = rfc5155_zone(1);
    assert_eq!(
        deny("example.", "y.w.example.", A, &pick3(&zone, &["ji6n"])),
        Denial::Proven(ProofKind::NoDataEmptyNonTerminal)
    );
}

#[test]
fn rfc5155_b3_a_referral_to_an_opt_out_zone() {
    // c.example has no NSEC3 record of its own; 35mt covers its hash and has Opt-Out set.
    let zone = rfc5155_zone(1);
    let recs = pick3(&zone, &["35mt", "0p9m"]);
    assert_eq!(
        prove_no_ds(&n("example."), &n("c.example."), &recs, &cfg()),
        Denial::OptOut(ProofKind::InsecureDelegation)
    );
    // Without Opt-Out on the cover, nothing is proved: the delegation would have a record of its own (RFC 5155 8.6).
    let plain = rfc5155_zone(0);
    assert_eq!(
        prove_no_ds(
            &n("example."),
            &n("c.example."),
            &pick3(&plain, &["35mt", "0p9m"]),
            &cfg()
        ),
        invalid(InvalidProof::NoWildcardDenial)
    );
}

#[test]
fn a_ds_proof_at_a_matching_record() {
    let zone = rfc5155_zone(0);
    let ds = |label: &str, types: &[u16]| {
        let recs = edit3(&pick3(&zone, &[label]), label, |r| {
            r.rdata.types = bitmap(types);
        });
        prove_no_ds(&n("example."), &n("a.example."), &recs, &cfg())
    };
    // The record at a.example is 35mt.
    assert_eq!(
        ds("35mt", &[NS, RRSIG]),
        Denial::Proven(ProofKind::InsecureDelegation)
    );
    assert_eq!(
        ds("35mt", &[RRSIG, A]),
        Denial::Proven(ProofKind::NoDelegation)
    );
    // The DS bit is set (RFC 5155 section 8.6).
    assert_eq!(
        ds("35mt", &[NS, DS, RRSIG]),
        invalid(InvalidProof::TypePresent)
    );
    assert_eq!(
        ds("35mt", &[NS, CNAME, RRSIG]),
        invalid(InvalidProof::CnamePresent)
    );
    // The SOA bit: the child's record (RFC 5155 section 8.9).
    assert_eq!(
        ds("35mt", &[NS, SOA, RRSIG]),
        invalid(InvalidProof::DsFromChild)
    );
}

#[test]
fn rfc5155_b6_a_ds_proof_from_the_child_apex() {
    let zone = rfc5155_zone(1);
    assert_eq!(
        prove_no_ds(
            &n("example."),
            &n("example."),
            &pick3(&zone, &["0p9m"]),
            &cfg()
        ),
        invalid(InvalidProof::DsFromChild)
    );
}

#[test]
fn the_empty_non_terminal_record_is_not_a_delegation() {
    // RFC 6840 section 4.4: a matching record without NS is no unsigned delegation.
    let zone = rfc5155_zone(1);
    assert_eq!(
        prove_no_ds(
            &n("example."),
            &n("w.example."),
            &pick3(&zone, &["k8ud"]),
            &cfg()
        ),
        Denial::Proven(ProofKind::NoDelegation)
    );
}

#[test]
fn rfc5155_b4_a_wildcard_answer() {
    let zone = rfc5155_zone(1);
    let recs = pick3(&zone, &["q04j"]);
    // a.z.w.example with Labels 2: the next closer name is z.w.example, covered by q04j with Opt-Out.
    assert_eq!(
        prove_wildcard_answer(&n("example."), &n("a.z.w.example."), 2, &recs, &cfg()),
        Denial::OptOut(ProofKind::WildcardAnswer)
    );
    let plain = rfc5155_zone(0);
    assert_eq!(
        prove_wildcard_answer(
            &n("example."),
            &n("a.z.w.example."),
            2,
            &pick3(&plain, &["q04j"]),
            &cfg()
        ),
        Denial::Proven(ProofKind::WildcardAnswer)
    );
}

#[test]
fn a_wildcard_answer_is_refused_when_the_next_closer_name_has_a_record() {
    let plain = rfc5155_zone(0);
    let z = n("example.");
    let q = n("a.z.w.example.");
    // A record whose owner is the hash of z.w.example: the name exists.
    let exists = [nsec3(
        "qlu7gtfaeh0ek0c05ksfhdpbcgglbe03",
        "example.",
        (1, 0, 12),
        &SALT_5155,
        "r53bq7cc2uvmubfu5ocmm6pers9tk9en",
        &[A],
    )];
    assert_eq!(
        prove_wildcard_answer(&z, &q, 2, &exists, &cfg()),
        invalid(InvalidProof::NameExists)
    );
    // A record that does not cover it.
    assert_eq!(
        prove_wildcard_answer(&z, &q, 2, &pick3(&plain, &["r53b"]), &cfg()),
        invalid(InvalidProof::NotCovered)
    );
    assert_eq!(
        prove_wildcard_answer(&z, &q, 4, &pick3(&plain, &["q04j"]), &cfg()),
        invalid(InvalidProof::NotAWildcardExpansion)
    );
}

#[test]
fn rfc5155_b5_a_wildcard_no_data() {
    let zone = rfc5155_zone(1);
    let recs = pick3(&zone, &["k8ud", "q04j", "r53b"]);
    assert_eq!(
        deny("example.", "a.z.w.example.", AAAA, &recs),
        Denial::OptOut(ProofKind::WildcardNoData)
    );
    let plain = rfc5155_zone(0);
    let recs = pick3(&plain, &["k8ud", "q04j", "r53b"]);
    assert_eq!(
        deny("example.", "a.z.w.example.", AAAA, &recs),
        Denial::Proven(ProofKind::WildcardNoData)
    );
    // The wildcard has MX: that is an answer, not no data.
    assert_eq!(
        deny("example.", "a.z.w.example.", MX, &recs),
        invalid(InvalidProof::WildcardExists)
    );
    // The wildcard record has a CNAME.
    let cname = edit3(&recs, "r53b", |r| r.rdata.types = bitmap(&[CNAME, RRSIG]));
    assert_eq!(
        deny("example.", "a.z.w.example.", AAAA, &cname),
        invalid(InvalidProof::CnamePresent)
    );
}

#[test]
fn a_chain_wraps_at_the_last_record() {
    let zone = rfc5155_zone(0);
    // H(o.example) = ufc8... lies above the last owner t644...; H(example) = 0p9m... is the first record's.
    let recs = pick3(&zone, &["t644", "0p9m", "gjeq"]);
    assert_eq!(
        deny("example.", "o.example.", A, &recs),
        Denial::Proven(ProofKind::NxDomain)
    );
    // The same record covers the hashes below the first owner: a.c.x.w.example hashes to 06pj....
    let recs = pick3(&zone, &["t644", "0p9m", "b4um", "35mt"]);
    assert_eq!(
        deny("example.", "a.c.x.w.example.", A, &recs),
        Denial::Proven(ProofKind::NxDomain)
    );
    // A name that hashes to the first owner is matched by the first record, not covered by the last.
    assert_eq!(
        deny("example.", "example.", A, &pick3(&zone, &["t644", "0p9m"])),
        Denial::Proven(ProofKind::NoData)
    );
}

#[test]
fn a_ring_of_one_record_covers_everything_else() {
    let zone = "z.example.";
    let apex = "7ojs4mpsa2v8vj3v0a7sbsf1t47ifr13";
    // The hash of the apex under SHA-1, no iterations, no salt (see below), as the record's owner and its own next.
    let hash = dnskit::dnssec::denial::nsec3_hash(&n(zone), 1, 0, &[]).expect("SHA-1");
    let label = dnskit::dnssec::denial::base32hex_encode(&hash);
    assert_ne!(label, apex);
    let ring = [nsec3(
        &label,
        zone,
        (1, 0, 0),
        &[],
        &label,
        &[NS, SOA, RRSIG],
    )];
    assert_eq!(
        deny(zone, "nope.z.example.", A, &ring),
        // The wildcard `*.z.example` falls in the one gap as well.
        Denial::Proven(ProofKind::NxDomain)
    );
    assert_eq!(
        deny(zone, "z.example.", DS, &ring),
        invalid(InvalidProof::DsFromChild)
    );
}

#[test]
fn rfc7129_section_5_5_name_error() {
    // example.org with salt DEAD and two iterations: x.2.example.org does not exist, and its closest encloser is
    // example.org.
    let salt = [0xde, 0xad];
    let r = |label: &str, next: &str, types: &[u16]| {
        nsec3(label, "example.org.", (1, 0, 2), &salt, next, types)
    };
    let apex = r(
        "15bg9l6359f5ch23e34ddua6n1rihl9h",
        "1avvqn74sg75ukfvf25dgcethgq638ek",
        &[NS, SOA, RRSIG, DNSKEY, NSEC3PARAM],
    );
    let h = r(
        "1avvqn74sg75ukfvf25dgcethgq638ek",
        "75b9id679qqov6ldfhd8ocshsssb6jvq",
        &[],
    );
    let three = r(
        "75b9id679qqov6ldfhd8ocshsssb6jvq",
        "8555t7qegau7pjtksnbchg4td2m0jnpj",
        &[TXT, RRSIG],
    );
    let all = [apex.clone(), h, three.clone()];
    assert_eq!(
        deny("example.org.", "x.2.example.org.", TXT, &all),
        Denial::Proven(ProofKind::NxDomain)
    );
    // Without the record that denies the wildcard *.example.org (hash 2267..., between 1avv and 75b9).
    assert_eq!(
        deny(
            "example.org.",
            "x.2.example.org.",
            TXT,
            &[apex.clone(), three.clone()]
        ),
        invalid(InvalidProof::NoWildcardDenial)
    );
}

#[test]
fn rfc7129_section_5_6_one_record_cannot_stand_for_three() {
    // The record of 3.3 covers both x.2.example.org and *.2.example.org, but the wildcard to deny is at the closest
    // encloser: an attacker who sends it alone, or with the apex record, proves nothing. The next hashed owner name
    // is the corrected one of RFC 7129 erratum 9261.
    let salt = [0xde, 0xad];
    let r = |label: &str, next: &str, types: &[u16]| {
        nsec3(label, "example.org.", (1, 0, 2), &salt, next, types)
    };
    let three_three = r(
        "8555t7qegau7pjtksnbchg4td2m0jnpj",
        "117gercprcjgg8j04ev1ndrk8d1jt14k",
        &[TXT, RRSIG],
    );
    assert_eq!(
        deny(
            "example.org.",
            "x.2.example.org.",
            TXT,
            std::slice::from_ref(&three_three)
        ),
        invalid(InvalidProof::NoClosestEncloser)
    );
    let apex = r(
        "15bg9l6359f5ch23e34ddua6n1rihl9h",
        "1avvqn74sg75ukfvf25dgcethgq638ek",
        &[NS, SOA, RRSIG, DNSKEY, NSEC3PARAM],
    );
    assert_eq!(
        deny(
            "example.org.",
            "x.2.example.org.",
            TXT,
            &[apex, three_three]
        ),
        invalid(InvalidProof::NextCloserNotCovered)
    );
}

#[test]
fn nsec3_records_with_different_parameters_are_refused() {
    // RFC 5155 section 8.2: a validator may treat the response as bogus.
    let zone = rfc5155_zone(0);
    let recs = edit3(&pick3(&zone, &["0p9m", "b4um", "35mt"]), "b4um", |r| {
        r.rdata.salt = vec![];
    });
    assert_eq!(
        deny("example.", "a.c.x.w.example.", A, &recs),
        invalid(InvalidProof::MixedNsec3Parameters)
    );
    let recs = edit3(&pick3(&zone, &["0p9m", "b4um", "35mt"]), "35mt", |r| {
        r.rdata.iterations = 11;
    });
    assert_eq!(
        deny("example.", "a.c.x.w.example.", A, &recs),
        invalid(InvalidProof::MixedNsec3Parameters)
    );
}

#[test]
fn a_hash_with_the_wrong_salt_proves_nothing() {
    // Every record agrees on a salt that is not the one the zone hashed with: the hashes land elsewhere.
    let zone = rfc5155_zone(0);
    let mut recs = pick3(&zone, &["0p9m", "b4um", "35mt"]);
    for r in &mut recs {
        if let DenialRecord::Nsec3(x) = r {
            x.rdata.salt = vec![0xaa, 0xbb, 0xcc, 0xde];
        }
    }
    assert_eq!(
        deny("example.", "a.c.x.w.example.", A, &recs),
        invalid(InvalidProof::NoClosestEncloser)
    );
}

#[test]
fn too_many_iterations_are_insecure_before_any_hashing() {
    // RFC 9276 section 3.2.
    let zone = rfc5155_zone(0);
    let recs = pick3(&zone, &["0p9m", "b4um", "35mt"]);
    let mut strict = DenialConfig::default();
    strict.max_nsec3_iterations = 10;
    // No hash budget at all: the answer for the apex is given without spending any. Below the apex nothing can be tied
    // to the name without hashing, so it is refused (a delegation could hide a Secure child).
    strict.hash_budget = 0;
    assert_eq!(
        prove_denial(&n("example."), &n("example."), Type(A), &recs, &strict),
        Denial::IterationsTooHigh {
            iterations: 12,
            limit: 10
        }
    );
    assert_eq!(
        prove_denial(
            &n("example."),
            &n("a.c.x.w.example."),
            Type(A),
            &recs,
            &strict
        ),
        invalid(InvalidProof::UnaffordableBelowApex)
    );
    // The limit is inclusive.
    strict.max_nsec3_iterations = 12;
    strict.hash_budget = 1000;
    assert_eq!(
        prove_denial(
            &n("example."),
            &n("a.c.x.w.example."),
            Type(A),
            &recs,
            &strict
        ),
        Denial::Proven(ProofKind::NxDomain)
    );
    // The default limit is 50, and 65535 iterations are never computed.
    let huge = edit3(&recs, "0p9m", |r| r.rdata.iterations = u16::MAX);
    let huge: Vec<DenialRecord> = huge
        .into_iter()
        .map(|r| match r {
            DenialRecord::Nsec3(mut x) => {
                x.rdata.iterations = u16::MAX;
                DenialRecord::Nsec3(x)
            }
            other => other,
        })
        .collect();
    assert_eq!(
        deny("example.", "example.", A, &huge),
        Denial::IterationsTooHigh {
            iterations: u16::MAX,
            limit: 50
        }
    );
    assert_eq!(
        deny("example.", "a.c.x.w.example.", A, &huge),
        invalid(InvalidProof::UnaffordableBelowApex)
    );
    // A wildcard answer is below the apex by construction.
    assert_eq!(
        prove_wildcard_answer(&n("example."), &n("a.z.w.example."), 2, &huge, &cfg()),
        invalid(InvalidProof::UnaffordableBelowApex)
    );
}

#[test]
fn the_hash_budget_is_exact() {
    // The proof of B.1 hashes four names: a.c.x.w, c.x.w, x.w and *.x.w, each iterations + 1 = 13 invocations.
    let zone = rfc5155_zone(0);
    let recs = pick3(&zone, &["0p9m", "b4um", "35mt"]);
    let run = |budget: u32| {
        let mut c = DenialConfig::default();
        c.hash_budget = budget;
        prove_denial(&n("example."), &n("a.c.x.w.example."), Type(A), &recs, &c)
    };
    assert_eq!(run(52), Denial::Proven(ProofKind::NxDomain));
    assert_eq!(run(51), invalid(InvalidProof::HashBudget));
    assert_eq!(run(0), invalid(InvalidProof::HashBudget));
}

#[test]
fn a_deep_name_cannot_cost_more_than_the_budget() {
    // 120 labels below the zone and no closest encloser record: the walk stops when the budget does.
    let zone = rfc5155_zone(0);
    let recs = pick3(&zone, &["2t7b"]);
    let deep = format!("{}example.", "a.".repeat(120));
    let mut c = DenialConfig::default();
    c.hash_budget = 13 * 5;
    assert_eq!(
        prove_denial(&n("example."), &n(&deep), Type(A), &recs, &c),
        invalid(InvalidProof::HashBudget)
    );
    // With the default budget the walk runs to the apex and ends without a closest encloser.
    assert_eq!(
        deny("example.", &deep, A, &recs),
        invalid(InvalidProof::NoClosestEncloser)
    );
}

#[test]
fn records_that_cannot_be_used_are_ignored() {
    let zone = rfc5155_zone(0);
    let good = pick3(&zone, &["2t7b"]);
    let ns1 = "ns1.example.";
    // An unknown hash algorithm (RFC 5155 section 8.1): alone, nothing is left.
    let alg2 = edit3(&good, "2t7b", |r| r.rdata.hash_algorithm = 2);
    assert_eq!(
        deny("example.", ns1, MX, &alg2),
        invalid(InvalidProof::UnknownHashAlgorithm)
    );
    // Beside a good one it is ignored, not a parameter mismatch.
    let both = [alg2.clone(), good.clone()].concat();
    assert_eq!(
        deny("example.", ns1, MX, &both),
        Denial::Proven(ProofKind::NoData)
    );
    // Flags other than 0 and 1 (section 8.2).
    let flags2 = edit3(&good, "2t7b", |r| r.rdata.flags = 2);
    assert_eq!(
        deny("example.", ns1, MX, &flags2),
        invalid(InvalidProof::NoUsableRecords)
    );
    // Opt-Out on a matching record changes nothing about a no data answer.
    let opt = edit3(&good, "2t7b", |r| r.rdata.flags = 1);
    assert_eq!(
        deny("example.", ns1, MX, &opt),
        Denial::Proven(ProofKind::NoData)
    );
    // A next hash that is not a SHA-1 length.
    let short = edit3(&good, "2t7b", |r| {
        r.rdata.next_hashed.pop();
    });
    assert_eq!(
        deny("example.", ns1, MX, &short),
        invalid(InvalidProof::NoUsableRecords)
    );
    // An owner that is not one label below the zone, or not a hash.
    let deep = edit3(&good, "2t7b", |r| {
        r.owner = n("x.2t7b4g4vsa5smi47k61mv5bv1a22bojr.example.");
    });
    assert_eq!(
        deny("example.", ns1, MX, &deep),
        invalid(InvalidProof::NoUsableRecords)
    );
    let junk = edit3(&good, "2t7b", |r| r.owner = n("not-a-hash.example."));
    assert_eq!(
        deny("example.", ns1, MX, &junk),
        invalid(InvalidProof::NoUsableRecords)
    );
    let elsewhere = edit3(&good, "2t7b", |r| {
        r.owner = n("2t7b4g4vsa5smi47k61mv5bv1a22bojr.other.");
    });
    assert_eq!(
        deny("example.", ns1, MX, &elsewhere),
        invalid(InvalidProof::NoUsableRecords)
    );
}

#[test]
fn an_nsec3_whose_rrsig_says_wildcard_expansion_is_set_aside() {
    let zone = rfc5155_zone(0);
    let good = pick3(&zone, &["2t7b"]);
    let bad = edit3(&good, "2t7b", |r| r.rrsig_labels = 1);
    assert_eq!(
        deny("example.", "ns1.example.", MX, &bad),
        invalid(InvalidProof::RrsigLabels)
    );
}

#[test]
fn nsec_and_nsec3_records_do_not_mix() {
    let zone = rfc5155_zone(0);
    let mut recs = pick3(&zone, &["2t7b"]);
    recs.push(nsec("ns1.example.", "ns2.example.", &[A, RRSIG, NSEC]));
    assert_eq!(
        deny("example.", "ns1.example.", MX, &recs),
        invalid(InvalidProof::MixedFamilies)
    );
}

#[test]
fn compact_denial_with_nsec3() {
    // RFC 9824 section 4 and CD-5: parameters 1 0 0 -, the owner the hash of the name, the next hash plus one.
    let rec = nsec3(
        "h64kfa4p1acer2ebps9qsdk6dnp8b3jq",
        "example.com.",
        (1, 0, 0),
        &[],
        "h64kfa4p1acer2ebps9qsdk6dnp8b3jr",
        &[NXNAME],
    );
    assert_eq!(
        deny(
            "example.com.",
            "a.example.com.",
            A,
            std::slice::from_ref(&rec)
        ),
        Denial::Proven(ProofKind::CompactNxName)
    );
    // An empty non-terminal has an empty bit map.
    let ent = edit3(std::slice::from_ref(&rec), "h64k", |r| {
        r.rdata.types = bitmap(&[]);
    });
    assert_eq!(
        deny("example.com.", "a.example.com.", A, &ent),
        Denial::Proven(ProofKind::NoDataEmptyNonTerminal)
    );
}

#[test]
fn the_order_of_records_that_disagree_on_opt_out_does_not_decide_the_verdict() {
    // Two chains over the same names, one with the Opt-Out flag, both signed by the zone, are all in the response. The
    // record covering the next closer name used to be the first one that covered, so the same records were Secure in
    // one order and Insecure in the other. Opt-Out is the weaker claim and is the one a proof must be judged by.
    let plain = rfc5155_zone(0);
    let opt = rfc5155_zone(1);
    let mut config = cfg();
    config.max_records = 100;
    let verdict = |records: &[DenialRecord], qname: &str, qtype: u16| {
        prove_denial(&n("example."), &n(qname), Type(qtype), records, &config)
    };
    let mut one = plain.clone();
    one.extend(opt.iter().cloned());
    let mut two = opt;
    two.extend(plain);
    for (qname, qtype) in [("a.b.example.", 15), ("a.c.x.w.example.", 1)] {
        let a = verdict(&one, qname, qtype);
        let b = verdict(&two, qname, qtype);
        assert_eq!(a, b, "{qname}");
        assert!(matches!(a, Denial::OptOut(_)), "{qname}: {a:?}");
    }
    // Every rotation of the records agrees too.
    let all: Vec<DenialRecord> = one;
    let first = verdict(&all, "a.b.example.", 15);
    for by in 1..all.len() {
        let mut rotated = all.clone();
        rotated.rotate_left(by);
        assert_eq!(
            verdict(&rotated, "a.b.example.", 15),
            first,
            "rotated by {by}"
        );
    }
}

#[test]
fn a_ds_proof_that_cannot_be_hashed_is_refused_even_at_the_apex() {
    let recs = pick3(&rfc5155_zone(0), &["0p9m"]);
    let mut config = cfg();
    config.max_nsec3_iterations = 0;
    config.hash_budget = 5;
    assert_eq!(
        prove_no_ds(&n("example."), &n("example."), &recs, &config),
        Denial::Invalid(InvalidProof::HashBudget)
    );
}

#[test]
fn the_order_of_two_records_for_one_name_does_not_decide_the_verdict() {
    // ns1.example has an A record; a second signed record for the same hash says it has none.
    let one = pick3(&rfc5155_zone(0), &["2t7b"]);
    let other = edit3(&one, "2t7b", |r| r.rdata.types = bitmap(&[MX]));
    let verdict = |records: Vec<DenialRecord>| deny("example.", "ns1.example.", A, &records);
    let ab = verdict([one.clone(), other.clone()].concat());
    let ba = verdict([other, one].concat());
    assert_eq!(ab, ba);
}
