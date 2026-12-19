//! The validator against a stand-in for the denial proofs of stage 4, over the captured responses. What the stand-in
//! is told is recorded, so a test can check that the validator hands over only records whose signatures verified and
//! nothing else. Integration tests cannot do this: the trait is internal.

use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use dnskit::wire::{Class, Header, Message, Name, Question, Rcode, Rdata, Record, Ttl, Type};

use crate::common::capture::{CAPTURE_TIME, keys_of, message};
use crate::common::net::{Net, secs, validator};
use crate::proofs::{
    DenialFailure, DenialProofs, DsAbsence, NegativeKind, NegativeProof, NoProofs, VerifiedDenial,
    WildcardProof,
};
use crate::{
    AnswerKind, BogusReason, InsecureReason, LimitKind, Security, TrustAnchors, ValidationError,
    Validator, ValidatorConfig, root_anchors, types,
};

fn n(s: &str) -> Name {
    Name::from_dotted(s).unwrap()
}

#[derive(Debug, Clone)]
enum Call {
    Ds(Name, VerifiedDenial),
    Negative(Name, Type, VerifiedDenial),
    Wildcard(Name, u8, VerifiedDenial),
}

/// Answers every question as it was told to, and keeps what it was asked.
#[derive(Clone)]
struct Script {
    ds: Result<DsAbsence, DenialFailure>,
    negative: Result<NegativeProof, DenialFailure>,
    wildcard: Result<WildcardProof, DenialFailure>,
    calls: Arc<Mutex<Vec<Call>>>,
}

impl Script {
    fn new() -> Self {
        Self {
            ds: Ok(DsAbsence::InsecureDelegation),
            negative: Ok(NegativeProof {
                kind: NegativeKind::NoData,
                opt_out: false,
            }),
            wildcard: Ok(WildcardProof { opt_out: false }),
            calls: Arc::default(),
        }
    }

    fn calls(&self) -> Vec<Call> {
        self.calls.lock().unwrap().clone()
    }
}

impl DenialProofs for Script {
    fn prove_ds_absent(
        &self,
        name: &Name,
        proof: &VerifiedDenial,
    ) -> Result<DsAbsence, DenialFailure> {
        self.calls
            .lock()
            .unwrap()
            .push(Call::Ds(name.clone(), proof.clone()));
        self.ds.clone()
    }

    fn prove_negative(
        &self,
        qname: &Name,
        qtype: Type,
        proof: &VerifiedDenial,
    ) -> Result<NegativeProof, DenialFailure> {
        self.calls
            .lock()
            .unwrap()
            .push(Call::Negative(qname.clone(), qtype, proof.clone()));
        self.negative.clone()
    }

    fn prove_wildcard_expansion(
        &self,
        owner: &Name,
        rrsig_labels: u8,
        proof: &VerifiedDenial,
    ) -> Result<WildcardProof, DenialFailure> {
        self.calls
            .lock()
            .unwrap()
            .push(Call::Wildcard(owner.clone(), rrsig_labels, proof.clone()));
        self.wildcard.clone()
    }
}

fn with(anchors: TrustAnchors, script: &Script) -> Validator {
    validator(anchors).with_proofs(Box::new(script.clone()))
}

fn ksk_anchor(zone: &str, fixture: &str) -> TrustAnchors {
    let mut anchors = TrustAnchors::new();
    let ksk = keys_of(fixture)
        .into_iter()
        .find(crate::Dnskey::is_sep)
        .unwrap();
    anchors.push_dnskey(n(zone), ksk);
    anchors
}

/// An unsigned response of the kind a resolver gives for a name in an unsigned zone.
fn unsigned_answer(owner: &str, rdata: Rdata, qtype: Type) -> Message {
    Message {
        header: Header {
            qr: true,
            rd: true,
            ra: true,
            ..Header::default()
        },
        questions: vec![Question {
            name: n(owner),
            qtype,
            qclass: Class::IN,
        }],
        answers: vec![Record {
            name: n(owner),
            class: Class::IN,
            ttl: Ttl::from_wire(300),
            rdata,
        }],
        ..Message::default()
    }
}

fn ask(
    net: &mut Net,
    v: &mut Validator,
    qname: &str,
    qtype: Type,
) -> Result<crate::Validated, ValidationError> {
    let mut validation = v.validate(n(qname), qtype, secs(0), CAPTURE_TIME).unwrap();
    net.run(v, &mut validation, secs(0)).0
}

fn bogus(r: Result<crate::Validated, ValidationError>) -> BogusReason {
    match r {
        Err(ValidationError::Bogus(b)) => b,
        other => panic!("expected Bogus, got {other:?}"),
    }
}

fn a(ip: [u8; 4]) -> Rdata {
    Rdata::A(Ipv4Addr::from(ip))
}

#[test]
fn an_unsigned_answer_below_an_opt_out_span_is_insecure_not_secure() {
    let mut net = Net::captured();
    net.put(&unsigned_answer("google.com", a([192, 0, 2, 1]), Type::A));
    let script = Script {
        ds: Ok(DsAbsence::OptOut),
        ..Script::new()
    };
    let mut v = with(root_anchors(), &script);
    let got = ask(&mut net, &mut v, "google.com", Type::A).unwrap();
    assert_eq!(
        got.security,
        Security::Insecure(InsecureReason::OptOut {
            at: n("google.com")
        })
    );
    assert_eq!(got.records.len(), 1);
    // The validator walked from the root: DS com, DS google.com, DNSKEY . and DNSKEY com, after the answer.
    assert_eq!(got.queries, 5);
    let calls = script.calls();
    let [Call::Ds(name, proof)] = calls.as_slice() else {
        panic!("one DS proof");
    };
    assert_eq!(*name, n("google.com"));
    assert_eq!(proof.zone, n("com"));
    assert_eq!(proof.rcode_hint, Rcode::NOERROR);
    assert_eq!(proof.nsec3.len(), 2, "both Opt-Out NSEC3 records verified");
    assert_eq!(proof.nsec.len(), 0);
    assert!(proof.nsec3.iter().all(|r| r.nsec3.opt_out()));
}

#[test]
fn an_insecure_delegation_proof_makes_the_answer_insecure() {
    let mut net = Net::captured();
    net.put(&unsigned_answer("google.com", a([192, 0, 2, 1]), Type::A));
    let script = Script::new();
    let mut v = with(root_anchors(), &script);
    let got = ask(&mut net, &mut v, "google.com", Type::A).unwrap();
    assert_eq!(
        got.security,
        Security::Insecure(InsecureReason::InsecureDelegation {
            at: n("google.com")
        })
    );
}

#[test]
fn a_nec3_iteration_limit_is_the_zones_own_insecure_reason() {
    let mut net = Net::captured();
    net.put(&unsigned_answer("google.com", a([192, 0, 2, 1]), Type::A));
    let script = Script {
        ds: Err(DenialFailure::Insecure(InsecureReason::Nsec3Iterations)),
        ..Script::new()
    };
    let mut v = with(root_anchors(), &script);
    let got = ask(&mut net, &mut v, "google.com", Type::A).unwrap();
    assert_eq!(
        got.security,
        Security::Insecure(InsecureReason::Nsec3Iterations)
    );
}

#[test]
fn no_delegation_found_for_an_unsigned_answer_is_bogus() {
    let mut net = Net::captured();
    net.put(&unsigned_answer("google.com", a([192, 0, 2, 1]), Type::A));
    let script = Script {
        ds: Ok(DsAbsence::NoCut),
        ..Script::new()
    };
    let mut v = with(root_anchors(), &script);
    let r = ask(&mut net, &mut v, "google.com", Type::A);
    assert_eq!(
        bogus(r),
        BogusReason::UnsignedInSecureZone { zone: n("com") }
    );
}

#[test]
fn a_proof_that_fails_is_bogus_with_its_reason() {
    let mut net = Net::captured();
    net.put(&unsigned_answer("google.com", a([192, 0, 2, 1]), Type::A));
    let script = Script {
        ds: Err(DenialFailure::Bogus("the covering record is missing")),
        ..Script::new()
    };
    let mut v = with(root_anchors(), &script);
    let r = ask(&mut net, &mut v, "google.com", Type::A);
    assert_eq!(
        bogus(r),
        BogusReason::DenialProof {
            name: n("google.com"),
            detail: "the covering record is missing"
        }
    );
}

#[test]
fn the_denial_is_cut_down_to_the_records_whose_signatures_verify() {
    // Break the signature of one of the two NSEC3 records: the proof reaches the stand-in with the other alone.
    let mut net = Net::captured();
    let mut m = message("google_ds_insecure");
    let mut broken = false;
    for r in &mut m.authority {
        if let Rdata::Unknown { rtype, data } = &mut r.rdata {
            if *rtype == types::RRSIG && !broken && r.name.to_string().starts_with("s84b") {
                *data.last_mut().unwrap() ^= 0x55;
                broken = true;
            }
        }
    }
    assert!(broken);
    net.put(&m);
    net.put(&unsigned_answer("google.com", a([192, 0, 2, 1]), Type::A));
    let script = Script::new();
    let mut v = with(root_anchors(), &script);
    ask(&mut net, &mut v, "google.com", Type::A).unwrap();
    let calls = script.calls();
    let [Call::Ds(_, proof)] = calls.as_slice() else {
        panic!("one DS proof");
    };
    assert_eq!(proof.nsec3.len(), 1);
    assert!(proof.nsec3[0].owner.to_string().starts_with("ck0p"));
}

#[test]
fn a_denial_with_nothing_that_verifies_is_bogus_before_the_stand_in_is_asked() {
    let mut net = Net::captured();
    let mut m = message("google_ds_insecure");
    for r in &mut m.authority {
        if let Rdata::Unknown { rtype, data } = &mut r.rdata {
            if *rtype == types::RRSIG {
                *data.last_mut().unwrap() ^= 0x55;
            }
        }
    }
    net.put(&m);
    net.put(&unsigned_answer("google.com", a([192, 0, 2, 1]), Type::A));
    let script = Script::new();
    let mut v = with(root_anchors(), &script);
    let r = ask(&mut net, &mut v, "google.com", Type::A);
    // The SOA is among the broken signatures, which is a failure by itself.
    assert!(matches!(
        bogus(r),
        BogusReason::SignatureInvalid {
            rtype: Type::SOA,
            ..
        }
    ));
    assert!(script.calls().is_empty());
}

#[test]
fn an_nsec_proof_for_a_name_under_the_root_reaches_the_stand_in() {
    let mut net = Net::captured();
    net.put(&unsigned_answer("www.ao", a([192, 0, 2, 1]), Type::A));
    let script = Script::new();
    let mut v = with(root_anchors(), &script);
    let got = ask(&mut net, &mut v, "www.ao", Type::A).unwrap();
    assert_eq!(
        got.security,
        Security::Insecure(InsecureReason::InsecureDelegation { at: n("ao") })
    );
    assert_eq!(got.queries, 3, "the answer, DNSKEY . and DS ao");
    let calls = script.calls();
    let [Call::Ds(name, proof)] = calls.as_slice() else {
        panic!("one DS proof");
    };
    assert_eq!(*name, n("ao"));
    assert_eq!(proof.zone, Name::root());
    assert_eq!(proof.nsec.len(), 1);
    assert_eq!(proof.nsec[0].nsec.next, n("aol"));
}

#[test]
fn a_ds_answered_from_the_child_side_is_refused() {
    let mut net = Net::captured();
    net.put(&unsigned_answer(
        "www.example.com",
        a([192, 0, 2, 1]),
        Type::A,
    ));
    // DS example.com answered by example.com's own SOA, as a server at the child would.
    let mut ds = message("ao_ds_insecure");
    ds.questions[0].name = n("example.com");
    for r in &mut ds.authority {
        if r.rtype() == Type::SOA || r.rtype() == types::RRSIG {
            r.name = n("example.com");
        }
    }
    net.put(&ds);
    let script = Script::new();
    let mut v = with(root_anchors(), &script);
    let r = ask(&mut net, &mut v, "www.example.com", Type::A);
    assert_eq!(
        bogus(r),
        BogusReason::DsFromChildSide {
            zone: n("example.com")
        }
    );
    assert!(script.calls().is_empty());
}

#[test]
fn a_ds_answer_with_no_proof_at_all_is_stripped_dnssec() {
    let mut net = Net::captured();
    net.put(&unsigned_answer(
        "www.example.com",
        a([192, 0, 2, 1]),
        Type::A,
    ));
    let mut ds = message("ao_ds_insecure");
    ds.questions[0].name = n("example.com");
    ds.authority.clear();
    net.put(&ds);
    let script = Script::new();
    let mut v = with(root_anchors(), &script);
    let r = ask(&mut net, &mut v, "www.example.com", Type::A);
    assert_eq!(
        bogus(r),
        BogusReason::DnssecStripped {
            name: n("example.com")
        }
    );
}

#[test]
fn a_nodata_answer_is_proved_by_the_stand_in_from_verified_records() {
    let mut net = Net::captured();
    let script = Script::new();
    let mut v = with(ksk_anchor("isc.org", "isc_dnskey"), &script);
    let got = ask(&mut net, &mut v, "isc.org", Type::HINFO).unwrap();
    assert_eq!(got.kind, AnswerKind::NoData);
    assert_eq!(got.security, Security::Secure);
    assert_eq!(got.records.len(), 0);
    let calls = script.calls();
    let [Call::Negative(name, qtype, proof)] = calls.as_slice() else {
        panic!("one negative proof");
    };
    assert_eq!((name, *qtype), (&n("isc.org"), Type::HINFO));
    assert_eq!(proof.zone, n("isc.org"));
    assert_eq!(proof.nsec.len(), 1);
    assert_eq!(proof.nsec[0].nsec.next, n("_acme-challenge.isc.org"));
    // The negative TTL is the SOA's MINIMUM, 247 here, or less.
    assert!(got.ttl_cap > 0 && got.ttl_cap <= 7200);
}

#[test]
fn what_is_proved_not_the_response_code_decides_nodata_or_nxdomain() {
    let mut net = Net::captured();
    // The resolver says NXDOMAIN; the proof says the name exists with no such type.
    let script = Script::new();
    let mut v = with(ksk_anchor("isc.org", "isc_dnskey"), &script);
    let got = ask(&mut net, &mut v, "x7q9zz-nonexistent.isc.org", Type::A).unwrap();
    assert_eq!(got.kind, AnswerKind::NoData);
    let calls = script.calls();
    let [Call::Negative(_, _, proof)] = calls.as_slice() else {
        panic!("one negative proof");
    };
    assert_eq!(proof.rcode_hint, Rcode::NXDOMAIN);
    assert_eq!(proof.nsec.len(), 2);
    let script = Script {
        negative: Ok(NegativeProof {
            kind: NegativeKind::NxDomain,
            opt_out: false,
        }),
        ..Script::new()
    };
    let mut v = with(ksk_anchor("isc.org", "isc_dnskey"), &script);
    let got = ask(&mut net, &mut v, "x7q9zz-nonexistent.isc.org", Type::A).unwrap();
    assert_eq!(got.kind, AnswerKind::NxDomain);
}

#[test]
fn an_opt_out_denial_is_insecure() {
    let mut net = Net::captured();
    let script = Script {
        negative: Ok(NegativeProof {
            kind: NegativeKind::NxDomain,
            opt_out: true,
        }),
        ..Script::new()
    };
    let mut v = with(ksk_anchor("isc.org", "isc_dnskey"), &script);
    let got = ask(&mut net, &mut v, "x7q9zz-nonexistent.isc.org", Type::A).unwrap();
    assert_eq!(
        got.security,
        Security::Insecure(InsecureReason::OptOut {
            at: n("x7q9zz-nonexistent.isc.org")
        })
    );
}

#[test]
fn without_proofs_a_negative_answer_is_bogus() {
    let mut net = Net::captured();
    let mut v = validator(ksk_anchor("isc.org", "isc_dnskey")).with_proofs(Box::new(NoProofs));
    let r = ask(&mut net, &mut v, "isc.org", Type::HINFO);
    assert!(matches!(bogus(r), BogusReason::DenialProof { .. }));
}

#[test]
fn real_proofs_secure_the_captured_nsec_and_nsec3_denials() {
    // The denial proofs of stage 4 behind the validator, on responses captured from the real zones.
    let cases = [
        (
            "isc.org",
            "isc_dnskey",
            "isc.org",
            Type::HINFO,
            AnswerKind::NoData,
        ),
        (
            "isc.org",
            "isc_dnskey",
            "x7q9zz-nonexistent.isc.org",
            Type::A,
            AnswerKind::NxDomain,
        ),
        (
            "debian.org",
            "debian_dnskey",
            "debian.org",
            Type::HINFO,
            AnswerKind::NoData,
        ),
        (
            "debian.org",
            "debian_dnskey",
            "x7q9zz-nonexistent.debian.org",
            Type::A,
            AnswerKind::NxDomain,
        ),
    ];
    for (zone, keys, qname, qtype, kind) in cases {
        let mut net = Net::captured();
        let mut v = validator(ksk_anchor(zone, keys));
        let got = ask(&mut net, &mut v, qname, qtype)
            .unwrap_or_else(|e| panic!("{qname} {qtype:?}: {e:?}"));
        assert_eq!(got.security, Security::Secure, "{qname}");
        assert_eq!(got.kind, kind, "{qname}");
    }
}

#[test]
fn a_wildcard_answer_needs_the_stand_in_to_prove_no_closer_name() {
    let mut net = Net::captured();
    let script = Script::new();
    let mut v = with(ksk_anchor("dnsviz.net", "dnsviz_dnskey"), &script);
    let got = ask(&mut net, &mut v, "x7q9zz-nonexistent.dnsviz.net", Type::A).unwrap();
    assert_eq!(got.security, Security::Secure);
    assert_eq!(got.records.len(), 2);
    let calls = script.calls();
    let [Call::Wildcard(owner, labels, proof)] = calls.as_slice() else {
        panic!("one wildcard proof");
    };
    assert_eq!(*owner, n("x7q9zz-nonexistent.dnsviz.net"));
    assert_eq!(*labels, 2);
    assert_eq!(proof.nsec.len(), 1);
    assert_eq!(proof.nsec[0].owner, n("www.dnsviz.net"));
}

#[test]
fn a_wildcard_proof_that_fails_or_opts_out_is_not_secure() {
    let mut net = Net::captured();
    for (wildcard, expect) in [
        (
            Err(DenialFailure::Bogus("a closer name exists")),
            Err(BogusReason::WildcardWithoutProof),
        ),
        (
            Ok(WildcardProof { opt_out: true }),
            Ok(Security::Insecure(InsecureReason::OptOut {
                at: n("x7q9zz-nonexistent.dnsviz.net"),
            })),
        ),
        (
            Err(DenialFailure::Insecure(InsecureReason::Nsec3Iterations)),
            Ok(Security::Insecure(InsecureReason::Nsec3Iterations)),
        ),
    ] {
        let script = Script {
            wildcard,
            ..Script::new()
        };
        let mut v = with(ksk_anchor("dnsviz.net", "dnsviz_dnskey"), &script);
        let got = ask(&mut net, &mut v, "x7q9zz-nonexistent.dnsviz.net", Type::A);
        match expect {
            Ok(security) => assert_eq!(got.unwrap().security, security),
            Err(reason) => assert_eq!(bogus(got), reason),
        }
    }
}

#[test]
fn a_wildcard_answer_whose_proof_has_no_verified_record_is_bogus() {
    let mut net = Net::captured();
    let mut m = message("dnsviz_wildcard_cname");
    m.authority.clear();
    net.put(&m);
    let script = Script::new();
    let mut v = with(ksk_anchor("dnsviz.net", "dnsviz_dnskey"), &script);
    let r = ask(&mut net, &mut v, "x7q9zz-nonexistent.dnsviz.net", Type::A);
    assert_eq!(bogus(r), BogusReason::WildcardWithoutProof);
    assert!(script.calls().is_empty());
}

/// A response whose answer section is the CNAME chain `from -> ... -> to` and, when given, an A record at the end.
fn chain(links: usize, end: Option<&str>, qname: &str) -> Message {
    let names: Vec<String> = (0..=links).map(|i| format!("c{i}.example.test")).collect();
    let mut m = unsigned_answer(qname, a([192, 0, 2, 9]), Type::A);
    m.answers.clear();
    let mut owner = n(qname);
    for next in names.iter().skip(1).take(links) {
        m.answers.push(Record {
            name: owner,
            class: Class::IN,
            ttl: Ttl::from_wire(300),
            rdata: Rdata::Cname(n(next)),
        });
        owner = n(next);
    }
    if let Some(end) = end {
        m.answers.push(Record {
            name: n(end),
            class: Class::IN,
            ttl: Ttl::from_wire(300),
            rdata: a([192, 0, 2, 9]),
        });
    }
    m
}

#[test]
fn a_cname_chain_may_have_eight_links_and_not_nine() {
    let mut net = Net::captured();
    let eight = chain(8, Some("c8.example.test"), "c0.example.test");
    net.put(&eight);
    let mut v = validator(TrustAnchors::new());
    let got = ask(&mut net, &mut v, "c0.example.test", Type::A).unwrap();
    assert_eq!(got.records.len(), 9);
    assert_eq!(got.final_name, n("c8.example.test"));
    assert_eq!(
        got.security,
        Security::Insecure(InsecureReason::NoTrustAnchor)
    );
    let nine = chain(9, Some("c9.example.test"), "c0.example.test");
    net.put(&nine);
    let mut v = validator(TrustAnchors::new());
    let r = ask(&mut net, &mut v, "c0.example.test", Type::A);
    assert_eq!(bogus(r), BogusReason::Limit(LimitKind::CnameLinks));
}

#[test]
fn a_cname_loop_is_bogus() {
    let mut net = Net::captured();
    let mut m = chain(2, None, "c0.example.test");
    m.answers.push(Record {
        name: n("c2.example.test"),
        class: Class::IN,
        ttl: Ttl::from_wire(300),
        rdata: Rdata::Cname(n("c0.example.test")),
    });
    net.put(&m);
    let mut v = validator(TrustAnchors::new());
    let r = ask(&mut net, &mut v, "c0.example.test", Type::A);
    assert_eq!(bogus(r), BogusReason::CnameLoop);
}

#[test]
fn a_cname_chain_the_resolver_cut_short_is_followed_with_a_new_query() {
    let mut net = Net::captured();
    net.put(&chain(1, None, "c0.example.test"));
    net.put(&unsigned_answer(
        "c1.example.test",
        a([192, 0, 2, 7]),
        Type::A,
    ));
    let mut v = validator(TrustAnchors::new());
    let got = ask(&mut net, &mut v, "c0.example.test", Type::A).unwrap();
    assert_eq!(got.records.len(), 2);
    assert_eq!(got.queries, 2);
}

#[test]
fn a_dname_is_refused_not_passed() {
    let mut net = Net::captured();
    let mut m = chain(1, Some("c1.other.test"), "www.example.test");
    m.answers.insert(
        0,
        Record {
            name: n("example.test"),
            class: Class::IN,
            ttl: Ttl::from_wire(300),
            rdata: Rdata::Unknown {
                rtype: Type(39),
                data: n("other.test").as_wire().to_vec(),
            },
        },
    );
    net.put(&m);
    let mut v = validator(TrustAnchors::new());
    let r = ask(&mut net, &mut v, "www.example.test", Type::A);
    assert_eq!(bogus(r), BogusReason::DnameUnsupported);
}

#[test]
fn nested_anchors_accept_any_success() {
    // A DNSKEY anchor at com that is wrong, and the root DS anchors: the chain from the root decides.
    let mut anchors = root_anchors();
    let wrong = keys_of("verisign_dnskey")
        .into_iter()
        .find(crate::Dnskey::is_sep)
        .unwrap();
    anchors.push_dnskey(n("com"), wrong.clone());
    let mut net = Net::captured();
    let mut v = validator(anchors);
    let got = ask(&mut net, &mut v, "example.com", types::DNSKEY).unwrap();
    assert_eq!(got.security, Security::Secure);
    // With only the wrong anchor there is no other path, and the zone is Bogus.
    let mut only = TrustAnchors::new();
    only.push_dnskey(n("com"), wrong);
    let mut v = validator(only);
    let r = ask(&mut net, &mut v, "example.com", types::DNSKEY);
    assert!(matches!(bogus(r), BogusReason::DnskeyUntrusted { .. }));
}

#[test]
fn an_unsigned_answer_under_an_anchored_zone_with_only_the_root_unanchored_is_insecure() {
    // No anchor above or at the name: Insecure, with no query beyond the answer.
    let mut net = Net::captured();
    net.put(&unsigned_answer(
        "www.example.test",
        a([192, 0, 2, 1]),
        Type::A,
    ));
    let mut v = validator(ksk_anchor("com", "com_dnskey"));
    let got = ask(&mut net, &mut v, "www.example.test", Type::A).unwrap();
    assert_eq!(
        got.security,
        Security::Insecure(InsecureReason::NoTrustAnchor)
    );
    assert_eq!(got.queries, 1);
}

#[test]
fn the_failure_memory_is_configurable() {
    let mut net = Net::captured();
    let config = ValidatorConfig {
        failure_first: Duration::from_secs(60),
        ..ValidatorConfig::default()
    };
    let stub = dnskit::client::stub::StubResolver::new(dnskit::client::stub::Policy::default(), 1)
        .unwrap();
    let mut v = Validator::new(stub, root_anchors(), config).unwrap();
    let mut validation = v
        .validate(n("dnssec-failed.org"), Type::A, secs(0), CAPTURE_TIME)
        .unwrap();
    assert!(net.run(&mut v, &mut validation, secs(0)).0.is_err());
    let mut validation = v
        .validate(n("dnssec-failed.org"), Type::A, secs(59), CAPTURE_TIME + 59)
        .unwrap();
    let (r, _) = net.run(&mut v, &mut validation, secs(59));
    assert!(matches!(bogus(r), BogusReason::Remembered(_)));
}

#[test]
fn real_proofs_secure_a_wildcard_answer_and_make_opt_out_insecure() {
    let mut net = Net::captured();
    let mut v = validator(ksk_anchor("dnsviz.net", "dnsviz_dnskey"));
    let got = ask(&mut net, &mut v, "x7q9zz-nonexistent.dnsviz.net", Type::A).unwrap();
    assert_eq!(got.security, Security::Secure);
    // com's NSEC3 records are Opt-Out: a name that does not exist under an Opt-Out span is not Secure (RFC 5155 9.2).
    let mut net = Net::captured();
    let mut v = validator(ksk_anchor("com", "com_dnskey"));
    let got = ask(&mut net, &mut v, "x7q9zz-nonexistent.com", Type::A).unwrap();
    assert!(
        matches!(got.security, Security::Insecure(_)),
        "{:?}",
        got.security
    );
    assert_eq!(got.kind, AnswerKind::NxDomain);
}

#[test]
fn real_proofs_refuse_a_denial_with_a_record_missing() {
    // Take away the NSEC3 record that covers the next closer name: what is left proves nothing.
    let mut net = Net::captured();
    let mut v = validator(ksk_anchor("debian.org", "debian_dnskey"));
    let name = "x7q9zz-nonexistent.debian.org";
    // Untouched, the same denial is Secure, so the refusal below is the missing record's doing.
    let whole = ask(&mut net, &mut v, name, Type::A).unwrap();
    assert_eq!(whole.security, Security::Secure);
    v.forget();
    let mut m = Message::decode(&net.answer_for(name, Type::A)).unwrap();
    let before = m
        .authority
        .iter()
        .filter(|r| r.rtype() == types::NSEC3)
        .count();
    let at = m
        .authority
        .iter()
        .position(|r| r.rtype() == types::NSEC3)
        .unwrap();
    m.authority.remove(at);
    net.put(&m);
    let r = ask(&mut net, &mut v, name, Type::A);
    assert!(before >= 2, "the capture carries several NSEC3 records");
    assert!(matches!(bogus(r), BogusReason::DenialProof { .. }));
}
