//! The validator against a stand-in for the denial proofs of stage 4, over the captured responses. What the stand-in
//! is told is recorded, so a test can check that the validator hands over only records whose signatures verified and
//! nothing else. Integration tests cannot do this: the trait is internal.

use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::wire::{Class, Header, Message, Name, Question, Rcode, Rdata, Record, Ttl, Type};

use crate::dnssec::common::capture::{CAPTURE_TIME, keys_of, message};
use crate::dnssec::common::net::{Net, secs, validator};
use crate::dnssec::proofs::{
    DenialFailure, DenialProofs, DsAbsence, NegativeKind, NegativeProof, NoProofs, VerifiedDenial,
    WildcardProof,
};
use crate::dnssec::records::Rrsig;
use crate::dnssec::validator::dname_substitute;
use crate::dnssec::{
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
        .find(crate::dnssec::Dnskey::is_sep)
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
) -> Result<crate::dnssec::Validated, ValidationError> {
    let mut validation = v.validate(n(qname), qtype, secs(0), CAPTURE_TIME).unwrap();
    net.run(v, &mut validation, secs(0)).0
}

fn bogus(r: Result<crate::dnssec::Validated, ValidationError>) -> BogusReason {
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

fn dname(owner: &str, target: &str, ttl: u32) -> Record {
    Record {
        name: n(owner),
        class: Class::IN,
        ttl: Ttl::from_wire(ttl),
        rdata: Rdata::Unknown {
            rtype: Type(39),
            data: n(target).as_wire().to_vec(),
        },
    }
}

fn cname(owner: &str, target: &str, ttl: u32) -> Record {
    Record {
        name: n(owner),
        class: Class::IN,
        ttl: Ttl::from_wire(ttl),
        rdata: Rdata::Cname(n(target)),
    }
}

fn a_rec(owner: &str, ip: [u8; 4]) -> Record {
    Record {
        name: n(owner),
        class: Class::IN,
        ttl: Ttl::from_wire(300),
        rdata: a(ip),
    }
}

/// A response to `qname`/`qtype` with these answers.
fn reply(qname: &str, qtype: Type, answers: Vec<Record>) -> Message {
    let mut m = unsigned_answer(qname, a([0; 4]), qtype);
    m.answers = answers;
    m
}

const NO_ANCHOR: Security = Security::Insecure(InsecureReason::NoTrustAnchor);

#[test]
fn a_dname_and_its_synthesised_cname_lead_to_the_target() {
    // RFC 6672 5.3.4.3, with the target's address in the same response (a recursive resolver's way).
    let mut net = Net::captured();
    net.put(&reply(
        "foo.bar.example.com",
        Type::A,
        vec![
            dname("bar.example.com", "bar.example.net", 300),
            cname("foo.bar.example.com", "foo.bar.example.net", 300),
            a_rec("foo.bar.example.net", [192, 0, 2, 1]),
        ],
    ));
    let mut v = validator(TrustAnchors::new());
    let got = ask(&mut net, &mut v, "foo.bar.example.com", Type::A).unwrap();
    assert_eq!(got.security, NO_ANCHOR);
    assert_eq!(got.kind, AnswerKind::Positive);
    assert_eq!(got.final_name, n("foo.bar.example.net"));
    let shown: Vec<_> = got.records.iter().map(Record::rtype).collect();
    assert_eq!(shown, vec![Type(39), Type::CNAME, Type::A]);
    assert_eq!(got.queries, 1);
}

#[test]
fn a_dname_without_its_cname_is_followed_by_a_query_for_the_derived_name() {
    let mut net = Net::captured();
    net.put(&reply(
        "foo.bar.example.com",
        Type::A,
        vec![dname("bar.example.com", "bar.example.net", 300)],
    ));
    net.put(&unsigned_answer(
        "foo.bar.example.net",
        a([192, 0, 2, 7]),
        Type::A,
    ));
    let mut v = validator(TrustAnchors::new());
    let got = ask(&mut net, &mut v, "foo.bar.example.com", Type::A).unwrap();
    assert_eq!(got.queries, 2);
    assert_eq!(got.final_name, n("foo.bar.example.net"));
    // The CNAME handed up is the one the DNAME implies.
    assert_eq!(got.records[1].rdata, Rdata::Cname(n("foo.bar.example.net")));
    assert_eq!(got.records[1].name, n("foo.bar.example.com"));
}

#[test]
fn a_cname_that_is_not_what_the_dname_implies_is_bogus() {
    // RFC 6672 5.3.4.3: "foo.bar.example.com CNAME bla.bla.example" is what an attacker would send.
    let mut net = Net::captured();
    net.put(&reply(
        "foo.bar.example.com",
        Type::A,
        vec![
            dname("bar.example.com", "bar.example.net", 300),
            cname("foo.bar.example.com", "bla.bla.example", 300),
            a_rec("bla.bla.example", [192, 0, 2, 1]),
        ],
    ));
    let mut v = validator(TrustAnchors::new());
    let r = ask(&mut net, &mut v, "foo.bar.example.com", Type::A);
    assert_eq!(
        bogus(r),
        BogusReason::DnameMismatch {
            owner: n("foo.bar.example.com")
        }
    );
}

#[test]
fn a_synthesised_cname_may_have_ttl_zero_or_the_dnames_and_not_more() {
    // RFC 6672 3.1: equal to the DNAME's, or zero from older servers, or lower in a cache; more is not synthesis.
    for (ttl, ok) in [(300, true), (0, true), (120, true), (301, false)] {
        let mut net = Net::captured();
        net.put(&reply(
            "foo.bar.example.com",
            Type::A,
            vec![
                dname("bar.example.com", "bar.example.net", 300),
                cname("foo.bar.example.com", "foo.bar.example.net", ttl),
                a_rec("foo.bar.example.net", [192, 0, 2, 1]),
            ],
        ));
        let mut v = validator(TrustAnchors::new());
        let r = ask(&mut net, &mut v, "foo.bar.example.com", Type::A);
        assert_eq!(r.is_ok(), ok, "ttl {ttl}: {r:?}");
    }
}

#[test]
fn the_owner_of_a_dname_is_not_redirected() {
    // RFC 6672 2.3: the A record at the owner is the answer; the DNAME beside it does not apply.
    let mut net = Net::captured();
    net.put(&reply(
        "bar.example.com",
        Type::A,
        vec![
            dname("bar.example.com", "bar.example.net", 300),
            a_rec("bar.example.com", [192, 0, 2, 1]),
        ],
    ));
    let mut v = validator(TrustAnchors::new());
    let got = ask(&mut net, &mut v, "bar.example.com", Type::A).unwrap();
    assert_eq!(got.final_name, n("bar.example.com"));
    assert_eq!(got.records.len(), 1);
    assert_eq!(got.queries, 1);
}

#[test]
fn a_dname_asked_for_at_its_owner_is_the_answer() {
    let mut net = Net::captured();
    net.put(&reply(
        "bar.example.com",
        Type(39),
        vec![dname("bar.example.com", "bar.example.net", 300)],
    ));
    let mut v = validator(TrustAnchors::new());
    let got = ask(&mut net, &mut v, "bar.example.com", Type(39)).unwrap();
    assert_eq!(got.final_name, n("bar.example.com"));
    assert_eq!(got.records.len(), 1);
}

#[test]
fn a_dname_repeated_with_two_ttls_has_the_lowest_in_either_order() {
    // RFC 2181 5.2: differing TTLs in an RRset are all taken as the lowest. A synthesised CNAME may not outlast that.
    for dname_ttls in [[300, 100], [100, 300]] {
        for (cname_ttl, accepted) in [(100, true), (200, false)] {
            let mut answers: Vec<Record> = dname_ttls
                .map(|ttl| dname("bar.example.com", "bar.example.net", ttl))
                .into();
            answers.push(cname(
                "foo.bar.example.com",
                "foo.bar.example.net",
                cname_ttl,
            ));
            answers.push(a_rec("foo.bar.example.net", [192, 0, 2, 1]));
            let mut net = Net::captured();
            net.put(&reply("foo.bar.example.com", Type::A, answers));
            let mut v = validator(TrustAnchors::new());
            let got = ask(&mut net, &mut v, "foo.bar.example.com", Type::A);
            if accepted {
                let got = got.unwrap();
                assert!(got.records.iter().all(|r| r.ttl.get() <= 100), "{got:?}");
            } else {
                assert!(
                    matches!(bogus(got), BogusReason::DnameMismatch { .. }),
                    "{dname_ttls:?}"
                );
            }
        }
    }
}

#[test]
fn a_record_below_a_dname_does_not_shadow_the_redirect() {
    // RFC 6672 2.4: data below a DNAME is occluded, so an A record the response adds at the name is not an answer.
    let mut net = Net::captured();
    net.put(&reply(
        "foo.bar.example.com",
        Type::A,
        vec![
            dname("bar.example.com", "bar.example.net", 300),
            a_rec("foo.bar.example.com", [6, 6, 6, 6]),
            a_rec("foo.bar.example.net", [192, 0, 2, 1]),
        ],
    ));
    let mut v = validator(TrustAnchors::new());
    let got = ask(&mut net, &mut v, "foo.bar.example.com", Type::A).unwrap();
    assert_eq!(got.final_name, n("foo.bar.example.net"));
    assert!(!got.records.iter().any(|r| r.rdata == a([6, 6, 6, 6])));
}

#[test]
fn a_substitution_over_255_octets_is_yxdomain_proved_by_the_dname() {
    // RFC 6672 2.2: the DNAME is the proof. A target of 250 octets and a first label over 5 octets overflow.
    let long = format!(
        "{}.{}.{}.{}.test",
        "a".repeat(60),
        "b".repeat(60),
        "c".repeat(60),
        "d".repeat(58)
    );
    assert!(n(&long).wire_len() <= 255);
    let mut net = Net::captured();
    net.put(&reply(
        "overflowing.bar.example.com",
        Type::A,
        vec![dname("bar.example.com", &long, 300)],
    ));
    let mut v = validator(TrustAnchors::new());
    let got = ask(&mut net, &mut v, "overflowing.bar.example.com", Type::A).unwrap();
    assert_eq!(got.kind, AnswerKind::YxDomain);
    assert_eq!(got.security, NO_ANCHOR);
    assert_eq!(got.records.len(), 1);
    assert_eq!(got.records[0].rtype(), Type(39));
}

#[test]
fn a_dname_that_points_back_into_its_own_tree_is_a_loop() {
    // RFC 6672 2.2, the "cyc" rows of Table 1.
    let mut net = Net::captured();
    net.put(&reply(
        "cyc.example.com",
        Type::A,
        vec![dname("example.com", "example.com", 300)],
    ));
    let mut v = validator(TrustAnchors::new());
    let r = ask(&mut net, &mut v, "cyc.example.com", Type::A);
    assert_eq!(bogus(r), BogusReason::CnameLoop);
}

#[test]
fn a_chain_of_dnames_counts_against_the_link_limit() {
    // d0.test -> d1.test -> ... each a DNAME for the next: nine links is one too many.
    let mut net = Net::captured();
    let mut answers = Vec::new();
    let mut name = "x.d0.test".to_string();
    for i in 0..9 {
        answers.push(dname(
            &format!("d{i}.test"),
            &format!("d{}.test", i + 1),
            300,
        ));
        name = format!("x.d{}.test", i + 1);
    }
    answers.push(a_rec(&name, [192, 0, 2, 1]));
    net.put(&reply("x.d0.test", Type::A, answers));
    let mut v = validator(TrustAnchors::new());
    let r = ask(&mut net, &mut v, "x.d0.test", Type::A);
    assert_eq!(bogus(r), BogusReason::Limit(LimitKind::CnameLinks));
}

#[test]
fn a_dname_chain_followed_through_cnames_keeps_every_link() {
    let mut net = Net::captured();
    net.put(&reply(
        "foo.bar.example.com",
        Type::A,
        vec![
            dname("bar.example.com", "bar.example.net", 300),
            cname("foo.bar.example.net", "alias.example.org", 300),
            a_rec("alias.example.org", [192, 0, 2, 1]),
        ],
    ));
    let mut v = validator(TrustAnchors::new());
    let got = ask(&mut net, &mut v, "foo.bar.example.com", Type::A).unwrap();
    assert_eq!(got.final_name, n("alias.example.org"));
    assert_eq!(got.records.len(), 4);
}

#[test]
fn a_dname_that_is_not_one_name_is_bogus() {
    let mut net = Net::captured();
    let mut bad = dname("bar.example.com", "bar.example.net", 300);
    bad.rdata = Rdata::Unknown {
        rtype: Type(39),
        data: vec![0xC0, 0x0C],
    };
    net.put(&reply("foo.bar.example.com", Type::A, vec![bad]));
    let mut v = validator(TrustAnchors::new());
    let r = ask(&mut net, &mut v, "foo.bar.example.com", Type::A);
    assert!(matches!(bogus(r), BogusReason::DnameMismatch { .. }));
}

#[test]
fn dname_substitution_follows_the_table_of_rfc_6672_2_2() {
    let sub =
        |q: &str, o: &str, t: &str| dname_substitute(&n(q), &n(o), &n(t)).map(|x| x.to_string());
    assert_eq!(
        sub("a.example.com", "example.com", "example.net").as_deref(),
        Some("a.example.net.")
    );
    assert_eq!(
        sub("a.b.example.com", "example.com", "example.net").as_deref(),
        Some("a.b.example.net.")
    );
    assert_eq!(
        sub("a.x.example.com", "x.example.com", "example.net").as_deref(),
        Some("a.example.net.")
    );
    assert_eq!(
        sub("a.example.com", "example.com", "y.example.net").as_deref(),
        Some("a.y.example.net.")
    );
    assert_eq!(
        sub("cyc.example.com", "example.com", "c.example.com").as_deref(),
        Some("cyc.c.example.com.")
    );
    assert_eq!(
        sub("shortloop.x.x", "x", ".").as_deref(),
        Some("shortloop.x.")
    );
    assert_eq!(sub("shortloop.x", "x", ".").as_deref(), Some("shortloop."));
}

#[test]
fn only_whole_labels_are_below_a_dname_owner() {
    // RFC 6672 2.2: "ab.example.com" does not match the owner "b.example.com".
    assert!(!crate::dnssec::names::below(
        &n("ab.example.com"),
        &n("b.example.com")
    ));
    assert!(crate::dnssec::names::below(
        &n("a.b.example.com"),
        &n("b.example.com")
    ));
}

/// ANY at debian.org built from three captured, signed RRsets.
fn any_debian() -> Message {
    let mut answers = Vec::new();
    for f in ["debian_a", "debian_dnskey", "debian_nsec3param"] {
        answers.extend(crate::dnssec::common::capture::answers(f));
    }
    reply("debian.org", Type::ANY, answers)
}

#[test]
fn every_rrset_in_an_any_answer_is_validated() {
    let mut net = Net::captured();
    net.put(&any_debian());
    let mut v = validator(ksk_anchor("debian.org", "debian_dnskey"));
    let got = ask(&mut net, &mut v, "debian.org", Type::ANY).unwrap();
    assert_eq!(got.security, Security::Secure);
    let kinds: Vec<_> = got.records.iter().map(Record::rtype).collect();
    assert!(kinds.contains(&Type::A) && kinds.contains(&types::DNSKEY));
    assert!(kinds.contains(&Type(51)), "NSEC3PARAM");
}

#[test]
fn one_bad_rrset_in_an_any_answer_makes_it_bogus() {
    // RFC 6840 4.2: all received RRsets must validate; here only the A RRset is changed.
    let mut m = any_debian();
    for r in &mut m.answers {
        if let Rdata::A(ip) = &mut r.rdata {
            *ip = Ipv4Addr::new(6, 6, 6, 6);
        }
    }
    let mut net = Net::captured();
    net.put(&m);
    let mut v = validator(ksk_anchor("debian.org", "debian_dnskey"));
    let r = ask(&mut net, &mut v, "debian.org", Type::ANY);
    assert!(matches!(
        bogus(r),
        BogusReason::SignatureInvalid { rtype: Type::A, .. }
    ));
}

#[test]
fn an_any_answer_is_the_weakest_of_its_rrsets() {
    // An unsigned RRset beside signed ones in a secure zone is not Secure and not accepted either.
    let mut m = any_debian();
    m.answers.retain(|r| {
        r.rtype() != types::RRSIG || {
            Rrsig::from_rdata(&r.rdata).is_ok_and(|s| s.type_covered != Type::A)
        }
    });
    let mut net = Net::captured();
    net.put(&m);
    let mut v = validator(ksk_anchor("debian.org", "debian_dnskey"));
    let r = ask(&mut net, &mut v, "debian.org", Type::ANY);
    assert!(r.is_err(), "{r:?}");
}

#[test]
fn an_any_below_a_dname_is_redirected_and_an_any_at_the_owner_is_not() {
    let mut net = Net::captured();
    net.put(&reply(
        "foo.bar.example.com",
        Type::ANY,
        vec![
            dname("bar.example.com", "bar.example.net", 300),
            cname("foo.bar.example.com", "foo.bar.example.net", 300),
        ],
    ));
    net.put(&reply(
        "foo.bar.example.net",
        Type::ANY,
        vec![
            a_rec("foo.bar.example.net", [192, 0, 2, 1]),
            Record {
                name: n("foo.bar.example.net"),
                class: Class::IN,
                ttl: Ttl::from_wire(300),
                rdata: Rdata::Txt(vec![b"x".to_vec()]),
            },
        ],
    ));
    net.put(&reply(
        "bar.example.com",
        Type::ANY,
        vec![
            dname("bar.example.com", "bar.example.net", 300),
            a_rec("bar.example.com", [192, 0, 2, 9]),
        ],
    ));
    let mut v = validator(TrustAnchors::new());
    let got = ask(&mut net, &mut v, "foo.bar.example.com", Type::ANY).unwrap();
    assert_eq!(got.final_name, n("foo.bar.example.net"));
    assert_eq!(got.records.len(), 4);
    let mut v = validator(TrustAnchors::new());
    let got = ask(&mut net, &mut v, "bar.example.com", Type::ANY).unwrap();
    assert_eq!(got.final_name, n("bar.example.com"));
    assert_eq!(got.records.len(), 2);
}

#[test]
fn nested_anchors_accept_any_success() {
    // A DNSKEY anchor at com that is wrong, and the root DS anchors: the chain from the root decides.
    let mut anchors = root_anchors();
    let wrong = keys_of("verisign_dnskey")
        .into_iter()
        .find(crate::dnssec::Dnskey::is_sep)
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
    let stub =
        crate::client::stub::StubResolver::new(crate::client::stub::Policy::default(), 1).unwrap();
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
