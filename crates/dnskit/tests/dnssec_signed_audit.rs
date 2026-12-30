//! Cases found by auditing the validator, each pinned at the value the code gives and, where there is one, the RFC
//! that says so: wildcard owners and the RRSIG Labels field, where the NSEC3 iteration count turns a proof from
//! Secure to Insecure to Bogus, Opt-Out through the validator, trust anchors at the root and at a child, and a Unix
//! clock that goes back over cached keys. Zones are made by the test signer; time is virtual.

#![cfg(feature = "dnssec")]

#[path = "dnssec_common/mod.rs"]
mod common;

use common::name;
use common::net::{Net, secs, validator, validator_with};
use common::signer::{
    Alg, Chain, SIGN_NOW, SignOpts, World, ZoneBuilder, anchor_dnskey, ask, edit_rrsigs, message,
    replace_rrsig,
};
use dnskit::dnssec::{
    AnswerKind, BogusReason, InsecureReason, KeyTrustFailure, Security, SignatureProblem,
    TrustAnchors, Validated, ValidationError, Validator, ValidatorConfig, types,
};
use dnskit::wire::{Message, Name, Rcode, Record, Type};

type Answer = Result<Validated, ValidationError>;

fn bogus(r: Answer) -> BogusReason {
    match r {
        Err(ValidationError::Bogus(b)) => b,
        other => panic!("expected Bogus, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Wildcard owners and the Labels field (RFC 4035 5.3.1 and 5.3.2, RFC 4034 3.1.3)

fn wild_world() -> World {
    let ex = ZoneBuilder::new("ex", Alg::EcdsaP256, 31)
        .a("www.ex", [192, 0, 2, 1])
        .a("*.w.ex", [192, 0, 2, 9])
        .build();
    World::new().with(ex)
}

const WILD_QUESTIONS: [&str; 3] = ["*.q.w.ex", "q.w.ex", "*.w.ex"];

fn rename_answers(m: &mut Message, to: &str) {
    let to = name(to);
    m.questions[0].name = to.clone();
    for r in &mut m.answers {
        r.name = to.clone();
    }
}

#[test]
fn the_wildcard_record_itself_and_an_honest_expansion_below_it_are_secure() {
    let w = wild_world();
    let mut net = w.net(&WILD_QUESTIONS);
    let mut v = validator(anchor_dnskey(w.zone("ex")));
    // The literal wildcard name asked as a question, and a name that is itself `*.q.w.ex`, a wildcard label under a
    // name that exists only as an empty non-terminal: both are expansions of `*.w.ex` with the proof.
    for q in ["*.w.ex", "*.q.w.ex"] {
        let got = ask(&mut net, &mut v, q, Type::A, SIGN_NOW).unwrap();
        assert_eq!(got.security, Security::Secure, "{q}");
    }
}

#[test]
fn a_wildcard_rrset_replayed_under_another_owner_without_the_proof_is_bogus() {
    let w = wild_world();
    let mut net = w.net(&WILD_QUESTIONS);
    let mut m = message(&net, "*.w.ex", Type::A);
    rename_answers(&mut m, "*.q.w.ex");
    m.authority.clear();
    net.put(&m);
    let mut v = validator(anchor_dnskey(w.zone("ex")));
    let r = ask(&mut net, &mut v, "*.q.w.ex", Type::A, SIGN_NOW);
    assert_eq!(bogus(r), BogusReason::WildcardWithoutProof);
}

#[test]
fn a_forged_signature_on_an_expansion_with_a_wildcard_owner_is_bogus() {
    let w = wild_world();
    let mut net = w.net(&WILD_QUESTIONS);
    let mut m = message(&net, "*.q.w.ex", Type::A);
    edit_rrsigs(&mut m.answers, Type::A, |s| {
        let last = s.signature.len() - 1;
        s.signature[last] ^= 1;
    });
    net.put(&m);
    let mut v = validator(anchor_dnskey(w.zone("ex")));
    let r = ask(&mut net, &mut v, "*.q.w.ex", Type::A, SIGN_NOW);
    assert!(matches!(bogus(r), BogusReason::SignatureInvalid { .. }));
}

#[test]
fn a_zone_key_signature_over_a_wildcard_owner_with_each_labels_value() {
    // `*.w.ex` has three labels counting the `*` and two not counting it. RFC 4035 5.3.1 only asks that the owner's
    // label count be at least the Labels field, so Labels 3 and 2 are not expansions and the record is Secure as it
    // stands (3 is a signer that counted the `*`, which RFC 4034 3.1.3 forbids it to do; the check is on the owner
    // being at least as long, and it is). Labels 1 and 0 say the owner was expanded from a shorter wildcard, which
    // takes the proof the message does not carry.
    let w = wild_world();
    for (labels, want) in [
        (3u8, None),
        (2, None),
        (1, Some(BogusReason::WildcardWithoutProof)),
        (0, Some(BogusReason::WildcardWithoutProof)),
    ] {
        let mut net = w.net(&WILD_QUESTIONS);
        let zone = w.zone("ex");
        let recs = zone.records("*.w.ex", Type::A);
        let sig = zone.sign(
            &recs,
            &SignOpts {
                labels: Some(labels),
                ..SignOpts::new(SIGN_NOW - 1000, SIGN_NOW + 1000)
            },
        );
        let mut m = message(&net, "*.w.ex", Type::A);
        replace_rrsig(&mut m.answers, &name("*.w.ex"), Type::A, sig);
        net.put(&m);
        let mut v = validator(anchor_dnskey(zone));
        let r = ask(&mut net, &mut v, "*.w.ex", Type::A, SIGN_NOW);
        match want {
            None => assert_eq!(r.unwrap().security, Security::Secure, "Labels {labels}"),
            Some(reason) => assert_eq!(bogus(r), reason, "Labels {labels}"),
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// The NSEC3 iteration count against the validator's limits (RFC 9276 3.2, RFC 5155 10.3 as it updates)
//
// The line the design draws (docs/dnssec-design.md, owner decisions, "NSEC3 iterations"): up to
// `DenialConfig::max_nsec3_iterations` (50) a proof is checked and the answer is Secure; above it a proof that
// verifies is Insecure(Nsec3Iterations), which RFC 9276 3.2 permits once the NSEC3 signature has verified; and a
// proof that costs more SHA-1 invocations than `DenialConfig::hash_budget` (16384) is not computed. Where the count is
// beyond what can be hashed the answer is refused rather than called Insecure, since nothing ties the record to the
// name (tests/dnssec_signed_nsec3_unaffordable.rs says why). The numbers below are where the code draws these lines.

fn nsec3_zone(iterations: u16) -> World {
    let ex = ZoneBuilder::new("ex", Alg::EcdsaP256, 31)
        .chain(Chain::nsec3(iterations, &[0x5a]))
        .a("www.ex", [192, 0, 2, 1])
        .a("*.w.ex", [192, 0, 2, 9])
        .build();
    World::new().with(ex)
}

fn nsec3_ask(iterations: u16, qname: &str) -> Answer {
    let w = nsec3_zone(iterations);
    let mut net = w.net(&["a.w.ex", "nx.ex"]);
    let mut v = validator(anchor_dnskey(w.zone("ex")));
    ask(&mut net, &mut v, qname, Type::A, SIGN_NOW)
}

#[test]
fn a_wildcard_answer_is_secure_to_50_iterations_insecure_to_16383_and_refused_from_16384() {
    for iterations in [0u16, 50] {
        let got = nsec3_ask(iterations, "a.w.ex").unwrap();
        assert_eq!(got.security, Security::Secure, "{iterations}");
    }
    for iterations in [51u16, 200, 16_382, 16_383] {
        let got = nsec3_ask(iterations, "a.w.ex").unwrap();
        assert_eq!(
            got.security,
            Security::Insecure(InsecureReason::Nsec3Iterations),
            "{iterations}"
        );
    }
    for iterations in [16_384u16, 16_385, 20_000] {
        let r = nsec3_ask(iterations, "a.w.ex");
        assert_eq!(bogus(r), BogusReason::WildcardWithoutProof, "{iterations}");
    }
}

#[test]
fn a_name_error_is_insecure_to_5460_iterations_and_refused_from_5461() {
    // The proof for `nx.ex` hashes three names (the closest encloser, the next closer name and the wildcard), each
    // `iterations + 1` times: 3 * 5461 = 16383 fits the budget of 16384, 3 * 5462 does not.
    for iterations in [51u16, 200, 5_460] {
        let got = nsec3_ask(iterations, "nx.ex").unwrap();
        assert_eq!(got.kind, AnswerKind::NxDomain, "{iterations}");
        assert_eq!(
            got.security,
            Security::Insecure(InsecureReason::Nsec3Iterations),
            "{iterations}"
        );
    }
    for iterations in [5_461u16, 16_383, 20_000] {
        let r = nsec3_ask(iterations, "nx.ex");
        assert!(
            matches!(bogus(r), BogusReason::DenialProof { .. }),
            "{iterations}"
        );
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Opt-Out through the validator (RFC 5155 section 6, 8.4 and 8.9)

fn opt_out_zone(opt_out: bool) -> World {
    let chain = if opt_out {
        Chain::nsec3_opt_out(0, &[0x5a])
    } else {
        Chain::nsec3(0, &[0x5a])
    };
    let ex = ZoneBuilder::new("ex", Alg::EcdsaP256, 31)
        .chain(chain)
        .a("www.ex", [192, 0, 2, 1])
        .a("mail.ex", [192, 0, 2, 2])
        .a("zz.ex", [192, 0, 2, 3])
        .build();
    World::new().with(ex)
}

/// The honest answer for `nx.ex`, and the owners of its NSEC3 records.
fn honest_denial(w: &World) -> (Message, Vec<Name>) {
    let net = w.net(&["nx.ex"]);
    let m = message(&net, "nx.ex", Type::A);
    let owners = m
        .authority
        .iter()
        .filter(|r| r.rtype() == types::NSEC3)
        .map(|r| r.name.clone())
        .collect();
    (m, owners)
}

/// `m` with the NSEC3 at `owner` and its RRSIG removed, and the response code `rcode`.
fn without(m: &Message, owner: &Name, rcode: Rcode) -> Message {
    let mut m = m.clone();
    m.header.rcode = rcode;
    m.authority.retain(|r: &Record| {
        !(r.name == *owner && (r.rtype() == types::NSEC3 || r.rtype() == types::RRSIG))
    });
    m
}

fn put_and_ask(w: &World, m: &Message) -> Answer {
    let mut net = w.net(&["nx.ex"]);
    net.put(m);
    let mut v = validator(anchor_dnskey(w.zone("ex")));
    ask(&mut net, &mut v, "nx.ex", Type::A, SIGN_NOW)
}

#[test]
fn an_opt_out_name_error_is_insecure_and_never_secure() {
    let w = opt_out_zone(true);
    let (m, owners) = honest_denial(&w);
    assert_eq!(owners.len(), 3);
    let got = put_and_ask(&w, &m).unwrap();
    assert_eq!(got.kind, AnswerKind::NxDomain);
    assert_eq!(
        got.security,
        Security::Insecure(InsecureReason::OptOut { at: name("nx.ex") })
    );
}

#[test]
fn an_opt_out_denial_missing_the_record_for_the_closest_encloser_or_the_next_closer_name_is_bogus()
{
    let w = opt_out_zone(true);
    let (m, owners) = honest_denial(&w);
    // The owners are in the order the signer made them: the closest encloser, then the cover of the next closer name,
    // then the wildcard's.
    for (owner, detail) in [
        (&owners[0], "no closest encloser is proved"),
        (
            &owners[1],
            "the name below the closest encloser is not covered",
        ),
    ] {
        for rcode in [Rcode::NOERROR, Rcode::NXDOMAIN] {
            let r = put_and_ask(&w, &without(&m, owner, rcode));
            assert_eq!(
                bogus(r),
                BogusReason::DenialProof {
                    name: name("nx.ex"),
                    detail
                },
                "{owner} {rcode:?}"
            );
        }
    }
}

#[test]
fn an_opt_out_name_error_without_the_wildcard_record_is_bogus() {
    // RFC 5155 8.4: a validator of a name error MUST verify that an NSEC3 covers the wildcard at the closest encloser.
    // Opt-Out on the cover of the next closer name does not lift that; the response code NXDOMAIN makes it a name error.
    let w = opt_out_zone(true);
    let (m, owners) = honest_denial(&w);
    let r = put_and_ask(&w, &without(&m, &owners[2], Rcode::NXDOMAIN));
    assert_eq!(
        bogus(r),
        BogusReason::DenialProof {
            name: name("nx.ex"),
            detail: "the wildcard at the closest encloser is not denied"
        }
    );
}

#[test]
fn an_opt_out_no_data_without_the_wildcard_record_is_insecure_no_data_not_secure() {
    // Erratum 3441 of RFC 5155 (7.2.3, 8.5): the no data answer for an empty non-terminal derived from an insecure
    // delegation under an Opt-Out span carries the closest provable encloser proof and the Opt-Out cover, and no
    // wildcard record. Never Secure.
    let w = opt_out_zone(true);
    let (m, owners) = honest_denial(&w);
    let got = put_and_ask(&w, &without(&m, &owners[2], Rcode::NOERROR)).unwrap();
    assert_eq!(got.kind, AnswerKind::NoData);
    assert_eq!(
        got.security,
        Security::Insecure(InsecureReason::OptOut { at: name("nx.ex") })
    );
}

#[test]
fn the_wildcard_record_of_an_opt_out_name_error_may_be_waived_by_configuration() {
    // `DenialConfig::name_error_needs_wildcard_proof` off: the looser reading, Insecure no data, never Secure.
    let w = opt_out_zone(true);
    let (m, owners) = honest_denial(&w);
    let mut net = w.net(&["nx.ex"]);
    net.put(&without(&m, &owners[2], Rcode::NXDOMAIN));
    let mut config = ValidatorConfig::default();
    config.denial.name_error_needs_wildcard_proof = false;
    let mut v = validator_with(anchor_dnskey(w.zone("ex")), config);
    let got = ask(&mut net, &mut v, "nx.ex", Type::A, SIGN_NOW).unwrap();
    assert_eq!(got.kind, AnswerKind::NoData);
    assert_eq!(
        got.security,
        Security::Insecure(InsecureReason::OptOut { at: name("nx.ex") })
    );
}

#[test]
fn without_opt_out_the_same_missing_wildcard_record_is_bogus() {
    let w = opt_out_zone(false);
    let (m, owners) = honest_denial(&w);
    let r = put_and_ask(&w, &without(&m, &owners[2], Rcode::NOERROR));
    assert_eq!(
        bogus(r),
        BogusReason::DenialProof {
            name: name("nx.ex"),
            detail: "the wildcard at the closest encloser is not denied"
        }
    );
}

// ---------------------------------------------------------------------------------------------------------------
// Trust anchors at the root and at a child

fn four_zones() -> World {
    let sub = ZoneBuilder::new("sub.ex.net", Alg::EcdsaP256, 62)
        .a("www.sub.ex.net", [192, 0, 2, 9])
        .build();
    let ex = ZoneBuilder::new("ex.net", Alg::EcdsaP256, 61)
        .a("www.ex.net", [192, 0, 2, 1])
        .delegate(&sub)
        .build();
    let net = ZoneBuilder::new("net", Alg::EcdsaP384, 60)
        .delegate(&ex)
        .build();
    let root = ZoneBuilder::new(".", Alg::Ed25519, 59)
        .delegate(&net)
        .build();
    World::new().with(root).with(net).with(ex).with(sub)
}

fn root_and_child(w: &World, child_anchor_from: &str) -> TrustAnchors {
    let mut a = TrustAnchors::new();
    a.push_dnskey(name("."), w.zone(".").ksk_dnskey());
    a.push_dnskey(name("ex.net"), w.zone(child_anchor_from).ksk_dnskey());
    a
}

#[test]
fn anchors_at_the_root_and_at_a_child_both_validate_below_the_child() {
    let w = four_zones();
    let mut net = w.net(&[]);
    let mut v = validator(root_and_child(&w, "ex.net"));
    for q in ["www.ex.net", "www.sub.ex.net"] {
        let got = ask(&mut net, &mut v, q, Type::A, SIGN_NOW).unwrap();
        assert_eq!(got.security, Security::Secure, "{q}");
    }
}

#[test]
fn a_wrong_key_at_the_child_anchor_does_not_cost_the_chain_from_the_root() {
    // The anchor at `ex.net.` is another zone's key, which `ex.net.` does not present; the root anchor still
    // authenticates the chain down to it (any anchor that succeeds is enough: tests/dnssec_chain.rs).
    let w = four_zones();
    let mut net = w.net(&[]);
    let mut v = validator(root_and_child(&w, "sub.ex.net"));
    let got = ask(&mut net, &mut v, "www.sub.ex.net", Type::A, SIGN_NOW).unwrap();
    assert_eq!(got.security, Security::Secure);
}

#[test]
fn data_signed_by_a_zone_above_the_child_anchor_is_bogus_but_is_secure_under_the_root_anchor_alone()
{
    // The root's key signs the address of `www.ex.net.`: the root is above the anchor at `ex.net.`, outside what that
    // anchor vouches for, so with it the signer is not enclosing (tests/dnssec_signed_scope.rs); under the root's own anchor
    // the same message is Secure, since the root key is the trusted one and the signer encloses the owner.
    let w = four_zones();
    let root = w.zone(".");
    let mut net = w.net(&[]);
    let mut m = message(&net, "www.ex.net", Type::A);
    let set: Vec<Record> = m
        .answers
        .iter()
        .filter(|r| r.rtype() == Type::A)
        .cloned()
        .collect();
    let sig = root.sign(&set, &SignOpts::new(SIGN_NOW - 1000, SIGN_NOW + 1000));
    replace_rrsig(&mut m.answers, &name("www.ex.net"), Type::A, sig);
    net.put(&m);

    let mut both = validator(root_and_child(&w, "ex.net"));
    let r = ask(&mut net, &mut both, "www.ex.net", Type::A, SIGN_NOW);
    assert_eq!(
        bogus(r),
        BogusReason::SignerNotEnclosing {
            owner: name("www.ex.net")
        }
    );
    let mut root_only = validator(anchor_dnskey(root));
    let got = ask(&mut net, &mut root_only, "www.ex.net", Type::A, SIGN_NOW).unwrap();
    assert_eq!(got.security, Security::Secure);
}

// ---------------------------------------------------------------------------------------------------------------
// A Unix clock that goes back over a cached chain

fn chain_world() -> World {
    let ex = ZoneBuilder::new("ex.net", Alg::EcdsaP256, 61)
        .a("www.ex.net", [192, 0, 2, 1])
        .build();
    let net = ZoneBuilder::new("net", Alg::EcdsaP384, 60)
        .delegate(&ex)
        .build();
    let root = ZoneBuilder::new(".", Alg::Ed25519, 59)
        .delegate(&net)
        .build();
    World::new().with(root).with(net).with(ex)
}

fn at(net: &mut Net, v: &mut Validator, now: u64, unix: u32) -> Answer {
    let mut val = v
        .validate(name("www.ex.net"), Type::A, secs(now), u64::from(unix))
        .unwrap();
    net.run(v, &mut val, secs(now)).0
}

#[test]
fn a_cached_chain_does_not_outlive_a_unix_clock_that_went_back_before_the_signatures_began() {
    // The signer's inception is a day before SIGN_NOW. The caller's Unix time steps back three days while its
    // monotonic clock goes on: the validator must say what a validator with nothing cached says, not Secure from
    // the keys it kept. A step back that stays inside the signatures' interval changes nothing.
    let w = chain_world();
    let mut net = w.net(&[]);
    let mut v = validator(anchor_dnskey(w.zone(".")));
    assert_eq!(
        at(&mut net, &mut v, 0, SIGN_NOW).unwrap().security,
        Security::Secure
    );
    assert_eq!(
        at(&mut net, &mut v, 20, SIGN_NOW - 5000).unwrap().security,
        Security::Secure,
        "inside the interval"
    );

    let back = SIGN_NOW - 3 * 86_400;
    let cached = at(&mut net, &mut v, 30, back);
    let mut fresh = validator(anchor_dnskey(w.zone(".")));
    let want = at(&mut net, &mut fresh, 0, back);
    let BogusReason::DnskeyUntrusted {
        why: KeyTrustFailure::SelfSignatureInvalid(error),
        ..
    } = bogus(want)
    else {
        panic!("the keys are not yet valid");
    };
    assert_eq!(error.problems(), vec![&SignatureProblem::NotYetValid]);
    assert!(matches!(
        bogus(cached),
        BogusReason::DnskeyUntrusted {
            why: KeyTrustFailure::SelfSignatureInvalid(_),
            ..
        }
    ));
}
