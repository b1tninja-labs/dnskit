//! The chain of trust over zones made by the test signer: a DS the validator cannot use or that does not match, signatures
//! outside their validity, key tags that collide, an Original TTL that is not the served one, a signer that is not an
//! ancestor, and DNSSEC records that went missing. `net.` is anchored by its key and delegates to `ex.net.`.

#![cfg(feature = "dnssec")]

#[path = "dnssec_common/mod.rs"]
mod common;

use common::name;
use common::net::{Net, validator};
use common::signer::{
    Alg, SIGN_NOW, World, Zone, ZoneBuilder, anchor_dnskey, ask, edit_rrsigs, message, strip_rrsigs,
};
use dnskit::dnssec::{
    AnswerKind, BogusReason, Ds, InsecureReason, KeyTrustFailure, LimitKind, Security,
    SignatureProblem, ValidationError, Validator, VerifyError, types,
};
use dnskit::wire::Type;

fn child() -> ZoneBuilder {
    ZoneBuilder::new("ex.net", Alg::EcdsaP256, 41).a("www.ex.net", [192, 0, 2, 1])
}

/// `net.` with a DS for `child` (and so a delegation to it), built by `parent`.
fn world_with(child: Zone, parent: impl FnOnce(ZoneBuilder, &Zone) -> ZoneBuilder) -> World {
    let net = parent(ZoneBuilder::new("net", Alg::EcdsaP256, 40), &child).build();
    World::new().with(net).with(child)
}

fn world(child: ZoneBuilder) -> World {
    world_with(child.build(), ZoneBuilder::delegate)
}

fn setup(w: &World) -> (Net, Validator) {
    (
        w.net(&["nx.ex.net"]),
        validator(anchor_dnskey(w.zone("net"))),
    )
}

fn bogus(r: Result<dnskit::dnssec::Validated, ValidationError>) -> BogusReason {
    match r {
        Err(ValidationError::Bogus(b)) => b,
        other => panic!("expected Bogus, got {other:?}"),
    }
}

fn problems(error: &VerifyError) -> Vec<SignatureProblem> {
    error.problems().into_iter().cloned().collect()
}

fn ask_a(w: &World, unix: u32) -> Result<dnskit::dnssec::Validated, ValidationError> {
    let (mut net, mut v) = setup(w);
    ask(&mut net, &mut v, "www.ex.net", Type::A, unix)
}

#[test]
fn the_plain_chain_is_secure() {
    let got = ask_a(&world(child()), SIGN_NOW).unwrap();
    assert_eq!(got.security, Security::Secure);
}

fn ds_world(edit: impl FnOnce(Ds) -> Vec<Ds>) -> World {
    let c = child().build();
    let ds = edit(c.ds(2).unwrap());
    world_with(c, |p, _| {
        ds.iter()
            .fold(p.delegate_insecure("ex.net"), |p, d| p.ds("ex.net", d))
    })
}

#[test]
fn a_ds_nothing_here_supports_makes_the_zone_insecure_not_bogus() {
    type Edit = Box<dyn Fn(Ds) -> Ds>;
    let cases: [(&str, Edit); 4] = [
        (
            "unassigned algorithm",
            Box::new(|d| Ds {
                algorithm: 100,
                ..d
            }),
        ),
        ("GOST algorithm 12", Box::new(|d| Ds { algorithm: 12, ..d })),
        (
            "RSASHA1 with SHA-1 off",
            Box::new(|d| Ds { algorithm: 5, ..d }),
        ),
        (
            "GOST digest type 3",
            Box::new(|d| Ds {
                digest_type: 3,
                ..d
            }),
        ),
    ];
    for (what, f) in cases {
        let w = ds_world(|d| vec![f(d)]);
        let got = ask_a(&w, SIGN_NOW).unwrap_or_else(|e| panic!("{what}: {e}"));
        assert_eq!(
            got.security,
            Security::Insecure(InsecureReason::NoSupportedDs),
            "{what}"
        );
        assert_eq!(got.kind, AnswerKind::Positive, "{what}");
        assert_eq!(got.records.len(), 1, "{what}");
    }
}

#[test]
fn a_ds_digest_that_does_not_match_is_bogus() {
    let w = ds_world(|mut d| {
        d.digest[0] ^= 0x80;
        vec![d]
    });
    assert_eq!(
        bogus(ask_a(&w, SIGN_NOW)),
        BogusReason::DnskeyUntrusted {
            zone: name("ex.net"),
            why: KeyTrustFailure::NoKeyMatchesDs,
        }
    );
    // And a key tag that names no key of the zone.
    let w = ds_world(|d| {
        vec![Ds {
            key_tag: d.key_tag ^ 0x0101,
            ..d
        }]
    });
    assert!(matches!(
        bogus(ask_a(&w, SIGN_NOW)),
        BogusReason::DnskeyUntrusted {
            why: KeyTrustFailure::NoKeyMatchesDs,
            ..
        }
    ));
}

#[test]
fn a_sha1_ds_is_used_alone_and_ignored_beside_a_sha256_one() {
    // RFC 4509 3: SHA-1 is ignored when a SHA-256 digest is in the set, even if the SHA-256 one is wrong.
    let c = child().build();
    let sha1 = c.ds(1).unwrap();
    let good = c.ds(2).unwrap();
    let w = world_with(c, |p, _| p.delegate_insecure("ex.net").ds("ex.net", &sha1));
    assert_eq!(
        ask_a(&w, SIGN_NOW).unwrap().security,
        Security::Secure,
        "a lone SHA-1 DS"
    );
    let mut bad = good;
    bad.digest[0] ^= 1;
    let c = child().build();
    let w = world_with(c, |p, _| {
        p.delegate_insecure("ex.net")
            .ds("ex.net", &sha1)
            .ds("ex.net", &bad)
    });
    assert!(matches!(
        bogus(ask_a(&w, SIGN_NOW)),
        BogusReason::DnskeyUntrusted { .. }
    ));
}

#[test]
fn signatures_are_good_exactly_from_inception_to_expiration() {
    let (inception, expiration) = (SIGN_NOW - 100, SIGN_NOW + 100);
    let w = world(child().data_validity(inception, expiration));
    for (unix, ok) in [
        (inception - 1, false),
        (inception, true),
        (SIGN_NOW, true),
        (expiration, true),
        (expiration + 1, false),
    ] {
        let r = ask_a(&w, unix);
        if ok {
            assert_eq!(r.unwrap().security, Security::Secure, "{unix}");
        } else {
            let BogusReason::SignatureInvalid { rtype, error, .. } = bogus(r) else {
                panic!("a signature failure at {unix}");
            };
            assert_eq!(rtype, Type::A);
            let want = if unix < inception {
                SignatureProblem::NotYetValid
            } else {
                SignatureProblem::Expired
            };
            assert_eq!(problems(&error), vec![want], "{unix}");
        }
    }
}

#[test]
fn an_expired_or_not_yet_valid_signature_over_the_keys_is_bogus() {
    for (validity, want) in [
        (
            (SIGN_NOW - 9 * 86_400, SIGN_NOW - 86_400),
            SignatureProblem::Expired,
        ),
        (
            (SIGN_NOW + 3600, SIGN_NOW + 86_400),
            SignatureProblem::NotYetValid,
        ),
    ] {
        let w = world(child().key_validity(validity.0, validity.1));
        let BogusReason::DnskeyUntrusted {
            zone,
            why: KeyTrustFailure::SelfSignatureInvalid(error),
        } = bogus(ask_a(&w, SIGN_NOW))
        else {
            panic!("the keys do not verify");
        };
        assert_eq!(zone, name("ex.net"));
        assert_eq!(problems(&error), vec![want]);
    }
}

#[test]
fn colliding_key_tags_are_all_tried() {
    // The DNSKEY RRset holds, ahead of each real key, another key with its tag (RFC 4034 appendix B, RFC 4035 5.3.1).
    let w = world(child().decoy_keys());
    let zone = w.zone("ex.net");
    assert_eq!(zone.records("ex.net", types::DNSKEY).len(), 4);
    let got = ask_a(&w, SIGN_NOW).unwrap();
    assert_eq!(got.security, Security::Secure);
    // The same with the zone's KSK as the anchor, so the decoy must not be taken for it.
    let mut net = w.net(&[]);
    let mut v = validator(anchor_dnskey(zone));
    let got = ask(&mut net, &mut v, "www.ex.net", Type::A, SIGN_NOW).unwrap();
    assert_eq!(got.security, Security::Secure);
}

#[test]
fn an_original_ttl_below_the_served_ttl_caps_the_result() {
    // RFC 4035 5.3.3: what is cached lives no longer than the RRSIG's Original TTL.
    let w = world(child().original_ttl(60));
    let got = ask_a(&w, SIGN_NOW).unwrap();
    assert_eq!(got.security, Security::Secure);
    assert_eq!(got.ttl_cap, 60);
    let plain = ask_a(&world(child()), SIGN_NOW).unwrap();
    assert!(plain.ttl_cap > 60);
}

#[test]
fn a_changed_original_ttl_breaks_the_signature() {
    let w = world(child());
    let (mut net, mut v) = setup(&w);
    let mut m = message(&net, "www.ex.net", Type::A);
    edit_rrsigs(&mut m.answers, Type::A, |s| s.original_ttl += 1);
    net.put(&m);
    let r = ask(&mut net, &mut v, "www.ex.net", Type::A, SIGN_NOW);
    assert!(matches!(
        bogus(r),
        BogusReason::SignatureInvalid { rtype: Type::A, .. }
    ));
}

#[test]
fn a_signer_that_is_not_an_ancestor_of_the_owner_is_bogus() {
    for signer in ["example.org", "a.www.ex.net", "www2.ex.net"] {
        let w = world(child());
        let (mut net, mut v) = setup(&w);
        let mut m = message(&net, "www.ex.net", Type::A);
        edit_rrsigs(&mut m.answers, Type::A, |s| s.signer = name(signer));
        net.put(&m);
        let r = ask(&mut net, &mut v, "www.ex.net", Type::A, SIGN_NOW);
        assert_eq!(
            bogus(r),
            BogusReason::SignerNotEnclosing {
                owner: name("www.ex.net")
            },
            "{signer}"
        );
    }
}

#[test]
fn an_answer_stripped_of_its_signatures_is_bogus() {
    let w = world(child());
    let (mut net, mut v) = setup(&w);
    let mut m = message(&net, "www.ex.net", Type::A);
    strip_rrsigs(&mut m.answers, Type::A);
    net.put(&m);
    let r = ask(&mut net, &mut v, "www.ex.net", Type::A, SIGN_NOW);
    assert_eq!(
        bogus(r),
        BogusReason::UnsignedInSecureZone {
            zone: name("ex.net")
        }
    );
}

#[test]
fn a_ds_answer_stripped_of_its_signature_is_dnssec_stripped() {
    let w = world(child());
    let (mut net, mut v) = setup(&w);
    let mut m = message(&net, "ex.net", types::DS);
    strip_rrsigs(&mut m.answers, types::DS);
    net.put(&m);
    let r = ask(&mut net, &mut v, "www.ex.net", Type::A, SIGN_NOW);
    assert_eq!(
        bogus(r),
        BogusReason::DnssecStripped {
            name: name("ex.net")
        }
    );
}

#[test]
fn a_no_ds_proof_stripped_of_its_signatures_is_dnssec_stripped() {
    let sub = ZoneBuilder::unsigned("sub.net")
        .a("www.sub.net", [198, 51, 100, 1])
        .build();
    let parent = ZoneBuilder::new("net", Alg::EcdsaP256, 40)
        .delegate(&sub)
        .build();
    let w = World::new().with(parent).with(sub);
    let (mut net, mut v) = setup(&w);
    let got = ask(&mut net, &mut v, "www.sub.net", Type::A, SIGN_NOW).unwrap();
    assert_eq!(
        got.security,
        Security::Insecure(InsecureReason::InsecureDelegation {
            at: name("sub.net")
        })
    );
    let mut m = message(&net, "sub.net", types::DS);
    m.authority.retain(|r| r.rtype() != types::RRSIG);
    net.put(&m);
    v.forget();
    let r = ask(&mut net, &mut v, "www.sub.net", Type::A, SIGN_NOW);
    assert_eq!(
        bogus(r),
        BogusReason::DnssecStripped {
            name: name("sub.net")
        }
    );
}

#[test]
fn a_dnskey_answer_without_its_signature_or_without_keys_is_bogus() {
    let w = world(child());
    let (mut net, mut v) = setup(&w);
    let mut m = message(&net, "ex.net", types::DNSKEY);
    strip_rrsigs(&mut m.answers, types::DNSKEY);
    net.put(&m);
    let r = bogus(ask(&mut net, &mut v, "www.ex.net", Type::A, SIGN_NOW));
    assert!(
        matches!(
            r,
            BogusReason::DnskeyUntrusted {
                why: KeyTrustFailure::SelfSignatureInvalid(VerifyError::NoRrsig),
                ..
            }
        ),
        "{r:?}"
    );
    m.answers.clear();
    net.put(&m);
    v.forget();
    let r = ask(&mut net, &mut v, "www.ex.net", Type::A, SIGN_NOW);
    assert_eq!(
        bogus(r),
        BogusReason::DnskeyMissing {
            zone: name("ex.net")
        }
    );
}

#[test]
fn a_repeated_dnskey_in_a_signed_set_is_one_key_and_poisons_nothing() {
    // RFC 4034 6.3: canonical form drops duplicates, so a signed DNSKEY set with a record repeated still verifies. The
    // repeats must not count against the key limits, and must not be cached to trip them on every later answer.
    for repeats in [2, 20] {
        let w = world(child());
        let (mut net, mut v) = setup(&w);
        let clean = message(&net, "ex.net", types::DNSKEY);
        let mut m = clean.clone();
        let at = m
            .answers
            .iter()
            .position(|r| r.rtype() == types::DNSKEY)
            .unwrap();
        for _ in 0..repeats {
            let again = m.answers[at].clone();
            m.answers.insert(at, again);
        }
        net.put(&m);
        let got = ask(&mut net, &mut v, "www.ex.net", Type::A, SIGN_NOW)
            .unwrap_or_else(|e| panic!("{repeats} repeats: {e}"));
        assert_eq!(got.security, Security::Secure, "{repeats}");
        // The resolver is clean from now on; so must the validator be, from its cache.
        net.put(&clean);
        let mut again = v
            .validate(
                name("www.ex.net"),
                Type::AAAA,
                std::time::Duration::from_secs(1),
                u64::from(SIGN_NOW) + 1,
            )
            .unwrap();
        let got = net
            .run(&mut v, &mut again, std::time::Duration::from_secs(1))
            .0
            .unwrap();
        assert_eq!(got.security, Security::Secure, "{repeats}");
    }
}

#[test]
fn a_ds_set_over_eight_distinct_records_is_a_limit_and_repeats_are_one_record() {
    // The design limits a DS set to 8 (docs/dnssec-design.md, "Limits"). Identical records are one record (RFC 4034
    // 6.3), so nine copies of a DS are not nine.
    let with = |distinct: usize, copies: usize| {
        let c = child().build();
        let good = c.ds(2).unwrap();
        let mut all = vec![good.clone()];
        for i in 1..distinct {
            let mut d = good.clone();
            d.digest[0] ^= u8::try_from(i).unwrap();
            all.push(d);
        }
        world_with(c, |p, _| {
            let p = p.delegate_insecure("ex.net");
            (0..copies)
                .flat_map(|_| all.iter())
                .fold(p, |p, d| p.ds("ex.net", d))
        })
    };
    assert_eq!(
        ask_a(&with(8, 1), SIGN_NOW).unwrap().security,
        Security::Secure,
        "eight is the limit"
    );
    assert_eq!(
        ask_a(&with(1, 9), SIGN_NOW).unwrap().security,
        Security::Secure,
        "nine copies of one"
    );
    assert_eq!(
        bogus(ask_a(&with(9, 1), SIGN_NOW)),
        BogusReason::Limit(LimitKind::Rrset)
    );
}
