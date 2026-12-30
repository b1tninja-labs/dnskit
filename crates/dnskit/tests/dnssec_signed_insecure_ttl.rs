//! `Validated::ttl_cap` of an Insecure answer is bounded by the proof that the delegation is insecure, not only by
//! the TTLs of the records, which the resolver chooses: an Insecure zone's records are not verified, signed or not.

#![cfg(feature = "dnssec")]

#[path = "dnssec_common/mod.rs"]
mod common;

use common::name;
use common::net::{Net, secs, validator, validator_with};
use common::signer::{
    Alg, SIGN_NOW, World, ZoneBuilder, anchor_dnskey, ask, message, strip_rrsigs,
};
use dnskit::dnssec::{
    AnswerKind, Ds, InsecureReason, Security, Validated, ValidationError, Validator,
    ValidatorConfig, types,
};
use dnskit::wire::{Ttl, Type};

fn world(parent_ttl: u32, child_ttl: u32) -> World {
    let sub = ZoneBuilder::unsigned("plain.net")
        .ttl(child_ttl)
        .soa_minimum(child_ttl)
        .a("www.plain.net", [198, 51, 100, 1])
        .build();
    let parent = ZoneBuilder::new("net", Alg::EcdsaP256, 40)
        .ttl(parent_ttl)
        .delegate(&sub)
        .build();
    World::new().with(parent).with(sub)
}

#[test]
fn an_unsigned_answer_is_capped_by_the_proof_of_the_insecure_delegation() {
    let w = world(600, 4_000_000);
    for qtype in [Type::A, Type::AAAA] {
        let mut net = w.net(&["nx.plain.net"]);
        let mut v = validator(anchor_dnskey(w.zone("net")));
        let got = ask(&mut net, &mut v, "www.plain.net", qtype, SIGN_NOW).unwrap();
        assert!(
            matches!(
                got.security,
                Security::Insecure(InsecureReason::InsecureDelegation { .. })
            ),
            "{:?}",
            got.security
        );
        assert!(
            got.ttl_cap <= 600,
            "{qtype:?}: ttl_cap {} outlives the proof",
            got.ttl_cap
        );
    }
}

/// What keeps a zone that has keys and signatures from being trusted.
#[derive(Debug, Clone, Copy)]
enum NoChain {
    /// No DS at the parent: an island of security.
    Island,
    /// A DS of an algorithm this validator does not support (RFC 6840 5.2).
    UnsupportedDs,
}

/// A signed child that is Insecure, under a parent whose proof of that lives 60 s.
fn signed_insecure_world(how: NoChain, child_ttl: u32) -> World {
    let sub = ZoneBuilder::new("sub.net", Alg::Ed25519, 41)
        .ttl(child_ttl)
        .soa_minimum(child_ttl)
        .a("www.sub.net", [198, 51, 100, 1])
        .build();
    let parent = ZoneBuilder::new("net", Alg::EcdsaP256, 40)
        .ttl(60)
        .delegate_insecure("sub.net");
    let parent = match how {
        NoChain::Island => parent,
        NoChain::UnsupportedDs => parent.ds(
            "sub.net",
            &Ds {
                key_tag: 1,
                algorithm: 253,
                digest_type: 2,
                digest: vec![7; 32],
            },
        ),
    };
    World::new().with(parent.build()).with(sub)
}

#[test]
fn a_signed_zone_with_no_usable_ds_is_capped_by_the_proof_at_its_parent() {
    let questions = [
        ("www.sub.net", Type::A, AnswerKind::Positive),
        ("www.sub.net", Type::AAAA, AnswerKind::NoData),
        ("nx.sub.net", Type::A, AnswerKind::NxDomain),
    ];
    for how in [NoChain::Island, NoChain::UnsupportedDs] {
        let w = signed_insecure_world(how, 86_400);
        for (qname, qtype, kind) in questions {
            // The child's own TTLs, then the same response with every TTL raised by the resolver.
            for raised in [None, Some(2_000_000_000)] {
                let mut net = w.net(&["nx.sub.net"]);
                let mut v = validator(anchor_dnskey(w.zone("net")));
                if let Some(ttl) = raised {
                    let mut m = message(&net, qname, qtype);
                    for r in m.answers.iter_mut().chain(&mut m.authority) {
                        r.ttl = Ttl::from_wire(ttl);
                    }
                    net.put(&m);
                }
                let got = ask(&mut net, &mut v, qname, qtype, SIGN_NOW).unwrap();
                let what = format!("{how:?} {qname} {qtype:?} raised {raised:?}");
                match (how, &got.security) {
                    (
                        NoChain::Island,
                        Security::Insecure(InsecureReason::InsecureDelegation { .. }),
                    )
                    | (NoChain::UnsupportedDs, Security::Insecure(InsecureReason::NoSupportedDs)) =>
                        {}
                    (_, other) => panic!("{what}: {other:?}"),
                }
                assert_eq!(got.kind, kind, "{what}");
                assert!(
                    (1..=60).contains(&got.ttl_cap),
                    "{what}: ttl_cap {} is not bounded by the proof",
                    got.ttl_cap
                );
                for r in &got.records {
                    assert!(r.ttl.get() <= got.ttl_cap, "{what}: record TTL");
                }
            }
        }
    }
}

/// The cap on a name that does not exist below `ex` (TTL 600), in a child whose SOA MINIMUM is 30 and TTL 100000.
fn name_error_cap(ex: ZoneBuilder, sub: ZoneBuilder, asked: &str, delegate: bool) -> u32 {
    let sub = sub.ttl(100_000).soa_minimum(30).build();
    let ex = if delegate {
        ex.delegate(&sub)
    } else {
        ex.delegate_insecure("sub.ex")
    }
    .build();
    let w = World::new().with(ex).with(sub);
    let mut net = w.net(&[asked]);
    let mut v = validator(anchor_dnskey(w.zone("ex")));
    ask(&mut net, &mut v, asked, Type::A, SIGN_NOW)
        .unwrap()
        .ttl_cap
}

#[test]
fn an_unsigned_negative_answer_is_capped_by_the_soa_minimum() {
    let ex = ZoneBuilder::new("ex", Alg::EcdsaP256, 1).ttl(600);
    let ttl = name_error_cap(ex, ZoneBuilder::unsigned("plain.ex"), "nx.plain.ex", true);
    assert!(ttl <= 30, "{ttl}");
}

#[test]
fn a_negative_answer_of_an_insecure_signed_zone_is_capped_by_the_soa_minimum() {
    let ex = ZoneBuilder::new("ex", Alg::EcdsaP256, 1).ttl(600);
    let sub = ZoneBuilder::new("sub.ex", Alg::EcdsaP256, 2);
    let ttl = name_error_cap(ex, sub, "nx.sub.ex", false);
    assert!(ttl <= 30, "{ttl}");
}

/// `ex` (TTL 60) delegates `mid.ex` without a DS, and `mid.ex` delegates `low.mid.ex` with or without one. The cap on
/// an address of `low.mid.ex`.
fn below_insecure(low_has_ds: bool) -> u32 {
    let low = ZoneBuilder::new("low.mid.ex", Alg::EcdsaP256, 3)
        .ttl(100_000)
        .a("www.low.mid.ex", [192, 0, 2, 9])
        .build();
    let mid = ZoneBuilder::new("mid.ex", Alg::EcdsaP256, 2).ttl(100_000);
    let mid = if low_has_ds {
        mid.delegate(&low)
    } else {
        mid.delegate_insecure("low.mid.ex")
    }
    .build();
    let ex = ZoneBuilder::new("ex", Alg::EcdsaP256, 1)
        .ttl(60)
        .delegate_insecure("mid.ex")
        .build();
    let w = World::new().with(ex).with(mid).with(low);
    let mut net = w.net(&[]);
    let mut v = validator(anchor_dnskey(w.zone("ex")));
    let got = ask(&mut net, &mut v, "www.low.mid.ex", Type::A, SIGN_NOW).unwrap();
    assert!(matches!(got.security, Security::Insecure(_)));
    got.ttl_cap
}

#[test]
fn a_ds_under_an_insecure_zone_lasts_as_long_as_what_made_it_insecure() {
    let ttl = below_insecure(true);
    assert!(ttl <= 60, "{ttl}");
}

#[test]
fn a_missing_ds_under_an_insecure_zone_lasts_as_long_as_what_made_it_insecure() {
    let ttl = below_insecure(false);
    assert!(ttl <= 60, "{ttl}");
}

fn at(
    net: &mut Net,
    v: &mut Validator,
    qname: &str,
    after: u32,
) -> Result<Validated, ValidationError> {
    let start = secs(u64::from(after));
    let mut val = v
        .validate(name(qname), Type::A, start, u64::from(SIGN_NOW + after))
        .unwrap();
    net.run(v, &mut val, start).0
}

/// The cache of zones and the cache of delegations fill apart: a name that is no delegation takes a place in the second
/// only. So a zone can still be cached as Insecure when the DS answer that made it so has been dropped and is asked
/// for again, with more time to run than the zone has left.
#[test]
fn a_cached_insecure_zone_below_a_newly_fetched_ds_gives_only_the_time_it_has_left() {
    let sub = ZoneBuilder::unsigned("sub.ex")
        .ttl(100_000)
        .a("www.sub.ex", [192, 0, 2, 1])
        .build();
    let ex = ZoneBuilder::new("ex", Alg::EcdsaP256, 1)
        .ttl(100_000)
        .a("y.z.ex", [192, 0, 2, 2])
        .ds(
            "sub.ex",
            &Ds {
                key_tag: 1,
                algorithm: 253,
                digest_type: 2,
                digest: vec![7; 32],
            },
        )
        .build();
    let w = World::new().with(ex).with(sub);
    let mut net = w.net(&["z.ex"]);
    let mut config = ValidatorConfig::default();
    config.cache_capacity = 2;
    let mut v = validator_with(anchor_dnskey(w.zone("ex")), config);

    let long = message(&net, "sub.ex", types::DS);
    let mut short = long.clone();
    for r in &mut short.answers {
        r.ttl = Ttl::from_wire(200);
    }
    net.put(&short);
    let first = at(&mut net, &mut v, "www.sub.ex", 0).unwrap();
    assert_eq!(
        first.security,
        Security::Insecure(InsecureReason::NoSupportedDs)
    );
    assert_eq!(first.ttl_cap, 200);

    // Two names on the way to `y.z.ex` push the delegation of `sub.ex`, the soonest to expire, out.
    let mut unsigned = message(&net, "y.z.ex", Type::A);
    strip_rrsigs(&mut unsigned.answers, Type::A);
    net.put(&unsigned);
    assert!(at(&mut net, &mut v, "y.z.ex", 1).is_err());

    net.put(&long);
    let asked = net.asked_for(types::DS);
    let again = at(&mut net, &mut v, "www.sub.ex", 150).unwrap();
    assert_eq!(
        net.asked_for(types::DS),
        asked + 1,
        "the DS was not dropped"
    );
    assert!(again.ttl_cap <= 50, "{}", again.ttl_cap);
}
