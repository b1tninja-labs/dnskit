//! `Validated::ttl_cap` of an Insecure answer is bounded by the proof that the delegation is insecure, not only by
//! the TTLs of the records, which the resolver chooses: an Insecure zone's records are not verified, signed or not.

mod common;

use common::net::validator;
use common::signer::{Alg, SIGN_NOW, World, ZoneBuilder, anchor_dnskey, ask, message};
use dnskit::wire::{Ttl, Type};
use dnskit_dnssec::{AnswerKind, Ds, InsecureReason, Security};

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
