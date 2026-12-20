//! `Validated::ttl_cap` of an Insecure answer is bounded by the proof that the delegation is insecure, not only by
//! the TTLs of the unsigned records, which the resolver and the unsigned zone choose.

mod common;

use common::net::validator;
use common::signer::{Alg, SIGN_NOW, World, ZoneBuilder, anchor_dnskey, ask};
use dnskit::wire::Type;
use dnskit_dnssec::{InsecureReason, Security};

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
