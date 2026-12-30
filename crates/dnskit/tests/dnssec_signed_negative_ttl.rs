//! The most seconds a negative answer may be cached (`Validated::ttl_cap`): the lesser of the SOA's MINIMUM field and
//! the SOA's own TTL (RFC 2308 3 and 5, RFC 9077 3), further cut by the lifetimes of the signatures that prove it. A
//! Secure answer is capped as an Insecure one is.

#![cfg(feature = "dnssec")]

#[path = "dnssec_common/mod.rs"]
mod common;

use common::net::validator;
use common::signer::{Alg, Chain, SIGN_NOW, World, ZoneBuilder, anchor_dnskey, ask};
use dnskit::dnssec::{AnswerKind, Security};
use dnskit::wire::Type;

fn zone(chain: Chain, soa_ttl: u32, minimum: u32) -> World {
    let ex = ZoneBuilder::new("ex", Alg::EcdsaP256, 31)
        .chain(chain)
        .ttl(soa_ttl)
        .soa_minimum(minimum)
        .a("www.ex", [192, 0, 2, 1])
        .build();
    World::new().with(ex)
}

#[test]
fn a_secure_negative_answer_is_capped_by_the_soa_minimum() {
    for chain in [Chain::Nsec, Chain::nsec3(3, &[0x01])] {
        // The SOA lives an hour, the MINIMUM is a minute: the negative answer may live a minute.
        let w = zone(chain, 3600, 60);
        let mut net = w.net(&["nx.ex"]);
        let mut v = validator(anchor_dnskey(w.zone("ex")));
        for (qname, qtype, kind) in [
            ("nx.ex", Type::A, AnswerKind::NxDomain),
            ("www.ex", Type::AAAA, AnswerKind::NoData),
        ] {
            let got = ask(&mut net, &mut v, qname, qtype, SIGN_NOW).unwrap();
            assert_eq!((got.kind, got.security), (kind, Security::Secure));
            assert_eq!(got.ttl_cap, 60, "{qname}");
        }
    }
}

#[test]
fn a_secure_negative_answer_is_capped_by_the_soa_ttl_when_that_is_less() {
    for chain in [Chain::Nsec, Chain::nsec3(3, &[0x01])] {
        let w = zone(chain, 100, 3600);
        let mut net = w.net(&["nx.ex"]);
        let mut v = validator(anchor_dnskey(w.zone("ex")));
        let got = ask(&mut net, &mut v, "nx.ex", Type::A, SIGN_NOW).unwrap();
        assert_eq!(got.security, Security::Secure);
        assert_eq!(got.ttl_cap, 100);
    }
}

#[test]
fn a_secure_negative_answer_is_capped_by_the_life_of_its_proof() {
    let ex = ZoneBuilder::new("ex", Alg::EcdsaP256, 1)
        .ttl(3600)
        .soa_minimum(3600)
        .data_validity(SIGN_NOW - 86_400, SIGN_NOW + 100)
        .a("www.ex", [192, 0, 2, 1])
        .build();
    let w = World::new().with(ex);
    let mut net = w.net(&["nx.ex"]);
    let mut v = validator(anchor_dnskey(w.zone("ex")));
    let got = ask(&mut net, &mut v, "nx.ex", Type::A, SIGN_NOW).unwrap();
    assert_eq!(got.security, Security::Secure);
    assert!(got.ttl_cap <= 100, "{}", got.ttl_cap);
}
