//! What a signed CNAME chain costs in signature verifications. A link is one more RRset to verify, so the cost of a
//! chain is the cost of the keys above it plus a constant per link; it must not grow with the square of the length.
//! The budget is the defence against a resolver that makes the validator check signatures without end, so the tests
//! also show that it still binds.

#![cfg(feature = "dnssec")]

#[path = "dnssec_common/mod.rs"]
mod common;

use common::net::{validator, validator_with};
use common::signer::{Alg, SIGN_NOW, World, ZoneBuilder, anchor_dnskey, ask, message};
use common::{name, record};
use dnskit::dnssec::{BogusReason, LimitKind, Security, ValidationError, ValidatorConfig, types};
use dnskit::wire::{Rdata, Type};

/// `root` > `net` > `ex.net`, with `links` CNAMEs `c0` -> `c1` -> ... -> `www`, all in `ex.net`.
fn one_zone(links: usize) -> World {
    let mut b = ZoneBuilder::new("ex.net", Alg::EcdsaP256, 61).a("www.ex.net", [192, 0, 2, 1]);
    for i in 0..links {
        let target = if i + 1 == links {
            "www.ex.net".to_string()
        } else {
            format!("c{}.ex.net", i + 1)
        };
        b = b.cname(&format!("c{i}.ex.net"), &target);
    }
    let ex = b.build();
    let net = ZoneBuilder::new("net", Alg::EcdsaP384, 60)
        .delegate(&ex)
        .build();
    let root = ZoneBuilder::new(".", Alg::Ed25519, 59)
        .delegate(&net)
        .build();
    World::new().with(root).with(net).with(ex)
}

/// `root` > `net` > {`a.net`, `b.net`}, the links alternating between the two zones.
fn two_zones(links: usize) -> World {
    let mut a = ZoneBuilder::new("a.net", Alg::EcdsaP256, 62).a("www.a.net", [192, 0, 2, 1]);
    let mut b = ZoneBuilder::new("b.net", Alg::EcdsaP256, 63);
    for i in 0..links {
        let here = if i % 2 == 0 { "a.net" } else { "b.net" };
        let there = if (i + 1) % 2 == 0 { "a.net" } else { "b.net" };
        let target = if i + 1 == links {
            "www.a.net".to_string()
        } else {
            format!("c{}.{there}", i + 1)
        };
        let owner = format!("c{i}.{here}");
        if i % 2 == 0 {
            a = a.cname(&owner, &target);
        } else {
            b = b.cname(&owner, &target);
        }
    }
    let (a, b) = (a.build(), b.build());
    let net = ZoneBuilder::new("net", Alg::EcdsaP384, 60)
        .delegate(&a)
        .delegate(&b)
        .build();
    let root = ZoneBuilder::new(".", Alg::Ed25519, 59)
        .delegate(&net)
        .build();
    World::new().with(root).with(net).with(a).with(b)
}

fn config(max_verifications: usize) -> ValidatorConfig {
    let mut cfg = ValidatorConfig::default();
    cfg.policy.limits.max_verifications = max_verifications;
    cfg
}

/// The result of asking `qname` with a verification budget of `budget`.
fn run(
    w: &World,
    qname: &str,
    budget: usize,
) -> Result<dnskit::dnssec::Validated, ValidationError> {
    let mut net = w.net(&[]);
    let mut v = validator_with(anchor_dnskey(w.zone(".")), config(budget));
    ask(&mut net, &mut v, qname, Type::A, SIGN_NOW)
}

/// The smallest verification budget at which the question validates.
fn needed(w: &World, qname: &str) -> usize {
    (1..200)
        .find(|&b| run(w, qname, b).is_ok())
        .expect("validates within 200")
}

#[test]
fn an_eight_link_chain_in_one_zone_is_secure_at_the_default_budget() {
    let w = one_zone(8);
    let mut net = w.net(&[]);
    let mut v = validator(anchor_dnskey(w.zone(".")));
    let got = ask(&mut net, &mut v, "c0.ex.net", Type::A, SIGN_NOW)
        .expect("the documented limit is reachable");
    assert_eq!(got.security, Security::Secure);
    assert_eq!(got.final_name, common::name("www.ex.net"));
    // eight CNAMEs and the address
    assert_eq!(got.records.len(), 9);
}

#[test]
fn the_cost_of_a_chain_is_linear_in_its_length() {
    // The keys above the chain are paid once; each link and the address cost one verification each.
    let base = needed(&one_zone(1), "c0.ex.net");
    for links in [1usize, 2, 4, 6, 8] {
        let got = needed(&one_zone(links), "c0.ex.net");
        assert_eq!(got, base + (links - 1), "{links} links");
    }
}

#[test]
fn a_chain_across_two_zones_costs_the_keys_of_both_once() {
    // Each zone's keys are paid once, not once per link that lies in it.
    let few = needed(&two_zones(2), "c0.a.net");
    for links in [4usize, 6, 8] {
        let got = needed(&two_zones(links), "c0.a.net");
        assert_eq!(got, few + (links - 2), "{links} links");
    }
    let w = two_zones(8);
    let mut net = w.net(&[]);
    let mut v = validator(anchor_dnskey(w.zone(".")));
    let got = ask(&mut net, &mut v, "c0.a.net", Type::A, SIGN_NOW).expect("default budget");
    assert_eq!(got.security, Security::Secure);
}

#[test]
fn a_ninth_link_is_still_the_link_limit() {
    let w = one_zone(9);
    let mut net = w.net(&[]);
    let mut v = validator(anchor_dnskey(w.zone(".")));
    let err = ask(&mut net, &mut v, "c0.ex.net", Type::A, SIGN_NOW).unwrap_err();
    assert_eq!(
        err,
        ValidationError::Bogus(BogusReason::Limit(LimitKind::CnameLinks))
    );
}

#[test]
fn the_verification_budget_still_binds_a_chain() {
    // One short of what the chain needs fails on the budget, not on anything the chain says: the cap on distinct
    // verifications is what stops a resolver that feeds the validator signatures without end.
    let w = one_zone(8);
    let need = needed(&w, "c0.ex.net");
    assert_eq!(
        run(&w, "c0.ex.net", need - 1).unwrap_err(),
        ValidationError::Bogus(BogusReason::Limit(LimitKind::Verifications))
    );
    assert_eq!(
        run(&w, "c0.ex.net", need).unwrap().security,
        Security::Secure
    );
}

#[test]
fn a_verdict_reached_for_one_response_is_not_reused_for_the_records_of_another() {
    let sub = ZoneBuilder::new("sub.ex", Alg::EcdsaP256, 2)
        .a("host.sub.ex", [192, 0, 2, 7])
        .build();
    let ex = ZoneBuilder::new("ex", Alg::EcdsaP256, 1)
        .cname("www.ex", "host.sub.ex")
        .a("evil.ex", [6, 6, 6, 6])
        .delegate(&sub)
        .build();
    let w = World::new().with(ex).with(sub);
    let mut net = w.net(&[]);
    let mut v = validator(anchor_dnskey(w.zone("ex")));
    // A later response, sorting before the first, carries an unsigned CNAME for the same owner.
    let mut m = message(&net, "sub.ex", types::DNSKEY);
    m.answers
        .push(record("www.ex", 3600, Rdata::Cname(name("evil.ex"))));
    net.put(&m);
    let r = ask(&mut net, &mut v, "www.ex", Type::A, SIGN_NOW);
    // Taken for the later response, the first verdict would make the unsigned CNAME to `evil.ex` Secure.
    assert!(matches!(r, Err(ValidationError::Bogus(_))), "{r:?}");
}
