//! What the default configuration does with an honest zone's denials as its NSEC3 iteration count grows past what
//! `DenialConfig::hash_budget` (16384) pays for: the numbers in docs/dnssec-usage.md, "Operational limits that fail
//! closed". Name errors and wildcard answers are also in `tests/dnssec_signed_audit.rs`.

#![cfg(feature = "dnssec")]

#[path = "dnssec_common/mod.rs"]
mod common;

use common::net::validator;
use common::signer::{Alg, Chain, SIGN_NOW, World, ZoneBuilder, anchor_dnskey, ask, message};
use dnskit::dnssec::{AnswerKind, InsecureReason, Security, ValidationError, types};
use dnskit::wire::{Rcode, Type};

fn world(iterations: u16) -> World {
    let plain = ZoneBuilder::unsigned("plain.ex")
        .a("www.plain.ex", [192, 0, 2, 3])
        .build();
    let ex = ZoneBuilder::new("ex", Alg::EcdsaP256, 31)
        .chain(Chain::nsec3(iterations, &[0x5a]))
        .a("www.ex", [192, 0, 2, 1])
        .a("a.ent.ex", [192, 0, 2, 2])
        .a("*.w.ex", [192, 0, 2, 9])
        .delegate(&plain)
        .build();
    World::new().with(ex).with(plain)
}

/// `Some(true)` for Secure, `Some(false)` for Insecure(Nsec3Iterations), `None` for Bogus.
fn verdict(w: &World, qname: &str, qtype: Type) -> Option<bool> {
    let mut net = w.net(&["nx.ex", "a.w.ex"]);
    let mut v = validator(anchor_dnskey(w.zone("ex")));
    match ask(&mut net, &mut v, qname, qtype, SIGN_NOW) {
        Ok(got) => match got.security {
            Security::Secure => Some(true),
            Security::Insecure(InsecureReason::Nsec3Iterations) => Some(false),
            other => panic!("{qname} {qtype:?}: {other:?}"),
        },
        Err(ValidationError::Bogus(_)) => None,
        Err(e) => panic!("{qname} {qtype:?}: {e}"),
    }
}

/// Below the apex: denials that hash one name, and denials that hash several.
const ONE_NAME: [(&str, Type); 4] = [
    ("www.ex", Type::AAAA),
    ("ent.ex", Type::A),
    ("www.plain.ex", Type::A),
    ("a.w.ex", Type::A),
];
const SEVERAL_NAMES: [(&str, Type); 2] = [("nx.ex", Type::A), ("a.w.ex", Type::AAAA)];

#[test]
fn denials_over_the_limit_are_insecure_while_the_hash_budget_pays_for_them() {
    for iterations in [51, 5_460] {
        let w = world(iterations);
        for (qname, qtype) in ONE_NAME.into_iter().chain(SEVERAL_NAMES) {
            assert_eq!(
                verdict(&w, qname, qtype),
                Some(false),
                "{iterations} {qname} {qtype:?}"
            );
        }
    }
}

#[test]
fn from_5461_the_denials_that_hash_three_names_are_bogus() {
    for iterations in [5_461, 16_383] {
        let w = world(iterations);
        for (qname, qtype) in ONE_NAME {
            assert_eq!(
                verdict(&w, qname, qtype),
                Some(false),
                "{iterations} {qname} {qtype:?}"
            );
        }
        for (qname, qtype) in SEVERAL_NAMES {
            assert_eq!(
                verdict(&w, qname, qtype),
                None,
                "{iterations} {qname} {qtype:?}"
            );
        }
    }
}

/// `Validated::kind` says so: over the limit the response code decides between no data and a name error.
#[test]
fn the_kind_of_an_over_limit_negative_answer_follows_the_response_code() {
    let w = world(51);
    let cases = [
        ("www.ex", Type::AAAA, Rcode::NXDOMAIN, AnswerKind::NxDomain),
        ("nx.ex", Type::A, Rcode::NOERROR, AnswerKind::NoData),
    ];
    for (qname, qtype, rcode, kind) in cases {
        let mut net = w.net(&["nx.ex"]);
        let mut m = message(&net, qname, qtype);
        m.header.rcode = rcode;
        net.put(&m);
        let mut v = validator(anchor_dnskey(w.zone("ex")));
        let got = ask(&mut net, &mut v, qname, qtype, SIGN_NOW).unwrap();
        assert_eq!(
            (got.kind, got.security),
            (kind, Security::Insecure(InsecureReason::Nsec3Iterations)),
            "{qname}"
        );
    }
}

#[test]
fn from_16384_every_denial_below_the_apex_is_bogus() {
    let w = world(16_384);
    let ds = [("www.ex", types::DS), ("plain.ex", types::DS)];
    for (qname, qtype) in ONE_NAME.into_iter().chain(SEVERAL_NAMES).chain(ds) {
        assert_eq!(verdict(&w, qname, qtype), None, "{qname} {qtype:?}");
    }
    // The apex's own denial stands (no delegation can hide it), and what needs no denial stays Secure.
    assert_eq!(verdict(&w, "ex", Type::AAAA), Some(false));
    assert_eq!(verdict(&w, "www.ex", Type::A), Some(true));
}
