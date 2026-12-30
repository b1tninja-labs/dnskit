//! Time that passes inside one validation: each answer takes a while to arrive, so what was measured when a signature
//! was verified is older by the time the validation ends.

#![cfg(feature = "dnssec")]

#[path = "dnssec_common/mod.rs"]
mod common;

use common::name;
use common::net::{secs, validator};
use common::signer::{Alg, SIGN_NOW, World, ZoneBuilder, anchor_dnskey};
use dnskit::dnssec::{Security, ValidationError, types};
use dnskit::wire::Type;

fn chain() -> World {
    let child = ZoneBuilder::new("ex.net", Alg::EcdsaP256, 41)
        .a("www.ex.net", [192, 0, 2, 1])
        .build();
    // The DS RRset of the child is signed for a hundred seconds only.
    let net = ZoneBuilder::new("net", Alg::EcdsaP256, 40)
        .data_validity(SIGN_NOW - 100, SIGN_NOW + 100)
        .delegate(&child)
        .build();
    World::new().with(net).with(child)
}

#[test]
fn the_result_does_not_outlive_its_signatures_by_the_time_the_validation_took() {
    let w = chain();
    let mut net = w.net(&[]);
    let mut v = validator(anchor_dnskey(w.zone("net")));
    let mut val = v
        .validate(name("www.ex.net"), Type::A, secs(0), u64::from(SIGN_NOW))
        .unwrap();
    // Twelve seconds for each of the four responses: the A record, the DS, the DNSKEY of net. and that of ex.net.
    let (got, end) = net.run_paced(&mut v, &mut val, secs(0), secs(12));
    let got = got.unwrap();
    assert_eq!(got.security, Security::Secure);
    assert_eq!(end, secs(48));
    // The DS signature ends 100 s after SIGN_NOW and the caller has the answer at 48 s: at most 52 s remain.
    assert!(
        got.ttl_cap > 0 && got.ttl_cap <= 52,
        "ttl_cap {} outlives the DS signature",
        got.ttl_cap
    );
}

#[test]
fn a_unix_time_near_the_top_of_the_range_does_not_overflow() {
    let w = chain();
    let mut net = w.net(&[]);
    // The DNSKEY of net. is never answered: the validation waits, and time passes inside it.
    net.remove("net", types::DNSKEY);
    let mut v = validator(anchor_dnskey(w.zone("net")));
    let mut val = v
        .validate(name("www.ex.net"), Type::A, secs(0), u64::MAX - 5)
        .unwrap();
    let (got, end) = net.run(&mut v, &mut val, secs(0));
    assert!(end.as_secs() > 5, "{end:?}");
    assert!(
        matches!(got, Err(ValidationError::Indeterminate(_))),
        "{got:?}"
    );
}

#[test]
fn a_part_of_a_second_spent_validating_counts_as_a_second() {
    let ex = ZoneBuilder::new("ex", Alg::EcdsaP256, 1)
        .ttl(3600)
        .a("www.ex", [192, 0, 2, 1])
        .build();
    let w = World::new().with(ex);
    let mut net = w.net(&[]);
    let mut v = validator(anchor_dnskey(w.zone("ex")));
    let mut val = v
        .validate(name("www.ex"), Type::A, secs(0), u64::from(SIGN_NOW))
        .unwrap();
    let (r, end) = net.run_paced(
        &mut v,
        &mut val,
        secs(0),
        std::time::Duration::from_millis(100),
    );
    assert!(end > secs(0) && end < secs(1), "{end:?}");
    assert_eq!(r.unwrap().ttl_cap, 3599);
}
