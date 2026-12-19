//! Time that passes inside one validation: each answer takes a while to arrive, so what was measured when a signature
//! was verified is older by the time the validation ends.

mod common;

use common::name;
use common::net::{secs, validator};
use common::signer::{Alg, SIGN_NOW, World, ZoneBuilder, anchor_dnskey};
use dnskit::wire::Type;
use dnskit_dnssec::{ValidationError, types};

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
