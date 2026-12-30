//! The signer of an RRset is any enclosing zone that validates, not necessarily the zone that holds the RRset (RFC
//! 4035 5.3.1: the Signer's Name MUST be the name of the zone that contains the RRset). This pins what the validator
//! does today, a known limit, so that a change to it is deliberate. The limit is narrow: only a zone that signs names
//! below one of its own delegations can use it, and that zone can already say what the delegation's DS is, so it
//! can take over the child without it.

#![cfg(feature = "dnssec")]

#[path = "dnssec_common/mod.rs"]
mod common;

use common::name;
use common::net::validator;
use common::signer::{
    Alg, SIGN_NOW, SignOpts, World, ZoneBuilder, anchor_dnskey, ask, message, replace_rrsig,
};
use dnskit::dnssec::Security;
use dnskit::wire::{Rdata, Type};

#[test]
fn a_parent_that_signs_a_name_inside_its_secure_child_is_taken_as_the_signer() {
    let sub = ZoneBuilder::new("sub.ex", Alg::EcdsaP256, 22)
        .a("www.sub.ex", [198, 51, 100, 1])
        .build();
    let ex = ZoneBuilder::new("ex", Alg::EcdsaP256, 21)
        .a("www.ex", [192, 0, 2, 1])
        .delegate(&sub)
        .build();
    let w = World::new().with(ex).with(sub);
    let mut net = w.net(&[]);
    let mut m = message(&net, "www.sub.ex", Type::A);
    for r in m.answers.iter_mut().filter(|r| r.rtype() == Type::A) {
        r.rdata = Rdata::A([6, 6, 6, 6].into());
    }
    let recs: Vec<_> = m
        .answers
        .iter()
        .filter(|r| r.rtype() == Type::A)
        .cloned()
        .collect();
    // Signed by `ex`, which holds the delegation of `sub.ex`, not the zone that contains the name.
    let sig = w
        .zone("ex")
        .sign(&recs, &SignOpts::new(SIGN_NOW - 1000, SIGN_NOW + 1000));
    replace_rrsig(&mut m.answers, &name("www.sub.ex"), Type::A, sig);
    net.put(&m);
    let mut v = validator(anchor_dnskey(w.zone("ex")));
    let got = ask(&mut net, &mut v, "www.sub.ex", Type::A, SIGN_NOW).unwrap();
    // Not what RFC 4035 5.3.1 says, and pinned as the limit that it is (docs/dnssec-design.md, Limits).
    assert_eq!(got.security, Security::Secure);
}
