//! A CNAME question at a name under a DNAME (RFC 7672 2.1.3, 2.2.2): DANE learns the security of the first alias of a
//! name by asking for its CNAME, and a DNAME is handled as a CNAME there (RFC 6672 3.2: the server synthesises the
//! CNAME). The answer to that question is the DNAME and the CNAME made from it, and its security is theirs: where the
//! alias leads, signed or not, is the business of the next question, not of this one.

#![cfg(feature = "dnssec")]

#[path = "dnssec_common/mod.rs"]
mod common;

use common::name;
use common::net::validator;
use common::signer::{Alg, DNAME, SIGN_NOW, World, ZoneBuilder, anchor_dnskey, ask};
use dnskit::dnssec::{AnswerKind, InsecureReason, Security};
use dnskit::wire::Type;

/// `net.` signed, `ex.net.` signed with a DNAME at `d.ex.net.` into `t.plain.net.`, `plain.net.` an unsigned delegation.
fn world() -> World {
    let ex = ZoneBuilder::new("ex.net", Alg::EcdsaP256, 53)
        .dname("d.ex.net", "t.plain.net")
        .a("www.ex.net", [192, 0, 2, 1])
        .build();
    let plain = ZoneBuilder::unsigned("plain.net")
        .a("x.t.plain.net", [198, 51, 100, 7])
        .build();
    let net = ZoneBuilder::new("net", Alg::EcdsaP384, 50)
        .delegate(&ex)
        .delegate(&plain)
        .build();
    World::new().with(net).with(ex).with(plain)
}

#[test]
fn the_cname_question_under_a_dname_is_answered_by_the_dname_and_its_security() {
    let w = world();
    let mut net = w.net(&["x.d.ex.net", "x.t.plain.net"]);
    let mut v = validator(anchor_dnskey(w.zone("net")));
    let got = ask(&mut net, &mut v, "x.d.ex.net", Type::CNAME, SIGN_NOW).unwrap();
    assert_eq!(got.kind, AnswerKind::Positive);
    assert_eq!(got.security, Security::Secure);
    assert_eq!(got.final_name, name("x.d.ex.net"));
    let kinds: Vec<Type> = got
        .records
        .iter()
        .map(dnskit::wire::Record::rtype)
        .collect();
    assert_eq!(kinds, vec![DNAME, Type::CNAME]);
}

#[test]
fn the_address_question_under_the_same_dname_stays_insecure() {
    // The alias leads into an unsigned zone: the answer for the address is Insecure, the weakest link.
    let w = world();
    let mut net = w.net(&["x.d.ex.net", "x.t.plain.net"]);
    let mut v = validator(anchor_dnskey(w.zone("net")));
    let got = ask(&mut net, &mut v, "x.d.ex.net", Type::A, SIGN_NOW).unwrap();
    assert!(matches!(
        got.security,
        Security::Insecure(InsecureReason::InsecureDelegation { .. })
    ));
}
