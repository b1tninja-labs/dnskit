//! A CNAME in the answer to a DS question. The DS of a name is held by its parent, so a CNAME at the question name of
//! a DS question is the parent's data and is judged in the parent's scope: unsigned, it is Bogus, never Insecure
//! because the delegation below the name has no DS (RFC 4035 5.2; RFC 2181 10.1: no CNAME beside the NS of a cut).

#![cfg(feature = "dnssec")]

#[path = "dnssec_common/mod.rs"]
mod common;

use common::net::validator;
use common::signer::{Alg, Chain, SIGN_NOW, World, ZoneBuilder, anchor_dnskey, ask, message};
use common::{name, record};
use dnskit::dnssec::{BogusReason, Security, ValidationError, types};
use dnskit::wire::{Rdata, Type};

fn world(chain: Chain) -> World {
    let sec = ZoneBuilder::new("sec.ex", Alg::EcdsaP256, 22)
        .a("www.sec.ex", [198, 51, 100, 1])
        .build();
    let ex = ZoneBuilder::new("ex", Alg::EcdsaP256, 21)
        .chain(chain)
        .a("www.ex", [192, 0, 2, 1])
        .delegate(&sec)
        .delegate_insecure("ins.ex")
        .build();
    World::new().with(ex).with(sec)
}

fn forged_ds() -> Rdata {
    Rdata::Unknown {
        rtype: types::DS,
        data: vec![0x12, 0x34, 13, 2, 0xaa, 0xbb, 0xcc, 0xdd],
    }
}

fn chains() -> [Chain; 3] {
    [
        Chain::Nsec,
        Chain::nsec3(3, &[1]),
        Chain::nsec3_opt_out(3, &[1]),
    ]
}

#[test]
fn an_unsigned_cname_in_front_of_a_ds_answer_is_bogus() {
    for chain in chains() {
        for owner in ["ins.ex", "sec.ex"] {
            for target in [format!("www.{owner}"), "nx.ex".to_string()] {
                let w = world(chain.clone());
                let mut net = w.net(&["www.ins.ex", "nx.ex"]);
                let mut v = validator(anchor_dnskey(w.zone("ex")));
                let mut m = message(&net, owner, types::DS);
                if target.starts_with("www.") {
                    // What the attacker has for the target's DS: a DS of their own, unsigned.
                    let mut forged = m.clone();
                    forged.questions[0].name = name(&target);
                    forged.answers.clear();
                    forged.answers.push(record(&target, 300, forged_ds()));
                    net.put(&forged);
                }
                m.answers
                    .insert(0, record(owner, 300, Rdata::Cname(name(&target))));
                if owner == "sec.ex" {
                    // The genuine DS and its signature are what keeps the CNAME from being the answer: take them out.
                    m.answers
                        .retain(|r| r.name != name(owner) || r.rtype() == Type::CNAME);
                }
                net.put(&m);
                let got = ask(&mut net, &mut v, owner, types::DS, SIGN_NOW);
                assert!(
                    matches!(got, Err(ValidationError::Bogus(_))),
                    "{owner} -> {target}: {:?} {:?}",
                    got.map(|g| (g.security, g.kind, g.final_name)),
                    net.unanswered
                );
            }
        }
    }
}

#[test]
fn the_honest_ds_answers_are_unchanged() {
    for chain in chains() {
        let w = world(chain);
        let mut net = w.net(&[]);
        let mut v = validator(anchor_dnskey(w.zone("ex")));
        let got = ask(&mut net, &mut v, "sec.ex", types::DS, SIGN_NOW).unwrap();
        assert_eq!(got.security, Security::Secure);
        let _ = (Type::A, BogusReason::CnameLoop);
    }
}

#[test]
fn a_cname_the_parent_signed_at_a_name_that_is_no_delegation_still_answers_a_ds_question() {
    for chain in chains() {
        let ex = ZoneBuilder::new("ex", Alg::EcdsaP256, 21)
            .chain(chain)
            .a("www.ex", [192, 0, 2, 1])
            .cname("alias.ex", "www.ex")
            .build();
        let w = World::new().with(ex);
        let mut net = w.net(&[]);
        let mut v = validator(anchor_dnskey(w.zone("ex")));
        let got = ask(&mut net, &mut v, "alias.ex", types::DS, SIGN_NOW).unwrap();
        assert_eq!(got.security, Security::Secure, "{got:?}");
    }
}
