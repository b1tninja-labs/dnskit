//! A DS asked for directly at a name that has none: the parent's proof is a no data answer for the DS question
//! (RFC 4035 3.1.4.1, RFC 6840 4.4, RFC 5155 8.6), Secure when the proof holds and Insecure for an Opt-Out span.

#![cfg(feature = "dnssec")]

#[path = "dnssec_common/mod.rs"]
mod common;

use common::capture::CAPTURE_TIME;
use common::name;
use common::net::{Net, secs, validator};
use common::signer::{
    Alg, Chain, SIGN_NOW, SignOpts, World, ZoneBuilder, anchor_dnskey, ask, replace_rrsig,
    type_bitmap,
};
use common::unknown;
use dnskit::dnssec::{
    AnswerKind, BogusReason, InsecureReason, Security, ValidationError, root_anchors, types,
};
use dnskit::wire::{Name, Rdata, Type};

fn captured(qname: &str) -> dnskit::dnssec::Validated {
    let mut net = Net::captured();
    let mut v = validator(root_anchors());
    let mut val = v
        .validate(name(qname), types::DS, secs(0), CAPTURE_TIME)
        .unwrap();
    net.run(&mut v, &mut val, secs(0))
        .0
        .unwrap_or_else(|e| panic!("{qname}: {e}"))
}

#[test]
fn the_ds_of_an_insecure_delegation_under_an_nsec_parent_is_a_secure_no_data() {
    // `ao.` is an insecure delegation of the root, proved by an NSEC.
    let got = captured("ao");
    assert_eq!(got.kind, AnswerKind::NoData);
    assert_eq!(got.security, Security::Secure);
    assert_eq!(got.records.len(), 0);
}

#[test]
fn the_ds_of_an_insecure_delegation_under_an_opt_out_span_is_an_insecure_no_data() {
    // `google.com.` is under the Opt-Out NSEC3 span of `com.`.
    let got = captured("google.com");
    assert_eq!(got.kind, AnswerKind::NoData);
    assert_eq!(
        got.security,
        Security::Insecure(InsecureReason::OptOut {
            at: name("google.com")
        })
    );
}

#[test]
fn a_signed_parent_answers_a_ds_question_at_a_delegation_without_one() {
    for (chain, want) in [
        (Chain::Nsec, Security::Secure),
        (Chain::nsec3(3, &[0x01]), Security::Secure),
        (
            Chain::nsec3_opt_out(3, &[0x01]),
            Security::Insecure(InsecureReason::OptOut { at: name("ins.ex") }),
        ),
    ] {
        let ex = ZoneBuilder::new("ex", Alg::EcdsaP256, 31)
            .chain(chain)
            .a("www.ex", [192, 0, 2, 1])
            .delegate_insecure("ins.ex")
            .build();
        let w = World::new().with(ex);
        let mut net = w.net(&[]);
        let mut v = validator(anchor_dnskey(w.zone("ex")));
        let got = ask(&mut net, &mut v, "ins.ex", types::DS, SIGN_NOW).unwrap();
        assert_eq!(got.kind, AnswerKind::NoData);
        assert_eq!(got.security, want);
        // A name that is no delegation has no DS either, and is a plain no data answer.
        let got = ask(&mut net, &mut v, "www.ex", types::DS, SIGN_NOW).unwrap();
        assert_eq!(got.kind, AnswerKind::NoData);
        let _ = Type::A;
    }
}

#[test]
fn a_ds_question_answered_from_the_child_side_is_not_the_parents_answer() {
    // `DS ex.` asked of the servers of `ex.` itself: the apex NSEC or NSEC3 says "no DS" because the child side of a
    // cut does not hold one. That is not the parent's proof that there is no delegation (RFC 4035 5.2).
    for chain in [Chain::Nsec, Chain::nsec3(3, &[0x01])] {
        let ex = ZoneBuilder::new("ex", Alg::EcdsaP256, 31)
            .chain(chain)
            .a("www.ex", [192, 0, 2, 1])
            .build();
        let w = World::new().with(ex);
        let mut net = w.net(&[]);
        // The World gives a DS question to the zone above; here the zone itself answers it.
        let mut child_side = w.zone("ex").answer(&name("ex"), types::DS);
        child_side.header.id = 0;
        net.put(&child_side);
        let mut v = validator(anchor_dnskey(w.zone("ex")));
        let got = ask(&mut net, &mut v, "ex", types::DS, SIGN_NOW);
        assert!(
            matches!(
                got,
                Err(ValidationError::Bogus(BogusReason::DsFromChildSide { .. }))
            ),
            "{got:?}"
        );
    }
}

#[test]
fn a_child_side_proof_without_the_soa_bit_is_still_not_the_parents_answer() {
    // The bit map of the apex NSEC is what makes the denial layer see a child-side proof. A zone whose apex NSEC
    // leaves out SOA (signed, so authentic) must not slip a DS proof past the validator: the proof comes from the
    // zone the name is the apex of, whatever the bits say (RFC 4035 5.2).
    let ex = ZoneBuilder::new("ex", Alg::EcdsaP256, 31)
        .a("www.ex", [192, 0, 2, 1])
        .build();
    let w = World::new().with(ex);
    let zone = w.zone("ex");
    let mut m = zone.answer(&name("ex"), types::DS);
    m.header.id = 0;
    let owner = name("ex");
    let nsec = m
        .authority
        .iter_mut()
        .find(|r| r.name == owner && r.rtype() == types::NSEC)
        .expect("the apex NSEC");
    let Rdata::Unknown { data, .. } = &nsec.rdata else {
        panic!("opaque NSEC");
    };
    let (_, used) = Name::decode(data, 0, data.len()).expect("next name");
    let mut data = data[..used].to_vec();
    data.extend(type_bitmap(&[
        Type::NS,
        types::DNSKEY,
        types::NSEC,
        types::RRSIG,
    ]));
    nsec.rdata = unknown(types::NSEC, data);
    let set: Vec<_> = m
        .authority
        .iter()
        .filter(|r| r.name == owner && r.rtype() == types::NSEC)
        .cloned()
        .collect();
    let sig = zone.sign(&set, &SignOpts::new(SIGN_NOW - 1000, SIGN_NOW + 1000));
    replace_rrsig(&mut m.authority, &owner, types::NSEC, sig);
    let mut net = w.net(&[]);
    net.put(&m);
    let mut v = validator(anchor_dnskey(w.zone("ex")));
    let got = ask(&mut net, &mut v, "ex", types::DS, SIGN_NOW);
    assert!(
        matches!(
            got,
            Err(ValidationError::Bogus(BogusReason::DsFromChildSide { .. }))
        ),
        "{got:?}"
    );
}
