//! A DS asked for directly at a name that has none: the parent's proof is a no data answer for the DS question
//! (RFC 4035 3.1.4.1, RFC 6840 4.4, RFC 5155 8.6), Secure when the proof holds and Insecure for an Opt-Out span.

mod common;

use common::capture::CAPTURE_TIME;
use common::name;
use common::net::{Net, secs, validator};
use common::signer::{Alg, Chain, SIGN_NOW, World, ZoneBuilder, anchor_dnskey, ask};
use dnskit::wire::Type;
use dnskit_dnssec::{AnswerKind, InsecureReason, Security, root_anchors, types};

fn captured(qname: &str) -> dnskit_dnssec::Validated {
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
