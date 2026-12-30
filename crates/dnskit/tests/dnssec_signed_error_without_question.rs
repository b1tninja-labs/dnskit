//! A response with no question section does not answer the validator's query (RFC 5452 9.1), whatever its RCODE and
//! whatever records it carries: it is a failed lookup, never data. `dnskit-tls` hands an error of this shape to the
//! caller of `exchange`, so it can reach `Validation::receive`.

#![cfg(feature = "dnssec")]

#[path = "dnssec_common/mod.rs"]
mod common;

use common::net::validator;
use common::signer::{Alg, SIGN_NOW, World, ZoneBuilder, anchor_dnskey, message};
use dnskit::client::IgnoreReason;
use dnskit::dnssec::{ValStep, ValidationError};
use dnskit::wire::{EncodeOptions, Message, Rcode, Type};
use std::time::Duration;

#[test]
fn an_error_with_no_question_is_a_failed_lookup_and_its_records_are_not_read() {
    let ex = ZoneBuilder::new("ex", Alg::EcdsaP256, 31)
        .a("www.ex", [192, 0, 2, 1])
        .build();
    let w = World::new().with(ex);
    for rcode in [
        Rcode::NOERROR,
        Rcode::FORMERR,
        Rcode::SERVFAIL,
        Rcode::NXDOMAIN,
        Rcode::NOTIMP,
        Rcode::REFUSED,
    ] {
        let net = w.net(&[]);
        // The signed, genuine answer records, in a response that lost its question and gained the RCODE.
        let mut error: Message = message(&net, "www.ex", Type::A);
        error.questions.clear();
        error.header.rcode = rcode;
        let mut error = error.encode(&EncodeOptions::default()).unwrap().bytes;
        let mut v = validator(anchor_dnskey(w.zone("ex")));
        let mut validation = v
            .validate(
                common::name("www.ex"),
                Type::A,
                Duration::ZERO,
                u64::from(SIGN_NOW),
            )
            .unwrap();
        let mut now = Duration::ZERO;
        let mut refused = 0;
        let result = loop {
            match validation.step(&mut v, now, 7) {
                ValStep::Done(result) => break result,
                ValStep::Send { timeout, .. } => {
                    error[..2].copy_from_slice(&7u16.to_be_bytes());
                    assert_eq!(
                        validation.receive(&mut v, now, &error),
                        Some(IgnoreReason::QuestionCount),
                        "{rcode:?}"
                    );
                    refused += 1;
                    now += timeout;
                }
            }
        };
        assert!(refused > 0);
        assert!(
            matches!(result, Err(ValidationError::Indeterminate(_))),
            "{rcode:?}: {result:?}"
        );
    }
}
