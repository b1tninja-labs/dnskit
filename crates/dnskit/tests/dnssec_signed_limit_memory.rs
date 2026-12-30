//! A validation that stops at one of its limits is a failure like any other, and is remembered like one: RFC 9520
//! section 3.4 has validators MUST cache DNSSEC validation failures, and 3.2 asks for at least a second, at most five
//! minutes, with a backoff for a failure that persists (`ValidatorConfig::failure_first`, doubling to `failure_max`).
//! The memory is what keeps a name that costs the validator its whole budget from costing it that budget again for
//! every client that asks. What the failed attempt learned is not forgotten with it: the keys and delegations it
//! validated stay in the caches, so a retry after the entry has expired starts further along and can succeed where the
//! first attempt ran out of queries. A limit that the answer itself runs into, like the CNAME links, fails again.

#![cfg(feature = "dnssec")]

#[path = "dnssec_common/mod.rs"]
mod common;

use common::name;
use common::net::{Net, secs, validator_with};
use common::signer::{Alg, SIGN_NOW, World, ZoneBuilder, anchor_dnskey};
use dnskit::dnssec::{
    BogusReason, LimitKind, Security, Validated, ValidationError, Validator, ValidatorConfig,
};
use dnskit::wire::Type;

type Answer = Result<Validated, ValidationError>;

fn at(net: &mut Net, v: &mut Validator, qname: &str, now: u64) -> (Answer, usize) {
    let before = net.asked.len();
    let mut val = v
        .validate(name(qname), Type::A, secs(now), u64::from(SIGN_NOW) + now)
        .unwrap();
    let r = net.run(v, &mut val, secs(now)).0;
    (r, net.asked.len() - before)
}

fn remembered(r: &Answer, why: &BogusReason) -> bool {
    matches!(r, Err(ValidationError::Bogus(BogusReason::Remembered(b))) if **b == *why)
}

/// `root` > `net` > `ex.net`, with `links` CNAMEs `c0` -> ... -> `www`, all in `ex.net`.
fn world(links: usize) -> World {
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

#[test]
fn a_query_limit_failure_is_remembered_and_the_retry_goes_on_from_what_it_cached() {
    let w = world(0);
    let mut net = w.net(&[]);
    let mut config = ValidatorConfig::default();
    // The chain from the root to `www.ex.net.` takes six queries cold.
    config.max_queries = 4;
    let mut v = validator_with(anchor_dnskey(w.zone(".")), config);

    let (r, sent) = at(&mut net, &mut v, "www.ex.net", 0);
    assert_eq!(
        r.unwrap_err(),
        ValidationError::Bogus(BogusReason::Limit(LimitKind::Queries))
    );
    assert_eq!(sent, 4);

    // Remembered for the first 5 seconds: the same failure, and nothing is sent.
    for now in [1, 4] {
        let (r, sent) = at(&mut net, &mut v, "www.ex.net", now);
        assert!(
            remembered(&r, &BogusReason::Limit(LimitKind::Queries)),
            "{now}: {r:?}"
        );
        assert_eq!(sent, 0, "{now}");
    }

    // The entry has expired: the question is asked again and finishes within the same 4 queries, because the first
    // attempt left keys in the caches.
    let (r, sent) = at(&mut net, &mut v, "www.ex.net", 5);
    assert_eq!(r.unwrap().security, Security::Secure);
    assert!(sent > 0 && sent <= 4, "{sent}");
    // And what it validated is kept: the next question needs only its answer.
    let (r, sent) = at(&mut net, &mut v, "www.ex.net", 6);
    assert_eq!(r.unwrap().security, Security::Secure);
    assert_eq!(sent, 1);
}

#[test]
fn a_limit_the_answer_runs_into_fails_again_and_is_remembered_for_twice_as_long() {
    // Ten links is over the limit of eight whatever the caches hold.
    let w = world(10);
    let mut net = w.net(&[]);
    let mut v = validator_with(anchor_dnskey(w.zone(".")), ValidatorConfig::default());
    let links = BogusReason::Limit(LimitKind::CnameLinks);

    let (r, _) = at(&mut net, &mut v, "c0.ex.net", 0);
    assert_eq!(r.unwrap_err(), ValidationError::Bogus(links.clone()));
    let (r, sent) = at(&mut net, &mut v, "c0.ex.net", 4);
    assert!(remembered(&r, &links), "{r:?}");
    assert_eq!(sent, 0);

    // Asked again at 5 s, it fails for the same reason, which doubles the time to 10 s: from 5 to 15.
    let (r, sent) = at(&mut net, &mut v, "c0.ex.net", 5);
    assert_eq!(r.unwrap_err(), ValidationError::Bogus(links.clone()));
    assert!(sent > 0);
    let (r, sent) = at(&mut net, &mut v, "c0.ex.net", 14);
    assert!(remembered(&r, &links), "{r:?}");
    assert_eq!(sent, 0);
    let (r, sent) = at(&mut net, &mut v, "c0.ex.net", 15);
    assert_eq!(r.unwrap_err(), ValidationError::Bogus(links));
    assert!(sent > 0);
}
