//! Row `hostile.fuzz`: a deterministic mutation corpus through every parser the library has so far.
//!
//! The runner lives in `common/mod.rs` so the server tests can reuse it. Each test here asserts that nothing panics
//! (a panic fails the test), that the run takes bounded time, that output is bounded, and that the corpus is not
//! vacuous: it must produce both accepted and refused inputs.

mod common;

use common::{NAMED_RDATA_TYPES, XorShift, fixtures, run_corpus, run_corpus_over};
use dnskit::client::{Outcome, Pending, PendingSet, Response, Transport};
use dnskit::stream::{Reassembler, frame};
use dnskit::wire::{EncodeOptions, Message, Name, Record, Ttl};
use dnskit::zone::Zone;
use std::time::{Duration, Instant};

const SEED: u64 = 0x5eed_d15c_0ffe_e001;
const MUTATIONS: usize = 20_000;
/// Generous for a debug build on a slow machine; a quadratic parser would blow through it.
const BUDGET: Duration = Duration::from_secs(60);

/// Output bound: each 11-octet record can expand to a 255-octet name or several, uncompressed.
fn output_bound(input_len: usize) -> usize {
    64 * input_len + 1024
}

#[test]
fn corpus_is_deterministic_and_not_vacuous() {
    let mut a = Vec::new();
    run_corpus(SEED, 500, |b| a.push(b.to_vec()));
    let mut b = Vec::new();
    run_corpus(SEED, 500, |x| b.push(x.to_vec()));
    assert_eq!(a, b, "same seed, same corpus");
    let mut c = Vec::new();
    run_corpus(SEED ^ 1, 500, |x| c.push(x.to_vec()));
    assert_ne!(a, c, "a different seed gives a different corpus");

    let (mut ok, mut err) = (0usize, 0usize);
    run_corpus(SEED, MUTATIONS, |bytes| {
        if Message::decode(bytes).is_ok() {
            ok += 1;
        } else {
            err += 1;
        }
    });
    // Some mutants stay valid (a payload edit), most do not.
    assert!(ok > MUTATIONS / 50, "too few valid mutants: {ok}");
    assert!(err > MUTATIONS / 5, "too few refused mutants: {err}");
}

#[test]
fn fuzz_message_decode_and_reencode() {
    let start = Instant::now();
    let mut reencoded = 0usize;
    run_corpus(SEED, MUTATIONS, |bytes| {
        let Ok(msg) = Message::decode(bytes) else {
            return;
        };
        for compress in [true, false] {
            let opts = EncodeOptions {
                compress,
                max_size: None,
            };
            if let Ok(enc) = msg.encode(&opts) {
                assert!(enc.bytes.len() <= output_bound(bytes.len()));
                reencoded += 1;
                // What we emit must be something we accept, and mean the same thing.
                let again = Message::decode(&enc.bytes).expect("re-encoded message decodes");
                assert_eq!(again.questions, msg.questions);
                assert_eq!(again.answers, msg.answers);
                assert_eq!(again.authority, msg.authority);
                assert_eq!(again.additional, msg.additional);
            }
        }
        // Capped encode must not panic either.
        let capped = EncodeOptions {
            compress: true,
            max_size: Some(64),
        };
        if let Ok(enc) = msg.encode(&capped) {
            assert!(enc.bytes.len() <= 64);
        }
    });
    assert!(
        reencoded > 100,
        "re-encode path barely exercised: {reencoded}"
    );
    assert!(start.elapsed() < BUDGET, "took {:?}", start.elapsed());
}

/// The decoders for names inside RDATA are reached by mutants, and what they hand back can be sent again and, when the
/// TTL and the type allow, loaded into a zone.
#[test]
fn fuzz_rdata_with_names() {
    let start = Instant::now();
    let base: Vec<Vec<u8>> = fixtures()
        .into_iter()
        .filter(|m| {
            Message::decode(m).is_ok_and(|m| {
                m.answers
                    .iter()
                    .chain(&m.additional)
                    .any(|r| r.rtype().0 == 52)
            })
        })
        .collect();
    assert_eq!(base.len(), 2, "the fixtures with every such type");
    let mut reached = [0usize; NAMED_RDATA_TYPES.len()];
    let origin = Name::from_dotted("lab.test").unwrap();
    let soa = common::fixtures()
        .iter()
        .filter_map(|m| Message::decode(m).ok())
        .flat_map(|m| m.authority)
        .find(|r| r.rtype() == dnskit::wire::Type::SOA)
        .expect("a fixture with an SOA")
        .rdata;
    run_corpus_over(&base, SEED ^ 0x3597, MUTATIONS, |bytes| {
        let Ok(msg) = Message::decode(bytes) else {
            return;
        };
        for record in msg.answers.iter().chain(&msg.additional) {
            let Some(i) = NAMED_RDATA_TYPES
                .iter()
                .position(|&t| t == record.rtype().0)
            else {
                continue;
            };
            reached[i] += 1;
            let alone = Message {
                answers: vec![Record {
                    ttl: Ttl::from_wire(60),
                    ..record.clone()
                }],
                ..Message::default()
            };
            let sent = alone
                .encode(&EncodeOptions::default())
                .expect("a decoded record encodes")
                .bytes;
            assert_eq!(Message::decode(&sent).unwrap(), alone);
            let zone = Zone::builder(origin.clone())
                .add(origin.clone(), 60, soa.clone())
                .add(origin.clone(), 60, record.rdata.clone())
                .build();
            assert!(zone.is_ok(), "{record:?}: {zone:?}");
        }
    });
    for (t, n) in NAMED_RDATA_TYPES.iter().zip(reached) {
        assert!(n > 1000, "type {t} decoded only {n} times");
    }
    assert!(start.elapsed() < BUDGET, "took {:?}", start.elapsed());
}

#[test]
fn fuzz_reassembler_any_chunking() {
    let start = Instant::now();
    let framed: Vec<Vec<u8>> = fixtures()
        .iter()
        .map(|m| frame(m).expect("fixture frames"))
        .collect();
    let mut rng = XorShift::new(SEED ^ 0xabcd);
    let mut messages = 0usize;
    run_corpus_over(&framed, SEED, MUTATIONS, |bytes| {
        // Two copies back to back so a message boundary falls inside the mutated bytes too.
        let stream: Vec<u8> = [bytes, bytes].concat();
        for max in [64usize, 65_535] {
            let mut re = Reassembler::new(max);
            let mut rest = stream.as_slice();
            while !rest.is_empty() {
                let take = (1 + rng.below(40)).min(rest.len());
                let (head, tail) = rest.split_at(take);
                rest = tail;
                let mut piece = head;
                loop {
                    match re.next_message(&mut piece) {
                        Ok(Some(m)) => {
                            messages += 1;
                            assert!(m.len() <= re.max_message());
                            let _ = Message::decode(&m);
                        }
                        Ok(None) => break,
                        Err(_) => {
                            // Sticky: the same error again, and nothing buffered beyond the cap.
                            assert!(re.next_message(&mut piece).is_err());
                            break;
                        }
                    }
                }
                assert!(re.buffered_len() <= re.max_message() + 2);
            }
        }
    });
    assert!(messages > 1000, "reassembler yielded only {messages}");
    assert!(start.elapsed() < BUDGET, "took {:?}", start.elapsed());
}

#[test]
fn fuzz_client_parser_and_matcher() {
    let start = Instant::now();
    let q = dnskit::client::Query::new(
        3,
        dnskit::wire::Name::from_dotted("www.example.test").unwrap(),
        dnskit::wire::Type::A,
    )
    .unwrap();
    let server = "192.0.2.1:53".parse::<std::net::SocketAddr>().unwrap();
    let pending = Pending::from_query(server, Transport::Udp, &q);
    let (mut parsed, mut accepted) = (0usize, 0usize);
    run_corpus(SEED, MUTATIONS, |bytes| {
        if let Ok(r) = Response::parse(bytes) {
            parsed += 1;
            assert!(r.cname_chain.len() <= dnskit::client::MAX_CNAME_CHAIN);
            assert!(r.addresses.len() <= r.message.answers.len());
            assert!(
                r.addresses
                    .iter()
                    .all(|a| a.ttl.get() <= dnskit::client::DEFAULT_TTL_CAP)
            );
        }
        // Wrong peer must always be Ignore, whatever the bytes.
        let other = "192.0.2.2:53".parse().unwrap();
        assert!(matches!(
            pending.check(&other, Transport::Udp, bytes),
            Outcome::Ignore(_)
        ));
        if !matches!(
            pending.check(&server, Transport::Udp, bytes),
            Outcome::Ignore(_)
        ) {
            accepted += 1;
        }
        let mut set = PendingSet::new(4);
        set.insert(pending.clone()).unwrap();
        let _ = set.accept(&server, Transport::Udp, bytes);
    });
    assert!(parsed > 1000, "parser accepted only {parsed}");
    // The fixtures include two encodings of the response to exactly this query, so they are accepted, and most
    // mutants (which break the ID, the question or the framing) are not.
    assert!(accepted >= 2, "the matching fixtures were not accepted");
    assert!(
        accepted < MUTATIONS / 2,
        "matcher accepts too much: {accepted}"
    );
    assert!(start.elapsed() < BUDGET, "took {:?}", start.elapsed());
}
