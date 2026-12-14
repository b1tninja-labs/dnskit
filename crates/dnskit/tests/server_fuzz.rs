//! Row `hostile.fuzz` for the responder (and the client parser run over responder output), plus the determinism test.
//!
//! The mutation runner is `common::run_corpus_over`; the fixtures are the shared wire fixtures (valid queries with and
//! without EDNS, responses with compression) together with requests for the lab zone. Seeds are fixed, so a failure is
//! reproducible from the seed and the printed index.

mod common;
#[path = "lab/mod.rs"]
mod lab;

use common::{XorShift, fixtures, run_corpus_over};
use dnskit::client::{Outcome, Pending, PendingSet, Response, Transport};
use dnskit::server::{
    Config, DropReason, Reply, RequestContext, Responder, Transport as ServerTransport,
};
use dnskit::wire::{Header, Message, Name, Question, Rcode, Type};
use lab::{DO, Opt, RD, Req, responder};
use std::net::SocketAddr;

const SEED_UDP: u64 = 0x5eed_5e57_0001_0001;
const SEED_TCP: u64 = 0x5eed_5e57_0002_0002;
const SEED_REPLY: u64 = 0x5eed_5e57_0003_0003;
const SEED_SHAPE: u64 = 0x5eed_5e57_0004_0004;
const MUTATIONS: usize = 25_000;

const NAMES: &[&str] = &[
    "lab.test",
    "a-only.lab.test",
    "multi.lab.test",
    "v6.lab.test",
    "alias.lab.test",
    "alias2.lab.test",
    "loop1.lab.test",
    "gone.lab.test",
    "away.lab.test",
    "mail.lab.test",
    "mx.lab.test",
    "leaf.a.b.c.lab.test",
    "c.lab.test",
    "MixedCase.lab.test",
    "MIXEDCASE.LAB.TEST",
    "mid.lab.test",
    "mid2.lab.test",
    "big.lab.test",
    "bigalias.lab.test",
    "_sip._udp.lab.test",
    "_443._tcp.lab.test",
    "rp.lab.test",
    "nope.lab.test",
    "x.nope.lab.test",
    "www.example.org",
    "lab.test.example",
    "test",
    "",
];

const TYPES: &[Type] = &[
    Type::A,
    Type::AAAA,
    Type::TXT,
    Type::ANY,
    Type::MX,
    Type::SOA,
    Type::NS,
    Type::CNAME,
    Type::AXFR,
    Type::IXFR,
    Type::OPT,
    Type::TSIG,
    Type::HINFO,
    Type::SRV,
    Type::TLSA,
    Type(17),
    Type(65),
    Type(249),
    Type(0),
    Type(65535),
];

/// Valid and near-valid requests against the lab zone: every name against a few types, then seeded variations of
/// EDNS size, version, DO, opcode, class and flags, and one query that uses name compression.
fn lab_requests() -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for name in NAMES {
        for t in [
            Type::A,
            Type::AAAA,
            Type::TXT,
            Type::ANY,
            Type::MX,
            Type::SRV,
            Type::TLSA,
            Type(17),
        ] {
            out.push(Req::new(name, t).rd().bytes());
        }
    }
    let mut rng = XorShift::new(SEED_SHAPE);
    for _ in 0..200 {
        let name = NAMES[rng.below(NAMES.len())];
        let mut req = Req::new(name, TYPES[rng.below(TYPES.len())]);
        req.id = u16::try_from(rng.below(0x1_0000)).unwrap();
        if rng.below(4) != 0 {
            req = req.flag(RD);
        }
        if rng.below(5) == 0 {
            req = req.opcode([1, 2, 4, 5, 15][rng.below(5)]);
        }
        if rng.below(10) == 0 {
            req = req.class([3, 4, 255, 0][rng.below(4)]);
        }
        if rng.below(10) == 0 {
            req = req.flag(0x0040 | 0x0020 | 0x0010);
        }
        if rng.below(3) != 0 {
            req = req.opt(Opt {
                payload: [0, 100, 511, 512, 1232, 4096, 65535][rng.below(7)],
                version: [0, 0, 0, 1, 255][rng.below(5)],
                flags: if rng.below(3) == 0 { DO } else { 0 },
                options: if rng.below(3) == 0 {
                    vec![(10, vec![7; 8]), (12, vec![0; rng.below(40)])]
                } else {
                    Vec::new()
                },
            });
        }
        out.push(req.bytes());
    }
    // A query with an RR in the authority section whose owner is a pointer to the question name.
    let mut compressed = Req::new("a-only.lab.test", Type::A).rd().bytes();
    compressed[9] = 1; // NSCOUNT
    compressed.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 0, 0, 4, 192, 0, 2, 1]);
    out.push(compressed);
    out
}

/// Everything the fuzzer starts from: the shared fixtures (some are responses, which must be dropped) and the lab.
fn bases() -> Vec<Vec<u8>> {
    let mut b = fixtures();
    b.extend(lab_requests());
    b
}

#[derive(Default, Debug)]
struct Tally {
    sends: usize,
    drops_response: usize,
    drops_short: usize,
    formerr: usize,
    noerror: usize,
    nxdomain: usize,
    refused: usize,
    notimp: usize,
    badvers: usize,
    truncated: usize,
    reply_decoded: usize,
    bare_header: usize,
}

fn tcp_ctx() -> RequestContext {
    RequestContext::tcp()
}

/// The UDP size rule the responder documents: min(max(requestor payload, 512), cap), with 512 when there is no usable
/// OPT. `cap` is the configured (normalised) cap.
fn udp_bound(req: &[u8], cap: usize) -> usize {
    let payload = match Message::decode(req) {
        Ok(m) => match m.edns() {
            Ok(Some(e)) => usize::from(e.udp_payload),
            _ => 0,
        },
        Err(_) => 0,
    };
    payload.max(512).min(cap)
}

/// All the invariants for one request on one transport.
fn check(r: &Responder, req: &[u8], ctx: RequestContext, t: &mut Tally, label: &str) {
    let tcp = ctx.transport == ServerTransport::Tcp;
    let got = r.handle(req, &ctx);
    // hostile.reflect: runts and responses are never answered, and nothing else is dropped for a unicast peer.
    if req.len() < 3 {
        assert_eq!(
            got,
            Reply::Drop(DropReason::TooShort),
            "{label}: {req:02x?}"
        );
        t.drops_short += 1;
        return;
    }
    if req[2] & 0x80 != 0 {
        assert_eq!(
            got,
            Reply::Drop(DropReason::IsResponse),
            "{label}: {req:02x?}"
        );
        t.drops_response += 1;
        return;
    }
    let Reply::Send(bytes) = got else {
        panic!("{label}: dropped a query: {req:02x?}");
    };
    t.sends += 1;
    assert!(
        bytes.len() >= 12,
        "{label}: reply under a header: {req:02x?}"
    );

    // The reply's header is the request's ID, OPCODE and RD, QR set, the rest clear.
    let (h, _) = Header::decode(&bytes).unwrap_or_else(|e| panic!("{label}: header {e:?}"));
    assert!(h.qr, "{label}");
    assert_eq!(h.id, u16::from_be_bytes([req[0], req[1]]), "{label}: ID");
    assert_eq!(bytes[2] & 0x78, req[2] & 0x78, "{label}: OPCODE copied");
    assert_eq!(h.rd, req[2] & 1 != 0, "{label}: RD copied");
    assert!(
        !h.ra && !h.z && !h.ad && !h.cd,
        "{label}: RA, Z, AD, CD clear"
    );
    if tcp {
        assert!(!h.tc, "{label}: TC never set over TCP");
    }
    if h.tc {
        t.truncated += 1;
    }

    // Size rules.
    if tcp {
        assert!(bytes.len() <= 65_535, "{label}");
    } else {
        let cap = usize::from(r.config().udp_cap);
        let bound = udp_bound(req, cap);
        assert!(
            bytes.len() <= bound,
            "{label}: UDP reply of {} octets over bound {bound} for {req:02x?}",
            bytes.len()
        );
        // Amplification: the configured multiple of the request plus a minimal reply (header, a question of at most
        // 255+4 octets, an OPT of 11).
        let mult = r.config().amplification_multiple;
        assert!(
            bytes.len() <= req.len() * mult + 12 + 259 + 11,
            "{label}: {} octets for a {} octet request",
            bytes.len(),
            req.len()
        );
    }

    // Decoding: every reply the responder sends is one its own decoder accepts, including the minimal FORMERR.
    let msg = Message::decode(&bytes).unwrap_or_else(|e| {
        panic!("{label}: reply does not decode ({e:?}) for {req:02x?}: {bytes:02x?}")
    });
    t.reply_decoded += 1;
    if bytes.len() == 12 {
        t.bare_header += 1;
    }
    match h.rcode {
        Rcode::NOERROR => t.noerror += 1,
        Rcode::NXDOMAIN => t.nxdomain += 1,
        Rcode::REFUSED => t.refused += 1,
        Rcode::NOTIMP => t.notimp += 1,
        Rcode::FORMERR => t.formerr += 1,
        Rcode::BADVERS => t.badvers += 1,
        _ => {}
    }
    // FORMERR is the minimal reply: no records, and never the offending bytes echoed.
    if h.rcode == Rcode::FORMERR {
        assert!(
            msg.answers.is_empty() && msg.authority.is_empty(),
            "{label}: FORMERR with records"
        );
        assert!(!h.aa, "{label}");
        assert!(
            bytes.len() <= req.len() + 11 + 12,
            "{label}: FORMERR bigger than the request"
        );
    }
    // The question is echoed exactly (case included) when the request had one parseable question.
    if let (Ok(rq), [aq]) = (Message::decode(req), msg.questions.as_slice()) {
        if let [q] = rq.questions.as_slice() {
            assert!(q.name.exact_eq(&aq.name), "{label}: question case echoed");
            assert_eq!((q.qtype, q.qclass), (aq.qtype, aq.qclass), "{label}");
        }
    }
    // A decoded reply re-encodes to something that decodes to the same message.
    let again = msg
        .encode(&dnskit::wire::EncodeOptions::default())
        .unwrap()
        .bytes;
    assert_eq!(Message::decode(&again).unwrap(), msg, "{label}");
}

fn run(label: &str, ctx: RequestContext, seed: u64, config: Config) -> Tally {
    let r = lab::responder_with(config);
    let mut t = Tally::default();
    let mut i = 0usize;
    run_corpus_over(&bases(), seed, MUTATIONS, |bytes| {
        i += 1;
        check(
            &r,
            bytes,
            ctx,
            &mut t,
            &format!("{label} seed {seed:#x} #{i}"),
        );
    });
    t
}

fn assert_not_vacuous(t: &Tally, tcp: bool) {
    assert!(t.sends > MUTATIONS / 2, "{t:?}");
    assert!(t.drops_response > 100, "{t:?}");
    assert!(t.drops_short > 10, "{t:?}");
    assert!(t.formerr > 200, "{t:?}");
    assert!(t.noerror > 1000, "{t:?}");
    assert!(t.nxdomain > 100, "{t:?}");
    assert!(t.refused > 100, "{t:?}");
    assert!(t.notimp > 20, "{t:?}");
    assert!(t.bare_header > 0, "{t:?}");
    if tcp {
        assert_eq!(t.truncated, 0);
    } else {
        assert!(t.truncated > 5, "{t:?}");
    }
}

#[test]
fn fuzz_responder_over_udp() {
    let t = run("udp", RequestContext::udp(), SEED_UDP, Config::default());
    assert_not_vacuous(&t, false);
}

#[test]
fn fuzz_responder_over_tcp() {
    let t = run("tcp", tcp_ctx(), SEED_TCP, Config::default());
    assert_not_vacuous(&t, true);
}

#[test]
fn fuzz_responder_over_udp_with_a_small_cap_and_no_amplification_limit() {
    // The size rule alone: a 600-octet cap and a multiple so large only the size limit bites.
    let cfg = Config {
        udp_cap: 600,
        amplification_multiple: 100_000,
        ..Config::default()
    };
    let t = run("udp-cap600", RequestContext::udp(), SEED_UDP ^ 0xff, cfg);
    assert!(t.truncated > 5, "{t:?}");
    assert!(t.noerror > 1000, "{t:?}");
}

#[test]
fn fuzz_responder_over_udp_around_the_truncation_boundary() {
    // Requests whose answers are at or over the size limits, mutated: TC and the minimal reply get real exercise.
    let mut base = Vec::new();
    for name in [
        "big.lab.test",
        "bigalias.lab.test",
        "mid.lab.test",
        "mid2.lab.test",
    ] {
        for payload in [0u16, 512, 600, 1232, 4096] {
            let mut req = Req::new(name, Type::TXT).rd();
            if payload != 0 {
                req = req.edns(payload);
            }
            base.push(req.bytes());
        }
    }
    for (label, cfg) in [
        ("default", Config::default()),
        (
            "no-amp",
            Config {
                amplification_multiple: 100_000,
                ..Config::default()
            },
        ),
        (
            "amp16",
            Config {
                amplification_multiple: 16,
                ..Config::default()
            },
        ),
    ] {
        let r = lab::responder_with(cfg);
        let mut t = Tally::default();
        let mut i = 0usize;
        run_corpus_over(&base, SEED_UDP ^ 0xb16, MUTATIONS, |bytes| {
            i += 1;
            check(
                &r,
                bytes,
                RequestContext::udp(),
                &mut t,
                &format!("trunc-{label} #{i}"),
            );
        });
        assert!(t.truncated > 500, "{label}: {t:?}");
        assert!(t.noerror > 1000, "{label}: {t:?}");
    }
}

#[test]
fn fuzz_non_unicast_peers_are_never_answered() {
    let r = responder();
    let mut n = 0usize;
    run_corpus_over(&bases(), SEED_UDP ^ 1, 2000, |bytes| {
        for transport in [ServerTransport::Udp, ServerTransport::Tcp] {
            let ctx = RequestContext {
                transport,
                peer_is_unicast: false,
            };
            assert_eq!(
                r.handle(bytes, &ctx),
                Reply::Drop(DropReason::NonUnicastPeer)
            );
            n += 1;
        }
    });
    assert!(n > 4000);
}

#[test]
fn fuzz_client_parser_over_mutated_responder_output() {
    let r = responder();
    // Base: the responder's own replies, on both transports, to every valid request, with the request alongside so a
    // Pending can be built for it.
    let mut replies = Vec::new();
    let mut questions: Vec<Option<(u16, Question)>> = Vec::new();
    for req in lab_requests() {
        for ctx in [RequestContext::udp(), tcp_ctx()] {
            if let Reply::Send(b) = r.handle(&req, &ctx) {
                questions.push(
                    Message::decode(&req)
                        .ok()
                        .and_then(|m| m.questions.first().cloned().map(|q| (m.header.id, q))),
                );
                replies.push(b);
            }
        }
    }
    assert!(replies.len() > 300);
    // The unmutated replies are accepted by a matching Pending (or are a retry, or a REFUSED response, never ignored)
    // unless the request was one the matcher legitimately cannot pair (no single question).
    let peer: SocketAddr = lab_peer();
    let mut accepted = 0usize;
    for (b, q) in replies.iter().zip(&questions) {
        let Some((id, q)) = q else { continue };
        if b[2] & 0x78 != 0 {
            // The matcher only accepts OPCODE 0 replies: a NOTIMP reply to a non-query is ignored, by design.
            assert_eq!(
                Pending::new(peer, Transport::Udp, *id, q.clone()).check(&peer, Transport::Udp, b),
                Outcome::Ignore(dnskit::client::IgnoreReason::WrongOpcode)
            );
            continue;
        }
        let p = Pending::new(peer, Transport::Udp, *id, q.clone());
        match p.check(&peer, Transport::Udp, b) {
            Outcome::Response(_) | Outcome::RetryOverTcp(_) => accepted += 1,
            Outcome::Ignore(why) => panic!("genuine reply ignored ({why:?}): {b:02x?}"),
        }
    }
    assert!(accepted > 250, "{accepted}");

    let mut parsed_ok = 0usize;
    let mut idx = 0usize;
    run_corpus_over(&replies, SEED_REPLY, MUTATIONS, |bytes| {
        let (id, q) = questions[idx % questions.len()].clone().unwrap_or_else(|| {
            (
                0,
                Question {
                    name: Name::root(),
                    qtype: Type::A,
                    qclass: dnskit::wire::Class::IN,
                },
            )
        });
        idx += 1;
        let _ = Message::decode(bytes);
        if Response::parse(bytes).is_ok() {
            parsed_ok += 1;
        }
        let p = Pending::new(peer, Transport::Udp, id, q.clone());
        if let Outcome::Response(resp) | Outcome::RetryOverTcp(resp) =
            p.check(&peer, Transport::Udp, bytes)
        {
            assert_eq!(resp.message.header.id, id);
            assert!(resp.message.header.qr);
        }
        let mut set = PendingSet::new(2);
        set.insert(p).unwrap();
        let _ = set.accept(&peer, Transport::Udp, bytes);
        let _ = set.accept(&peer, Transport::Tcp, bytes);
    });
    assert!(parsed_ok > MUTATIONS / 20, "{parsed_ok}");
}

fn lab_peer() -> SocketAddr {
    "192.0.2.53:53".parse().unwrap()
}

#[test]
fn the_responder_is_deterministic() {
    let requests = bases();
    let r = responder();
    let first: Vec<(Reply, Reply)> = requests
        .iter()
        .map(|q| {
            (
                r.handle(q, &RequestContext::udp()),
                r.handle(q, &RequestContext::tcp()),
            )
        })
        .collect();
    assert!(first.iter().any(|(u, _)| matches!(u, Reply::Send(_))));
    for round in 0..100 {
        // Alternate between the same responder, a clone, and a freshly built one: no hidden state, no ordering effect.
        let fresh;
        let who: &Responder = match round % 3 {
            0 => &r,
            1 => {
                fresh = r.clone();
                &fresh
            }
            _ => {
                fresh = responder();
                &fresh
            }
        };
        for (q, want) in requests.iter().zip(&first) {
            assert_eq!(
                &who.handle(q, &RequestContext::udp()),
                &want.0,
                "round {round}"
            );
            assert_eq!(
                &who.handle(q, &RequestContext::tcp()),
                &want.1,
                "round {round}"
            );
        }
    }
    // The order of requests does not matter either: replay in reverse.
    for (q, want) in requests.iter().zip(&first).rev() {
        assert_eq!(&r.handle(q, &RequestContext::udp()), &want.0);
    }
}
