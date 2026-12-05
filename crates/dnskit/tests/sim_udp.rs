//! Rows `sim.udp`, `resp.uefi.a-aaaa` (end to end), `hostile.amplify` (end to end).
//!
//! A simulated UDP exchange: a client `Query` goes through the simulated network (fake clock, one tick of latency) to
//! `Responder::handle`, and whatever comes back goes to `PendingSet::accept`. Requests are cross-checked against the
//! independent raw builder in `lab/mod.rs`, and replies are asserted byte for byte.

#[path = "lab/mod.rs"]
mod lab;
#[path = "sim/mod.rs"]
mod sim;

use dnskit::client::{IgnoreReason, Outcome, Pending, PendingSet, Query, Response, Transport};
use dnskit::server::{Config, Responder};
use dnskit::wire::{Class, Message, Rcode, Rdata, Type};
use lab::{Req, hex, n, responder, responder_with};
use sim::{UdpSim, attacker_addr, client_addr, server_addr};
use std::net::IpAddr;

fn query(id: u16, name: &str, t: Type) -> Query {
    Query::new(id, n(name), t).unwrap()
}

/// One query, one reply, no interference: `(request bytes, reply bytes, outcome, tick it arrived)`.
fn ask(r: &Responder, q: &Query) -> (Vec<u8>, Vec<u8>, Outcome, u64) {
    let mut sim = UdpSim::new(r);
    let mut pending = PendingSet::new(8);
    pending
        .insert(Pending::from_query(server_addr(), Transport::Udp, q))
        .unwrap();
    let request = q.encode().unwrap();
    sim.send(client_addr(), server_addr(), &request);
    let seen = sim.run_client(&mut pending, 10);
    assert_eq!(seen.len(), 1, "exactly one datagram reaches the client");
    assert_eq!(sim.server_in, 1);
    assert_eq!(
        sim.server_out.len(),
        1,
        "one request, one reply, nothing else"
    );
    let (_, reply) = &sim.server_out[0];
    assert_eq!(reply.to, client_addr(), "the reply goes back to the sender");
    assert_eq!(reply.from, server_addr());
    let (tick, from, outcome) = seen.into_iter().next().unwrap();
    assert_eq!(from, server_addr());
    // send at 0, in flight to 1, handled at 1, in flight to 2.
    assert_eq!(tick, 2, "two ticks of latency on the fake clock");
    assert_eq!(
        pending.len(),
        usize::from(matches!(outcome, Outcome::Ignore(_)))
    );
    (request, reply.bytes.clone(), outcome, tick)
}

fn response(o: Outcome) -> Box<Response> {
    match o {
        Outcome::Response(r) => r,
        other => panic!("expected a response, got {other:?}"),
    }
}

const Q_A_ONLY: &str = "06 612d6f6e6c79 03 6c6162 04 74657374 00";

#[test]
fn a_for_a_lab_name_byte_for_byte() {
    let q = query(0x1234, "a-only.lab.test", Type::A);
    let (req, reply, outcome, _) = ask(&responder(), &q);
    assert_eq!(
        req,
        hex(&format!(
            "1234 0100 0001 0000 0000 0000 {Q_A_ONLY} 0001 0001"
        )),
        "the client's request octets"
    );
    assert_eq!(req, Req::new("a-only.lab.test", Type::A).rd().bytes());
    assert_eq!(
        reply,
        hex(&format!(
            "1234 8500 0001 0001 0000 0000 {Q_A_ONLY} 0001 0001
             c00c 0001 0001 00000e10 0004 c000020a"
        ))
    );
    let r = response(outcome);
    assert_eq!(r.rcode, Rcode::NOERROR);
    assert!(!r.truncated);
    assert_eq!(r.addresses.len(), 1);
    assert_eq!(r.addresses[0].addr, "192.0.2.10".parse::<IpAddr>().unwrap());
    assert_eq!(r.addresses[0].ttl.get(), 3600);
}

#[test]
fn aaaa_for_an_a_only_name_is_nodata_with_the_soa() {
    let q = query(0x1234, "a-only.lab.test", Type::AAAA);
    let (_, reply, outcome, _) = ask(&responder(), &q);
    // SOA at min(ttl 3600, minimum 300) = 300, owner and the names inside RDATA compressed to "lab.test" at 19.
    assert_eq!(
        reply,
        hex(&format!(
            "1234 8500 0001 0000 0001 0000 {Q_A_ONLY} 001c 0001
             c013 0006 0001 0000012c 0026
             02 6e73 c013  0a 686f73746d6173746572 c013
             78c42535 00001c20 00000384 00127500 0000012c"
        ))
    );
    let r = response(outcome);
    assert_eq!(r.rcode, Rcode::NOERROR);
    assert_eq!(r.message.answers.len(), 0);
    assert_eq!(r.addresses.len(), 0);
    assert!(matches!(r.message.authority[0].rdata, Rdata::Soa(_)));
    assert!(r.message.header.aa);
}

#[test]
fn a_for_an_aaaa_only_name_is_nodata_too() {
    let (_, reply, outcome, _) = ask(&responder(), &query(7, "v6.lab.test", Type::A));
    let r = response(outcome);
    assert_eq!(r.rcode, Rcode::NOERROR);
    assert_eq!(r.message.answers.len(), 0);
    assert_eq!(r.message.authority.len(), 1);
    assert_eq!(&reply[6..12], &[0, 0, 0, 1, 0, 0], "ANCOUNT 0, NSCOUNT 1");
    let (_, _, outcome, _) = ask(&responder(), &query(8, "v6.lab.test", Type::AAAA));
    assert_eq!(
        response(outcome).addresses[0].addr,
        "2001:db8::1".parse::<IpAddr>().unwrap()
    );
}

#[test]
fn missing_name_is_nxdomain_with_the_soa() {
    let q = query(0x1234, "nope.lab.test", Type::A);
    let (_, reply, outcome, _) = ask(&responder(), &q);
    assert_eq!(
        reply,
        hex("1234 8503 0001 0000 0001 0000
             04 6e6f7065 03 6c6162 04 74657374 00 0001 0001
             c011 0006 0001 0000012c 0026
             02 6e73 c011  0a 686f73746d6173746572 c011
             78c42535 00001c20 00000384 00127500 0000012c")
    );
    let r = response(outcome);
    assert_eq!(r.rcode, Rcode::NXDOMAIN);
    assert!(r.message.header.aa);
}

#[test]
fn out_of_zone_is_refused_and_says_nothing_else() {
    let q = query(0x1234, "www.example.org", Type::A);
    let (_, reply, outcome, _) = ask(&responder(), &q);
    assert_eq!(
        reply,
        hex("1234 8105 0001 0000 0000 0000
             03 777777 07 6578616d706c65 03 6f7267 00 0001 0001"),
        "REFUSED: question echoed, AA clear, no records"
    );
    let r = response(outcome);
    assert_eq!(r.rcode, Rcode::REFUSED);
    assert!(!r.message.header.aa);
}

#[test]
fn edns_and_non_edns_replies_differ_by_exactly_the_opt() {
    let r = responder();
    let plain = query(0x1234, "a-only.lab.test", Type::A);
    let with = plain.clone().edns(1232).unwrap();
    let (req, reply, outcome, _) = ask(&r, &with);
    assert_eq!(
        req,
        Req::new("a-only.lab.test", Type::A).rd().edns(1232).bytes()
    );
    assert_eq!(
        reply,
        hex(&format!(
            "1234 8500 0001 0001 0000 0001 {Q_A_ONLY} 0001 0001
             c00c 0001 0001 00000e10 0004 c000020a
             00 0029 04d0 00000000 0000"
        )),
        "OPT: root owner, TYPE 41, the server's 1232, no flags, no options"
    );
    let resp = response(outcome);
    assert_eq!(resp.edns.as_ref().unwrap().udp_payload, 1232);
    assert_eq!(resp.edns.as_ref().unwrap().version, 0);

    let (_, plain_reply, outcome, _) = ask(&r, &plain);
    assert!(response(outcome).edns.is_none(), "no OPT without an OPT");
    // Same message once the OPT and ARCOUNT are taken away.
    let mut stripped = reply.clone();
    stripped.truncate(stripped.len() - 11);
    stripped[11] = 0;
    assert_eq!(stripped, plain_reply);

    // A NXDOMAIN with EDNS keeps the OPT after the authority section.
    let (_, nx, outcome, _) = ask(&r, &query(5, "nope.lab.test", Type::A).edns(512).unwrap());
    let resp = response(outcome);
    assert_eq!(resp.rcode, Rcode::NXDOMAIN);
    assert!(resp.edns.is_some());
    assert_eq!(&nx[nx.len() - 11..], &hex("00 0029 04d0 00000000 0000")[..]);
}

#[test]
fn case_randomised_qname_is_echoed_and_accepted() {
    // RFC 4343 and the 0x20 hardening: the server must return the question with the case it was sent.
    let r = responder();
    let lower = query(0x1234, "a-only.lab.test", Type::A);
    let (_, lower_reply, _, _) = ask(&r, &lower);
    for mixed in ["A-oNlY.lAb.TeSt", "A-ONLY.LAB.TEST", "a-onLy.lab.tESt"] {
        let q = query(0x1234, mixed, Type::A);
        let (req, reply, outcome, _) = ask(&r, &q);
        // The question's octets are the request's, case and all.
        let q_len = 17 + 4;
        assert_eq!(&reply[12..12 + q_len], &req[12..12 + q_len], "{mixed}");
        assert_ne!(
            &reply[12..12 + q_len],
            &lower_reply[12..12 + q_len],
            "{mixed} differs from the lowercase question"
        );
        // The answer owner is a pointer to the question, so only the question's octets differ from the lowercase one.
        assert_eq!(&reply[..12], &lower_reply[..12]);
        assert_eq!(&reply[12 + q_len..], &lower_reply[12 + q_len..]);
        let resp = response(outcome);
        assert_eq!(resp.addresses.len(), 1);
        assert!(
            resp.message.questions[0].name.exact_eq(&q.question().name),
            "exact case survives the round trip"
        );
    }
}

#[test]
fn a_reply_that_lowercases_the_question_is_still_accepted_by_the_matcher() {
    // The matcher folds ASCII case (RFC 4343); a stricter 0x20 check is the caller's, using exact_eq above.
    let r = responder();
    let q = query(1, "A-ONLY.lab.test", Type::A);
    let (_, reply, _, _) = ask(&r, &query(1, "a-only.lab.test", Type::A));
    let p = Pending::from_query(server_addr(), Transport::Udp, &q);
    assert!(matches!(
        p.check(&server_addr(), Transport::Udp, &reply),
        Outcome::Response(_)
    ));
}

#[test]
fn spoofed_replies_are_ignored_and_the_real_one_still_wins() {
    let r = responder();
    let q = query(0x4242, "a-only.lab.test", Type::A);
    let mut sim = UdpSim::new(&r);
    let mut pending = PendingSet::new(8);
    pending
        .insert(Pending::from_query(server_addr(), Transport::Udp, &q))
        .unwrap();
    sim.send(client_addr(), server_addr(), &q.encode().unwrap());

    // The real answer for this question, built by the responder, then forged four ways.
    let genuine = lab::send(
        &r,
        &q.encode().unwrap(),
        dnskit::server::RequestContext::udp(),
    );
    let mut wrong_id = genuine.clone();
    wrong_id[1] ^= 1;
    let other_question = lab::send(
        &r,
        &query(0x4242, "mx.lab.test", Type::A).encode().unwrap(),
        dnskit::server::RequestContext::udp(),
    );
    let mut as_query = genuine.clone();
    as_query[2] &= !0x80;
    // One tick before the real reply (which arrives at tick 2) lands.
    sim.send(attacker_addr(), client_addr(), &genuine); // right bytes, wrong peer
    sim.send(server_addr(), client_addr(), &wrong_id); // right peer, wrong ID
    sim.send(server_addr(), client_addr(), &other_question); // right ID, wrong question
    sim.send(server_addr(), client_addr(), &as_query); // QR clear
    sim.send(server_addr(), client_addr(), &genuine[..9]); // runt
    let mut seen = sim.run_client(&mut pending, 1);
    assert_eq!(pending.len(), 1, "forgeries leave the query outstanding");
    seen.extend(sim.run_client(&mut pending, 6));
    let kinds: Vec<_> = seen.iter().map(|(_, _, o)| o.clone()).collect();
    assert_eq!(
        kinds[..5],
        [
            Outcome::Ignore(IgnoreReason::NoMatch),
            Outcome::Ignore(IgnoreReason::NoMatch),
            Outcome::Ignore(IgnoreReason::WrongQuestion),
            Outcome::Ignore(IgnoreReason::NotAResponse),
            Outcome::Ignore(IgnoreReason::NoMatch),
        ],
        "PendingSet reports NoMatch unless the datagram got past the ID check"
    );
    // The genuine reply is the last datagram to arrive and is accepted.
    assert!(matches!(&kinds[5], Outcome::Response(r) if r.addresses.len() == 1));
    assert!(pending.is_empty());

    // The same forgeries one at a time against a bare Pending give the specific reason.
    let p = Pending::from_query(server_addr(), Transport::Udp, &q);
    let udp = Transport::Udp;
    assert_eq!(
        p.check(&attacker_addr(), udp, &genuine),
        Outcome::Ignore(IgnoreReason::WrongPeer)
    );
    assert_eq!(
        p.check(&server_addr(), udp, &wrong_id),
        Outcome::Ignore(IgnoreReason::WrongId)
    );
    assert_eq!(
        p.check(&server_addr(), Transport::Tcp, &genuine),
        Outcome::Ignore(IgnoreReason::WrongTransport)
    );
    assert_eq!(
        p.check(&server_addr(), udp, &genuine[..9]),
        Outcome::Ignore(IgnoreReason::ShortHeader)
    );
}

#[test]
fn spoof_only_traffic_ends_in_a_timeout_on_the_fake_clock() {
    let r = responder();
    let q = query(9, "a-only.lab.test", Type::A);
    let mut sim = UdpSim::new(&r);
    let mut pending = PendingSet::new(4);
    pending
        .insert(Pending::from_query(server_addr(), Transport::Udp, &q))
        .unwrap();
    // The query is lost on the way: never sent. An attacker answers from its own address.
    let forged = lab::send(
        &r,
        &q.encode().unwrap(),
        dnskit::server::RequestContext::udp(),
    );
    sim.send(attacker_addr(), client_addr(), &forged);
    let deadline = 5;
    let seen = sim.run_client(&mut pending, deadline);
    assert_eq!(seen.len(), 1);
    assert!(matches!(seen[0].2, Outcome::Ignore(_)));
    assert_eq!(
        sim.clock.now(),
        deadline,
        "the test, not a wall clock, ends the wait"
    );
    assert_eq!(sim.server_in, 0);
    // The caller's timeout policy: cancel, which the matcher reports truthfully.
    assert!(pending.cancel(&server_addr(), Transport::Udp, 9));
    assert!(pending.is_empty());
}

#[test]
fn a_and_aaaa_back_to_back_get_independent_correct_replies() {
    // resp.uefi.a-aaaa: a single-stack firmware may ask only one; both asked back to back must not disturb each other.
    let r = responder();
    for edns in [false, true] {
        let mut sim = UdpSim::new(&r);
        let mut pending = PendingSet::new(8);
        let mut queries = Vec::new();
        for (id, name, t) in [
            (1u16, "a-only.lab.test", Type::A),
            (2, "a-only.lab.test", Type::AAAA),
            (3, "v6.lab.test", Type::A),
            (4, "v6.lab.test", Type::AAAA),
            (5, "multi.lab.test", Type::A),
            (6, "multi.lab.test", Type::AAAA),
        ] {
            let mut q = query(id, name, t);
            if edns {
                q = q.edns(1232).unwrap();
            }
            pending
                .insert(Pending::from_query(server_addr(), Transport::Udp, &q))
                .unwrap();
            sim.send(client_addr(), server_addr(), &q.encode().unwrap());
            queries.push(q);
        }
        let seen = sim.run_client(&mut pending, 10);
        assert_eq!(seen.len(), 6);
        assert!(pending.is_empty());
        let mut by_id = std::collections::BTreeMap::new();
        for (_, _, o) in seen {
            let resp = response(o);
            by_id.insert(resp.message.header.id, resp);
        }
        let addrs = |id: u16| -> Vec<String> {
            by_id[&id]
                .addresses
                .iter()
                .map(|a| a.addr.to_string())
                .collect()
        };
        assert_eq!(addrs(1), ["192.0.2.10"]);
        assert!(addrs(2).is_empty() && by_id[&2].message.answers.is_empty());
        assert!(addrs(3).is_empty() && by_id[&3].message.answers.is_empty());
        assert_eq!(addrs(4), ["2001:db8::1"]);
        assert_eq!(addrs(5), ["192.0.2.11", "192.0.2.12", "192.0.2.13"]);
        assert_eq!(addrs(6).len(), 0);
        for id in [2u16, 3, 6] {
            let m: &Message = &by_id[&id].message;
            assert_eq!(m.header.rcode, Rcode::NOERROR, "NODATA, not NXDOMAIN");
            assert!(matches!(m.authority[0].rdata, Rdata::Soa(_)));
            assert_eq!(m.edns().unwrap().is_some(), edns);
        }
    }
}

// ---- truncation and amplification ----

fn header_and_question(req: &[u8], flags: [u8; 2]) -> Vec<u8> {
    // The minimal reply: ID, flags, QDCOUNT 1, nothing else, and the request's question octets.
    let mut v = vec![req[0], req[1], flags[0], flags[1], 0, 1, 0, 0, 0, 0, 0, 0];
    v.extend_from_slice(&req[12..]);
    v
}

#[test]
fn a_big_answer_over_udp_truncates_and_the_client_is_told_to_retry_over_tcp() {
    let r = responder();
    let q = query(0x0a0a, "big.lab.test", Type::TXT);
    let (req, reply, outcome, _) = ask(&r, &q);
    // QR AA TC RD, no records: header and the question echoed.
    assert_eq!(reply, header_and_question(&req, [0x87, 0x00]));
    let Outcome::RetryOverTcp(resp) = outcome else {
        panic!("expected RetryOverTcp, got {outcome:?}");
    };
    assert!(resp.truncated);
    assert_eq!(resp.message.answers.len(), 0);
    assert_eq!(resp.rcode, Rcode::NOERROR);
}

#[test]
fn size_truncation_without_the_amplification_cap_cuts_whole_rrsets_at_the_limit() {
    // Take the amplification rule out of the way (multiple 1000) to see the 512 / requestor / cap rule alone.
    let r = responder_with(Config {
        amplification_multiple: 1000,
        ..Config::default()
    });
    // mid2: six 80-octet TXT strings, ~560 octets: too big for 512, fits once EDNS says 1232.
    let (req, reply, outcome, _) = ask(&r, &query(1, "mid2.lab.test", Type::TXT));
    assert_eq!(reply, header_and_question(&req, [0x87, 0x00]));
    assert!(matches!(outcome, Outcome::RetryOverTcp(_)));

    let (_, reply, outcome, _) = ask(
        &r,
        &query(2, "mid2.lab.test", Type::TXT).edns(1232).unwrap(),
    );
    assert!(reply.len() > 512 && reply.len() <= 1232);
    assert_eq!(response(outcome).message.answers.len(), 6);

    // big.lab.test is ~1500 octets: even a 4096 requestor is held to the server's cap of 1232.
    let (_, reply, outcome, _) = ask(&r, &query(3, "big.lab.test", Type::TXT).edns(4096).unwrap());
    let Outcome::RetryOverTcp(resp) = outcome else {
        panic!("expected truncation at the cap");
    };
    assert!(resp.truncated);
    assert!(reply.len() <= 1232, "reply of {} octets", reply.len());
    assert_eq!(reply[2] & 0x02, 0x02, "TC set");
    // A requestor that asks for less than the cap gets its own limit (floor 512).
    let (_, reply, _, _) = ask(&r, &query(4, "mid2.lab.test", Type::TXT).edns(600).unwrap());
    assert!(reply.len() > 512 && reply.len() <= 600);
    // The cap itself can be lowered, and under 512 acts as 512.
    let small = responder_with(Config {
        udp_cap: 100,
        amplification_multiple: 1000,
        ..Config::default()
    });
    let (_, reply, outcome, _) = ask(
        &small,
        &query(5, "mid2.lab.test", Type::TXT).edns(4096).unwrap(),
    );
    assert!(matches!(outcome, Outcome::RetryOverTcp(_)));
    assert!(reply.len() <= 512);
}

#[test]
fn amplification_tiny_query_for_a_big_answer_gets_the_minimal_tc_reply() {
    let r = responder(); // multiple 4
    let m = u64::try_from(r.config().amplification_multiple).unwrap();
    assert_eq!(m, 4);
    for (name, t) in [("big.lab.test", Type::TXT), ("mid.lab.test", Type::TXT)] {
        let q = query(0x0b0b, name, t);
        let (req, reply, outcome, _) = ask(&r, &q);
        assert_eq!(reply, header_and_question(&req, [0x87, 0x00]), "{name}");
        assert!(matches!(outcome, Outcome::RetryOverTcp(_)), "{name}");
        // The minimal reply is header plus question: exactly the request's size, far under 4x plus minimal.
        assert_eq!(reply.len(), req.len(), "{name}");
    }
    // A CNAME to a big set: whole RRsets only, so the CNAME alone may survive with TC set; still small and still a retry.
    let (req, reply, outcome, _) = ask(&r, &query(0x0d0d, "bigalias.lab.test", Type::TXT));
    assert_eq!(reply[2] & 0x02, 0x02, "TC");
    assert!(reply.len() <= 4 * req.len() + req.len());
    let Outcome::RetryOverTcp(resp) = outcome else {
        panic!("expected RetryOverTcp");
    };
    assert!(
        resp.message
            .answers
            .iter()
            .all(|a| matches!(a.rdata, Rdata::Cname(_)))
    );
    // With EDNS the minimal reply carries the OPT, and nothing else.
    let q = query(0x0c0c, "big.lab.test", Type::TXT).edns(4096).unwrap();
    let (req, reply, _, _) = ask(&r, &q);
    let mut want = header_and_question(&req[..req.len() - 11], [0x87, 0x00]);
    want[11] = 1;
    want.extend_from_slice(&hex("00 0029 04d0 00000000 0000"));
    assert_eq!(reply, want);
}

#[test]
fn amplification_boundary_is_exactly_multiple_times_request_plus_minimal() {
    // mid.lab.test fits in 512, so only the amplification rule can truncate it.
    let full = {
        let r = responder_with(Config {
            amplification_multiple: 1000,
            ..Config::default()
        });
        let (_, reply, outcome, _) = ask(&r, &query(1, "mid.lab.test", Type::TXT));
        assert!(matches!(outcome, Outcome::Response(_)));
        reply.len()
    };
    assert!(full < 512);
    let q = query(1, "mid.lab.test", Type::TXT);
    let req_len = q.encode().unwrap().len();
    let minimal = req_len; // header and the same question, no OPT
    let needed = (full - minimal).div_ceil(req_len);
    assert!(needed >= 2, "the fixture must exceed one times the request");
    // `needed` lets the full reply through, `needed - 1` does not.
    assert!((needed - 1) * req_len + minimal < full && needed * req_len + minimal >= full);
    for (multiple, expect_full) in [(needed, true), (needed - 1, false)] {
        let r = responder_with(Config {
            amplification_multiple: multiple,
            ..Config::default()
        });
        let (req, reply, outcome, _) = ask(&r, &q);
        if expect_full {
            assert_eq!(reply.len(), full, "multiple {multiple}");
            assert!(matches!(outcome, Outcome::Response(_)));
        } else {
            assert_eq!(
                reply,
                header_and_question(&req, [0x87, 0x00]),
                "multiple {multiple}"
            );
            assert!(matches!(outcome, Outcome::RetryOverTcp(_)));
        }
    }
    // A multiple of zero acts as one (the config is normalised), never as "unlimited" or "no reply".
    let r = responder_with(Config {
        amplification_multiple: 0,
        ..Config::default()
    });
    assert_eq!(r.config().amplification_multiple, 1);
}

#[test]
fn truncated_reply_class_is_in() {
    // A retry keeps the question: the matcher kept the TC reply's question, class IN.
    let r = responder();
    let (_, _, outcome, _) = ask(&r, &query(1, "big.lab.test", Type::TXT));
    let Outcome::RetryOverTcp(resp) = outcome else {
        panic!()
    };
    assert_eq!(resp.message.questions[0].qclass, Class::IN);
    assert_eq!(resp.message.questions[0].qtype, Type::TXT);
}
