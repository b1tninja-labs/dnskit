//! Rows `client.query`, `client.match`, `client.parse`.

use dnskit::client::{
    ChainStatus, DEFAULT_TTL_CAP, Error, IgnoreReason, MAX_CNAME_CHAIN, Negative, Outcome, Pending,
    PendingSet, Query, Response, SetFull, Transport,
};
use dnskit::stream::{Reassembler, frame};
use dnskit::wire::{
    Class, Edns, EncodeOptions, Header, Message, Name, Rcode, Rdata, Record, Soa, Ttl, Type,
};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

fn n(s: &str) -> Name {
    Name::from_dotted(s).unwrap()
}

fn peer(last: u8, port: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, last)), port)
}

fn rec(owner: &str, ttl: u32, rdata: Rdata) -> Record {
    Record {
        name: n(owner),
        class: Class::IN,
        ttl: Ttl::from_wire(ttl),
        rdata,
    }
}

/// A response to `q` with the given answers.
fn response_to(q: &Query, answers: Vec<Record>) -> Message {
    Message {
        header: Header {
            id: q.id(),
            qr: true,
            rd: true,
            ra: true,
            ..Header::default()
        },
        questions: vec![q.question().clone()],
        answers,
        authority: Vec::new(),
        additional: Vec::new(),
    }
}

fn enc(m: &Message) -> Vec<u8> {
    m.encode(&EncodeOptions::default()).unwrap().bytes
}

fn query(id: u16, name: &str, t: Type) -> Query {
    Query::new(id, n(name), t).unwrap()
}

// ---- client.query ----

#[test]
fn query_bytes_are_exact() {
    let bytes = query(0x1234, "www.example.test", Type::A).encode().unwrap();
    let want: Vec<u8> = [
        &[0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0][..],
        &[3, b'w', b'w', b'w', 7],
        b"example",
        &[4],
        b"test",
        &[0, 0, 1, 0, 1],
    ]
    .concat();
    assert_eq!(bytes, want);
}

#[test]
fn query_rd_as_asked() {
    let q = query(1, "a.test", Type::A).recursion_desired(false);
    assert_eq!(q.encode().unwrap()[2], 0x00);
    let q = query(1, "a.test", Type::A).recursion_desired(true);
    assert_eq!(q.encode().unwrap()[2], 0x01);
}

#[test]
fn query_same_input_same_bytes_no_randomness() {
    let a = query(7, "a.test", Type::AAAA).edns(1232).unwrap();
    assert_eq!(a.encode().unwrap(), a.clone().encode().unwrap());
    assert_eq!(a.id(), 7);
}

#[test]
fn query_edns_states_payload_and_leaves_do_clear() {
    let bytes = query(9, "a.test", Type::A)
        .edns(1232)
        .unwrap()
        .encode()
        .unwrap();
    let m = Message::decode(&bytes).unwrap();
    assert_eq!(m.additional.len(), 1);
    let e = m.edns().unwrap().unwrap();
    assert_eq!(e.udp_payload, 1232);
    assert!(!e.dnssec_ok());
    assert_eq!((e.version, e.extended_rcode, e.flags), (0, 0, 0));
    // ARCOUNT is 1 on the wire.
    assert_eq!(&bytes[10..12], &[0, 1]);
    // No EDNS by default.
    let plain = query(9, "a.test", Type::A).encode().unwrap();
    assert_eq!(&plain[10..12], &[0, 0]);
}

#[test]
fn query_limits_are_errors() {
    assert!(matches!(
        Query::new(1, n("a.test"), Type::OPT),
        Err(Error::InvalidQtype(_))
    ));
    assert!(matches!(
        Query::new(1, n("a.test"), Type(0)),
        Err(Error::InvalidQtype(_))
    ));
    assert_eq!(
        query(1, "a.test", Type::A).edns(100),
        Err(Error::EdnsPayloadTooSmall(100))
    );
    // Name limits come from the wire layer.
    assert!(Name::from_dotted(&"a".repeat(64)).is_err());
    let long = vec!["abcdefghi"; 30].join(".");
    assert!(Name::from_dotted(&long).is_err());
}

#[test]
fn query_decodes_as_a_standard_query() {
    let m = Message::decode(&query(5, "x.test", Type::MX).encode().unwrap()).unwrap();
    assert!(!m.header.qr && m.header.rd);
    assert_eq!(m.header.opcode.0, 0);
    assert_eq!(m.questions.len(), 1);
    assert_eq!(m.questions[0].qtype, Type::MX);
    assert_eq!(m.questions[0].qclass, Class::IN);
}

// ---- client.match ----

fn pending_for(q: &Query, p: SocketAddr) -> Pending<SocketAddr> {
    Pending::from_query(p, Transport::Udp, q)
}

fn a_answer(q: &Query) -> Vec<u8> {
    enc(&response_to(
        q,
        vec![rec(
            "www.example.test",
            60,
            Rdata::A(Ipv4Addr::new(10, 0, 0, 1)),
        )],
    ))
}

#[test]
fn match_accepts_the_right_response() {
    let q = query(0x4242, "www.example.test", Type::A);
    let p = pending_for(&q, peer(1, 53));
    let out = p.check(&peer(1, 53), Transport::Udp, &a_answer(&q));
    let Outcome::Response(r) = out else {
        panic!("{out:?}")
    };
    assert_eq!(r.addresses.len(), 1);
}

#[test]
fn match_is_case_insensitive_on_qname() {
    let q = query(3, "www.example.test", Type::A);
    let p = pending_for(&q, peer(1, 53));
    let mut m = response_to(&q, Vec::new());
    m.questions[0].name = n("WWW.Example.TEST");
    let out = p.check(&peer(1, 53), Transport::Udp, &enc(&m));
    assert!(matches!(out, Outcome::Response(_)), "{out:?}");
}

#[test]
fn match_each_attribute_mismatch_is_ignore() {
    let q = query(0x4242, "www.example.test", Type::A);
    let p = pending_for(&q, peer(1, 53));
    let good = response_to(&q, Vec::new());
    let check = |m: &Message| p.check(&peer(1, 53), Transport::Udp, &enc(m));

    let mut m = good.clone();
    m.header.id ^= 1;
    assert_eq!(check(&m), Outcome::Ignore(IgnoreReason::WrongId));

    let mut m = good.clone();
    m.header.qr = false;
    assert_eq!(check(&m), Outcome::Ignore(IgnoreReason::NotAResponse));

    let mut m = good.clone();
    m.questions[0].name = n("www.example.test2");
    assert_eq!(check(&m), Outcome::Ignore(IgnoreReason::WrongQuestion));

    let mut m = good.clone();
    m.questions[0].qtype = Type::AAAA;
    assert_eq!(check(&m), Outcome::Ignore(IgnoreReason::WrongQuestion));

    let mut m = good.clone();
    m.questions[0].qclass = Class::CH;
    assert_eq!(check(&m), Outcome::Ignore(IgnoreReason::WrongQuestion));

    let mut m = good.clone();
    m.questions.clear();
    assert_eq!(check(&m), Outcome::Ignore(IgnoreReason::QuestionCount));

    let mut m = good.clone();
    m.questions.push(m.questions[0].clone());
    assert_eq!(check(&m), Outcome::Ignore(IgnoreReason::QuestionCount));

    let mut m = good.clone();
    m.header.opcode = dnskit::wire::Opcode::NOTIFY;
    assert_eq!(check(&m), Outcome::Ignore(IgnoreReason::WrongOpcode));

    // Right bytes, wrong source address, wrong source port, wrong transport.
    let bytes = enc(&good);
    assert_eq!(
        p.check(&peer(2, 53), Transport::Udp, &bytes),
        Outcome::Ignore(IgnoreReason::WrongPeer)
    );
    assert_eq!(
        p.check(&peer(1, 54), Transport::Udp, &bytes),
        Outcome::Ignore(IgnoreReason::WrongPeer)
    );
    assert_eq!(
        p.check(&peer(1, 53), Transport::Tcp, &bytes),
        Outcome::Ignore(IgnoreReason::WrongTransport)
    );
    // Garbage and short input are Ignore, not errors.
    assert_eq!(
        p.check(&peer(1, 53), Transport::Udp, &[1, 2, 3]),
        Outcome::Ignore(IgnoreReason::ShortHeader)
    );
    let mut bad = bytes;
    bad.truncate(bad.len() - 3);
    assert_eq!(
        p.check(&peer(1, 53), Transport::Udp, &bad),
        Outcome::Ignore(IgnoreReason::Malformed)
    );
}

#[test]
fn match_ignore_leaves_the_query_outstanding() {
    let q = query(10, "a.test", Type::A);
    let p = pending_for(&q, peer(1, 53));
    let mut spoof = response_to(&q, Vec::new());
    spoof.header.id = 11;
    assert!(matches!(
        p.check(&peer(1, 53), Transport::Udp, &enc(&spoof)),
        Outcome::Ignore(_)
    ));
    // The real one is still accepted afterwards.
    let real = enc(&response_to(&q, Vec::new()));
    assert!(matches!(
        p.check(&peer(1, 53), Transport::Udp, &real),
        Outcome::Response(_)
    ));
}

#[test]
fn match_tc_over_udp_is_retry_over_tcp_data() {
    let q = query(10, "a.test", Type::A);
    let p = pending_for(&q, peer(1, 53));
    let mut m = response_to(&q, Vec::new());
    m.header.tc = true;
    let out = p.check(&peer(1, 53), Transport::Udp, &enc(&m));
    let Outcome::RetryOverTcp(r) = out else {
        panic!("{out:?}")
    };
    assert!(r.truncated);
    // Over TCP the same flag is just data on a normal response.
    let pt = Pending::from_query(peer(1, 53), Transport::Tcp, &q);
    assert!(matches!(
        pt.check(&peer(1, 53), Transport::Tcp, &enc(&m)),
        Outcome::Response(_)
    ));
}

#[test]
fn match_tcp_out_of_order_by_id_and_question() {
    let server = peer(1, 53);
    let qa = query(1, "a.test", Type::A);
    let qb = query(2, "b.test", Type::A);
    let qc = query(3, "c.test", Type::AAAA);
    let mut set = PendingSet::new(8);
    for q in [&qa, &qb, &qc] {
        set.insert(Pending::from_query(server, Transport::Tcp, q))
            .unwrap();
    }
    // Pipelined answers arrive c, a, b, framed in one buffer and cut by the reassembler.
    let mut wire = Vec::new();
    for q in [&qc, &qa, &qb] {
        wire.extend(frame(&enc(&response_to(q, Vec::new()))).unwrap());
    }
    let mut re = Reassembler::default();
    let mut input = wire.as_slice();
    let mut order = Vec::new();
    while let Some(msg) = re.next_message(&mut input).unwrap() {
        match set.accept(&server, Transport::Tcp, &msg) {
            Outcome::Response(r) => order.push(r.message.header.id),
            other => panic!("{other:?}"),
        }
    }
    assert_eq!(order, [3, 1, 2]);
    assert!(set.is_empty());
}

#[test]
fn match_set_tcp_refuses_an_id_in_flight_on_the_connection() {
    // RFC 7766 6.2.1: a client MUST NOT reuse the ID of an in-flight query on one connection, whatever it asks.
    let server = peer(1, 53);
    let qa = query(9, "a.test", Type::A);
    let qb = query(9, "b.test", Type::AAAA);
    let mut set = PendingSet::new(8);
    set.insert(Pending::from_query(server, Transport::Tcp, &qa))
        .unwrap();
    assert_eq!(
        set.insert(Pending::from_query(server, Transport::Tcp, &qb)),
        Err(SetFull::Duplicate)
    );
    // Another connection, or the other transport, is free to use it.
    set.insert(Pending::from_query(peer(2, 53), Transport::Tcp, &qb))
        .unwrap();
    set.insert(Pending::from_query(server, Transport::Udp, &qb))
        .unwrap();
    // Once answered, the ID is free again.
    let out = set.accept(&server, Transport::Tcp, &enc(&response_to(&qa, Vec::new())));
    assert!(matches!(out, Outcome::Response(_)), "{out:?}");
    set.insert(Pending::from_query(server, Transport::Tcp, &qb))
        .unwrap();
}

#[test]
fn query_ad_and_do_are_set_only_when_asked() {
    let plain = query(1, "a.test", Type::A);
    let m = Message::decode(&plain.encode().unwrap()).unwrap();
    assert!(!m.header.ad);
    assert!(m.edns().unwrap().is_none());

    let ad = plain.clone().authentic_data(true);
    let m = Message::decode(&ad.encode().unwrap()).unwrap();
    assert!(m.header.ad);
    assert!(m.edns().unwrap().is_none(), "AD needs no OPT");

    let signed = plain.clone().dnssec_ok(true);
    assert_eq!(signed.edns_payload(), Some(512));
    let e = Message::decode(&signed.encode().unwrap())
        .unwrap()
        .edns()
        .unwrap()
        .expect("OPT");
    assert!(e.dnssec_ok());
    assert_eq!(e.udp_payload, 512);

    // The stated size wins, in either order.
    for q in [
        plain.clone().dnssec_ok(true).edns(1232).unwrap(),
        plain.clone().edns(1232).unwrap().dnssec_ok(true),
    ] {
        let e = q.to_message().edns().unwrap().expect("OPT");
        assert!(e.dnssec_ok());
        assert_eq!(e.udp_payload, 1232);
    }
    let cleared = signed.dnssec_ok(false).to_message();
    assert!(!cleared.edns().unwrap().expect("OPT stays").dnssec_ok());
}

#[test]
fn query_cd_is_set_only_when_asked() {
    let plain = query(1, "a.test", Type::A);
    let m = Message::decode(&plain.encode().unwrap()).unwrap();
    assert!(!m.header.cd);

    let cd = plain.clone().checking_disabled(true);
    let m = Message::decode(&cd.encode().unwrap()).unwrap();
    assert!(m.header.cd);
    assert!(
        !m.header.ad && m.edns().unwrap().is_none(),
        "CD needs no OPT and sets nothing else"
    );

    // It is independent of AD and DO, and can be cleared again.
    let all = cd.clone().authentic_data(true).dnssec_ok(true).to_message();
    assert!(all.header.cd && all.header.ad && all.edns().unwrap().unwrap().dnssec_ok());
    assert!(!cd.checking_disabled(false).to_message().header.cd);
}

#[test]
fn match_set_same_id_is_split_by_question() {
    let server = peer(1, 53);
    let qa = query(9, "a.test", Type::A);
    let qb = query(9, "b.test", Type::A);
    let mut set = PendingSet::new(8);
    set.insert(Pending::from_query(server, Transport::Udp, &qa))
        .unwrap();
    set.insert(Pending::from_query(server, Transport::Udp, &qb))
        .unwrap();
    let out = set.accept(&server, Transport::Udp, &enc(&response_to(&qb, Vec::new())));
    let Outcome::Response(r) = out else {
        panic!("{out:?}")
    };
    assert_eq!(r.message.questions[0].name, n("b.test"));
    assert_eq!(set.len(), 1);
    // A reply for neither is ignored and the set is unchanged.
    let other = query(9, "c.test", Type::A);
    let out = set.accept(
        &server,
        Transport::Udp,
        &enc(&response_to(&other, Vec::new())),
    );
    assert_eq!(out, Outcome::Ignore(IgnoreReason::WrongQuestion));
    assert_eq!(set.len(), 1);
}

#[test]
fn match_set_other_connection_is_ignored() {
    // For TCP the peer key is the connection: same server address, different connection id.
    let mut set: PendingSet<(u32, SocketAddr)> = PendingSet::new(4);
    let q = query(5, "a.test", Type::A);
    set.insert(Pending::from_query((1, peer(1, 53)), Transport::Tcp, &q))
        .unwrap();
    let bytes = enc(&response_to(&q, Vec::new()));
    assert!(matches!(
        set.accept(&(2, peer(1, 53)), Transport::Tcp, &bytes),
        Outcome::Ignore(_)
    ));
    assert_eq!(set.len(), 1);
    assert!(matches!(
        set.accept(&(1, peer(1, 53)), Transport::Tcp, &bytes),
        Outcome::Response(_)
    ));
}

#[test]
fn match_set_is_bounded_and_rejects_duplicates() {
    let q1 = query(1, "a.test", Type::A);
    let q2 = query(2, "a.test", Type::A);
    let mut set = PendingSet::new(1);
    set.insert(Pending::from_query(peer(1, 53), Transport::Udp, &q1))
        .unwrap();
    assert_eq!(
        set.insert(Pending::from_query(peer(1, 53), Transport::Udp, &q1)),
        Err(SetFull::Duplicate)
    );
    assert_eq!(
        set.insert(Pending::from_query(peer(1, 53), Transport::Udp, &q2)),
        Err(SetFull::Full)
    );
    assert!(set.cancel(&peer(1, 53), Transport::Udp, 1));
    assert!(set.is_empty());
}

// ---- client.parse ----

#[test]
fn parse_extracts_a_and_aaaa() {
    let q = query(1, "www.example.test", Type::A);
    let v6 = "2001:db8::1".parse::<Ipv6Addr>().unwrap();
    let bytes = enc(&response_to(
        &q,
        vec![
            rec("www.example.test", 30, Rdata::A(Ipv4Addr::new(10, 0, 0, 1))),
            rec("www.example.test", 40, Rdata::Aaaa(v6)),
            rec("other.test", 40, Rdata::A(Ipv4Addr::new(10, 9, 9, 9))),
        ],
    ));
    let r = Response::parse(&bytes).unwrap();
    let got: Vec<_> = r.addresses.iter().map(|a| (a.addr, a.ttl.get())).collect();
    assert_eq!(
        got,
        [
            (IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 30),
            (IpAddr::V6(v6), 40)
        ]
    );
    assert_eq!(r.chain, ChainStatus::Complete);
    assert!(!r.truncated);
    assert_eq!(r.rcode, Rcode::NOERROR);
}

#[test]
fn parse_follows_cnames_inside_the_response_in_any_order() {
    let q = query(1, "www.example.test", Type::A);
    // Address record first, CNAMEs after and out of chain order.
    let bytes = enc(&response_to(
        &q,
        vec![
            rec("edge.cdn.test", 20, Rdata::A(Ipv4Addr::new(10, 0, 0, 7))),
            rec("mid.example.test", 20, Rdata::Cname(n("edge.cdn.test"))),
            rec("www.example.test", 20, Rdata::Cname(n("mid.example.test"))),
        ],
    ));
    let r = Response::parse(&bytes).unwrap();
    assert_eq!(r.cname_chain, [n("mid.example.test"), n("edge.cdn.test")]);
    assert_eq!(r.addresses.len(), 1);
    assert_eq!(r.addresses[0].owner, n("edge.cdn.test"));
}

#[test]
fn parse_does_not_chase_a_cname_that_has_no_data_in_the_response() {
    let q = query(1, "www.example.test", Type::A);
    let bytes = enc(&response_to(
        &q,
        vec![rec(
            "www.example.test",
            20,
            Rdata::Cname(n("elsewhere.test")),
        )],
    ));
    let r = Response::parse(&bytes).unwrap();
    assert_eq!(r.cname_chain, [n("elsewhere.test")]);
    assert_eq!(r.addresses.len(), 0);
}

#[test]
fn parse_cname_chain_is_capped() {
    let q = query(1, "h0.test", Type::A);
    let hops = MAX_CNAME_CHAIN + 5;
    let mut answers: Vec<Record> = (0..hops)
        .map(|i| {
            rec(
                &format!("h{i}.test"),
                5,
                Rdata::Cname(n(&format!("h{}.test", i + 1))),
            )
        })
        .collect();
    answers.push(rec(
        &format!("h{hops}.test"),
        5,
        Rdata::A(Ipv4Addr::new(10, 0, 0, 1)),
    ));
    let r = Response::parse(&enc(&response_to(&q, answers))).unwrap();
    assert_eq!(r.chain, ChainStatus::TooLong);
    assert_eq!(r.cname_chain.len(), MAX_CNAME_CHAIN);
    assert_eq!(r.addresses.len(), 0);
}

#[test]
fn parse_cname_loop_terminates() {
    let q = query(1, "a.test", Type::A);
    let r = Response::parse(&enc(&response_to(
        &q,
        vec![
            rec("a.test", 5, Rdata::Cname(n("b.test"))),
            rec("b.test", 5, Rdata::Cname(n("a.test"))),
        ],
    )))
    .unwrap();
    assert_eq!(r.chain, ChainStatus::Loop);
    let selfloop = Response::parse(&enc(&response_to(
        &q,
        vec![rec("a.test", 5, Rdata::Cname(n("A.TEST")))],
    )))
    .unwrap();
    assert_eq!(selfloop.chain, ChainStatus::Loop);
}

#[test]
fn parse_ttl_with_high_bit_is_capped_not_zeroed() {
    let q = query(1, "a.test", Type::A);
    let bytes = enc(&response_to(
        &q,
        vec![
            rec("a.test", 0x8000_0000, Rdata::A(Ipv4Addr::new(10, 0, 0, 1))),
            rec("a.test", 0xffff_ffff, Rdata::A(Ipv4Addr::new(10, 0, 0, 2))),
            rec("a.test", 100, Rdata::A(Ipv4Addr::new(10, 0, 0, 3))),
        ],
    ));
    let r = Response::parse(&bytes).unwrap();
    let ttls: Vec<u32> = r.addresses.iter().map(|a| a.ttl.get()).collect();
    assert_eq!(ttls, [DEFAULT_TTL_CAP, DEFAULT_TTL_CAP, 100]);
    let r = Response::parse_with_ttl_cap(&bytes, 60).unwrap();
    let ttls: Vec<u32> = r.addresses.iter().map(|a| a.ttl.get()).collect();
    assert_eq!(ttls, [60, 60, 60]);
}

#[test]
fn negative_ttl_honours_the_callers_cap() {
    let q = query(1, "a.test", Type::A);
    let mut m = response_to(&q, Vec::new());
    m.header.rcode = Rcode::NXDOMAIN;
    m.authority.push(rec(
        "test",
        100_000,
        Rdata::Soa(Soa {
            mname: n("ns.test"),
            rname: n("host.test"),
            serial: 1,
            refresh: 2,
            retry: 3,
            expire: 4,
            minimum: 90_000,
        }),
    ));
    let bytes = enc(&m);
    let r = Response::parse_with_ttl_cap(&bytes, 60).unwrap();
    assert_eq!(r.negative(), Some(Negative::NxDomain { ttl: Some(60) }));
    let r = Response::parse(&bytes).unwrap();
    assert_eq!(r.negative(), Some(Negative::NxDomain { ttl: Some(90_000) }));
    let r = Response::from_message_with_ttl_cap(Message::decode(&bytes).unwrap(), 60).unwrap();
    assert_eq!(r.negative(), Some(Negative::NxDomain { ttl: Some(60) }));
    // The SOA TTL and the MINIMUM each bound it, whichever is smaller, under the cap.
    for (ttl, minimum) in [(30, 90_000), (90_000, 30)] {
        let mut m = response_to(&q, Vec::new());
        m.header.rcode = Rcode::NXDOMAIN;
        m.authority.push(rec(
            "test",
            ttl,
            Rdata::Soa(Soa {
                mname: n("ns.test"),
                rname: n("host.test"),
                serial: 1,
                refresh: 2,
                retry: 3,
                expire: 4,
                minimum,
            }),
        ));
        let r = Response::parse_with_ttl_cap(&enc(&m), 60).unwrap();
        assert_eq!(r.negative(), Some(Negative::NxDomain { ttl: Some(30) }));
    }
}

#[test]
fn parse_edns_rcode_and_sections() {
    let q = query(1, "a.test", Type::A);
    let mut m = response_to(&q, Vec::new());
    m.header.rcode = Rcode(0);
    m.additional.push(
        Edns {
            udp_payload: 1232,
            extended_rcode: 1, // with header rcode 0 this is BADVERS (16)
            version: 0,
            flags: 0,
            options: Vec::new(),
        }
        .to_record(),
    );
    m.authority.push(rec("test", 5, Rdata::Ns(n("ns.test"))));
    let r = Response::parse(&enc(&m)).unwrap();
    assert_eq!(r.rcode, Rcode::BADVERS);
    assert_eq!(r.edns.as_ref().unwrap().udp_payload, 1232);
    assert_eq!(r.message.authority.len(), 1);
}

#[test]
fn parse_refuses_queries_and_hostile_bytes() {
    let q = query(1, "a.test", Type::A);
    assert_eq!(
        Response::parse(&q.encode().unwrap()),
        Err(Error::NotAResponse)
    );
    assert!(matches!(Response::parse(&[0; 5]), Err(Error::Wire(_))));
    assert!(matches!(
        Response::parse(&vec![0u8; 70_000]),
        Err(Error::TooLarge(70_000))
    ));
    // A compression loop in the question.
    let mut bad = vec![0, 1, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0];
    bad.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1]);
    assert!(matches!(Response::parse(&bad), Err(Error::Wire(_))));
}

// ---- client.match: a TC reply that does not decode (RFC 2181 9) ----

/// A TC reply with two A records, and the length of its header and question.
fn tc_reply(q: &Query) -> (Vec<u8>, usize) {
    let mut m = response_to(q, Vec::new());
    m.header.tc = true;
    let question_end = enc(&m).len();
    for o in [1, 2] {
        m.answers.push(rec(
            "www.example.test",
            60,
            Rdata::A(Ipv4Addr::new(10, 0, 0, o)),
        ));
    }
    (enc(&m), question_end)
}

#[test]
fn match_tc_reply_cut_mid_record_is_retry_over_tcp() {
    let q = query(0x4242, "www.example.test", Type::A);
    let p = pending_for(&q, peer(1, 53));
    let (full, question_end) = tc_reply(&q);
    // Cut at every length: once the question is whole the caller is told to retry, before that nothing is accepted.
    for len in 0..full.len() {
        let out = p.check(&peer(1, 53), Transport::Udp, &full[..len]);
        if len < question_end {
            assert!(matches!(out, Outcome::Ignore(_)), "{len}: {out:?}");
            continue;
        }
        let Outcome::RetryOverTcp(r) = out else {
            panic!("{len}: {out:?}")
        };
        assert!(r.truncated);
        assert_eq!(r.message.questions, [q.question().clone()]);
        // Nothing of the part that did not decode is handed on.
        assert!(r.message.answers.is_empty() && r.addresses.is_empty());
    }
}

#[test]
fn match_tc_reply_with_a_bad_opt_is_retry_over_tcp() {
    let q = query(7, "www.example.test", Type::A);
    let p = pending_for(&q, peer(1, 53));
    let opt = Edns {
        udp_payload: 1232,
        extended_rcode: 0,
        version: 0,
        flags: 0,
        options: Vec::new(),
    }
    .to_record();
    // Two OPT records: the message decodes, the OPT does not.
    let mut m = response_to(&q, Vec::new());
    m.header.tc = true;
    m.additional = vec![opt.clone(), opt];
    let two = enc(&m);
    // One OPT whose RDATA is three octets, too short for an option header.
    m.additional.clear();
    let mut short = enc(&m);
    short[11] = 1;
    short.extend_from_slice(&[0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 3, 0, 10, 0]);
    for bytes in [two, short] {
        let out = p.check(&peer(1, 53), Transport::Udp, &bytes);
        assert!(matches!(out, Outcome::RetryOverTcp(_)), "{out:?}");
    }
}

#[test]
fn match_forged_or_mismatched_cut_tc_reply_is_still_ignored() {
    let q = query(0x4242, "www.example.test", Type::A);
    let p = pending_for(&q, peer(1, 53));
    let (full, _) = tc_reply(&q);
    let cut = &full[..full.len() - 3];
    let check = |bytes: &[u8]| p.check(&peer(1, 53), Transport::Udp, bytes);
    let ignored = |r| Outcome::Ignore(r);

    assert_eq!(
        p.check(&peer(2, 53), Transport::Udp, cut),
        ignored(IgnoreReason::WrongPeer)
    );
    assert_eq!(
        p.check(&peer(1, 54), Transport::Udp, cut),
        ignored(IgnoreReason::WrongPeer)
    );
    assert_eq!(
        p.check(&peer(1, 53), Transport::Tcp, cut),
        ignored(IgnoreReason::WrongTransport)
    );
    let patched = |at: usize, xor: u8| {
        let mut b = cut.to_vec();
        b[at] ^= xor;
        b
    };
    assert_eq!(check(&patched(1, 1)), ignored(IgnoreReason::WrongId));
    assert_eq!(
        check(&patched(2, 0x80)),
        ignored(IgnoreReason::NotAResponse)
    );
    assert_eq!(check(&patched(2, 0x08)), ignored(IgnoreReason::WrongOpcode));
    // QNAME, QTYPE and QCLASS. The question starts at 12 and the name is 18 octets.
    for at in [13, 31, 33] {
        assert_eq!(
            check(&patched(at, 1)),
            ignored(IgnoreReason::WrongQuestion),
            "octet {at}"
        );
    }
    // No single question to compare: not accepted.
    for qdcount in [0, 2] {
        let mut b = cut.to_vec();
        b[5] = qdcount;
        assert!(matches!(check(&b), Outcome::Ignore(_)), "QDCOUNT {qdcount}");
    }
    // Without TC the same cut is malformed, as before; and the TCP path does not change with TC.
    assert_eq!(check(&patched(2, 0x02)), ignored(IgnoreReason::Malformed));
    let tcp = Pending::from_query(peer(1, 53), Transport::Tcp, &q);
    assert_eq!(
        tcp.check(&peer(1, 53), Transport::Tcp, cut),
        ignored(IgnoreReason::Malformed)
    );
}

#[test]
fn match_set_removes_the_query_on_a_cut_tc_reply() {
    let q = query(5, "www.example.test", Type::A);
    let mut set = PendingSet::new(2);
    set.insert(pending_for(&q, peer(1, 53))).unwrap();
    let (full, _) = tc_reply(&q);
    let out = set.accept(&peer(1, 53), Transport::Udp, &full[..full.len() - 3]);
    assert!(matches!(out, Outcome::RetryOverTcp(_)), "{out:?}");
    assert!(set.is_empty());
}
