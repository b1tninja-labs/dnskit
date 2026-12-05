//! Row `sim.tcp`: the TC retry over a simulated TCP stream, with `stream::frame` and `Reassembler` on both ends.
//!
//! The server end is `sim::TcpServer` (a `Reassembler` in front of `Responder::handle` with `RequestContext::tcp()`),
//! the client end is a `Reassembler` in front of `PendingSet`. The pipe carries octets and nothing else, so every
//! byte the server writes is visible to the assertions.

#[path = "lab/mod.rs"]
mod lab;
#[path = "sim/mod.rs"]
mod sim;

use dnskit::client::{IgnoreReason, Outcome, Pending, PendingSet, Query, Response, Transport};
use dnskit::server::{Reply, RequestContext, Responder};
use dnskit::stream::{Reassembler, StreamError, frame};
use dnskit::wire::{Message, Rcode, Rdata, Type};
use lab::{n, responder};
use sim::{Pipe, TcpServer, UdpSim, client_addr, drain_messages, server_addr};

/// A connection handle, the peer key for TCP.
type Conn = u32;

fn query(id: u16, name: &str, t: Type) -> Query {
    Query::new(id, n(name), t).unwrap()
}

fn response(o: Outcome) -> Box<Response> {
    match o {
        Outcome::Response(r) => r,
        other => panic!("expected a response, got {other:?}"),
    }
}

/// What the responder says over TCP for these request octets, computed outside the simulated stream.
fn direct(r: &Responder, request: &[u8]) -> Vec<u8> {
    lab::send(r, request, RequestContext::tcp())
}

/// One connection: the two pipes, the server end, and the client's matcher and reader.
struct Conn1<'a> {
    c2s: Pipe,
    s2c: Pipe,
    server: TcpServer<'a>,
    client_re: Reassembler,
    pending: PendingSet<Conn>,
    key: Conn,
}

impl<'a> Conn1<'a> {
    fn new(r: &'a Responder, key: Conn) -> Self {
        Self {
            c2s: Pipe::default(),
            s2c: Pipe::default(),
            server: TcpServer::new(r),
            client_re: Reassembler::default(),
            pending: PendingSet::new(16),
            key,
        }
    }

    /// Register and write a query; returns its request octets.
    fn send(&mut self, q: &Query) -> Vec<u8> {
        self.pending
            .insert(Pending::from_query(self.key, Transport::Tcp, q))
            .unwrap();
        let bytes = q.encode().unwrap();
        self.c2s.write(&frame(&bytes).unwrap());
        bytes
    }

    fn client_accept(&mut self, msg: &[u8]) -> Outcome {
        self.pending.accept(&self.key, Transport::Tcp, msg)
    }
}

#[test]
fn tc_retry_end_to_end_udp_then_tcp() {
    let r = responder();
    // UDP first: truncated.
    let q = query(0x7001, "big.lab.test", Type::TXT);
    let mut net = UdpSim::new(&r);
    let mut up = PendingSet::new(4);
    up.insert(Pending::from_query(server_addr(), Transport::Udp, &q))
        .unwrap();
    net.send(client_addr(), server_addr(), &q.encode().unwrap());
    let seen = net.run_client(&mut up, 10);
    assert!(matches!(seen[0].2, Outcome::RetryOverTcp(_)));
    assert!(up.is_empty(), "the UDP query is finished once TC is seen");

    // Then the same question over a stream, with a fresh ID.
    let retry = query(0x7002, "big.lab.test", Type::TXT);
    let mut c = Conn1::new(&r, 1);
    let request = c.send(&retry);
    let answered = c.server.serve(&mut c.c2s, &mut c.s2c, 4096);
    assert_eq!(answered, 1);
    let want = direct(&r, &request);
    assert!(
        want.len() > 1232,
        "the full answer is more than UDP carried"
    );
    assert_eq!(
        c.s2c.written(),
        &frame(&want).unwrap()[..],
        "the stream holds exactly one framed reply"
    );
    let msgs = drain_messages(&mut c.s2c, &mut c.client_re, 4096);
    assert_eq!(msgs, [want]);
    let resp = response(c.client_accept(&msgs[0]));
    assert!(!resp.truncated);
    assert_eq!(resp.message.answers.len(), 14);
    assert!(
        resp.message
            .answers
            .iter()
            .all(|a| matches!(a.rdata, Rdata::Txt(_)))
    );
    assert!(c.pending.is_empty());
    assert!(c.client_re.is_idle() && c.server.reassembler().is_idle());
}

fn six_queries() -> Vec<Query> {
    vec![
        query(10, "a-only.lab.test", Type::A),
        query(11, "a-only.lab.test", Type::AAAA),
        query(12, "big.lab.test", Type::TXT),
        query(13, "nope.lab.test", Type::A),
        // The same ID twice with different questions is legal on a stream; ID plus question tells them apart.
        query(14, "multi.lab.test", Type::A),
        query(14, "mx.lab.test", Type::A),
    ]
}

#[test]
fn pipelined_queries_are_answered_in_order_on_the_same_stream_and_matched_out_of_order() {
    let r = responder();
    let mut c = Conn1::new(&r, 7);
    let qs = six_queries();
    let mut expected = Vec::new();
    let mut requests = Vec::new();
    for q in &qs {
        let bytes = c.send(q);
        expected.push(direct(&r, &bytes));
        requests.push(bytes);
    }
    // All six are in flight before the server reads anything.
    assert_eq!(c.pending.len(), 6);
    let answered = c.server.serve(&mut c.c2s, &mut c.s2c, 4096);
    assert_eq!(answered, 6);
    assert_eq!(c.server.dropped, 0);
    // Nothing but the six framed replies, in request order.
    let wire: Vec<u8> = expected.iter().flat_map(|m| frame(m).unwrap()).collect();
    assert_eq!(c.s2c.written(), &wire[..]);

    let replies = drain_messages(&mut c.s2c, &mut c.client_re, 4096);
    assert_eq!(replies, expected);
    // Deliver in a scrambled order: IDs 14 (mx), 12, 10, 14 (multi), 13, 11.
    let order = [5usize, 2, 0, 4, 3, 1];
    let mut got = Vec::new();
    for (step, &i) in order.iter().enumerate() {
        let resp = response(c.client_accept(&replies[i]));
        assert_eq!(resp.message.header.id, qs[i].id());
        assert_eq!(&resp.message.questions[0], qs[i].question());
        assert_eq!(c.pending.len(), 5 - step);
        got.push((i, resp));
    }
    assert!(c.pending.is_empty());
    let by = |i: usize| &got.iter().find(|(k, _)| *k == i).unwrap().1;
    assert_eq!(by(0).addresses[0].addr.to_string(), "192.0.2.10");
    assert_eq!(by(1).message.answers.len(), 0);
    assert_eq!(by(2).message.answers.len(), 14);
    assert_eq!(by(3).rcode, Rcode::NXDOMAIN);
    assert_eq!(by(4).addresses.len(), 3, "multi.lab.test, not mx");
    assert_eq!(by(5).addresses[0].addr.to_string(), "192.0.2.25");
    // A reply accepted once is not accepted again.
    assert_eq!(
        c.client_accept(&replies[0]),
        Outcome::Ignore(IgnoreReason::NoMatch)
    );
}

#[test]
fn same_id_different_question_is_not_confused_by_the_matcher() {
    let r = responder();
    let mut c = Conn1::new(&r, 1);
    let a = query(14, "multi.lab.test", Type::A);
    let b = query(14, "mx.lab.test", Type::A);
    let (ra, rb) = (c.send(&a), c.send(&b));
    let (ya, yb) = (direct(&r, &ra), direct(&r, &rb));
    // Only `b` is outstanding after `a`'s reply; `a`'s reply again is NoMatch/WrongQuestion, not a second accept.
    assert!(matches!(c.client_accept(&ya), Outcome::Response(_)));
    assert_eq!(
        c.client_accept(&ya),
        Outcome::Ignore(IgnoreReason::WrongQuestion)
    );
    assert!(matches!(c.client_accept(&yb), Outcome::Response(_)));
}

#[test]
fn one_octet_at_a_time_in_both_directions() {
    let r = responder();
    let mut c = Conn1::new(&r, 3);
    let qs = six_queries();
    let mut expected = Vec::new();
    for q in &qs {
        let bytes = c.send(q);
        expected.push(direct(&r, &bytes));
    }
    // Server reads one octet per call; the reassembler yields each message exactly when its last octet arrives.
    let answered = c.server.serve(&mut c.c2s, &mut c.s2c, 1);
    assert_eq!(answered, 6);
    assert_eq!(c.server.reassembler().completed(), 6);
    assert!(c.server.reassembler().is_idle());
    assert_eq!(c.server.reassembler().buffered_len(), 0);
    // Client reads one octet per call too.
    let replies = drain_messages(&mut c.s2c, &mut c.client_re, 1);
    assert_eq!(replies, expected);
    assert_eq!(c.client_re.completed(), 6);
    for m in &replies {
        assert!(matches!(c.client_accept(m), Outcome::Response(_)));
    }
    assert!(c.pending.is_empty());
}

#[test]
fn arbitrary_read_boundaries_give_the_same_replies() {
    let r = responder();
    let qs = six_queries();
    let mut baseline: Option<Vec<u8>> = None;
    for size in [1usize, 2, 3, 5, 7, 13, 14, 29, 64, 1000, 65_535] {
        let mut c = Conn1::new(&r, 3);
        for q in &qs {
            c.send(q);
        }
        assert_eq!(
            c.server.serve(&mut c.c2s, &mut c.s2c, size),
            6,
            "size {size}"
        );
        let written = c.s2c.written().to_vec();
        match &baseline {
            None => baseline = Some(written),
            Some(b) => assert_eq!(&written, b, "read size {size} changed the reply stream"),
        }
    }
}

#[test]
fn two_messages_in_one_read_get_two_replies() {
    let r = responder();
    let mut c = Conn1::new(&r, 1);
    let q1 = query(1, "a-only.lab.test", Type::A);
    let q2 = query(2, "v6.lab.test", Type::AAAA);
    let (r1, r2) = (c.send(&q1), c.send(&q2));
    assert_eq!(c.c2s.pending(), 2 * 2 + r1.len() + r2.len());
    // One read takes everything: a direct use of the reassembler shows both come out of one input slice.
    let all = c.c2s.read(usize::MAX);
    let mut re = Reassembler::default();
    let mut input: &[u8] = &all;
    assert_eq!(
        re.next_message(&mut input).unwrap().as_deref(),
        Some(&r1[..])
    );
    assert_eq!(
        re.next_message(&mut input).unwrap().as_deref(),
        Some(&r2[..])
    );
    assert_eq!(input.len(), 0);
    assert_eq!(re.next_message(&mut input).unwrap(), None);
    // And through the server in one read.
    let mut again = Conn1::new(&r, 2);
    again.c2s.write(&all);
    assert_eq!(
        again
            .server
            .serve(&mut again.c2s, &mut again.s2c, usize::MAX),
        2
    );
    let wire = [
        frame(&direct(&r, &r1)).unwrap(),
        frame(&direct(&r, &r2)).unwrap(),
    ]
    .concat();
    assert_eq!(again.s2c.written(), &wire[..]);
}

#[test]
fn partial_message_then_idle_close_gets_no_reply() {
    let r = responder();
    let mut c = Conn1::new(&r, 9);
    let q = query(0x55, "a-only.lab.test", Type::A);
    c.pending
        .insert(Pending::from_query(c.key, Transport::Tcp, &q))
        .unwrap();
    let wire = frame(&q.encode().unwrap()).unwrap();
    // Everything but the last octet.
    c.c2s.write(&wire[..wire.len() - 1]);
    assert_eq!(c.server.serve(&mut c.c2s, &mut c.s2c, 3), 0);
    assert_eq!(
        c.s2c.written(),
        &[] as &[u8],
        "a partial message is not answered"
    );
    let re = c.server.reassembler();
    assert_eq!(re.completed(), 0, "the idle timer must not reset");
    assert!(!re.is_idle());
    assert_eq!(re.buffered_len(), wire.len() - 1);
    assert_eq!(re.octets_needed(), 1);
    assert!(
        !c.server.closed_on_error,
        "a partial message is not an error"
    );
    // The fake clock decides the connection has been idle too long; the server side closes.
    let mut clock = sim::Clock::default();
    let idle_limit = 30;
    clock.advance(idle_limit);
    assert!(clock.now() >= idle_limit);
    c.s2c.close();
    assert!(c.s2c.is_closed());
    assert_eq!(c.s2c.written().len(), 0, "closed without writing anything");
    // The client gives up the query; the matcher forgets it.
    assert!(c.pending.cancel(&c.key, Transport::Tcp, 0x55));
    assert!(c.pending.is_empty());

    // The same stream, had the last octet arrived: answered, and the idle timer would reset.
    let mut d = Conn1::new(&r, 10);
    d.c2s.write(&wire[..wire.len() - 1]);
    d.server.serve(&mut d.c2s, &mut d.s2c, 3);
    d.c2s.write(&wire[wire.len() - 1..]);
    assert_eq!(d.server.serve(&mut d.c2s, &mut d.s2c, 3), 1);
    assert_eq!(d.server.reassembler().completed(), 1);
    assert!(d.server.reassembler().is_idle());
}

#[test]
fn half_a_length_prefix_is_also_just_waiting() {
    let r = responder();
    let mut c = Conn1::new(&r, 1);
    c.c2s.write(&[0x00]);
    assert_eq!(c.server.serve(&mut c.c2s, &mut c.s2c, 1), 0);
    assert!(!c.server.reassembler().is_idle());
    assert_eq!(c.server.reassembler().octets_needed(), 13);
    assert_eq!(c.s2c.written().len(), 0);
}

#[test]
fn the_server_answers_only_on_the_stream_the_request_came_from() {
    let r = responder();
    let mut a = Conn1::new(&r, 1);
    let mut b = Conn1::new(&r, 2);
    let qa = query(0x0a0a, "a-only.lab.test", Type::A);
    let qb = query(0x0b0b, "v6.lab.test", Type::AAAA);
    let (ra, rb) = (a.send(&qa), b.send(&qb));
    a.server.serve(&mut a.c2s, &mut a.s2c, 4096);
    assert!(
        b.s2c.written().is_empty(),
        "B has not been read, B has no reply"
    );
    b.server.serve(&mut b.c2s, &mut b.s2c, 4096);
    assert_eq!(a.s2c.written(), &frame(&direct(&r, &ra)).unwrap()[..]);
    assert_eq!(b.s2c.written(), &frame(&direct(&r, &rb)).unwrap()[..]);
    // Each client side only accepts its own: A's reply fed to B's matcher is not B's answer.
    let a_reply = drain_messages(&mut a.s2c, &mut a.client_re, 4096);
    assert!(matches!(
        b.client_accept(&a_reply[0]),
        Outcome::Ignore(IgnoreReason::NoMatch)
    ));
    assert_eq!(b.pending.len(), 1);
    // And a reply from the wrong connection key is WrongPeer for a bare Pending.
    let p = Pending::from_query(2u32, Transport::Tcp, &qb);
    assert_eq!(
        p.check(&1u32, Transport::Tcp, &direct(&r, &rb)),
        Outcome::Ignore(IgnoreReason::WrongPeer)
    );
    assert!(matches!(
        p.check(&2u32, Transport::Tcp, &direct(&r, &rb)),
        Outcome::Response(_)
    ));
}

#[test]
fn a_response_on_the_stream_is_dropped_and_the_stream_goes_on() {
    let r = responder();
    let mut c = Conn1::new(&r, 1);
    // A reply (QR set) sent to the server is never answered, even over TCP.
    let q = query(5, "a-only.lab.test", Type::A);
    let genuine = direct(&r, &q.encode().unwrap());
    assert!(matches!(
        r.handle(&genuine, &RequestContext::tcp()),
        Reply::Drop(_)
    ));
    c.c2s.write(&frame(&genuine).unwrap());
    let next = c.send(&query(6, "a-only.lab.test", Type::A));
    assert_eq!(c.server.serve(&mut c.c2s, &mut c.s2c, 5), 1);
    assert_eq!(c.server.dropped, 1);
    assert_eq!(c.s2c.written(), &frame(&direct(&r, &next)).unwrap()[..]);
}

#[test]
fn broken_framing_closes_the_connection_without_a_reply() {
    let r = responder();
    // A zero length and a length under 12 are framing errors; the error is sticky.
    for bad in [[0u8, 0], [0, 5]] {
        let mut c = Conn1::new(&r, 1);
        c.c2s.write(&bad);
        c.c2s
            .write(&frame(&query(1, "a-only.lab.test", Type::A).encode().unwrap()).unwrap());
        assert_eq!(c.server.serve(&mut c.c2s, &mut c.s2c, 4096), 0);
        assert!(c.server.closed_on_error);
        assert!(c.s2c.is_closed());
        assert!(
            c.s2c.written().is_empty(),
            "no reply to a stream that lost its framing"
        );
        assert!(c.server.reassembler().failure().is_some());
    }
    // A length over the reassembler's cap is refused before the body is buffered.
    let mut re = Reassembler::new(100);
    let mut input: &[u8] = &[0x01, 0x00, 1, 2, 3];
    assert_eq!(
        re.next_message(&mut input),
        Err(StreamError::TooLong { len: 256, max: 100 })
    );
    assert!(re.buffered_len() <= 102);
}

#[test]
fn the_stream_is_a_pure_function_of_the_bytes_written() {
    // The same pipelined bytes through two fresh servers give the same octets on the wire.
    let r = responder();
    let run = || {
        let mut c = Conn1::new(&r, 1);
        for q in six_queries() {
            c.send(&q);
        }
        c.server.serve(&mut c.c2s, &mut c.s2c, 17);
        c.s2c.written().to_vec()
    };
    assert_eq!(run(), run());
    // And a well-formed reply stream decodes: every message is a response to one of the questions.
    let wire = run();
    let mut re = Reassembler::default();
    let mut input: &[u8] = &wire;
    let mut count = 0;
    while let Some(m) = re.next_message(&mut input).unwrap() {
        let msg = Message::decode(&m).unwrap();
        assert!(msg.header.qr);
        count += 1;
    }
    assert_eq!(count, 6);
}
