//! Row `client.stub`, raw mode: `StubResolver::resolve_raw` hands over the accepted response of a DO and CD query, for
//! a caller that validates DNSSEC itself. Driven by hand, as in `stub.rs`.

use std::net::Ipv4Addr;
use std::time::Duration;

use dnskit::client::stub::{
    EdnsFallback, Failure, Policy, RawError, RawResolution, RawStep, StubResolver, TcpUse,
};
use dnskit::client::{IgnoreReason, SpecialUse, Transport};
use dnskit::wire::{
    Class, EncodeOptions, Header, Message, Name, Rcode, Rdata, Record, Soa, Ttl, Type,
};

const RRSIG: Type = Type(46);

fn n(s: &str) -> Name {
    Name::from_dotted(s).unwrap()
}

fn secs(s: u64) -> Duration {
    Duration::from_secs(s)
}

fn record(owner: &str, ttl: u32, rdata: Rdata) -> Record {
    Record {
        name: n(owner),
        class: Class::IN,
        ttl: Ttl::from_wire(ttl),
        rdata,
    }
}

fn a(owner: &str) -> Record {
    record(owner, 60, Rdata::A(Ipv4Addr::new(192, 0, 2, 1)))
}

fn rrsig(owner: &str, ttl: u32) -> Record {
    record(
        owner,
        ttl,
        Rdata::Unknown {
            rtype: RRSIG,
            data: vec![0, 1, 8, 2, 0xde, 0xad],
        },
    )
}

fn soa(owner: &str) -> Record {
    record(
        owner,
        3600,
        Rdata::Soa(Soa {
            mname: n("ns.test"),
            rname: n("host.test"),
            serial: 1,
            refresh: 2,
            retry: 3,
            expire: 4,
            minimum: 300,
        }),
    )
}

fn stub(policy: Policy, servers: usize) -> StubResolver {
    StubResolver::new(policy, servers).unwrap()
}

struct Sent {
    server: usize,
    transport: Transport,
    query: Message,
}

impl Sent {
    fn reply(&self) -> Message {
        Message {
            header: Header {
                id: self.query.header.id,
                qr: true,
                rd: true,
                ra: true,
                ..Header::default()
            },
            questions: self.query.questions.clone(),
            additional: self.query.additional.clone(),
            ..Message::default()
        }
    }
}

fn bytes(m: &Message) -> Vec<u8> {
    m.encode(&EncodeOptions::default()).unwrap().bytes
}

fn send(q: &mut RawResolution, s: &mut StubResolver) -> Sent {
    match q.step(s, secs(0), 0x4321) {
        RawStep::Send {
            server,
            transport,
            message,
            ..
        } => Sent {
            server,
            transport,
            query: Message::decode(&message).unwrap(),
        },
        RawStep::Done(done) => panic!("expected a send, got {done:?}"),
    }
}

fn take(q: &mut RawResolution, s: &mut StubResolver, m: &Message) {
    assert_eq!(q.receive(s, secs(0), &bytes(m)), None);
}

fn start(s: &StubResolver, name: &str, qtype: Type) -> RawResolution {
    s.resolve_raw(n(name), qtype, secs(0)).unwrap()
}

fn is_signed_query(sent: &Sent) -> bool {
    let opt = sent.query.edns().unwrap().expect("OPT");
    sent.query.header.cd && opt.dnssec_ok()
}

#[test]
fn raw_queries_set_do_and_cd_whatever_the_policy_says() {
    let mut s = stub(Policy::default(), 1);
    assert!(!s.policy().dnssec_ok);
    let mut q = start(&s, "host.test", Type::A);
    let sent = send(&mut q, &mut s);
    assert!(is_signed_query(&sent));
    assert_eq!(sent.query.edns().unwrap().unwrap().udp_payload, 1232);
    assert!(sent.query.header.rd);

    // The ordinary resolution of the same stub asks for neither.
    let mut cooked = s.resolve(n("host.test"), Type::A, secs(0)).unwrap();
    let dnskit::client::stub::Step::Send { message, .. } = cooked.step(&mut s, secs(0), 1) else {
        panic!("expected a send");
    };
    let m = Message::decode(&message).unwrap();
    assert!(!m.header.cd && !m.edns().unwrap().unwrap().dnssec_ok());
}

#[test]
fn raw_refuses_what_a_validator_cannot_use() {
    let never = Policy {
        tcp: TcpUse::Never,
        ..Policy::default()
    };
    let r = stub(never, 1).resolve_raw(n("host.test"), Type::A, secs(0));
    assert_eq!(r.unwrap_err(), RawError::NoTcp);

    let no_opt = Policy {
        edns_payload: None,
        ..Policy::default()
    };
    let r = stub(no_opt, 1).resolve_raw(n("host.test"), Type::A, secs(0));
    assert_eq!(r.unwrap_err(), RawError::NoEdns);

    let s = stub(Policy::default(), 1);
    for (name, special) in [
        ("x.onion", SpecialUse::Onion),
        ("localhost", SpecialUse::Localhost),
        ("x.invalid", SpecialUse::Invalid),
        ("x.local", SpecialUse::Local),
    ] {
        let r = s.resolve_raw(n(name), Type::A, secs(0));
        assert_eq!(r.unwrap_err(), RawError::SpecialUse(special), "{name}");
    }
    // Kept off the list, such a name is asked for.
    let open = Policy {
        local_names: dnskit::client::stub::LocalNames {
            invalid: false,
            ..Default::default()
        },
        ..Policy::default()
    };
    assert!(
        stub(open, 1)
            .resolve_raw(n("x.invalid"), Type::A, secs(0))
            .is_ok()
    );

    assert!(matches!(
        s.resolve_raw(n("host.test"), Type::OPT, secs(0)),
        Err(RawError::Query(_))
    ));
}

#[test]
fn raw_hands_over_the_whole_response() {
    let policy = Policy {
        ttl_cap: 10,
        ..Policy::default()
    };
    let mut s = stub(policy, 2);
    let mut q = start(&s, "host.test", Type::A);
    let sent = send(&mut q, &mut s);
    let mut reply = sent.reply();
    reply.header.ad = true;
    reply.answers = vec![a("host.test"), rrsig("host.test", 60)];
    reply.authority = vec![record("test", 900, Rdata::Ns(n("ns.test")))];
    take(&mut q, &mut s, &reply);
    let RawStep::Done(Ok(got)) = q.step(&mut s, secs(0), 0) else {
        panic!("expected the response");
    };
    assert_eq!(got.server, 0);
    assert_eq!(
        got.response.message.answers, reply.answers,
        "TTLs are not capped"
    );
    assert_eq!(got.response.message.authority, reply.authority);
    assert_eq!(got.response.message.additional, reply.additional);
    assert!(got.response.message.header.ad);
    // It stays.
    assert_eq!(q.step(&mut s, secs(99), 0), RawStep::Done(Ok(got)));
}

#[test]
fn raw_negative_answers_arrive_with_their_authority() {
    let mut s = stub(Policy::default(), 1);
    let mut q = start(&s, "gone.test", Type::A);
    let sent = send(&mut q, &mut s);
    let mut reply = sent.reply();
    reply.header.rcode = Rcode::NXDOMAIN;
    reply.authority = vec![soa("test"), rrsig("test", 300)];
    take(&mut q, &mut s, &reply);
    let RawStep::Done(Ok(got)) = q.step(&mut s, secs(0), 0) else {
        panic!("expected the response");
    };
    assert_eq!(got.response.rcode, Rcode::NXDOMAIN);
    assert_eq!(got.response.message.authority, reply.authority);
}

#[test]
fn raw_does_not_follow_a_cname() {
    let mut s = stub(Policy::default(), 1);
    let mut q = start(&s, "www.test", Type::A);
    let sent = send(&mut q, &mut s);
    let mut reply = sent.reply();
    // A recursive server that gave only the CNAME: the stub resolver would now ask about the target.
    reply.answers = vec![record("www.test", 60, Rdata::Cname(n("host.test")))];
    take(&mut q, &mut s, &reply);
    let RawStep::Done(Ok(got)) = q.step(&mut s, secs(0), 0) else {
        panic!("expected the CNAME reply to be the answer");
    };
    assert_eq!(got.response.message.answers, reply.answers);

    // Nor does a loop, a chain over the limit or a CNAME into a special-use name make it fail or answer locally: the
    // validator reads the chain itself.
    for answers in [
        vec![
            record("www.test", 60, Rdata::Cname(n("b.test"))),
            record("b.test", 60, Rdata::Cname(n("www.test"))),
        ],
        vec![record("www.test", 60, Rdata::Cname(n("localhost")))],
    ] {
        let mut q = start(&s, "www.test", Type::A);
        let sent = send(&mut q, &mut s);
        let mut reply = sent.reply();
        reply.answers = answers;
        take(&mut q, &mut s, &reply);
        let RawStep::Done(Ok(got)) = q.step(&mut s, secs(0), 0) else {
            panic!("expected the reply to be the answer");
        };
        assert_eq!(got.response.message.answers, reply.answers);
    }
}

#[test]
fn raw_moves_to_tcp_on_truncation_and_keeps_its_flags() {
    let mut s = stub(Policy::default(), 2);
    let mut q = start(&s, "host.test", Type::A);
    let sent = send(&mut q, &mut s);
    let mut cut = sent.reply();
    cut.header.tc = true;
    take(&mut q, &mut s, &cut);
    let again = send(&mut q, &mut s);
    assert_eq!((again.server, again.transport), (0, Transport::Tcp));
    assert!(is_signed_query(&again));
    let mut full = again.reply();
    full.answers = vec![a("host.test"), rrsig("host.test", 60)];
    take(&mut q, &mut s, &full);
    let RawStep::Done(Ok(got)) = q.step(&mut s, secs(0), 0) else {
        panic!("expected the response");
    };
    assert!(!got.response.truncated);
    assert_eq!(got.response.message.answers.len(), 2);
}

#[test]
fn raw_never_drops_its_opt_and_fails_over() {
    for edns_fallback in [EdnsFallback::OnFormErr, EdnsFallback::OnFormErrOrTimeout] {
        let policy = Policy {
            edns_fallback,
            ..Policy::default()
        };
        let mut s = stub(policy, 2);
        let mut q = start(&s, "host.test", Type::A);
        let first = send(&mut q, &mut s);
        let mut formerr = first.reply();
        formerr.header.rcode = Rcode::FORMERR;
        formerr.additional.clear();
        take(&mut q, &mut s, &formerr);
        // The next send is to the next server, still with its OPT, DO and CD.
        let next = send(&mut q, &mut s);
        assert_eq!(next.server, 1, "{edns_fallback:?}");
        assert!(is_signed_query(&next));
        // Silence is no EDNS fault either: the retry after a timeout keeps the OPT.
        let again = send(&mut q, &mut s);
        assert!(is_signed_query(&again));
    }
}

#[test]
fn raw_reports_the_last_refusal() {
    let mut s = stub(Policy::default(), 1);
    let mut q = start(&s, "host.test", Type::A);
    let sent = send(&mut q, &mut s);
    let mut servfail = sent.reply();
    servfail.header.rcode = Rcode::SERVFAIL;
    take(&mut q, &mut s, &servfail);
    let step = loop {
        match q.step(&mut s, secs(0), 1) {
            RawStep::Send { .. } => {}
            done @ RawStep::Done(_) => break done,
        }
    };
    assert_eq!(
        step,
        RawStep::Done(Err(Failure::NoAnswer {
            rcode: Some(Rcode::SERVFAIL)
        }))
    );
}

#[test]
fn raw_ignores_what_is_not_the_answer() {
    let mut s = stub(Policy::default(), 1);
    let mut q = start(&s, "host.test", Type::A);
    let sent = send(&mut q, &mut s);
    let mut wrong = sent.reply();
    wrong.header.id ^= 1;
    assert_eq!(
        q.receive(&mut s, secs(0), &bytes(&wrong)),
        Some(IgnoreReason::WrongId)
    );
    let mut other = sent.reply();
    other.questions[0].name = n("other.test");
    assert!(q.receive(&mut s, secs(0), &bytes(&other)).is_some());
    // Still waiting for the real one.
    take(&mut q, &mut s, &sent.reply());
}

#[test]
fn raw_failures_are_remembered_apart_from_the_stub_resolvers() {
    let mut s = stub(Policy::default(), 1);
    // A raw failure is remembered for raw questions only.
    let mut q = start(&s, "down.test", Type::A);
    loop {
        match q.step(&mut s, secs(0), 1) {
            RawStep::Send { .. } => {}
            RawStep::Done(done) => {
                assert!(done.is_err());
                break;
            }
        }
    }
    let mut again = start(&s, "down.test", Type::A);
    assert_eq!(
        again.step(&mut s, secs(1), 1),
        RawStep::Done(Err(Failure::Cached))
    );
    let mut cooked = s.resolve(n("down.test"), Type::A, secs(1)).unwrap();
    assert!(matches!(
        cooked.step(&mut s, secs(1), 1),
        dnskit::client::stub::Step::Send { .. }
    ));
}
