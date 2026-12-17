//! Rows `client.stub`, `client.negative`, `client.special-use` and `client.name-text`. The stub is driven by hand: a
//! fake clock, chosen IDs and replies built here, so no socket is involved.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use dnskit::client::stub::{
    Answer, Departure, EdnsFallback, Failure, FailureCaching, LocalNames, Policy, PolicyError,
    Resolution, Source, Step, StubResolver, TcpUse,
};
use dnskit::client::{IgnoreReason, Negative, Response, SpecialUse, Transport};
use dnskit::wire::{
    Edns, EncodeOptions, Header, Message, Name, OptionCode, PresentationError, Rcode, Rdata,
    Record, Soa, Ttl, Type,
};

fn n(s: &str) -> Name {
    Name::from_dotted(s).unwrap()
}

fn secs(s: u64) -> Duration {
    Duration::from_secs(s)
}

fn stub(policy: Policy, servers: usize) -> StubResolver {
    StubResolver::new(policy, servers).unwrap()
}

fn record(owner: &str, rdata: Rdata) -> Record {
    Record {
        name: n(owner),
        class: dnskit::wire::Class::IN,
        ttl: Ttl::from_wire(60),
        rdata,
    }
}

fn a(owner: &str) -> Record {
    record(owner, Rdata::A(Ipv4Addr::new(192, 0, 2, 1)))
}

fn cname(owner: &str, target: &str) -> Record {
    record(owner, Rdata::Cname(n(target)))
}

fn soa(owner: &str, ttl: u32, minimum: u32) -> Record {
    Record {
        ttl: Ttl::from_wire(ttl),
        ..record(
            owner,
            Rdata::Soa(Soa {
                mname: n("ns.test"),
                rname: n("host.test"),
                serial: 1,
                refresh: 2,
                retry: 3,
                expire: 4,
                minimum,
            }),
        )
    }
}

/// One send, taken apart.
#[derive(Debug)]
struct Sent {
    server: usize,
    transport: Transport,
    query: Message,
    timeout: Duration,
}

impl Sent {
    fn edns(&self) -> Option<Edns> {
        self.query.edns().unwrap()
    }

    fn name(&self) -> String {
        self.query.questions[0].name.to_string()
    }

    /// A reply to this send, echoing its ID and question, with an OPT when it had one.
    fn reply(&self) -> Message {
        Message {
            header: Header {
                id: self.query.header.id,
                qr: true,
                rd: self.query.header.rd,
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

fn send(q: &mut Resolution, s: &mut StubResolver, now: Duration) -> Sent {
    match q.step(s, now, 0x1234) {
        Step::Send {
            server,
            transport,
            message,
            timeout,
        } => Sent {
            server,
            transport,
            query: Message::decode(&message).unwrap(),
            timeout,
        },
        Step::Done(done) => panic!("expected a send, got {done:?}"),
    }
}

fn done(q: &mut Resolution, s: &mut StubResolver, now: Duration) -> Result<Answer, Failure> {
    match q.step(s, now, 0x1234) {
        Step::Done(done) => done,
        other @ Step::Send { .. } => panic!("expected the end, got {other:?}"),
    }
}

fn take(q: &mut Resolution, s: &mut StubResolver, m: &Message) {
    assert_eq!(q.receive(s, secs(0), &bytes(m)), None);
}

fn start(s: &StubResolver, name: &str) -> Resolution {
    s.resolve(n(name), Type::A, secs(0)).unwrap()
}

/// Run to the end with every send unanswered; returns the sends and the outcome.
fn silent(
    q: &mut Resolution,
    s: &mut StubResolver,
    now: Duration,
) -> (Vec<Sent>, Result<Answer, Failure>) {
    let mut sends = Vec::new();
    loop {
        match q.step(s, now, 7) {
            Step::Send {
                server,
                transport,
                message,
                timeout,
            } => sends.push(Sent {
                server,
                transport,
                query: Message::decode(&message).unwrap(),
                timeout,
            }),
            Step::Done(done) => return (sends, done),
        }
    }
}

#[test]
fn stub_default_query_and_answer() {
    let mut s = stub(Policy::default(), 1);
    let mut q = start(&s, "host.test");
    let sent = send(&mut q, &mut s, secs(0));
    assert_eq!((sent.server, sent.transport), (0, Transport::Udp));
    assert_eq!(sent.timeout, secs(5));
    assert_eq!(sent.query.header.id, 0x1234);
    assert!(sent.query.header.rd && !sent.query.header.ad);
    let opt = sent.edns().expect("OPT");
    assert_eq!((opt.udp_payload, opt.dnssec_ok()), (1232, false));
    let mut reply = sent.reply();
    reply.answers = vec![a("host.test"), a("other.test")];
    take(&mut q, &mut s, &reply);
    let answer = done(&mut q, &mut s, secs(0)).unwrap();
    assert_eq!(answer.records, vec![a("host.test")]);
    assert_eq!(answer.source, Source::Server(0));
    assert_eq!((answer.rcode, answer.negative_ttl), (Rcode::NOERROR, None));
    // The answer stays.
    assert_eq!(done(&mut q, &mut s, secs(99)).unwrap(), answer);
}

#[test]
fn stub_retries_every_server_with_backoff_then_gives_up() {
    let mut s = stub(Policy::default(), 2);
    let mut q = start(&s, "host.test");
    let (sends, end) = silent(&mut q, &mut s, secs(0));
    let seen: Vec<_> = sends
        .iter()
        .map(|x| (x.server, x.timeout.as_secs()))
        .collect();
    assert_eq!(seen, [(0, 5), (1, 5), (0, 10), (1, 10)]);
    assert_eq!(end, Err(Failure::NoAnswer { rcode: None }));
}

#[test]
fn stub_timeouts_are_capped_and_the_deadline_ends_it() {
    let policy = Policy {
        attempts: 3,
        timeout: secs(4),
        backoff: 3,
        max_timeout: secs(6),
        deadline: secs(20),
        ..Policy::default()
    };
    let mut s = stub(policy, 1);
    let mut q = start(&s, "host.test");
    assert_eq!(send(&mut q, &mut s, secs(0)).timeout, secs(4));
    assert_eq!(send(&mut q, &mut s, secs(4)).timeout, secs(6));
    assert_eq!(send(&mut q, &mut s, secs(18)).timeout, secs(2));
    let mut late = start(&s, "late.test");
    send(&mut late, &mut s, secs(0));
    assert_eq!(done(&mut late, &mut s, secs(20)), Err(Failure::Deadline));
}

#[test]
fn stub_ignores_what_is_not_the_answer() {
    let mut s = stub(Policy::default(), 1);
    let mut q = start(&s, "host.test");
    let sent = send(&mut q, &mut s, secs(0));
    let mut forged = sent.reply();
    forged.header.id ^= 1;
    assert_eq!(
        q.receive(&mut s, secs(0), &bytes(&forged)),
        Some(IgnoreReason::WrongId)
    );
    let mut reply = sent.reply();
    reply.answers = vec![a("host.test")];
    take(&mut q, &mut s, &reply);
    // Nothing is in flight any more.
    assert_eq!(
        q.receive(&mut s, secs(0), &bytes(&reply)),
        Some(IgnoreReason::NoMatch)
    );
}

#[test]
fn stub_truncation_moves_the_same_server_to_tcp() {
    let mut s = stub(Policy::default(), 2);
    let mut q = start(&s, "host.test");
    let sent = send(&mut q, &mut s, secs(0));
    let mut cut = sent.reply();
    cut.header.tc = true;
    take(&mut q, &mut s, &cut);
    let again = send(&mut q, &mut s, secs(0));
    assert_eq!((again.server, again.transport), (0, Transport::Tcp));
    let mut full = again.reply();
    full.answers = vec![a("host.test")];
    take(&mut q, &mut s, &full);
    assert!(!done(&mut q, &mut s, secs(0)).unwrap().truncated);
}

#[test]
fn stub_tcp_always_and_never() {
    let always = Policy {
        tcp: TcpUse::Always,
        ..Policy::default()
    };
    let mut s = stub(always, 1);
    let mut q = start(&s, "host.test");
    assert_eq!(send(&mut q, &mut s, secs(0)).transport, Transport::Tcp);

    let never = Policy {
        tcp: TcpUse::Never,
        ..Policy::default()
    };
    let mut s = stub(never, 1);
    let mut q = start(&s, "host.test");
    let sent = send(&mut q, &mut s, secs(0));
    let mut cut = sent.reply();
    cut.header.tc = true;
    cut.answers = vec![a("host.test")];
    take(&mut q, &mut s, &cut);
    let answer = done(&mut q, &mut s, secs(0)).unwrap();
    assert!(answer.truncated);
    assert_eq!(answer.records.len(), 1);
}

fn formerr(sent: &Sent) -> Message {
    let mut reply = sent.reply();
    reply.header.rcode = Rcode::FORMERR;
    reply.additional.clear();
    reply
}

#[test]
fn stub_edns_fallback() {
    let mut s = stub(Policy::default(), 1);
    let mut q = start(&s, "host.test");
    let sent = send(&mut q, &mut s, secs(0));
    take(&mut q, &mut s, &formerr(&sent));
    let plain = send(&mut q, &mut s, secs(0));
    assert!(plain.edns().is_none() && plain.server == 0);
    // Without an answer the next pass stays without EDNS.
    assert!(send(&mut q, &mut s, secs(0)).edns().is_none());

    let never = Policy {
        edns_fallback: EdnsFallback::Never,
        ..Policy::default()
    };
    let mut s = stub(never, 1);
    let mut q = start(&s, "host.test");
    let sent = send(&mut q, &mut s, secs(0));
    take(&mut q, &mut s, &formerr(&sent));
    assert!(send(&mut q, &mut s, secs(0)).edns().is_some());

    let on_timeout = Policy {
        edns_fallback: EdnsFallback::OnFormErrOrTimeout,
        ..Policy::default()
    };
    let mut s = stub(on_timeout, 1);
    let mut q = start(&s, "host.test");
    assert!(send(&mut q, &mut s, secs(0)).edns().is_some());
    assert!(send(&mut q, &mut s, secs(0)).edns().is_none());

    // The default keeps it: silence says nothing about EDNS.
    let mut s = stub(Policy::default(), 1);
    let mut q = start(&s, "host.test");
    send(&mut q, &mut s, secs(0));
    assert!(send(&mut q, &mut s, secs(0)).edns().is_some());
}

#[test]
fn stub_silence_over_a_stream_is_not_blamed_on_edns() {
    // A timeout over TCP says nothing about EDNS: the connection was made, so the server is there.
    let policy = Policy {
        tcp: TcpUse::Always,
        edns_fallback: EdnsFallback::OnFormErrOrTimeout,
        ..Policy::default()
    };
    let mut s = stub(policy, 1);
    let mut q = start(&s, "host.test");
    let first = send(&mut q, &mut s, secs(0));
    assert_eq!(first.transport, Transport::Tcp);
    let second = send(&mut q, &mut s, secs(0));
    assert_eq!(second.transport, Transport::Tcp);
    assert!(second.edns().is_some());
}

#[test]
fn stub_a_timeout_over_a_stream_leaves_the_no_edns_state_unset() {
    // The truncated UDP reply moves the query to TCP, where silence is not blamed on EDNS. The state that would drop
    // the OPT stays unset, so the next send, a UDP one to the next pass, still carries it.
    let policy = Policy {
        edns_fallback: EdnsFallback::OnFormErrOrTimeout,
        attempts: 3,
        ..Policy::default()
    };
    let mut s = stub(policy, 1);
    let mut q = start(&s, "host.test");
    let first = send(&mut q, &mut s, secs(0));
    assert_eq!(first.transport, Transport::Udp);
    let mut cut = first.reply();
    cut.header.tc = true;
    take(&mut q, &mut s, &cut);
    let tcp = send(&mut q, &mut s, secs(0));
    assert_eq!(tcp.transport, Transport::Tcp);
    assert!(tcp.edns().is_some());
    // The stream goes quiet.
    let later = send(&mut q, &mut s, secs(0));
    assert_eq!(later.transport, Transport::Udp);
    assert!(later.edns().is_some());
}

#[test]
fn stub_the_tcp_retry_after_a_truncated_reply_keeps_its_opt() {
    let policy = Policy {
        dnssec_ok: true,
        ..Policy::default()
    };
    let mut s = stub(policy, 1);
    let mut q = start(&s, "host.test");
    let udp = send(&mut q, &mut s, secs(0));
    let mut cut = udp.reply();
    cut.header.tc = true;
    take(&mut q, &mut s, &cut);
    let tcp = send(&mut q, &mut s, secs(0));
    assert_eq!(tcp.transport, Transport::Tcp);
    let kept = tcp.edns().expect("OPT on the TCP retry");
    assert!(kept.dnssec_ok());
    assert_eq!(kept.udp_payload, udp.edns().unwrap().udp_payload);
}

#[test]
fn stub_no_edns_fallback_while_dnssec_records_are_wanted() {
    // RFC 6891 6.2.2: DO can only be asked for in an OPT.
    for edns_fallback in [EdnsFallback::OnFormErr, EdnsFallback::OnFormErrOrTimeout] {
        let policy = Policy {
            edns_fallback,
            dnssec_ok: true,
            ..Policy::default()
        };
        let mut s = stub(policy, 1);
        let mut q = start(&s, "host.test");
        send(&mut q, &mut s, secs(0));
        let sent = send(&mut q, &mut s, secs(0));
        assert!(sent.edns().expect("OPT after silence").dnssec_ok());
        let mut s = stub(s.policy().clone(), 1);
        let mut q = start(&s, "host.test");
        let sent = send(&mut q, &mut s, secs(0));
        take(&mut q, &mut s, &formerr(&sent));
        let after = silent(&mut q, &mut s, secs(0)).0;
        assert!(after.iter().all(|x| x.edns().is_some()));
    }
}

#[test]
fn stub_never_sends_more_than_three_times_under_a_compliant_policy() {
    // RFC 9520 3.1: the retry without EDNS counts.
    let policy = Policy {
        attempts: 3,
        ..Policy::default()
    };
    let mut s = stub(policy, 1);
    let mut q = start(&s, "host.test");
    let sent = send(&mut q, &mut s, secs(0));
    take(&mut q, &mut s, &formerr(&sent));
    let (more, _) = silent(&mut q, &mut s, secs(0));
    assert_eq!(more.len(), 2);
}

#[test]
fn stub_do_brings_an_opt_even_without_a_payload_size() {
    let policy = Policy {
        edns_payload: None,
        dnssec_ok: true,
        authentic_data: true,
        recursion_desired: false,
        ..Policy::default()
    };
    let mut s = stub(policy, 1);
    let mut q = start(&s, "host.test");
    let sent = send(&mut q, &mut s, secs(0));
    assert!(sent.edns().expect("OPT").dnssec_ok());
    assert!(sent.query.header.ad && !sent.query.header.rd);
}

#[test]
fn stub_refusals_move_on_and_are_reported() {
    let policy = Policy {
        attempts: 1,
        ..Policy::default()
    };
    let mut s = stub(policy, 2);
    let mut q = start(&s, "host.test");
    for (server, rcode) in [(0, Rcode::SERVFAIL), (1, Rcode::REFUSED)] {
        let sent = send(&mut q, &mut s, secs(0));
        assert_eq!(sent.server, server);
        let mut reply = sent.reply();
        reply.header.rcode = rcode;
        take(&mut q, &mut s, &reply);
    }
    assert_eq!(
        done(&mut q, &mut s, secs(0)),
        Err(Failure::NoAnswer {
            rcode: Some(Rcode::REFUSED)
        })
    );
}

#[test]
fn stub_a_referral_is_not_an_answer() {
    let mut s = stub(Policy::default(), 2);
    let mut q = start(&s, "host.test");
    let sent = send(&mut q, &mut s, secs(0));
    let mut referral = sent.reply();
    referral.authority = vec![record("test", Rdata::Ns(n("ns.test")))];
    take(&mut q, &mut s, &referral);
    assert_eq!(send(&mut q, &mut s, secs(0)).server, 1);
}

#[test]
fn stub_negative_answers_carry_their_ttl() {
    let mut s = stub(Policy::default(), 1);
    for (rcode, ttl, minimum, want) in
        [(Rcode::NXDOMAIN, 100, 30, 30), (Rcode::NOERROR, 20, 30, 20)]
    {
        let mut q = start(&s, "host.test");
        let sent = send(&mut q, &mut s, secs(0));
        let mut reply = sent.reply();
        reply.header.rcode = rcode;
        reply.authority = vec![soa("test", ttl, minimum)];
        take(&mut q, &mut s, &reply);
        let answer = done(&mut q, &mut s, secs(0)).unwrap();
        assert_eq!((answer.rcode, answer.negative_ttl), (rcode, Some(want)));
        assert_eq!(answer.records, Vec::<Record>::new());
    }
}

#[test]
fn stub_asks_about_the_end_of_a_partial_cname_chain() {
    let mut s = stub(Policy::default(), 1);
    let mut q = start(&s, "a.test");
    let sent = send(&mut q, &mut s, secs(0));
    let mut first = sent.reply();
    first.header.ad = true;
    first.answers = vec![cname("a.test", "b.test")];
    take(&mut q, &mut s, &first);
    let second = send(&mut q, &mut s, secs(0));
    assert_eq!(second.name(), "b.test.");
    let mut end = second.reply();
    end.header.ad = true;
    end.answers = vec![cname("b.test", "c.test"), a("c.test")];
    take(&mut q, &mut s, &end);
    let answer = done(&mut q, &mut s, secs(0)).unwrap();
    assert_eq!(answer.cname_chain, vec![n("b.test"), n("c.test")]);
    assert_eq!(answer.name, n("c.test"));
    assert_eq!(answer.records, vec![a("c.test")]);
    assert!(answer.authentic_data);
}

#[test]
fn stub_authentic_data_needs_every_reply() {
    let mut s = stub(Policy::default(), 1);
    let mut q = start(&s, "a.test");
    let sent = send(&mut q, &mut s, secs(0));
    let mut first = sent.reply();
    first.answers = vec![cname("a.test", "b.test")];
    take(&mut q, &mut s, &first);
    let second = send(&mut q, &mut s, secs(0));
    let mut end = second.reply();
    end.header.ad = true;
    end.answers = vec![a("b.test")];
    take(&mut q, &mut s, &end);
    assert!(!done(&mut q, &mut s, secs(0)).unwrap().authentic_data);
}

#[test]
fn stub_cname_loops_and_long_chains_fail() {
    let mut s = stub(Policy::default(), 1);
    let mut q = start(&s, "a.test");
    let sent = send(&mut q, &mut s, secs(0));
    let mut reply = sent.reply();
    reply.answers = vec![cname("a.test", "b.test")];
    take(&mut q, &mut s, &reply);
    let sent = send(&mut q, &mut s, secs(0));
    let mut back = sent.reply();
    back.answers = vec![cname("b.test", "a.test")];
    take(&mut q, &mut s, &back);
    assert_eq!(done(&mut q, &mut s, secs(0)), Err(Failure::CnameLoop));

    let short = Policy {
        max_cnames: 1,
        ..Policy::default()
    };
    let mut s = stub(short, 1);
    let mut q = start(&s, "a.test");
    let sent = send(&mut q, &mut s, secs(0));
    let mut reply = sent.reply();
    reply.answers = vec![cname("a.test", "b.test"), cname("b.test", "c.test")];
    take(&mut q, &mut s, &reply);
    assert_eq!(done(&mut q, &mut s, secs(0)), Err(Failure::ChainTooLong));
}

#[test]
fn stub_a_cname_question_is_about_the_name_itself() {
    let mut s = stub(Policy::default(), 1);
    let mut q = s.resolve(n("a.test"), Type::CNAME, secs(0)).unwrap();
    let sent = send(&mut q, &mut s, secs(0));
    let mut reply = sent.reply();
    reply.answers = vec![cname("a.test", "b.test")];
    take(&mut q, &mut s, &reply);
    let answer = done(&mut q, &mut s, secs(0)).unwrap();
    assert_eq!(answer.records, vec![cname("a.test", "b.test")]);
    assert_eq!(answer.cname_chain, Vec::<Name>::new());
}

fn fail_at(s: &mut StubResolver, name: &str, at: Duration) -> Result<Answer, Failure> {
    let mut q = s.resolve(n(name), Type::A, at).unwrap();
    silent(&mut q, s, at).1
}

#[test]
fn stub_failures_are_remembered_and_back_off_to_the_cap() {
    let mut s = stub(Policy::default(), 1);
    let gone = Err(Failure::NoAnswer { rcode: None });
    let cached = Err(Failure::Cached);
    let mut at = secs(0);
    for held in [5, 10, 20, 40, 80, 160, 300, 300] {
        assert_eq!(fail_at(&mut s, "host.test", at), gone, "asked at {at:?}");
        let just_before = at + Duration::from_millis(held * 1000 - 1);
        assert_eq!(
            fail_at(&mut s, "HOST.test", just_before),
            cached,
            "{held} s"
        );
        at += secs(held);
    }
    // Another type is another question.
    let mut q = s.resolve(n("host.test"), Type::AAAA, secs(0)).unwrap();
    send(&mut q, &mut s, secs(0));
    s.forget_failures();
    assert_eq!(fail_at(&mut s, "host.test", secs(0)), gone);
}

#[test]
fn stub_a_success_forgets_the_failure() {
    let mut s = stub(Policy::default(), 1);
    fail_at(&mut s, "host.test", secs(0)).unwrap_err();
    let mut q = s.resolve(n("host.test"), Type::A, secs(5)).unwrap();
    let sent = send(&mut q, &mut s, secs(5));
    let mut reply = sent.reply();
    reply.answers = vec![a("host.test")];
    take(&mut q, &mut s, &reply);
    done(&mut q, &mut s, secs(5)).unwrap();
    // The next failure starts again at the first time, not twice it.
    fail_at(&mut s, "host.test", secs(6)).unwrap_err();
    assert_ne!(fail_at(&mut s, "host.test", secs(11)), Err(Failure::Cached));
}

#[test]
fn stub_failure_cache_is_bounded_and_can_be_off() {
    let small = Policy {
        failures: Some(FailureCaching {
            capacity: 2,
            ..FailureCaching::default()
        }),
        ..Policy::default()
    };
    let mut s = stub(small, 1);
    for (i, name) in ["a.test", "b.test", "c.test"].into_iter().enumerate() {
        fail_at(&mut s, name, secs(i as u64)).unwrap_err();
    }
    assert_eq!(fail_at(&mut s, "b.test", secs(3)), Err(Failure::Cached));
    assert_eq!(fail_at(&mut s, "c.test", secs(3)), Err(Failure::Cached));
    assert_ne!(fail_at(&mut s, "a.test", secs(3)), Err(Failure::Cached));

    let off = Policy {
        failures: None,
        ..Policy::default()
    };
    let mut s = stub(off, 1);
    fail_at(&mut s, "a.test", secs(0)).unwrap_err();
    assert_ne!(fail_at(&mut s, "a.test", secs(0)), Err(Failure::Cached));
}

#[test]
fn stub_special_names_are_answered_locally() {
    let mut s = stub(Policy::default(), 1);
    for name in ["x.onion", "nothing.invalid"] {
        let mut q = start(&s, name);
        let answer = done(&mut q, &mut s, secs(0)).unwrap();
        assert_eq!(
            (answer.rcode, answer.source),
            (Rcode::NXDOMAIN, Source::Local)
        );
    }
    let mut q = start(&s, "printer.local");
    assert_eq!(done(&mut q, &mut s, secs(0)), Err(Failure::MulticastName));
    for (qtype, want) in [
        (Type::A, Some(Rdata::A(Ipv4Addr::LOCALHOST))),
        (Type::AAAA, Some(Rdata::Aaaa(Ipv6Addr::LOCALHOST))),
        (Type::MX, None),
    ] {
        let mut q = s.resolve(n("db.localhost"), qtype, secs(0)).unwrap();
        let answer = done(&mut q, &mut s, secs(0)).unwrap();
        assert_eq!(answer.rcode, Rcode::NOERROR);
        assert_eq!(answer.records.into_iter().map(|r| r.rdata).next(), want);
    }
}

#[test]
fn stub_a_cname_into_a_special_name_is_not_asked() {
    let mut s = stub(Policy::default(), 1);
    let mut q = start(&s, "a.test");
    let sent = send(&mut q, &mut s, secs(0));
    let mut reply = sent.reply();
    reply.answers = vec![cname("a.test", "x.onion")];
    take(&mut q, &mut s, &reply);
    let answer = done(&mut q, &mut s, secs(0)).unwrap();
    assert_eq!(
        (answer.rcode, answer.source),
        (Rcode::NXDOMAIN, Source::Local)
    );
    assert_eq!(answer.cname_chain, vec![n("x.onion")]);
}

#[test]
fn stub_special_names_can_be_sent() {
    let policy = Policy {
        local_names: LocalNames {
            onion: false,
            local: false,
            localhost: false,
            invalid: false,
        },
        ..Policy::default()
    };
    let mut s = stub(policy, 1);
    for name in ["x.onion", "p.local", "localhost", "x.invalid"] {
        let mut q = start(&s, name);
        assert_eq!(send(&mut q, &mut s, secs(0)).name(), format!("{name}."));
    }
}

/// The responder's negative answer for a `.localhost` name is empty, with no SOA, AA or RA.
#[test]
fn stub_takes_the_responder_at_its_word_about_localhost() {
    use dnskit::server::{Config, Reply, RequestContext, Responder};
    let responder = Responder::new(dnskit::zone::ZoneSet::new(), Config::default());
    let mut policy = Policy::default();
    policy.local_names.localhost = false;
    let mut s = stub(policy, 1);
    let mut q = s.resolve(n("foo.localhost"), Type::MX, secs(0)).unwrap();
    let query = send(&mut q, &mut s, secs(0));
    let context = RequestContext {
        transport: dnskit::server::Transport::Udp,
        peer_is_unicast: true,
    };
    let Reply::Send(reply) = responder.handle(
        &query.query.encode(&EncodeOptions::default()).unwrap().bytes,
        &context,
    ) else {
        panic!("a reply");
    };
    assert!(q.receive(&mut s, secs(0), &reply).is_none());
    let Step::Done(result) = q.step(&mut s, secs(0), 2) else {
        panic!("done after one query");
    };
    assert_eq!(result.expect("an answer").records, []);
}

/// An address query for a `.localhost` name is owed the loopback address (RFC 6761 6.3), so nothing is no answer.
#[test]
fn stub_passes_over_a_server_with_no_address_for_localhost() {
    let mut policy = Policy::default();
    policy.local_names.localhost = false;
    for qtype in [Type::A, Type::AAAA] {
        let mut s = stub(policy.clone(), 2);
        let mut q = s.resolve(n("foo.localhost"), qtype, secs(0)).unwrap();
        let first = send(&mut q, &mut s, secs(0));
        let mut empty = first.reply();
        empty.header.ra = false;
        take(&mut q, &mut s, &empty);
        assert_eq!(send(&mut q, &mut s, secs(0)).server, 1, "{qtype:?}");
    }
}

#[test]
fn stub_policy_departures() {
    assert_eq!(Policy::default().departures(), []);
    let wild = Policy {
        attempts: 5,
        backoff: 1,
        tcp: TcpUse::Never,
        failures: None,
        local_names: LocalNames {
            onion: false,
            local: false,
            localhost: false,
            invalid: false,
        },
        ..Policy::default()
    };
    let found = wild.departures();
    assert_eq!(
        found,
        [
            Departure::TooManyAttempts,
            Departure::NoFailureCache,
            Departure::OnionSent,
            Departure::LocalSent,
            Departure::NoTcp,
            Departure::LocalhostSent,
            Departure::InvalidSent,
            Departure::NoBackoff,
        ]
    );
    assert_eq!(found.iter().filter(|d| d.is_must()).count(), 5);
    for (first, max) in [(0, 300), (5, 301), (301, 300)] {
        let policy = Policy {
            failures: Some(FailureCaching {
                first: secs(first),
                max: secs(max),
                capacity: 1,
            }),
            ..Policy::default()
        };
        assert_eq!(
            policy.departures(),
            [Departure::FailureTime],
            "{first} {max}"
        );
    }
    // A departure is allowed: five attempts make five sends.
    let mut s = stub(
        Policy {
            attempts: 5,
            deadline: secs(3600),
            ..Policy::default()
        },
        1,
    );
    let mut q = start(&s, "host.test");
    assert_eq!(silent(&mut q, &mut s, secs(0)).0.len(), 5);
}

#[test]
fn stub_unusable_policies_and_types() {
    let zero = Policy {
        attempts: 0,
        ..Policy::default()
    };
    let small = Policy {
        edns_payload: Some(511),
        ..Policy::default()
    };
    assert_eq!(StubResolver::new(zero, 1).unwrap_err(), PolicyError::Zero);
    assert_eq!(
        StubResolver::new(small, 1).unwrap_err(),
        PolicyError::PayloadTooSmall(511)
    );
    assert_eq!(
        StubResolver::new(Policy::default(), 0).unwrap_err(),
        PolicyError::NoServers
    );
    let s = stub(Policy::default(), 1);
    assert!(s.resolve(n("a.test"), Type::OPT, secs(0)).is_err());
}

#[test]
fn stub_answer_ttls_are_capped_by_the_policy() {
    fn run_ttl(policy: Policy, negative: bool, soa_ttls: (u32, u32)) -> Answer {
        let mut s = stub(policy, 1);
        let mut q = start(&s, "host.test");
        let sent = send(&mut q, &mut s, secs(0));
        let mut reply = sent.reply();
        if negative {
            reply.header.rcode = Rcode::NXDOMAIN;
            reply.authority = vec![soa("test", soa_ttls.0, soa_ttls.1)];
        } else {
            let at = |ttl, last| Record {
                ttl: Ttl::from_wire(ttl),
                ..record("host.test", Rdata::A(Ipv4Addr::new(192, 0, 2, last)))
            };
            reply.answers = vec![at(0xffff_ffff, 1), at(0x8000_0000, 2), at(30, 3)];
        }
        take(&mut q, &mut s, &reply);
        done(&mut q, &mut s, secs(0)).unwrap()
    }
    let run = |policy: Policy, negative: bool| run_ttl(policy, negative, (100_000, 90_000));
    let ttls = |a: &Answer| a.records.iter().map(|r| r.ttl.get()).collect::<Vec<_>>();
    let a = run(Policy::default(), false);
    assert_eq!(ttls(&a), [604_800, 604_800, 30]);
    let a = run(
        Policy {
            ttl_cap: 60,
            ..Policy::default()
        },
        false,
    );
    assert_eq!(ttls(&a), [60, 60, 30]);
    assert_eq!(run(Policy::default(), true).negative_ttl, Some(90_000));
    let a = run(
        Policy {
            ttl_cap: 60,
            ..Policy::default()
        },
        true,
    );
    assert_eq!(a.negative_ttl, Some(60));
    // A cap above the default is honoured, for the records and for the negative TTL alike.
    let high = |negative| {
        run_ttl(
            Policy {
                ttl_cap: u32::MAX,
                ..Policy::default()
            },
            negative,
            (2_000_000, 2_000_000),
        )
    };
    assert_eq!(high(true).negative_ttl, Some(2_000_000));
    assert_eq!(ttls(&high(false)), [u32::MAX, 0x8000_0000, 30]);
    // The smaller of the SOA TTL and MINIMUM wins whichever it is, and then the cap.
    let low = |ttls| {
        run_ttl(
            Policy {
                ttl_cap: 60,
                ..Policy::default()
            },
            true,
            ttls,
        )
    };
    assert_eq!(low((30, 90_000)).negative_ttl, Some(30));
    assert_eq!(low((90_000, 30)).negative_ttl, Some(30));
}

#[test]
fn response_negative_kinds() {
    let base = |qtype| {
        let q = dnskit::client::Query::new(1, n("a.test"), qtype).unwrap();
        let mut m = q.to_message();
        m.header.qr = true;
        m
    };
    let of = |m: Message| Response::from_message(m).unwrap().negative();

    assert_eq!(of(base(Type::A)), Some(Negative::NoData { ttl: None }));
    let mut m = base(Type::A);
    m.authority = vec![record("test", Rdata::Ns(n("ns.test")))];
    assert_eq!(of(m), Some(Negative::Referral));
    let mut m = base(Type::A);
    m.header.rcode = Rcode::NXDOMAIN;
    m.authority = vec![soa("test", 90, 40)];
    assert_eq!(of(m), Some(Negative::NxDomain { ttl: Some(40) }));
    let mut m = base(Type::A);
    m.answers = vec![a("a.test")];
    assert_eq!(of(m), None);
    let mut m = base(Type::A);
    m.header.rcode = Rcode::SERVFAIL;
    assert_eq!(of(m), None);
    let mut m = base(Type::A);
    m.answers = vec![cname("a.test", "b.test")];
    assert_eq!(of(m), Some(Negative::NoData { ttl: None }));
    for qtype in [Type::CNAME, Type::ANY] {
        let mut m = base(qtype);
        m.answers = vec![cname("a.test", "b.test")];
        assert_eq!(of(m), None, "{qtype:?}");
    }
}

#[test]
fn special_use_is_the_last_label() {
    for (name, want) in [
        ("x.OnIoN", Some(SpecialUse::Onion)),
        ("local", Some(SpecialUse::Local)),
        ("a.localhost", Some(SpecialUse::Localhost)),
        ("invalid", Some(SpecialUse::Invalid)),
        ("local.test", None),
        (".", None),
    ] {
        assert_eq!(SpecialUse::of(&n(name)), want, "{name}");
    }
}

#[test]
fn name_from_presentation() {
    let p = Name::from_presentation;
    assert_eq!(p("www.a.test.").unwrap(), n("www.a.test"));
    assert_eq!(p(".").unwrap(), Name::root());
    assert_eq!(p("").unwrap(), Name::root());
    let odd = p("a\\.b\\\\c\\032\\255.test").unwrap();
    assert_eq!(
        odd,
        Name::from_labels([b"a.b\\c \xff".as_slice(), b"test"]).unwrap()
    );
    // What Display writes reads back.
    assert_eq!(p(&odd.to_string()).unwrap(), odd);
    // A final escaped dot belongs to the label.
    assert_eq!(p("a\\.").unwrap().labels().next(), Some(b"a.".as_slice()));
    for bad in ["a\\", "a\\25", "a\\256", "a\\2x5"] {
        assert_eq!(p(bad), Err(PresentationError::BadEscape), "{bad}");
    }
    for bad in ["a..b", ".a", "a.."] {
        assert!(matches!(p(bad), Err(PresentationError::Name(_))), "{bad}");
    }
    assert!(p(&"x".repeat(64)).is_err());
}

/// Ask `name`, reply with `answers`, and return the resolution.
fn replied(s: &mut StubResolver, name: &str, answers: Vec<Record>) -> Resolution {
    let mut q = start(s, name);
    let sent = send(&mut q, s, secs(0));
    let mut reply = sent.reply();
    reply.answers = answers;
    take(&mut q, s, &reply);
    q
}

#[test]
fn stub_server_records_for_a_special_name_are_not_taken() {
    // RFC 7686 2, RFC 6761 6.3 and 6.4: the reply carries records for the target too.
    let mut s = stub(Policy::default(), 1);
    for target in ["x.onion", "x.invalid"] {
        let mut q = replied(&mut s, "a.test", vec![cname("a.test", target), a(target)]);
        let answer = done(&mut q, &mut s, secs(0)).unwrap();
        assert_eq!(
            (answer.rcode, answer.source),
            (Rcode::NXDOMAIN, Source::Local)
        );
        assert_eq!(answer.records, Vec::<Record>::new());
    }
    let mut q = replied(
        &mut s,
        "a.test",
        vec![cname("a.test", "x.localhost"), a("x.localhost")],
    );
    let answer = done(&mut q, &mut s, secs(0)).unwrap();
    assert_eq!(answer.records[0].rdata, Rdata::A(Ipv4Addr::LOCALHOST));
    assert!(!answer.authentic_data);
    // In the middle of a chain too.
    let mut q = replied(
        &mut s,
        "a.test",
        vec![
            cname("a.test", "p.local"),
            cname("p.local", "b.test"),
            a("b.test"),
        ],
    );
    assert_eq!(done(&mut q, &mut s, secs(0)), Err(Failure::MulticastName));
    assert_eq!(q.name(), &n("p.local"));
}

#[test]
fn stub_max_cnames_is_honoured_within_one_reply() {
    let chain = |hops: usize| {
        let name = |i: usize| format!("c{i}.test");
        let mut answers: Vec<Record> = (0..hops).map(|i| cname(&name(i), &name(i + 1))).collect();
        answers.push(a(&name(hops)));
        answers
    };
    let long = Policy {
        max_cnames: 16,
        ..Policy::default()
    };
    let mut s = stub(long, 1);
    let mut q = replied(&mut s, "c0.test", chain(12));
    let answer = done(&mut q, &mut s, secs(0)).unwrap();
    assert_eq!((answer.cname_chain.len(), answer.records.len()), (12, 1));
    let mut q = replied(&mut s, "c0.test", chain(17));
    assert_eq!(done(&mut q, &mut s, secs(0)), Err(Failure::ChainTooLong));
}

#[test]
fn stub_a_cname_beside_ns_records_is_followed() {
    let one = Policy {
        attempts: 1,
        ..Policy::default()
    };
    let mut s = stub(one, 1);
    let mut q = start(&s, "a.test");
    let sent = send(&mut q, &mut s, secs(0));
    let mut reply = sent.reply();
    reply.header.ad = true;
    reply.answers = vec![cname("a.test", "b.other")];
    reply.authority = vec![record("other", Rdata::Ns(n("ns.other")))];
    take(&mut q, &mut s, &reply);
    assert_eq!(send(&mut q, &mut s, secs(0)).name(), "b.other.");
}

#[test]
fn stub_a_referral_does_not_count_towards_ad() {
    let mut s = stub(Policy::default(), 2);
    let mut q = start(&s, "host.test");
    let sent = send(&mut q, &mut s, secs(0));
    let mut referral = sent.reply();
    referral.authority = vec![record("test", Rdata::Ns(n("ns.test")))];
    take(&mut q, &mut s, &referral);
    let sent = send(&mut q, &mut s, secs(0));
    let mut reply = sent.reply();
    reply.header.ad = true;
    reply.answers = vec![a("host.test")];
    take(&mut q, &mut s, &reply);
    assert!(done(&mut q, &mut s, secs(0)).unwrap().authentic_data);
}

#[test]
fn stub_one_outage_is_one_failure() {
    let mut s = stub(Policy::default(), 1);
    let mut lookups: Vec<Resolution> = (0..7).map(|_| start(&s, "host.test")).collect();
    for q in &mut lookups {
        send(q, &mut s, secs(0));
    }
    for q in &mut lookups {
        silent(q, &mut s, secs(0)).1.unwrap_err();
    }
    assert_eq!(fail_at(&mut s, "host.test", secs(4)), Err(Failure::Cached));
    assert_ne!(fail_at(&mut s, "host.test", secs(5)), Err(Failure::Cached));
}

#[test]
fn stub_an_old_failure_does_not_lengthen_a_new_one() {
    let mut s = stub(Policy::default(), 1);
    fail_at(&mut s, "host.test", secs(0)).unwrap_err();
    // More than `max` after it ran out.
    fail_at(&mut s, "host.test", secs(1000)).unwrap_err();
    assert_ne!(
        fail_at(&mut s, "host.test", secs(1005)),
        Err(Failure::Cached)
    );
}

#[test]
fn stub_nothing_sent_is_nothing_to_remember() {
    let mut s = stub(Policy::default(), 1);
    let mut q = start(&s, "host.test");
    assert_eq!(done(&mut q, &mut s, secs(31)), Err(Failure::Deadline));
    assert_ne!(fail_at(&mut s, "host.test", secs(32)), Err(Failure::Cached));
}

#[test]
fn stub_a_success_ending_in_a_local_name_forgets_the_failure() {
    let mut s = stub(Policy::default(), 1);
    fail_at(&mut s, "a.test", secs(0)).unwrap_err();
    let mut q = s.resolve(n("a.test"), Type::A, secs(5)).unwrap();
    let sent = send(&mut q, &mut s, secs(5));
    let mut reply = sent.reply();
    reply.answers = vec![cname("a.test", "x.onion")];
    take(&mut q, &mut s, &reply);
    done(&mut q, &mut s, secs(5)).unwrap();
    fail_at(&mut s, "a.test", secs(6)).unwrap_err();
    assert_ne!(fail_at(&mut s, "a.test", secs(11)), Err(Failure::Cached));
}

#[test]
fn stub_a_useless_truncated_reply_is_not_an_answer_without_tcp() {
    let never = Policy {
        tcp: TcpUse::Never,
        ..Policy::default()
    };
    let mut s = stub(never, 2);
    let mut q = start(&s, "host.test");
    let sent = send(&mut q, &mut s, secs(0));
    let mut cut = sent.reply();
    cut.header.tc = true;
    cut.header.ad = true;
    take(&mut q, &mut s, &cut);
    let sent = send(&mut q, &mut s, secs(0));
    assert_eq!(sent.server, 1);
    // With records it is taken, but AD says nothing about what was cut off.
    let mut partial = sent.reply();
    partial.header.tc = true;
    partial.header.ad = true;
    partial.answers = vec![a("host.test")];
    take(&mut q, &mut s, &partial);
    let answer = done(&mut q, &mut s, secs(0)).unwrap();
    assert!(answer.truncated && !answer.authentic_data);
}

#[test]
fn stub_truncated_over_tcp_is_unusable_and_tcp_does_not_stick() {
    let mut s = stub(Policy::default(), 2);
    let mut q = start(&s, "host.test");
    let mut sent = send(&mut q, &mut s, secs(0));
    for _ in 0..2 {
        let mut cut = sent.reply();
        cut.header.tc = true;
        take(&mut q, &mut s, &cut);
        sent = send(&mut q, &mut s, secs(0));
    }
    assert_eq!((sent.server, sent.transport), (1, Transport::Udp));

    // An unanswered TCP send does not leave the next server on TCP either.
    let mut q = start(&s, "other.test");
    let sent = send(&mut q, &mut s, secs(0));
    let mut cut = sent.reply();
    cut.header.tc = true;
    take(&mut q, &mut s, &cut);
    send(&mut q, &mut s, secs(0));
    let next = send(&mut q, &mut s, secs(0));
    assert_eq!((next.server, next.transport), (1, Transport::Udp));
}

#[test]
fn stub_a_new_name_in_the_chain_starts_the_servers_again() {
    let one = Policy {
        attempts: 1,
        ..Policy::default()
    };
    let mut s = stub(one, 2);
    let mut q = start(&s, "a.test");
    send(&mut q, &mut s, secs(0));
    let second = send(&mut q, &mut s, secs(0));
    assert_eq!(second.server, 1);
    let mut reply = second.reply();
    reply.answers = vec![cname("a.test", "b.test")];
    take(&mut q, &mut s, &reply);
    let (sends, _) = silent(&mut q, &mut s, secs(0));
    let seen: Vec<_> = sends.iter().map(|x| (x.server, x.name())).collect();
    assert_eq!(seen, [(0, "b.test.".into()), (1, "b.test.".into())]);
}

#[test]
fn stub_only_class_in_records_and_none_with_nxdomain() {
    let mut s = stub(Policy::default(), 1);
    let mut other = a("host.test");
    other.class = dnskit::wire::Class(3);
    let mut q = replied(&mut s, "host.test", vec![other]);
    assert_eq!(
        done(&mut q, &mut s, secs(0)).unwrap().records,
        Vec::<Record>::new()
    );
    let mut q = start(&s, "gone.test");
    let sent = send(&mut q, &mut s, secs(0));
    let mut reply = sent.reply();
    reply.header.rcode = Rcode::NXDOMAIN;
    reply.answers = vec![a("gone.test")];
    take(&mut q, &mut s, &reply);
    assert_eq!(
        done(&mut q, &mut s, secs(0)).unwrap().records,
        Vec::<Record>::new()
    );
}

#[test]
fn response_negative_checks_class_and_soa_owner() {
    let base = || {
        let q = dnskit::client::Query::new(1, n("a.test"), Type::A).unwrap();
        let mut m = q.to_message();
        m.header.qr = true;
        m
    };
    let of = |m: Message| Response::from_message(m).unwrap().negative();
    let mut m = base();
    let mut other = a("a.test");
    other.class = dnskit::wire::Class(3);
    m.answers = vec![other];
    assert_eq!(of(m), Some(Negative::NoData { ttl: None }));
    // An SOA of a zone the name is not in says nothing about it (RFC 2308 3).
    for (owner, ttl) in [
        ("unrelated.example", None),
        ("a.test", Some(30)),
        ("test", Some(30)),
        // Names compare without ASCII case (RFC 4343 3).
        ("TeSt", Some(30)),
        ("A.TEST", Some(30)),
        (".", Some(30)),
    ] {
        let mut m = base();
        m.authority = vec![soa(owner, 90, 30)];
        assert_eq!(of(m), Some(Negative::NoData { ttl }), "{owner}");
    }
}

#[test]
fn special_use_link_local_reverse_names_are_multicast() {
    // RFC 6762 4.
    for name in [
        "1.2.254.169.in-addr.arpa",
        "254.169.IN-ADDR.ARPA",
        "1.8.e.f.ip6.arpa",
        "9.e.f.ip6.arpa",
        "0.0.a.E.F.ip6.arpa",
        "b.e.f.ip6.arpa",
    ] {
        assert_eq!(SpecialUse::of(&n(name)), Some(SpecialUse::Local), "{name}");
    }
    for name in [
        "1.253.169.in-addr.arpa",
        "169.in-addr.arpa",
        "7.e.f.ip6.arpa",
        "c.e.f.ip6.arpa",
        "e.f.ip6.arpa",
        "254.169.in-addr.arpa.test",
        // One label wrong at a time.
        "254.169.in-addr.test",
        "254.170.in-addr.arpa",
        "8.e.f.ip6.test",
        "8.e.0.ip6.arpa",
        "8.0.f.ip6.arpa",
    ] {
        assert_eq!(SpecialUse::of(&n(name)), None, "{name}");
    }
}

#[test]
fn stub_departures_cover_a_useless_cache_and_a_flat_wait() {
    let none = Policy {
        failures: Some(FailureCaching {
            capacity: 0,
            ..FailureCaching::default()
        }),
        ..Policy::default()
    };
    assert_eq!(none.departures(), [Departure::NoFailureCache]);
    let flat = Policy {
        max_timeout: secs(5),
        attempts: 3,
        ..Policy::default()
    };
    assert_eq!(flat.departures(), [Departure::NoBackoff]);
}

#[test]
fn stub_a_new_name_has_its_own_send_count() {
    let three = Policy {
        attempts: 3,
        ..Policy::default()
    };
    let mut s = stub(three, 1);
    let mut q = start(&s, "a.test");
    send(&mut q, &mut s, secs(0));
    send(&mut q, &mut s, secs(0));
    let third = send(&mut q, &mut s, secs(0));
    let mut reply = third.reply();
    reply.answers = vec![cname("a.test", "b.test")];
    take(&mut q, &mut s, &reply);
    assert_eq!(send(&mut q, &mut s, secs(0)).name(), "b.test.");
}

#[test]
fn stub_records_after_a_local_name_do_not_count() {
    // A loop, or more hops than allowed, beyond the name the stub takes over.
    for target in ["x.onion", "p.local"] {
        for after in [
            vec![cname(target, target)],
            vec![cname(target, "a.test")],
            std::iter::once(cname(target, "h0.test"))
                .chain((0..9).map(|i| cname(&format!("h{i}.test"), &format!("h{}.test", i + 1))))
                .collect(),
        ] {
            let mut s = stub(Policy::default(), 1);
            let mut answers = vec![cname("a.test", target)];
            answers.extend(after);
            let mut q = replied(&mut s, "a.test", answers);
            match done(&mut q, &mut s, secs(0)) {
                Ok(answer) => assert_eq!(answer.rcode, Rcode::NXDOMAIN),
                Err(failure) => assert_eq!(failure, Failure::MulticastName),
            }
            assert_eq!(q.name(), &n(target));
        }
    }
}

#[test]
fn stub_backoff_grows_when_a_lookup_outlasts_the_longest_hold() {
    let short = Policy {
        failures: Some(FailureCaching {
            first: secs(1),
            max: secs(10),
            capacity: 8,
        }),
        ..Policy::default()
    };
    let mut s = stub(short, 1);
    let mut at = secs(0);
    for held in [1, 2, 4] {
        // The lookup itself takes 15 seconds.
        let mut q = s.resolve(n("host.test"), Type::A, at).unwrap();
        send(&mut q, &mut s, at);
        send(&mut q, &mut s, at + secs(5));
        let end = at + secs(15);
        done(&mut q, &mut s, end).unwrap_err();
        let last = end + Duration::from_millis(held * 1000 - 1);
        assert_eq!(
            fail_at(&mut s, "host.test", last),
            Err(Failure::Cached),
            "{held} s"
        );
        at = end + secs(held);
    }
}

#[test]
fn stub_an_empty_truncated_reply_keeps_its_code_without_tcp() {
    let never = Policy {
        tcp: TcpUse::Never,
        ..Policy::default()
    };
    let mut s = stub(never, 1);
    let mut q = start(&s, "gone.test");
    let sent = send(&mut q, &mut s, secs(0));
    let mut cut = sent.reply();
    cut.header.tc = true;
    cut.header.rcode = Rcode::NXDOMAIN;
    take(&mut q, &mut s, &cut);
    let answer = done(&mut q, &mut s, secs(0)).unwrap();
    assert_eq!((answer.rcode, answer.truncated), (Rcode::NXDOMAIN, true));

    let mut q = start(&s, "old.test");
    let sent = send(&mut q, &mut s, secs(0));
    let mut cut = formerr(&sent);
    cut.header.tc = true;
    take(&mut q, &mut s, &cut);
    assert!(send(&mut q, &mut s, secs(0)).edns().is_none());

    let mut q = start(&s, "broken.test");
    loop {
        match q.step(&mut s, secs(0), 7) {
            Step::Send { message, .. } => {
                let sent = Sent {
                    server: 0,
                    transport: Transport::Udp,
                    query: Message::decode(&message).unwrap(),
                    timeout: secs(1),
                };
                let mut cut = sent.reply();
                cut.header.tc = true;
                cut.header.rcode = Rcode::SERVFAIL;
                take(&mut q, &mut s, &cut);
            }
            Step::Done(end) => {
                let rcode = Some(Rcode::SERVFAIL);
                assert_eq!(end, Err(Failure::NoAnswer { rcode }));
                break;
            }
        }
    }
}

#[test]
fn stub_a_lookup_that_overlapped_a_failure_is_still_remembered() {
    // Two silent servers: each lookup takes 30 seconds, and the second began before the first had failed.
    let mut s = stub(Policy::default(), 2);
    let run = |q: &mut Resolution, s: &mut StubResolver, begun: u64| {
        for after in [0, 5, 10, 20] {
            send(q, s, secs(begun + after));
        }
        done(q, s, secs(begun + 30)).unwrap_err();
    };
    let mut first = s.resolve(n("host.test"), Type::A, secs(0)).unwrap();
    let mut second = s.resolve(n("host.test"), Type::A, secs(20)).unwrap();
    run(&mut first, &mut s, 0);
    run(&mut second, &mut s, 20);
    // RFC 9520 3.2: the failure at 50 s is cached, for the first time again and not twice it.
    assert_eq!(fail_at(&mut s, "host.test", secs(54)), Err(Failure::Cached));
    assert_ne!(fail_at(&mut s, "host.test", secs(55)), Err(Failure::Cached));
}

#[test]
fn stub_queries_are_padded_when_the_policy_says_so() {
    // RFC 8467 4.1: queries padded to a multiple of 128; RFC 7830: a PADDING option of zero octets.
    let padded = Policy {
        padding: Some(128),
        ..Policy::default()
    };
    let mut s = stub(padded, 1);
    for name in [
        "a.test",
        &format!("{}.{}.test", "x".repeat(63), "y".repeat(40)),
    ] {
        let mut q = s.resolve(n(name), Type::A, secs(0)).unwrap();
        let Step::Send { message, .. } = q.step(&mut s, secs(0), 7) else {
            panic!("a send");
        };
        assert_eq!(message.len() % 128, 0, "{name}: {}", message.len());
        let opt = Message::decode(&message).unwrap().edns().unwrap().unwrap();
        let [option] = opt.options.as_slice() else {
            panic!("one option");
        };
        assert_eq!(option.code, OptionCode::PADDING);
        assert!(option.data.iter().all(|&b| b == 0));
    }
    // Off by default, and it brings an OPT of its own.
    let mut s = stub(Policy::default(), 1);
    let mut q = start(&s, "a.test");
    let sent = send(&mut q, &mut s, secs(0));
    assert_eq!(sent.edns().unwrap().options.len(), 0);
    let bare = Policy {
        padding: Some(128),
        edns_payload: None,
        ..Policy::default()
    };
    let mut s = stub(bare, 1);
    let mut q = start(&s, "a.test");
    assert_eq!(
        send(&mut q, &mut s, secs(0)).edns().unwrap().udp_payload,
        512
    );
    for bad in [0, 1025] {
        let policy = Policy {
            padding: Some(bad),
            ..Policy::default()
        };
        assert_eq!(
            StubResolver::new(policy, 1).unwrap_err(),
            PolicyError::PaddingBlock(bad)
        );
    }
}

#[test]
fn stub_no_edns_fallback_while_queries_are_to_be_padded() {
    // RFC 6891 6.2.2: padding is signalled only through EDNS, so a retry without OPT would go out unpadded.
    for edns_fallback in [EdnsFallback::OnFormErr, EdnsFallback::OnFormErrOrTimeout] {
        let policy = Policy {
            edns_fallback,
            padding: Some(128),
            attempts: 1,
            ..Policy::default()
        };
        let mut s = stub(policy.clone(), 2);
        let mut q = start(&s, "a.test");
        let sent = send(&mut q, &mut s, secs(0));
        take(&mut q, &mut s, &formerr(&sent));
        // The server that cannot take the padded query is passed over.
        let next = send(&mut q, &mut s, secs(0));
        assert_eq!(next.server, 1);
        take(&mut q, &mut s, &formerr(&next));
        assert_eq!(
            done(&mut q, &mut s, secs(0)),
            Err(Failure::NoAnswer {
                rcode: Some(Rcode::FORMERR)
            })
        );

        // Silence does not drop it either.
        let mut s = stub(
            Policy {
                attempts: 2,
                ..policy
            },
            1,
        );
        let mut q = start(&s, "a.test");
        send(&mut q, &mut s, secs(0));
        let again = send(&mut q, &mut s, secs(0));
        assert_eq!(again.edns().expect("OPT").options.len(), 1);
    }
}

#[test]
fn stub_keeps_local_exactly_the_special_use_names() {
    let mut s = stub(Policy::default(), 1);
    for name in [
        "x.onion",
        "X.ONION",
        "p.local",
        "1.2.254.169.in-addr.arpa",
        "1.8.e.f.ip6.arpa",
        "localhost",
        "x.invalid",
        "onion.test",
        "1.2.253.169.in-addr.arpa",
        "1.0.e.f.ip6.arpa",
        "host.test",
    ] {
        let kept = matches!(start(&s, name).step(&mut s, secs(0), 7), Step::Done(_));
        assert_eq!(kept, SpecialUse::of(&n(name)).is_some(), "{name}");
    }
}

#[test]
fn stub_each_local_name_switch_controls_only_its_own_names() {
    let names = [
        ("x.onion", SpecialUse::Onion),
        ("p.local", SpecialUse::Local),
        ("1.2.254.169.in-addr.arpa", SpecialUse::Local),
        ("x.localhost", SpecialUse::Localhost),
        ("x.invalid", SpecialUse::Invalid),
    ];
    for off in [
        SpecialUse::Onion,
        SpecialUse::Local,
        SpecialUse::Localhost,
        SpecialUse::Invalid,
    ] {
        let policy = Policy {
            local_names: LocalNames {
                onion: off != SpecialUse::Onion,
                local: off != SpecialUse::Local,
                localhost: off != SpecialUse::Localhost,
                invalid: off != SpecialUse::Invalid,
            },
            ..Policy::default()
        };
        let mut s = stub(policy, 1);
        for (name, special) in names {
            let sent = matches!(start(&s, name).step(&mut s, secs(0), 7), Step::Send { .. });
            assert_eq!(sent, special == off, "{name} with {off:?} off");
        }
    }
}

#[test]
fn stub_a_special_name_that_is_sent_does_not_end_the_chain() {
    let policy = Policy {
        local_names: LocalNames {
            onion: false,
            ..LocalNames::default()
        },
        ..Policy::default()
    };
    let mut s = stub(policy, 1);
    let answers = vec![
        cname("a.test", "x.onion"),
        cname("x.onion", "b.test"),
        a("b.test"),
    ];
    let mut q = replied(&mut s, "a.test", answers);
    let answer = done(&mut q, &mut s, secs(0)).unwrap();
    assert_eq!(answer.cname_chain, vec![n("x.onion"), n("b.test")]);
    assert_eq!(answer.records, vec![a("b.test")]);
}

#[test]
fn stub_a_failure_cache_with_no_room_remembers_nothing() {
    let none = Policy {
        failures: Some(FailureCaching {
            capacity: 0,
            ..FailureCaching::default()
        }),
        ..Policy::default()
    };
    let mut s = stub(none, 1);
    fail_at(&mut s, "host.test", secs(0)).unwrap_err();
    assert_ne!(fail_at(&mut s, "host.test", secs(0)), Err(Failure::Cached));
}

#[test]
fn stub_a_first_time_over_the_longest_is_used() {
    let upside_down = Policy {
        failures: Some(FailureCaching {
            first: secs(20),
            max: secs(2),
            capacity: 8,
        }),
        ..Policy::default()
    };
    let mut s = stub(upside_down, 1);
    let mut at = secs(0);
    // Each further failure is held for `first` again, neither `max` nor twice `first`.
    for _ in 0..2 {
        assert_ne!(fail_at(&mut s, "host.test", at), Err(Failure::Cached));
        assert_eq!(
            fail_at(&mut s, "host.test", at + secs(19)),
            Err(Failure::Cached)
        );
        at += secs(20);
    }
    assert_ne!(fail_at(&mut s, "host.test", at), Err(Failure::Cached));
}

#[test]
fn stub_a_truncated_noerror_reply_is_not_reported_as_the_refusal() {
    let policy = Policy {
        attempts: 1,
        tcp: TcpUse::Always,
        ..Policy::default()
    };
    for (first, want) in [
        (Rcode::NOERROR, None),
        (Rcode::SERVFAIL, Some(Rcode::SERVFAIL)),
    ] {
        let mut s = stub(policy.clone(), 2);
        let mut q = start(&s, "host.test");
        let sent = send(&mut q, &mut s, secs(0));
        let mut reply = sent.reply();
        reply.header.rcode = first;
        reply.header.tc = first == Rcode::NOERROR;
        take(&mut q, &mut s, &reply);
        // Cut off over TCP: unusable, and NOERROR is no refusal.
        let sent = send(&mut q, &mut s, secs(0));
        let mut cut = sent.reply();
        cut.header.tc = true;
        take(&mut q, &mut s, &cut);
        assert_eq!(
            done(&mut q, &mut s, secs(0)),
            Err(Failure::NoAnswer { rcode: want })
        );
    }
}

#[test]
fn stub_a_chain_into_a_multicast_name_forgets_the_failure() {
    // RFC 9520 2: the server answered, so what was remembered against the question no longer holds.
    let mut s = stub(Policy::default(), 1);
    fail_at(&mut s, "a.test", secs(0)).unwrap_err();
    let mut q = s.resolve(n("a.test"), Type::A, secs(5)).unwrap();
    let sent = send(&mut q, &mut s, secs(5));
    let mut reply = sent.reply();
    reply.answers = vec![cname("a.test", "p.local")];
    take(&mut q, &mut s, &reply);
    assert_eq!(done(&mut q, &mut s, secs(5)), Err(Failure::MulticastName));
    // The next failure starts again at the first time, not twice it.
    fail_at(&mut s, "a.test", secs(6)).unwrap_err();
    assert_ne!(fail_at(&mut s, "a.test", secs(11)), Err(Failure::Cached));
}

#[test]
fn stub_an_empty_reply_from_a_server_that_does_not_recurse_is_not_an_answer() {
    type Change = fn(&mut Message);
    // RFC 1034 4.3.1, RFC 9520 2: neither recursion nor authority, and no word on the name.
    let one = Policy {
        attempts: 1,
        ..Policy::default()
    };
    let mut s = stub(one.clone(), 2);
    let mut q = start(&s, "host.test");
    for server in [0, 1] {
        let sent = send(&mut q, &mut s, secs(0));
        assert_eq!(sent.server, server);
        let mut empty = sent.reply();
        empty.header.ra = false;
        take(&mut q, &mut s, &empty);
    }
    assert_eq!(
        done(&mut q, &mut s, secs(0)),
        Err(Failure::NoAnswer { rcode: None })
    );

    // With RA, AA, an SOA or records it is an answer, and so it is when recursion was not asked for.
    let iterative = Policy {
        recursion_desired: false,
        ..one.clone()
    };
    let cases: [(Policy, Change); 5] = [
        (one.clone(), |m| m.header.ra = true),
        (one.clone(), |m| m.header.aa = true),
        (one.clone(), |m| m.authority = vec![soa("test", 60, 60)]),
        (one, |m| m.answers = vec![a("host.test")]),
        (iterative, |_| {}),
    ];
    for (i, (policy, change)) in cases.into_iter().enumerate() {
        let mut s = stub(policy, 2);
        let mut q = start(&s, "host.test");
        let sent = send(&mut q, &mut s, secs(0));
        let mut reply = sent.reply();
        reply.header.ra = false;
        change(&mut reply);
        take(&mut q, &mut s, &reply);
        let answer = done(&mut q, &mut s, secs(0)).expect("an answer");
        assert_eq!(answer.source, Source::Server(0), "case {i}");
    }
}

#[test]
fn stub_a_new_name_after_a_tcp_reply_is_asked_over_udp() {
    let mut s = stub(Policy::default(), 1);
    let mut q = start(&s, "a.test");
    let sent = send(&mut q, &mut s, secs(0));
    let mut cut = sent.reply();
    cut.header.tc = true;
    take(&mut q, &mut s, &cut);
    let again = send(&mut q, &mut s, secs(0));
    assert_eq!(again.transport, Transport::Tcp);
    let mut partial = again.reply();
    partial.answers = vec![cname("a.test", "b.test")];
    take(&mut q, &mut s, &partial);
    let next = send(&mut q, &mut s, secs(0));
    assert_eq!(
        (next.name().as_str(), next.transport),
        ("b.test.", Transport::Udp)
    );
}
