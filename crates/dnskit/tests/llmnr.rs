//! Rows `llmnr.query` and `llmnr.accept` (RFC 4795), over messages built from the specification. No sockets.
//!
//! The tests of the module need the `llmnr` feature; the one that pins the feature as off by default does not.

#[test]
fn llmnr_is_off_by_default() {
    let manifest = include_str!("../Cargo.toml");
    let features: Vec<&str> = manifest
        .lines()
        .map(str::trim)
        .skip_while(|l| *l != "[features]")
        .skip(1)
        .take_while(|l| !l.starts_with('['))
        .collect();
    assert!(features.contains(&"llmnr = []"), "{features:?}");
    assert!(
        !features.iter().any(|l| l.starts_with("default")),
        "{features:?}"
    );
}

#[cfg(feature = "llmnr")]
mod module {
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
    use std::time::Duration;

    use dnskit::client::Transport;
    use dnskit::llmnr::{
        Error, Family, Ignored, JITTER_INTERVAL, Jitter, Lookup, MAX_RESPONDERS, Options, Step,
        TIMEOUT, TIMEOUT_IEEE_802, Transmit,
    };
    use dnskit::wire::{
        Class, Edns, EncodeOptions, Header, Message, Name, Question, Rcode, Rdata, Record, Ttl,
        Type,
    };

    const ID: u16 = 0x1234;

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    fn jitter(n: u64) -> Jitter {
        Jitter::new(ms(n)).expect("within the interval")
    }

    fn name(s: &str) -> Name {
        Name::from_dotted(s).unwrap()
    }

    fn lookup() -> Lookup {
        Lookup::new(ID, name("host1"), Type::A, Family::V4, Options::default()).unwrap()
    }

    fn peer(last: u8) -> SocketAddr {
        SocketAddr::from((Ipv4Addr::new(192, 0, 2, last), 5355))
    }

    fn a(last: u8) -> Record {
        Record {
            name: name("host1"),
            class: Class::IN,
            ttl: Ttl::from_wire(30),
            rdata: Rdata::A(Ipv4Addr::new(192, 0, 2, last)),
        }
    }

    fn message(answers: Vec<Record>) -> Message {
        Message {
            header: Header {
                id: ID,
                qr: true,
                ..Header::default()
            },
            questions: vec![Question {
                name: name("host1"),
                qtype: Type::A,
                qclass: Class::IN,
            }],
            answers,
            authority: Vec::new(),
            additional: Vec::new(),
        }
    }

    fn bytes(m: &Message) -> Vec<u8> {
        m.encode(&EncodeOptions::default()).unwrap().bytes
    }

    fn reply(last: u8) -> Vec<u8> {
        bytes(&message(vec![a(last)]))
    }

    fn flagged(last: u8, f: impl FnOnce(&mut Header)) -> Vec<u8> {
        let mut m = message(vec![a(last)]);
        f(&mut m.header);
        bytes(&m)
    }

    fn send(step: Step) -> Transmit {
        match step {
            Step::Send(t) => t,
            other => panic!("expected a send, got {other:?}"),
        }
    }

    /// Step with no jitter at `now` and take the send.
    fn send_at(l: &mut Lookup, now: u64) -> Transmit {
        send(l.step(ms(now), Jitter::ZERO))
    }

    fn wait_until(l: &mut Lookup, now: u64) -> Duration {
        match l.step(ms(now), Jitter::ZERO) {
            Step::Wait { until } => until,
            other => panic!("expected a wait, got {other:?}"),
        }
    }

    fn answer_addresses(l: &Lookup) -> Vec<String> {
        l.answers()
            .iter()
            .map(|r| match r.rdata {
                Rdata::A(a) => a.to_string(),
                ref other => panic!("{other:?}"),
            })
            .collect()
    }

    // llmnr.query

    #[test]
    fn query_goes_to_the_group_with_one_question_and_clear_flags() {
        let t = send_at(&mut lookup(), 0);
        assert_eq!(t.destination, "224.0.0.252:5355".parse().unwrap());
        assert_eq!(t.transport, Transport::Udp);
        assert_eq!(t.hop_limit, 255);
        // ID; flags all zero, so QR, OPCODE, C, TC, T, the four reserved bits and RCODE are; QDCOUNT 1, no records.
        assert_eq!(t.bytes[..12], [0x12, 0x34, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
        let m = Message::decode(&t.bytes).unwrap();
        assert_eq!(m.questions, message(Vec::new()).questions);

        let mut v6 = Lookup::new(
            ID,
            name("host1"),
            Type::AAAA,
            Family::V6,
            Options::default(),
        )
        .unwrap();
        let t = send_at(&mut v6, 0);
        assert_eq!(t.destination, "[ff02::1:3]:5355".parse().unwrap());
    }

    #[test]
    fn query_is_delayed_by_the_callers_jitter_and_sent_three_times() {
        assert_eq!(Jitter::new(JITTER_INTERVAL), Some(jitter(100)));
        assert_eq!(Jitter::new(ms(101)), None);
        assert_eq!(TIMEOUT, ms(1000));
        assert_eq!(TIMEOUT_IEEE_802, ms(100));

        let mut l = lookup();
        assert_eq!(l.step(ms(10), jitter(40)), Step::Wait { until: ms(50) });
        // Stepping early does not move the send, whatever jitter is offered.
        assert_eq!(l.step(ms(49), jitter(100)), Step::Wait { until: ms(50) });
        let first = send(l.step(ms(50), Jitter::ZERO));
        assert_eq!(wait_until(&mut l, 1049), ms(1050));
        assert_eq!(l.step(ms(1050), jitter(70)), Step::Wait { until: ms(1120) });
        assert_eq!(send_at(&mut l, 1120), first);
        assert_eq!(wait_until(&mut l, 2119), ms(2120));
        assert_eq!(send_at(&mut l, 2120), first);
        assert_eq!(wait_until(&mut l, 3119), ms(3120));
        assert_eq!(l.step(ms(3120), Jitter::ZERO), Step::Done);
        assert_eq!(l.step(ms(9000), Jitter::ZERO), Step::Done);
        assert_eq!(l.answers().len(), 0);
        assert_eq!(l.replies().len(), 0);
        assert_eq!(
            l.receive(peer(1), Transport::Udp, &reply(1)),
            Err(Ignored::Finished)
        );
    }

    #[test]
    fn query_timeout_is_the_callers() {
        let options = Options {
            timeout: TIMEOUT_IEEE_802,
            ..Options::default()
        };
        let mut l = Lookup::new(ID, name("host1"), Type::A, Family::V4, options).unwrap();
        send_at(&mut l, 0);
        assert_eq!(wait_until(&mut l, 0), ms(100));
    }

    #[test]
    fn query_refuses_what_it_should_not_ask() {
        let make = |n: &str, t: Type, o: Options| Lookup::new(ID, name(n), t, Family::V4, o);
        let d = Options::default();
        assert_eq!(
            make("host1.example.com", Type::A, d).unwrap_err(),
            Error::NotSingleLabel
        );
        assert_eq!(make(".", Type::A, d).unwrap_err(), Error::NotSingleLabel);
        for t in [Type::OPT, Type::TSIG, Type(0)] {
            assert_eq!(make("host1", t, d).unwrap_err(), Error::InvalidQtype(t));
        }
        let zero = Options {
            timeout: Duration::ZERO,
            ..d
        };
        assert_eq!(
            make("host1", Type::A, zero).unwrap_err(),
            Error::ZeroTimeout
        );
        let zero = Options {
            tcp_timeout: Duration::ZERO,
            ..d
        };
        assert_eq!(
            make("host1", Type::A, zero).unwrap_err(),
            Error::ZeroTimeout
        );
        let any = Options {
            any_name: true,
            ..d
        };
        assert!(make("host1.example.com", Type::A, any).is_ok());
    }

    #[test]
    fn query_for_a_full_reverse_name_goes_by_tcp_to_the_address() {
        let mut l = Lookup::new(
            ID,
            name("7.2.0.192.in-addr.arpa"),
            Type::PTR,
            Family::V4,
            Options::default(),
        )
        .unwrap();
        let t = send_at(&mut l, 0);
        assert_eq!(t.destination, "192.0.2.7:5355".parse().unwrap());
        assert_eq!((t.transport, t.hop_limit), (Transport::Tcp, 1));
        assert_eq!(wait_until(&mut l, 1), ms(5000));
        // UDP is not an answer to a TCP query, and neither is another host.
        let mut m = message(Vec::new());
        m.questions[0] = Message::decode(&t.bytes).unwrap().questions[0].clone();
        assert_eq!(
            l.receive(peer(7), Transport::Udp, &bytes(&m)),
            Err(Ignored::WrongTransport)
        );
        assert_eq!(
            l.receive(peer(8), Transport::Tcp, &bytes(&m)),
            Err(Ignored::NotAsked)
        );
        assert_eq!(l.receive(peer(7), Transport::Tcp, &bytes(&m)), Ok(()));
        assert_eq!(l.step(ms(2), Jitter::ZERO), Step::Done);

        let v6 = format!("1.{}8.b.d.0.1.0.0.2.ip6.arpa", "0.".repeat(23));
        let mut l = Lookup::new(ID, name(&v6), Type::PTR, Family::V6, Options::default()).unwrap();
        let t = send_at(&mut l, 0);
        assert_eq!(t.destination, "[2001:db8::1]:5355".parse().unwrap());
        // ICMP or a refused connection: there is no such name, and nothing is multicast instead.
        l.tcp_failed(t.destination.ip());
        assert_eq!(l.step(ms(1), Jitter::ZERO), Step::Done);
        assert_eq!(l.replies().len(), 0);
    }

    #[test]
    fn query_for_a_reverse_name_can_be_multicast_and_partial_names_are_not_addresses() {
        let o = Options {
            multicast_ptr: true,
            ..Options::default()
        };
        let mut l =
            Lookup::new(ID, name("7.2.0.192.in-addr.arpa"), Type::PTR, Family::V4, o).unwrap();
        assert_eq!(send_at(&mut l, 0).transport, Transport::Udp);

        let d = Options::default();
        for n in [
            "2.0.192.in-addr.arpa",
            "07.2.0.192.in-addr.arpa",
            "256.2.0.192.in-addr.arpa",
            "1.0.0.224.in-addr.arpa",
            "0.0.0.0.in-addr.arpa",
        ] {
            let r = Lookup::new(ID, name(n), Type::PTR, Family::V4, d);
            assert_eq!(r.unwrap_err(), Error::NotSingleLabel, "{n}");
        }
    }

    // llmnr.accept

    #[test]
    fn accept_takes_the_first_reply_with_c_clear() {
        let mut l = lookup();
        assert_eq!(
            l.receive(peer(1), Transport::Udp, &reply(1)),
            Err(Ignored::NotAsked),
            "nothing was sent yet"
        );
        send_at(&mut l, 0);
        assert_eq!(l.receive(peer(1), Transport::Udp, &reply(1)), Ok(()));
        assert_eq!(l.step(ms(5), Jitter::ZERO), Step::Done);
        assert_eq!(answer_addresses(&l), ["192.0.2.1"]);
        let r = &l.replies()[0];
        assert_eq!((r.source, r.conflict, r.truncated), (peer(1), false, false));
        assert!(!l.conflict());
    }

    #[test]
    fn accept_discards_what_is_not_a_reply_to_this_query() {
        let mut l = lookup();
        send_at(&mut l, 0);
        let mut two = message(vec![a(1)]);
        two.questions.push(two.questions[0].clone());
        let mut none = message(vec![a(1)]);
        none.questions.clear();
        let mut other = message(vec![a(1)]);
        other.questions[0].name = name("host2");
        let mut other_type = message(vec![a(1)]);
        other_type.questions[0].qtype = Type::AAAA;
        let mut extended = message(Vec::new());
        extended.additional.push(
            Edns {
                udp_payload: 512,
                extended_rcode: 1,
                version: 0,
                flags: 0,
                options: Vec::new(),
            }
            .to_record(),
        );
        let mut cut = reply(1);
        cut.truncate(cut.len() - 1);
        for (bytes, why) in [
            (vec![0x12, 0x34, 0x80], Ignored::ShortHeader),
            (flagged(1, |h| h.id = ID + 1), Ignored::WrongId),
            (flagged(1, |h| h.qr = false), Ignored::NotAResponse),
            (flagged(1, |h| h.opcode.0 = 2), Ignored::WrongOpcode),
            (flagged(1, |h| h.rd = true), Ignored::Tentative),
            (flagged(1, |h| h.rcode = Rcode(3)), Ignored::ErrorCode),
            (bytes(&extended), Ignored::ErrorCode),
            (bytes(&two), Ignored::QuestionCount),
            (bytes(&none), Ignored::QuestionCount),
            (bytes(&other), Ignored::WrongQuestion),
            (bytes(&other_type), Ignored::WrongQuestion),
            (cut, Ignored::Malformed),
        ] {
            assert_eq!(l.receive(peer(1), Transport::Udp, &bytes), Err(why));
        }
        let wrong_port = SocketAddr::new(peer(1).ip(), 53);
        assert_eq!(
            l.receive(wrong_port, Transport::Udp, &reply(1)),
            Err(Ignored::WrongPeer)
        );
        let multicast = SocketAddr::from((Ipv4Addr::new(224, 0, 0, 252), 5355));
        assert_eq!(
            l.receive(multicast, Transport::Udp, &reply(1)),
            Err(Ignored::WrongPeer)
        );
        let v6 = SocketAddr::from((Ipv6Addr::LOCALHOST, 5355));
        assert_eq!(
            l.receive(v6, Transport::Udp, &reply(1)),
            Err(Ignored::WrongPeer)
        );
        // None of that answered the query: it is still sent again.
        assert_eq!(l.replies().len(), 0);
        send_at(&mut l, 1000);
    }

    #[test]
    fn accept_ignores_the_reserved_bits_and_name_case() {
        let mut l = lookup();
        send_at(&mut l, 0);
        let mut m = message(vec![a(1)]);
        m.questions[0].name = name("HOST1");
        m.header.ra = true;
        m.header.z = true;
        m.header.ad = true;
        m.header.cd = true;
        assert_eq!(l.receive(peer(1), Transport::Udp, &bytes(&m)), Ok(()));
    }

    #[test]
    fn accept_waits_for_the_others_when_c_is_set() {
        let mut l = lookup();
        send_at(&mut l, 10);
        let c = |last| flagged(last, |h| h.aa = true);
        assert_eq!(l.receive(peer(1), Transport::Udp, &c(1)), Ok(()));
        assert!(l.replies()[0].conflict);
        // LLMNR_TIMEOUT plus JITTER_INTERVAL from the send, and no retransmission meanwhile.
        assert_eq!(wait_until(&mut l, 1010), ms(1110));
        assert_eq!(l.receive(peer(2), Transport::Udp, &c(2)), Ok(()));
        assert_eq!(
            l.receive(peer(2), Transport::Udp, &c(3)),
            Err(Ignored::Duplicate)
        );
        assert_eq!(l.receive(peer(3), Transport::Udp, &reply(3)), Ok(()));
        assert_eq!(wait_until(&mut l, 1109), ms(1110));
        assert_eq!(l.step(ms(1110), Jitter::ZERO), Step::Done);
        // Only the replies with C set are returned; all are visible.
        assert_eq!(answer_addresses(&l), ["192.0.2.1", "192.0.2.2"]);
        assert_eq!(l.replies().len(), 3);
    }

    #[test]
    fn accept_bounds_the_replies_it_keeps() {
        let mut l = lookup();
        send_at(&mut l, 0);
        for i in 0..MAX_RESPONDERS {
            let last = u8::try_from(i + 1).unwrap();
            assert_eq!(l.receive(peer(last), Transport::Udp, &reply(last)), Ok(()));
        }
        assert_eq!(
            l.receive(peer(200), Transport::Udp, &reply(200)),
            Err(Ignored::Full)
        );
        assert_eq!(l.replies().len(), MAX_RESPONDERS);
    }

    #[test]
    fn accept_follows_tc_with_tcp_to_the_responder() {
        let mut l = lookup();
        let query = send_at(&mut l, 0);
        let source = SocketAddr::V4("192.0.2.1:5355".parse().unwrap());
        let truncated = flagged(1, |h| h.tc = true);
        assert_eq!(l.receive(source, Transport::Udp, &truncated), Ok(()));
        assert!(l.replies()[0].truncated);
        let t = send_at(&mut l, 20);
        assert_eq!(
            (t.destination, t.transport, t.hop_limit),
            (source, Transport::Tcp, 1)
        );
        assert_eq!(t.bytes, query.bytes);
        assert_eq!(wait_until(&mut l, 1000), ms(5020));
        // The TCP reply replaces the truncated one, and may carry an error code.
        let mut full = message(vec![a(1), a(9)]);
        assert_eq!(l.receive(source, Transport::Tcp, &bytes(&full)), Ok(()));
        assert_eq!(l.step(ms(1001), Jitter::ZERO), Step::Done);
        assert_eq!(l.replies().len(), 1);
        assert_eq!(answer_addresses(&l), ["192.0.2.1", "192.0.2.9"]);
        assert!(!l.replies()[0].truncated);
        full.header.rcode = Rcode(2);
        assert_eq!(
            l.receive(source, Transport::Tcp, &bytes(&full)),
            Err(Ignored::NotAsked)
        );
    }

    #[test]
    fn accept_keeps_an_error_from_tcp_unless_there_is_a_good_reply() {
        let mut l = lookup();
        send_at(&mut l, 0);
        let empty = flagged(1, |h| h.tc = true);
        assert_eq!(l.receive(peer(1), Transport::Udp, &empty), Ok(()));
        send_at(&mut l, 1);
        let error = bytes(&Message {
            header: Header {
                rcode: Rcode(2),
                ..message(Vec::new()).header
            },
            ..message(Vec::new())
        });
        assert_eq!(l.receive(peer(1), Transport::Tcp, &error), Ok(()));
        assert_eq!(l.replies()[0].rcode, Rcode(2));
        assert_eq!(l.answering().len(), 1);
        assert_eq!(l.receive(peer(2), Transport::Udp, &reply(2)), Ok(()));
        assert_eq!(l.answering().len(), 1);
        assert_eq!(l.answering()[0].source, peer(2));
    }

    #[test]
    fn accept_takes_a_tcp_reply_only_from_the_port_asked() {
        let mut l = lookup();
        send_at(&mut l, 0);
        let truncated = flagged(1, |h| h.tc = true);
        assert_eq!(l.receive(peer(1), Transport::Udp, &truncated), Ok(()));
        send_at(&mut l, 1);
        let other = SocketAddr::new(peer(1).ip(), 40000);
        assert_eq!(
            l.receive(other, Transport::Tcp, &reply(1)),
            Err(Ignored::WrongPeer)
        );
        assert!(l.replies()[0].truncated);
        assert_eq!(l.receive(peer(1), Transport::Tcp, &reply(1)), Ok(()));
    }

    #[test]
    fn accept_counts_a_responder_whose_tcp_reply_is_an_error_for_conflicts() {
        // It claimed the name with its truncated datagram (RFC 4795 2.1.1), and 4.2 counts every response; 2.2 only
        // leaves the error out of the answer.
        let mut l = lookup();
        send_at(&mut l, 0);
        assert_eq!(l.receive(peer(1), Transport::Udp, &reply(1)), Ok(()));
        let truncated = flagged(2, |h| h.tc = true);
        assert_eq!(l.receive(peer(2), Transport::Udp, &truncated), Ok(()));
        send_at(&mut l, 1);
        let error = flagged(2, |h| h.rcode = Rcode(2));
        assert_eq!(l.receive(peer(2), Transport::Tcp, &error), Ok(()));
        assert!(l.conflict());
        assert_eq!(l.answers(), [&a(1)]);
    }

    #[test]
    fn accept_keeps_the_truncated_reply_when_tcp_does_not_answer() {
        let mut l = lookup();
        send_at(&mut l, 0);
        // Cut inside the record: the header and question are enough.
        let mut cut = flagged(1, |h| h.tc = true);
        cut.truncate(cut.len() - 1);
        assert_eq!(l.receive(peer(1), Transport::Udp, &cut), Ok(()));
        send_at(&mut l, 1);
        assert_eq!(wait_until(&mut l, 5000), ms(5001));
        assert_eq!(l.step(ms(5001), Jitter::ZERO), Step::Done);
        assert!(l.replies()[0].truncated);
        assert_eq!(l.answers().len(), 0);
    }

    #[test]
    fn accept_jitters_the_tcp_query_too() {
        let mut l = lookup();
        send_at(&mut l, 0);
        let truncated = flagged(1, |h| h.tc = true);
        assert_eq!(l.receive(peer(1), Transport::Udp, &truncated), Ok(()));
        assert_eq!(l.step(ms(5), jitter(30)), Step::Wait { until: ms(35) });
        assert_eq!(send_at(&mut l, 35).transport, Transport::Tcp);
    }

    #[test]
    fn accept_keeps_the_scope_of_a_link_local_responder() {
        let mut l =
            Lookup::new(ID, name("host1"), Type::A, Family::V6, Options::default()).unwrap();
        send_at(&mut l, 0);
        let source = SocketAddr::V6(SocketAddrV6::new("fe80::1".parse().unwrap(), 5355, 0, 4));
        let truncated = flagged(1, |h| h.tc = true);
        assert_eq!(l.receive(source, Transport::Udp, &truncated), Ok(()));
        assert_eq!(send_at(&mut l, 1).destination, source);
    }

    #[test]
    fn accept_reports_a_conflict_and_asks_only_when_told() {
        let mut l = lookup();
        send_at(&mut l, 0);
        assert!(!l.report_conflict(7), "nothing to report");
        assert_eq!(l.receive(peer(1), Transport::Udp, &reply(1)), Ok(()));
        assert!(!l.conflict());
        assert_eq!(l.receive(peer(2), Transport::Udp, &reply(2)), Ok(()));
        assert!(l.conflict());
        // Reported, and nothing more is sent.
        assert_eq!(l.step(ms(10), Jitter::ZERO), Step::Done);

        assert!(l.report_conflict(7));
        assert_eq!(l.step(ms(10), jitter(25)), Step::Wait { until: ms(35) });
        let t = send_at(&mut l, 35);
        assert_eq!(t.destination, "224.0.0.252:5355".parse().unwrap());
        assert_eq!(t.transport, Transport::Udp);
        let m = Message::decode(&t.bytes).unwrap();
        let c_only = Header {
            id: 7,
            aa: true,
            ..Header::default()
        };
        assert_eq!(m.header, c_only);
        assert_eq!(m.questions, message(Vec::new()).questions);
        assert_eq!(m.additional, [a(1), a(2)]);
        assert!(m.answers.is_empty() && m.authority.is_empty());
        // Once.
        assert_eq!(l.step(ms(9000), Jitter::ZERO), Step::Done);
        assert!(!l.report_conflict(8));
    }

    #[test]
    fn accept_a_reply_after_done_counts_for_conflicts_and_leaves_the_answer() {
        let mut l = lookup();
        send_at(&mut l, 0);
        assert_eq!(l.receive(peer(1), Transport::Udp, &reply(1)), Ok(()));
        assert_eq!(l.step(ms(10), Jitter::ZERO), Step::Done);
        let late = flagged(2, |h| (h.aa, h.tc) = (true, true));
        assert_eq!(l.receive(peer(2), Transport::Udp, &late), Ok(()));
        assert!(l.conflict());
        assert_eq!(l.answers(), [&a(1)]);
        assert_eq!(l.step(ms(9000), Jitter::ZERO), Step::Done, "no TCP retry");
    }

    #[test]
    fn accept_sees_no_conflict_among_replies_that_all_have_c_set() {
        let mut l = lookup();
        send_at(&mut l, 0);
        let c = |last| flagged(last, |h| h.aa = true);
        assert_eq!(l.receive(peer(1), Transport::Udp, &c(1)), Ok(()));
        assert_eq!(l.receive(peer(2), Transport::Udp, &c(2)), Ok(()));
        assert!(!l.conflict());
        assert_eq!(l.receive(peer(3), Transport::Udp, &reply(3)), Ok(()));
        assert!(l.conflict());
    }

    #[test]
    fn accept_keeps_the_conflict_query_within_512_octets() {
        let mut l = lookup();
        send_at(&mut l, 0);
        for (from, records) in [(1, 0..40), (2, 100..140)] {
            let b = bytes(&message(records.map(a).collect()));
            assert_eq!(l.receive(peer(from), Transport::Udp, &b), Ok(()));
        }
        assert!(l.report_conflict(7));
        let t = send_at(&mut l, 1);
        assert!(t.bytes.len() <= 512, "{}", t.bytes.len());
        let m = Message::decode(&t.bytes).unwrap();
        assert!(!m.header.tc);
        assert!(!m.additional.is_empty() && m.additional.len() < 80);
    }

    #[test]
    fn mutated_replies_never_panic() {
        let base = flagged(1, |h| h.tc = true);
        for i in 0..base.len() {
            for bit in 0..8 {
                let mut l = lookup();
                send_at(&mut l, 0);
                let mut m = base.clone();
                m[i] ^= 1 << bit;
                let _ = l.receive(peer(1), Transport::Udp, &m);
                let _ = l.receive(peer(2), Transport::Udp, &m[..i]);
                let _ = l.step(ms(1), Jitter::ZERO);
                let _ = l.answers();
            }
        }
    }
}
