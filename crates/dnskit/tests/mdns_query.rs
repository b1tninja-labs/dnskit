//! The mDNS querying rows of ROADMAP.md M7: `mdns.classbit`, `mdns.oneshot`, `mdns.source`, `mdns.receive`,
//! `mdns.negative`, `link.explicit` and `link.result`.

#![cfg(feature = "mdns")]

mod mdns_common;

use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use dnskit::mdns::{
    Accepted, Family, Ignore, Link, OneShot, Options, Prefix, Protocol, SourcePort, Transport,
    question_class, record_class,
};
use dnskit::wire::{Class, Edns, Message, Opcode, Question, Rcode, Type};
use mdns_common::*;

fn lookup() -> OneShot {
    OneShot::new(name("host.local"), Type::A, Options::default()).unwrap()
}

fn started() -> (OneShot, dnskit::mdns::Outgoing) {
    let mut lookup = lookup();
    let out = lookup.start(&links(), NOW);
    assert_eq!(out.len(), 1);
    (lookup, out.into_iter().next().unwrap())
}

#[test]
fn mdns_classbit() {
    let question = Question {
        name: name("host.local"),
        qtype: Type::A,
        qclass: Class(0x8001),
    };
    assert_eq!(question_class(&question), (Class::IN, true));
    let plain = Question {
        qclass: Class::IN,
        ..question
    };
    assert_eq!(question_class(&plain), (Class::IN, false));
    let flush = a("host.local", 20);
    assert_eq!(record_class(&flush), (Class::IN, true));
    // An OPT record's class is a payload size: the top bit is part of the number.
    let opt = Edns {
        udp_payload: 0x8001,
        extended_rcode: 0,
        version: 0,
        flags: 0,
        options: Vec::new(),
    }
    .to_record();
    assert_eq!(record_class(&opt), (Class(0x8001), false));
    // TKEY (249) and TSIG (250) are pseudo-records too.
    for rtype in [249, 250] {
        let pseudo = record(
            ".",
            0x80ff,
            0,
            dnskit::wire::Rdata::Unknown {
                rtype: Type(rtype),
                data: vec![0],
            },
        );
        assert_eq!(record_class(&pseudo), (Class(0x80ff), false));
    }
    // A record with the bit set is taken as class IN, and nothing this crate sends carries the bit or a known answer.
    let (mut lookup, query) = started();
    let reply = multicast(vec![flush], vec![]);
    records_accepted(lookup.receive(&datagram(&reply, peer(), group4(), &[]), NOW));
    assert_eq!(lookup.records().len(), 1);
    assert_eq!(lookup.records()[0].record.class, Class::IN);
    let again = lookup.start(&links(), NOW + Duration::from_secs(1));
    for sent in [query, again[0].clone()] {
        let message = Message::decode(&sent.payload).unwrap();
        assert_eq!(message.answers.len(), 0);
        assert_eq!(message.questions[0].qclass, Class::IN);
    }
    // A record of another class, flush bit or not, is not an answer.
    let (mut other, _) = started();
    let chaos = record("host.local", 0x8003, 120, a("x.local", 1).rdata);
    let reply = multicast(vec![chaos], vec![]);
    records_accepted(other.receive(&datagram(&reply, peer(), group4(), &[]), NOW));
    assert_eq!(other.records().len(), 0);
}

#[test]
fn mdns_oneshot() {
    let mut lookup = lookup();
    let v6 = Link {
        interface: 3,
        family: Family::V6,
    };
    let out = lookup.start(&[links()[0], v6], NOW);
    assert_eq!(out[0].destination, group4());
    assert_eq!(out[0].interface, IF);
    let SocketAddr::V6(six) = out[1].destination else {
        panic!("an IPv6 link sends to an IPv6 group");
    };
    assert_eq!(six.ip(), &Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0xfb));
    assert_eq!((six.port(), six.scope_id()), (5353, 3));
    for sent in &out {
        assert_eq!(sent.transport, Transport::Udp);
        assert_eq!(sent.source_port, SourcePort::NotMdns);
        assert!(!sent.source_port.allows(5353));
        assert!(sent.source_port.allows(49_152));
        let message = Message::decode(&sent.payload).unwrap();
        assert_eq!(message.header, dnskit::wire::Header::default());
        assert_eq!(message.questions.len(), 1);
        assert_eq!(message.questions[0].name, name("host.local"));
        assert_eq!((message.answers.len(), message.additional.len()), (0, 0));
    }
    // The caller's ID is used, and a legacy reply is matched by it and by the question.
    let options = Options {
        id: 0x1234,
        ..Options::default()
    };
    let mut lookup = OneShot::new(name("host.local"), Type::A, options).unwrap();
    let query = lookup.start(&links(), NOW).remove(0);
    assert_eq!(Message::decode(&query.payload).unwrap().header.id, 0x1234);
    let on_link = prefixes();
    let good = legacy(&query, vec![a("host.local", 20)], vec![]);

    let mut wrong_id = good.clone();
    wrong_id[0] ^= 1;
    let mut wrong_name = Message::decode(&good).unwrap();
    wrong_name.questions[0].name = name("other.local");
    let mut wrong_type = Message::decode(&good).unwrap();
    wrong_type.questions[0].qtype = Type::AAAA;
    let mut no_question = Message::decode(&good).unwrap();
    no_question.questions.clear();
    for bad in [
        wrong_id,
        encode(&wrong_name),
        encode(&wrong_type),
        encode(&no_question),
    ] {
        assert_eq!(
            lookup.receive(&datagram(&bad, peer(), me(), &on_link), NOW),
            Err(Ignore::Unsolicited)
        );
    }
    assert_eq!(lookup.records().len(), 0);
    // A unicast reply answers a query that was sent recently (RFC 6762 6), on an interface it was sent on.
    let late = NOW + Duration::from_millis(2001);
    assert_eq!(
        lookup.receive(&datagram(&good, peer(), me(), &on_link), late),
        Err(Ignore::Unsolicited)
    );
    let mut elsewhere = datagram(&good, peer(), me(), &on_link);
    elsewhere.interface = IF + 1;
    assert_eq!(lookup.receive(&elsewhere, NOW), Err(Ignore::Unsolicited));
    // It cannot have been delivered to port 5353: no query left from there.
    let to_5353 = SocketAddr::new(me().ip(), 5353);
    assert_eq!(
        lookup.receive(&datagram(&good, peer(), to_5353, &on_link), NOW),
        Err(Ignore::Unsolicited)
    );
    let in_time = NOW + Duration::from_secs(2);
    records_accepted(lookup.receive(&datagram(&good, peer(), me(), &on_link), in_time));
    assert_eq!(lookup.records().len(), 1);
}

#[test]
fn mdns_oneshot_truncated_reply_asks_over_tcp() {
    let on_link = prefixes();
    // TC in a legacy reply: ask again over TCP, at the address that sent it.
    let (mut lookup, query) = started();
    let mut cut = Message::decode(&legacy(&query, vec![a("host.local", 20)], vec![])).unwrap();
    cut.header.tc = true;
    let mut cut = encode(&cut);
    cut.truncate(cut.len() - 3); // cut inside the record: only the header and question have to read
    let result = lookup.receive(&datagram(&cut, peer(), me(), &on_link), NOW);
    let Ok(Accepted::Truncated(tcp)) = result else {
        panic!("expected a TCP retry, got {result:?}");
    };
    assert_eq!(tcp.transport, Transport::Tcp);
    assert_eq!(tcp.destination, peer());
    assert_eq!(tcp.interface, IF);
    assert_eq!(tcp.payload, query.payload);
    // Once: the same reply again asks for nothing.
    assert_eq!(
        lookup.receive(&datagram(&cut, peer(), me(), &on_link), NOW),
        Err(Ignore::RetryPending)
    );
    assert_eq!(lookup.records().len(), 0, "a truncated reply is not used");
    // The TCP answer is matched by peer, ID and question, once.
    let whole = legacy(&query, vec![a("host.local", 20)], vec![]);
    let stranger = SocketAddr::new(v4(192, 0, 2, 99), 5353);
    assert_eq!(
        lookup.receive_tcp(&whole, stranger, IF, NOW),
        Err(Ignore::Unsolicited)
    );
    let mut wrong = whole.clone();
    wrong[1] ^= 1;
    assert_eq!(
        lookup.receive_tcp(&wrong, peer(), IF, NOW),
        Err(Ignore::Unsolicited)
    );
    assert_eq!(lookup.receive_tcp(&whole, peer(), IF, NOW), Ok(()));
    assert_eq!(lookup.records().len(), 1);
    assert_eq!(lookup.records()[0].provenance.source, peer());
    assert_eq!(
        lookup.receive_tcp(&whole, peer(), IF, NOW),
        Err(Ignore::Unsolicited)
    );
}

#[test]
fn mdns_oneshot_asks_only_link_local_names() {
    for bad in ["host.example", "local.example", "."] {
        assert!(OneShot::new(name(bad), Type::A, Options::default()).is_err());
    }
    for good in ["HOST.Local", "20.1.254.169.in-addr.arpa"] {
        assert!(OneShot::new(name(good), Type::PTR, Options::default()).is_ok());
    }
    assert!(OneShot::new(name("host.local"), Type::OPT, Options::default()).is_err());
}

#[test]
fn mdns_source() {
    let on_link = prefixes();
    let far = SocketAddr::new(v4(203, 0, 113, 5), 5353);
    // Sent to the group: local whatever the source address says, prefixes or none.
    for group in [group4(), group6()] {
        let (mut lookup, _) = started();
        let reply = multicast(vec![a("host.local", 20)], vec![]);
        records_accepted(lookup.receive(&datagram(&reply, far, group, &[]), NOW));
        assert_eq!(lookup.records().len(), 1);
    }
    // Sent to a unicast address: the source has to be on-link.
    let (mut lookup, query) = started();
    let reply = legacy(&query, vec![a("host.local", 20)], vec![]);
    assert_eq!(
        lookup.receive(&datagram(&reply, far, me(), &on_link), NOW),
        Err(Ignore::OffLink)
    );
    assert_eq!(
        lookup.receive(&datagram(&reply, peer(), me(), &[]), NOW),
        Err(Ignore::OffLink)
    );
    assert_eq!(lookup.records().len(), 0);
    records_accepted(lookup.receive(&datagram(&reply, peer(), me(), &on_link), NOW));
    // Another multicast or broadcast destination is neither.
    for destination in [v4(224, 0, 0, 252), v4(255, 255, 255, 255)] {
        let destination = SocketAddr::new(destination, 5353);
        assert_eq!(
            lookup.receive(&datagram(&reply, peer(), destination, &on_link), NOW),
            Err(Ignore::Destination)
        );
    }
    // IPv6 prefixes, and an IPv4-mapped address from a dual-stack socket.
    let prefix = Prefix::new(IpAddr::V6("2001:db8:1::".parse().unwrap()), 48).unwrap();
    assert!(prefix.contains("2001:db8:1:ffff::1".parse().unwrap()));
    assert!(!prefix.contains("2001:db8:2::1".parse().unwrap()));
    assert!(!prefix.contains(v4(192, 0, 2, 1)));
    let prefix = Prefix::new(v4(192, 0, 2, 77), 25).unwrap();
    assert!(prefix.contains(v4(192, 0, 2, 1)));
    assert!(!prefix.contains(v4(192, 0, 2, 200)));
    assert!(prefix.contains("::ffff:192.0.2.1".parse().unwrap()));
    assert!(Prefix::new(v4(0, 0, 0, 0), 0).unwrap().contains(far.ip()));
    assert!(Prefix::new(v4(192, 0, 2, 0), 33).is_none());
    assert!(Prefix::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 129).is_none());
}

#[test]
fn mdns_receive() {
    let answer = || vec![a("host.local", 20)];
    let good = multicast(answer(), vec![]);
    let (mut lookup, _) = started();
    let port = SocketAddr::new(peer().ip(), 5354);
    assert_eq!(
        lookup.receive(&datagram(&good, port, group4(), &[]), NOW),
        Err(Ignore::SourcePort)
    );
    let base = Message::decode(&good).unwrap();
    let mut opcode = base.clone();
    opcode.header.opcode = Opcode::STATUS;
    let mut rcode = base.clone();
    rcode.header.rcode = Rcode(3);
    let mut query = base.clone();
    query.header.qr = false;
    for (bad, why) in [
        (opcode, Ignore::Opcode),
        (rcode, Ignore::Rcode),
        (query, Ignore::Query),
    ] {
        let bad = encode(&bad);
        assert_eq!(
            lookup.receive(&datagram(&bad, peer(), group4(), &[]), NOW),
            Err(why)
        );
    }
    assert_eq!(lookup.records().len(), 0);
    // In a multicast response the ID, the question section and these bits change nothing.
    let mut noisy = base.clone();
    noisy.header.id = 0xbeef;
    noisy.header.aa = false;
    noisy.header.tc = true;
    noisy.header.rd = true;
    noisy.header.ra = true;
    noisy.header.z = true;
    noisy.header.ad = true;
    noisy.header.cd = true;
    noisy.questions.push(Question {
        name: name("unrelated.example"),
        qtype: Type::MX,
        qclass: Class::IN,
    });
    let noisy = encode(&noisy);
    records_accepted(lookup.receive(&datagram(&noisy, peer(), group4(), &[]), NOW));
    assert_eq!(lookup.records().len(), 1);
    // ASCII case folds and nothing else does.
    let shouted = multicast(vec![a("HOST.LOCAL", 21)], vec![]);
    records_accepted(lookup.receive(&datagram(&shouted, peer(), group4(), &[]), NOW));
    assert_eq!(lookup.records().len(), 2);
    let mut accented =
        OneShot::new(name("caf\\195\\169.local"), Type::A, Options::default()).unwrap();
    accented.start(&links(), NOW);
    let upper = multicast(vec![a("CAF\\195\\137.local", 22)], vec![]);
    records_accepted(accented.receive(&datagram(&upper, peer(), group4(), &[]), NOW));
    assert_eq!(accented.records().len(), 0);
    let same = multicast(vec![a("CAF\\195\\169.local", 22)], vec![]);
    records_accepted(accented.receive(&datagram(&same, peer(), group4(), &[]), NOW));
    assert_eq!(accented.records().len(), 1);
    // A TTL of zero withdraws the record (RFC 6762 10.1).
    let mut bye = a("host.local", 20);
    bye.ttl = dnskit::wire::Ttl::from_wire(0);
    let bye = multicast(vec![bye], vec![]);
    records_accepted(lookup.receive(&datagram(&bye, peer(), group4(), &[]), NOW));
    assert_eq!(lookup.records().len(), 1);
}

#[test]
fn mdns_negative() {
    let take = |lookup: &mut OneShot, answers| {
        let reply = multicast(answers, vec![]);
        records_accepted(lookup.receive(&datagram(&reply, peer(), group4(), &[]), NOW));
    };
    // Bit 1 (A) set and nothing else: AAAA and every other type, those above 255 included, does not exist.
    let only_a = [0, 1, 0x40];
    let (mut lookup, _) = started();
    take(
        &mut lookup,
        vec![nsec("HOST.local", "host.local", 120, &only_a)],
    );
    assert_eq!(lookup.records().len(), 0);
    let [negative] = lookup.negatives() else {
        panic!("{:?}", lookup.negatives());
    };
    assert_eq!(negative.name(), &name("host.local"));
    assert_eq!(negative.ttl().get(), 120);
    assert_eq!(negative.provenance().source, peer());
    for absent in [Type::AAAA, Type::TXT, Type(257)] {
        assert!(negative.denies(absent), "{absent:?}");
    }
    // A is there. NSEC itself is the record in hand, and OPT and ANY are not types a name has or lacks.
    for unsaid in [Type::A, Type(47), Type::OPT, Type::ANY, Type(0)] {
        assert!(!negative.denies(unsaid), "{unsaid:?}");
    }
    // The next name is not looked at (RFC 6762 6.1), and the longest bitmap is 32 octets.
    let mut full = vec![0, 32];
    full.extend_from_slice(&[0; 32]);
    full[33] = 1; // bit 255
    let (mut lookup, _) = started();
    take(
        &mut lookup,
        vec![nsec("host.local", "other.local", 120, &full)],
    );
    assert!(lookup.negatives()[0].denies(Type::A));
    assert!(!lookup.negatives()[0].denies(Type(255)));
    // A name with a CNAME (bit 5) is an alias: the answer for another type may be at its target.
    let (mut lookup, _) = started();
    take(
        &mut lookup,
        vec![nsec("host.local", "host.local", 120, &[0, 1, 0x04])],
    );
    assert!(!lookup.negatives()[0].denies(Type::A));
    // Unreadable: no block, another block, length 0 or 33, fewer or more octets than said, a second block. Each is
    // ignored and the rest of its message is read.
    let mut long = vec![0, 33];
    long.extend_from_slice(&[0x40; 33]);
    for bad in [
        &[][..],
        &[0],
        &[1, 1, 0x40],
        &[0, 0],
        &long,
        &[0, 2, 0x40],
        &[0, 1, 0x40, 0],
        &[0, 1, 0x40, 1, 1, 0x40],
    ] {
        let (mut lookup, _) = started();
        let unreadable = nsec("host.local", "host.local", 120, bad);
        take(&mut lookup, vec![unreadable, a("host.local", 20)]);
        assert_eq!(lookup.negatives().len(), 0, "{bad:?}");
        assert_eq!(lookup.records().len(), 1, "{bad:?}");
    }
    // Another name's record says nothing here, and a TTL of zero withdraws (RFC 6762 10.1).
    let (mut lookup, _) = started();
    take(
        &mut lookup,
        vec![nsec("other.local", "other.local", 120, &only_a)],
    );
    assert_eq!(lookup.negatives().len(), 0);
    take(
        &mut lookup,
        vec![nsec("host.local", "host.local", 120, &only_a)],
    );
    take(
        &mut lookup,
        vec![nsec("host.local", "host.local", 120, &only_a)],
    );
    assert_eq!(lookup.negatives().len(), 1);
    take(
        &mut lookup,
        vec![nsec("host.local", "host.local", 0, &only_a)],
    );
    assert_eq!(lookup.negatives().len(), 0);
}

#[test]
fn link_explicit() {
    let on_link = prefixes();
    let reply = multicast(vec![a("host.local", 20)], vec![]);
    let mut lookup = lookup();
    // Constructing a lookup produces nothing, and before it is started nothing is taken in.
    assert_eq!(
        lookup.receive(&datagram(&reply, peer(), group4(), &on_link), NOW),
        Err(Ignore::NotStarted)
    );
    assert_eq!(
        lookup.receive_tcp(&reply, peer(), IF, NOW),
        Err(Ignore::Unsolicited)
    );
    assert_eq!(lookup.start(&[], NOW).len(), 0);
    assert_eq!(
        lookup.receive(&datagram(&reply, peer(), group4(), &on_link), NOW),
        Err(Ignore::NotStarted)
    );
    // Started: what to send comes only from `start`.
    let sent = lookup.start(&links(), NOW);
    assert_eq!(sent.len(), 1);
    // A received query gets no reply: the result has no bytes to send.
    let asked = &sent[0].payload;
    assert_eq!(
        lookup.receive(&datagram(asked, peer(), group4(), &on_link), NOW),
        Err(Ignore::Query)
    );
    // A multicast response on a link that was not asked about is not this lookup's.
    let mut other = datagram(&reply, peer(), group4(), &on_link);
    other.interface = IF + 1;
    assert_eq!(lookup.receive(&other, NOW), Err(Ignore::Unsolicited));
}

#[test]
fn link_result() {
    let (mut lookup, _) = started();
    let reply = multicast(vec![a("host.local", 20)], vec![]);
    records_accepted(lookup.receive(&datagram(&reply, peer(), group4(), &[]), NOW));
    let provenance = lookup.records()[0].provenance;
    assert_eq!(provenance.protocol, Protocol::Mdns);
    assert_eq!(provenance.source, peer());
    assert_eq!(provenance.interface, IF);
    assert!(!provenance.is_authenticated());
    // A second claim of the same record from elsewhere does not displace the first.
    let other = SocketAddr::new(v4(192, 0, 2, 66), 5353);
    records_accepted(lookup.receive(&datagram(&reply, other, group4(), &[]), NOW));
    assert_eq!(lookup.records().len(), 1);
    assert_eq!(lookup.records()[0].provenance.source, peer());
}
