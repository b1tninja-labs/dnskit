//! The mDNS rows of ROADMAP.md M8: `mdns.continuous`, `mdns.known-answer` and `mdns.cache`. Time, random numbers and
//! datagrams are all given here; nothing sleeps and nothing touches a network.

#![cfg(feature = "mdns")]

mod mdns_common;

use std::net::SocketAddr;
use std::time::Duration;

use dnskit::mdns::{
    Continuous, ContinuousOptions, Datagram, Family, Ignore, Link, Outgoing, SourcePort, Transport,
};
use dnskit::wire::{Message, Name, Rdata, Record, Ttl, Type};
use mdns_common::*;

const SERVICE: &str = "_ipp._tcp.local";
const HOST: &str = "host.local";

fn secs(s: u64) -> Duration {
    Duration::from_secs(s)
}

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

/// The least and the most a random draw can be.
fn low(_: u64) -> u64 {
    0
}

fn high(_: u64) -> u64 {
    u64::MAX
}

fn from(last: u8) -> SocketAddr {
    SocketAddr::new(v4(192, 0, 2, last), 5353)
}

fn ptr(n: usize, ttl: u32) -> Record {
    let target = name(&format!("p{n}._ipp._tcp.local"));
    record(SERVICE, 1, ttl, Rdata::Ptr(target))
}

fn host(last: u8, ttl: u32) -> Record {
    let mut record = a(HOST, last);
    record.ttl = Ttl::from_wire(ttl);
    record
}

fn plain(mut record: Record) -> Record {
    record.class.0 &= !CACHE_FLUSH;
    record
}

fn watching_with(owner: &str, qtype: Type, options: ContinuousOptions) -> Continuous {
    let mut querier = Continuous::new(options);
    querier
        .watch(name(owner), qtype, &links(), NOW, low)
        .unwrap();
    querier
}

fn watching(owner: &str, qtype: Type) -> Continuous {
    watching_with(owner, qtype, ContinuousOptions::default())
}

fn hear_at(
    querier: &mut Continuous,
    last: u8,
    answers: Vec<Record>,
    now: Duration,
) -> Result<(), Ignore> {
    let bytes = multicast(answers, vec![]);
    querier.receive(&datagram(&bytes, from(last), group4(), &[]), now)
}

fn hear(querier: &mut Continuous, last: u8, answers: Vec<Record>, at: Duration) {
    hear_at(querier, last, answers, NOW + at).unwrap();
}

/// The addresses cached `at` after the start.
fn addresses(querier: &Continuous, at: Duration) -> Vec<u8> {
    let mut found: Vec<u8> = querier
        .records(NOW + at)
        .filter_map(|c| match c.record.rdata {
            Rdata::A(a) => Some(a.octets()[3]),
            _ => None,
        })
        .collect();
    found.sort_unstable();
    found
}

fn message(out: &Outgoing) -> Message {
    Message::decode(&out.payload).unwrap()
}

/// Poll at every deadline up to `end` after the start; when each query went and what it was.
fn run(
    querier: &mut Continuous,
    end: Duration,
    random: fn(u64) -> u64,
) -> Vec<(Duration, Outgoing)> {
    let mut sent = Vec::new();
    let mut last = None;
    while let Some(at) = querier.next_deadline().filter(|&at| at <= NOW + end) {
        assert!(Some(at) > last, "the deadline does not move: {at:?}");
        last = Some(at);
        sent.extend(
            querier
                .poll(at, random)
                .into_iter()
                .map(|o| (at.saturating_sub(NOW), o)),
        );
    }
    sent
}

fn times(sent: &[(Duration, Outgoing)]) -> Vec<Duration> {
    sent.iter().map(|(at, _)| *at).collect()
}

#[test]
fn mdns_continuous_is_sent_from_5353_to_the_group_after_a_random_delay() {
    for (random, delay) in [(low as fn(u64) -> u64, 20), (high, 120)] {
        let mut querier = Continuous::new(ContinuousOptions::default());
        querier
            .watch(name(SERVICE), Type::PTR, &links(), NOW, random)
            .unwrap();
        assert_eq!(querier.next_deadline(), Some(NOW + ms(delay)));
        assert_eq!(querier.poll(NOW + ms(delay - 1), low).len(), 0);
        let out = querier.poll(NOW + ms(delay), low);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].destination, group4());
        assert_eq!(out[0].interface, IF);
        assert_eq!(out[0].transport, Transport::Udp);
        assert_eq!(out[0].source_port, SourcePort::Mdns);
        assert!(out[0].source_port.allows(5353));
        assert!(!out[0].source_port.allows(49_152));
        let query = message(&out[0]);
        assert_eq!(query.header, dnskit::wire::Header::default());
        assert_eq!(query.questions.len(), 1);
        assert_eq!(query.questions[0].name, name(SERVICE));
        assert_eq!(query.questions[0].qclass.0, 1);
        assert_eq!(query.answers.len(), 0);
    }
}

#[test]
fn mdns_continuous_intervals_double_from_a_second_up_to_an_hour() {
    // A cap under an hour is raised to it.
    for cap in [secs(1), secs(3600), secs(5000)] {
        let options = ContinuousOptions {
            max_interval: cap,
            ..ContinuousOptions::default()
        };
        let mut querier = watching_with(SERVICE, Type::PTR, options);
        let sent = times(&run(&mut querier, secs(40_000), low));
        let gaps: Vec<Duration> = sent.windows(2).map(|w| w[1].saturating_sub(w[0])).collect();
        let cap = cap.max(secs(3600));
        assert_eq!(gaps[0], secs(1));
        for pair in gaps.windows(2) {
            assert!(pair[1] >= (pair[0] * 2).min(cap), "{gaps:?}");
        }
        assert_eq!(gaps.iter().max(), Some(&cap));
        assert_eq!(gaps.last(), Some(&cap));
    }
    // A caller that comes late has made the interval longer, and the next is twice that.
    let mut querier = watching(SERVICE, Type::PTR);
    assert_eq!(querier.poll(NOW + secs(1), low).len(), 1);
    assert_eq!(querier.poll(NOW + secs(11), low).len(), 1);
    assert_eq!(querier.next_deadline(), Some(NOW + secs(31)));
    assert_eq!(querier.poll(NOW + secs(30), low).len(), 0);
}

#[test]
fn mdns_continuous_only_the_first_query_may_ask_for_a_unicast_reply() {
    let options = ContinuousOptions {
        unicast_first: true,
        ..ContinuousOptions::default()
    };
    let mut querier = watching_with(HOST, Type::A, options);
    let sent = run(&mut querier, secs(20), low);
    let classes: Vec<u16> = sent
        .iter()
        .map(|(_, o)| message(o).questions[0].qclass.0)
        .collect();
    assert!(classes.len() > 3);
    assert_eq!(classes[0], 0x8001);
    assert!(classes[1..].iter().all(|&c| c == 1));
}

#[test]
fn mdns_continuous_takes_replies_on_port_5353() {
    let mut querier = watching(HOST, Type::A);
    querier.poll(NOW + ms(20), low);
    let reply = multicast(vec![host(20, 120)], vec![]);
    let mut wrong_source = from(20);
    wrong_source.set_port(5354);
    assert_eq!(
        querier.receive(
            &datagram(&reply, wrong_source, group4(), &[]),
            NOW + secs(1)
        ),
        Err(Ignore::SourcePort)
    );
    let mut wrong_destination = group4();
    wrong_destination.set_port(49_152);
    assert_eq!(
        querier.receive(&datagram(&reply, from(20), wrong_destination, &[]), NOW),
        Err(Ignore::Unsolicited)
    );
    let elsewhere = Datagram {
        interface: IF + 1,
        ..datagram(&reply, from(20), group4(), &[])
    };
    assert_eq!(querier.receive(&elsewhere, NOW), Err(Ignore::Unsolicited));
    // A query is not answered, and what it lists as known is not cached.
    let mut query = Message::decode(&reply).unwrap();
    query.header.qr = false;
    assert_eq!(
        querier.receive(&datagram(&encode(&query), from(20), group4(), &[]), NOW),
        Err(Ignore::Query)
    );
    assert_eq!(querier.records(NOW).count(), 0);
    hear(&mut querier, 20, vec![host(20, 120)], secs(1));
    // Only what is watched is kept.
    hear(
        &mut querier,
        20,
        vec![a("other.local", 30), ptr(0, 120)],
        secs(1),
    );
    assert_eq!(addresses(&querier, secs(1)), [20]);
    assert_eq!(querier.records(NOW + secs(1)).count(), 1);
    let cached = querier.records(NOW + secs(1)).next().unwrap();
    assert_eq!(cached.provenance.source, from(20));
    assert!(cached.cache_flush);
    assert_eq!(cached.record.class.0, 1);
    assert_eq!(cached.expires, NOW + secs(121));
}

#[test]
fn mdns_continuous_takes_a_unicast_reply_only_to_a_recent_qu_query() {
    let on_link = prefixes();
    let mine = SocketAddr::new(me().ip(), 5353);
    let reply = multicast(vec![host(20, 120), a("other.local", 3)], vec![]);
    let options = ContinuousOptions {
        unicast_first: true,
        ..ContinuousOptions::default()
    };
    let unicast = |querier: &mut Continuous, at: Duration| {
        querier.receive(&datagram(&reply, from(20), mine, &on_link), NOW + at)
    };
    // Not yet sent, or sent asking for multicast replies: not taken.
    let mut querier = watching_with(HOST, Type::A, options);
    assert_eq!(unicast(&mut querier, ms(1)), Err(Ignore::Unsolicited));
    let mut qm = watching(HOST, Type::A);
    qm.poll(NOW + ms(20), low);
    assert_eq!(unicast(&mut qm, secs(1)), Err(Ignore::Unsolicited));
    querier.poll(NOW + ms(20), low);
    assert_eq!(
        querier.receive(&datagram(&reply, from(20), mine, &[]), NOW + secs(1)),
        Err(Ignore::OffLink)
    );
    assert_eq!(
        querier.receive(&datagram(&reply, from(20), me(), &on_link), NOW + secs(1)),
        Err(Ignore::Unsolicited)
    );
    assert_eq!(unicast(&mut querier, ms(2021)), Err(Ignore::Unsolicited));
    assert_eq!(unicast(&mut querier, ms(2020)), Ok(()));
    assert_eq!(addresses(&querier, secs(3)), [20]);
}

#[test]
fn mdns_continuous_stops_the_series_on_a_unique_answer_and_resumes_without_it() {
    let mut querier = watching(HOST, Type::A);
    querier.poll(NOW + ms(20), low);
    hear(&mut querier, 20, vec![host(20, 120)], secs(1) / 2);
    // Only the maintenance queries are left, the first at 80 percent.
    assert_eq!(querier.next_deadline(), Some(NOW + secs(1) / 2 + secs(96)));
    // The record goes, and the series carries on.
    let sent = times(&run(&mut querier, secs(130), low));
    assert!(sent.len() > 4, "{sent:?}");
    assert_eq!(addresses(&querier, secs(130)), []);
    let after: Vec<_> = sent.iter().filter(|&&t| t > secs(120)).collect();
    assert_ne!(after.len(), 0, "{sent:?}");
    // A shared record does not stop it, whatever its cache-flush bit says.
    let mut browse = watching(SERVICE, Type::PTR);
    browse.poll(NOW + ms(20), low);
    let mut flushing = ptr(0, 4500);
    flushing.class.0 |= CACHE_FLUSH;
    hear(&mut browse, 20, vec![flushing], secs(1) / 2);
    assert_eq!(browse.next_deadline(), Some(NOW + ms(1020)));
}

#[test]
fn mdns_continuous_unwatching_ends_the_queries_and_the_records() {
    let mut querier = watching(HOST, Type::A);
    querier
        .watch(name(SERVICE), Type::PTR, &links(), NOW, low)
        .unwrap();
    hear(&mut querier, 20, vec![host(20, 120), ptr(0, 120)], secs(1));
    assert_eq!(querier.records(NOW + secs(1)).count(), 2);
    assert!(querier.unwatch(&name(HOST), Type::A));
    assert!(!querier.unwatch(&name(HOST), Type::A));
    assert_eq!(addresses(&querier, secs(1)), []);
    assert_eq!(querier.records(NOW + secs(1)).count(), 1);
    querier.forget_interface(IF + 1);
    assert_eq!(querier.records(NOW + secs(1)).count(), 1);
    querier.forget_interface(IF);
    assert_eq!(querier.records(NOW + secs(1)).count(), 0);
    let asked: Vec<Name> = run(&mut querier, secs(200), low)
        .iter()
        .map(|(_, o)| message(o).questions[0].name.clone())
        .collect();
    assert!(asked.iter().all(|n| *n == name(SERVICE)));
    assert!(querier.unwatch(&name(SERVICE), Type::PTR));
    assert_eq!(querier.next_deadline(), None);
    // Names that are not link-local, and types that cannot be asked, are refused.
    let mut querier = Continuous::new(ContinuousOptions::default());
    for (owner, qtype) in [("example.com", Type::A), (HOST, Type::OPT)] {
        assert!(
            querier
                .watch(name(owner), qtype, &links(), NOW, low)
                .is_err()
        );
    }
    assert_eq!(
        hear_at(&mut querier, 20, vec![host(20, 120)], NOW),
        Err(Ignore::NotStarted)
    );
}

#[test]
fn mdns_known_answer_lists_what_has_half_its_life_left() {
    // The answers listed by the query that goes `at` after two records of 100 and 1000 seconds were heard.
    let listed = |at: Duration| {
        let mut querier = watching(SERVICE, Type::PTR);
        querier.poll(NOW + ms(20), low);
        hear(&mut querier, 20, vec![ptr(0, 100), ptr(1, 1000)], secs(0));
        let out = querier.poll(NOW + at, low);
        assert_eq!(out.len(), 1);
        message(&out[0]).answers
    };
    let ttls = |records: &[Record]| {
        let mut ttls: Vec<u32> = records.iter().map(|r| r.ttl.get()).collect();
        ttls.sort_unstable();
        ttls
    };
    let first = listed(secs(30));
    assert_eq!(ttls(&first), [70, 970]);
    assert!(first.iter().all(|r| r.class.0 == 1));
    // Exactly half is still listed; less is not, so that the responder sends it again.
    assert_eq!(ttls(&listed(secs(50))), [50, 950]);
    assert_eq!(ttls(&listed(ms(50_001))), [949]);
}

#[test]
fn mdns_known_answer_leaves_the_cache_flush_bit_clear() {
    let mut querier = watching(HOST, Type::ANY);
    querier.poll(NOW + ms(20), low);
    hear(&mut querier, 20, vec![host(20, 120)], secs(0));
    let out = querier.poll(NOW + secs(30), low);
    let listed = message(&out[0]).answers;
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].class.0, 1);
    // A record on its way out after a goodbye is not known.
    hear(&mut querier, 20, vec![host(20, 0)], secs(40));
    let out = querier.poll(NOW + secs(90), low);
    assert_eq!(message(&out[0]).answers.len(), 0);
}

/// The messages of one query, checked for TC, the question and the size.
fn split(out: &[Outgoing], limit: usize) -> Vec<Record> {
    let mut listed = Vec::new();
    for (at, packet) in out.iter().enumerate() {
        assert!(packet.payload.len() <= limit, "{}", packet.payload.len());
        let part = message(packet);
        assert_eq!(part.header.tc, at + 1 < out.len(), "TC of message {at}");
        assert_eq!(part.questions.len(), usize::from(at == 0));
        assert_ne!(part.answers.len(), 0);
        listed.extend(part.answers);
    }
    listed
}

#[test]
fn mdns_known_answer_continues_a_long_list_in_messages_without_a_question() {
    let options = ContinuousOptions {
        max_payload: 512,
        max_records: 2000,
        ..ContinuousOptions::default()
    };
    let mut querier = watching_with(SERVICE, Type::PTR, options);
    querier.poll(NOW + ms(20), low);
    hear(
        &mut querier,
        20,
        (0..100).map(|n| ptr(n, 4500)).collect(),
        secs(0),
    );
    let out = querier.poll(NOW + secs(30), low);
    assert!(out.len() > 2);
    let listed = split(&out, 512);
    assert_eq!(listed.len(), 100);
    for n in 0..100 {
        assert!(listed.iter().any(|r| r.rdata == ptr(n, 1).rdata), "p{n}");
    }
    // A list that would take more than sixteen messages is cut there.
    for part in 0..10 {
        let records = (0..150).map(|n| ptr(1000 + part * 150 + n, 4500));
        hear(&mut querier, 20, records.collect(), secs(31));
    }
    let out = querier.poll(NOW + secs(200), low);
    assert_eq!(out.len(), 16);
    split(&out, 512);
}

#[test]
fn mdns_known_answer_sends_a_record_larger_than_a_packet_alone() {
    let options = ContinuousOptions {
        max_payload: 512,
        ..ContinuousOptions::default()
    };
    let mut querier = watching_with(HOST, Type::TXT, options);
    querier.poll(NOW + ms(20), low);
    let big = record(HOST, 1, 4500, Rdata::Txt(vec![vec![b'x'; 255]; 4]));
    let small = record(HOST, 1, 4500, Rdata::Txt(vec![b"y".to_vec()]));
    hear(&mut querier, 20, vec![big.clone(), small.clone()], secs(0));
    let out = querier.poll(NOW + secs(30), low);
    assert_eq!(out.len(), 2);
    let first = message(&out[0]);
    assert!(first.header.tc);
    assert_eq!(first.answers[0].rdata, small.rdata);
    let second = message(&out[1]);
    assert!(!second.header.tc);
    assert_eq!((second.questions.len(), second.answers.len()), (0, 1));
    assert_eq!(second.answers[0].rdata, big.rdata);
}

#[test]
fn mdns_cache_expires_by_ttl() {
    let mut querier = watching(HOST, Type::A);
    hear(&mut querier, 20, vec![host(20, 120)], secs(0));
    assert_eq!(addresses(&querier, ms(119_999)), [20]);
    assert_eq!(addresses(&querier, secs(120)), []);
    // The TTL left is what is shown.
    let cached = querier.records(NOW + secs(20)).next().unwrap();
    assert_eq!(cached.record.ttl.get(), 100);
    // A TTL is capped, and one with the top bit set is read as zero (RFC 2181 8).
    let mut querier = watching(HOST, Type::A);
    hear(&mut querier, 20, vec![host(20, 0x7fff_ffff)], secs(0));
    hear(&mut querier, 20, vec![host(21, 0x8000_0000)], secs(0));
    assert_eq!(addresses(&querier, secs(4499)), [20]);
    assert_eq!(addresses(&querier, secs(4500)), []);
}

#[test]
fn mdns_cache_asks_again_at_80_85_90_and_95_percent() {
    for (random, extra) in [(low as fn(u64) -> u64, 0), (high, 2)] {
        let mut querier = Continuous::new(ContinuousOptions::default());
        querier
            .watch(name(HOST), Type::A, &links(), NOW, random)
            .unwrap();
        querier.poll(NOW + secs(1), random);
        hear(&mut querier, 20, vec![host(20, 1000)], secs(2));
        let sent = times(&run(&mut querier, secs(1001), random));
        let due: Vec<Duration> = [80, 85, 90, 95]
            .iter()
            .map(|p| secs(2 + (p + extra) * 10))
            .collect();
        assert_eq!(sent, due);
        // Nothing answered: the record is gone at its end, and the series carries on.
        assert_eq!(addresses(&querier, secs(1002)), []);
        assert!(querier.next_deadline().is_some());
    }
    // An answer starts the count again.
    let mut querier = watching(HOST, Type::A);
    querier.poll(NOW + secs(1), low);
    hear(&mut querier, 20, vec![host(20, 100)], secs(2));
    assert_eq!(times(&run(&mut querier, secs(83), low)), [secs(82)]);
    hear(&mut querier, 20, vec![host(20, 100)], secs(83));
    assert_eq!(times(&run(&mut querier, secs(164), low)), [secs(163)]);
}

#[test]
fn mdns_cache_asks_a_name_no_more_than_once_a_second() {
    let mut querier = watching(HOST, Type::A);
    querier.poll(NOW + ms(20), low);
    let mut sent = Vec::new();
    let mut now = ms(30);
    // A record renewed with a life of a second just as its last maintenance query comes due.
    for _ in 0..100 {
        hear(&mut querier, 20, vec![host(20, 1)], now);
        sent.extend(times(&run(&mut querier, now + ms(989), low)));
        now += ms(990);
    }
    for pair in sent.windows(2) {
        assert!(pair[1].saturating_sub(pair[0]) >= secs(1), "{sent:?}");
    }
    // More than the series alone, which doubles.
    assert!(sent.len() > 20, "{sent:?}");
}

#[test]
fn mdns_cache_goodbye_takes_a_second() {
    let mut querier = watching(HOST, Type::A);
    // Without the cache-flush bit, which would end the other addresses too.
    let host = |last, ttl| plain(host(last, ttl));
    hear(
        &mut querier,
        20,
        vec![host(20, 120), host(21, 120)],
        secs(0),
    );
    hear(&mut querier, 20, vec![host(20, 0)], secs(10));
    assert_eq!(addresses(&querier, ms(10_999)), [20, 21]);
    assert_eq!(addresses(&querier, secs(11)), [21]);
    // Saying it again does not put it off.
    hear(&mut querier, 20, vec![host(21, 0)], secs(20));
    hear(&mut querier, 20, vec![host(21, 0)], ms(20_900));
    assert_eq!(addresses(&querier, secs(21)), []);
    // Said again within the second, the record is rescued.
    hear(&mut querier, 20, vec![host(22, 120)], secs(30));
    hear(&mut querier, 20, vec![host(22, 0)], secs(40));
    hear(&mut querier, 21, vec![host(22, 120)], ms(40_500));
    assert_eq!(addresses(&querier, secs(60)), [22]);
    // A goodbye for what was never heard adds nothing.
    hear(&mut querier, 20, vec![host(23, 0)], secs(60));
    assert_eq!(addresses(&querier, secs(60)), [22]);
}

#[test]
fn mdns_cache_flush_ends_older_records_in_a_second() {
    let mut querier = watching(HOST, Type::A);
    let shared = |last| plain(host(last, 120));
    hear(&mut querier, 20, vec![shared(20)], secs(0));
    hear(&mut querier, 20, vec![shared(21)], secs(9));
    // Another host flushes: 20 and 21 were heard more than a second ago, 22 not.
    hear(&mut querier, 30, vec![shared(22)], secs(10));
    hear(&mut querier, 40, vec![host(30, 120)], ms(10_500));
    assert_eq!(addresses(&querier, ms(11_499)), [20, 21, 22, 30]);
    assert_eq!(addresses(&querier, ms(11_500)), [22, 30]);
    // A record the flushing message itself repeats stays, as does one repeated within the second.
    hear(
        &mut querier,
        20,
        vec![host(24, 120), host(25, 120)],
        secs(20),
    );
    assert_eq!(addresses(&querier, secs(20)), [22, 24, 25, 30]);
    hear(&mut querier, 20, vec![host(24, 120)], secs(30));
    hear(&mut querier, 20, vec![host(25, 120)], ms(30_900));
    assert_eq!(addresses(&querier, secs(32)), [24, 25]);
}

#[test]
fn mdns_cache_flush_leaves_other_interfaces_types_and_shared_records() {
    let both = [IF, IF + 1].map(|interface| Link {
        interface,
        family: Family::V4,
    });
    let mut querier = Continuous::new(ContinuousOptions::default());
    for (owner, qtype) in [(HOST, Type::ANY), (SERVICE, Type::PTR)] {
        querier.watch(name(owner), qtype, &both, NOW, low).unwrap();
    }
    let txt = record(HOST, 1, 120, Rdata::Txt(vec![b"t".to_vec()]));
    hear(
        &mut querier,
        20,
        vec![host(20, 120), txt, ptr(0, 4500)],
        secs(0),
    );
    let other = multicast(vec![host(21, 120)], vec![]);
    let d = Datagram {
        interface: IF + 1,
        ..datagram(&other, from(20), group4(), &[])
    };
    querier.receive(&d, NOW).unwrap();
    let mut flushing = ptr(1, 4500);
    flushing.class.0 |= CACHE_FLUSH;
    hear(&mut querier, 30, vec![host(30, 120), flushing], secs(10));
    assert_eq!(addresses(&querier, secs(20)), [21, 30]);
    // The TXT record and both PTR records stay.
    assert_eq!(querier.records(NOW + secs(20)).count(), 5);
}

#[test]
fn mdns_cache_one_host_cannot_cut_short_what_another_said() {
    let mut querier = watching(HOST, Type::A);
    let shared = |ttl| plain(host(20, ttl));
    hear(&mut querier, 20, vec![shared(120)], secs(0));
    // Another host says it is nearly over, and then says goodbye.
    hear(&mut querier, 66, vec![shared(1)], secs(1));
    assert_eq!(addresses(&querier, secs(100)), [20]);
    hear(&mut querier, 66, vec![shared(0)], secs(2));
    hear(&mut querier, 67, vec![shared(0)], secs(2));
    assert_eq!(addresses(&querier, secs(100)), [20]);
    let cached = querier.records(NOW + secs(3)).next().unwrap();
    assert_eq!(cached.provenance.source, from(20));
    // Nine hosts hold a record and eight say goodbye.
    for last in 100..109 {
        hear(&mut querier, last, vec![plain(host(21, 120))], secs(3));
    }
    for last in 100..108 {
        hear(&mut querier, last, vec![plain(host(21, 0))], secs(4));
    }
    assert_eq!(addresses(&querier, secs(100)), [20, 21]);
    // Eight strangers say a record first with a short life: its owner still gets to keep it.
    for last in 100..108 {
        hear(&mut querier, last, vec![plain(host(22, 10))], secs(5));
    }
    hear(&mut querier, 20, vec![plain(host(22, 120))], secs(6));
    assert_eq!(addresses(&querier, secs(100)), [20, 21, 22]);
}

#[test]
fn mdns_cache_is_bounded_and_shared_between_senders() {
    let options = ContinuousOptions {
        max_records: 16,
        ..ContinuousOptions::default()
    };
    let mut querier = watching_with(SERVICE, Type::PTR, options);
    hear(
        &mut querier,
        66,
        (0..100).map(|n| ptr(n, 4500)).collect(),
        secs(0),
    );
    assert_eq!(querier.records(NOW).count(), 16);
    assert_eq!(querier.dropped(), 84);
    let of = |querier: &Continuous, last| {
        querier
            .records(NOW)
            .filter(|c| c.provenance.source == from(last))
            .count()
    };
    // A second sender takes its share.
    hear(
        &mut querier,
        20,
        (200..208).map(|n| ptr(n, 4500)).collect(),
        secs(0),
    );
    assert_eq!((of(&querier, 66), of(&querier, 20)), (8, 8));
    // Many addresses cannot take what was cached first: 8 of the 16.
    for last in 100..160 {
        let base = usize::from(last) * 10;
        hear(
            &mut querier,
            last,
            vec![ptr(base, 4500), ptr(base + 1, 4500)],
            secs(0),
        );
    }
    assert_eq!(querier.records(NOW).count(), 16);
    assert_eq!(of(&querier, 66), 8);
    // Room freed by expiry is used again.
    assert_eq!(querier.records(NOW + secs(4500)).count(), 0);
    hear(&mut querier, 20, vec![ptr(999, 4500)], secs(4500));
    assert_eq!(querier.records(NOW + secs(4500)).count(), 1);
}

fn link(interface: u32, family: Family) -> Link {
    Link { interface, family }
}

/// The IPv6 group on `interface`.
fn group6_on(interface: u32) -> SocketAddr {
    let SocketAddr::V6(mut group) = group6() else {
        unreachable!()
    };
    group.set_scope_id(interface);
    group.into()
}

/// Watch `HOST` A on `link` at `at` after the start, with the least delay.
fn watch_host(querier: &mut Continuous, link: Link, at: Duration) {
    querier
        .watch(name(HOST), Type::A, &[link], NOW + at, low)
        .unwrap();
}

/// The interface, destination and whether a unicast reply is asked, of each query sent at `at` after the start.
fn queries(querier: &mut Continuous, at: Duration) -> Vec<(u32, SocketAddr, bool)> {
    querier
        .poll(NOW + at, low)
        .iter()
        .map(|o| {
            let unicast = message(o).questions[0].qclass.0 & 0x8000 != 0;
            (o.interface, o.destination, unicast)
        })
        .collect()
}

#[test]
fn mdns_continuous_a_link_added_to_a_running_watch_is_asked_at_once() {
    let options = ContinuousOptions {
        unicast_first: true,
        ..ContinuousOptions::default()
    };
    let mut querier = watching_with(HOST, Type::A, options);
    run(&mut querier, secs(10_000), low);
    let t = secs(10_000);
    // Watching it again on the same link changes nothing.
    let before = querier.next_deadline();
    assert!(before > Some(NOW + t + secs(1)));
    watch_host(&mut querier, link(IF, Family::V4), t);
    assert_eq!(querier.next_deadline(), before);
    watch_host(&mut querier, link(IF + 1, Family::V4), t);
    assert_eq!(querier.next_deadline(), Some(NOW + t + ms(20)));
    let asked = queries(&mut querier, t + ms(20));
    assert_eq!(asked, [(IF + 1, group4(), true)]);
    // Its own series: the next a second later, then two.
    assert_eq!(querier.next_deadline(), Some(NOW + t + ms(1020)));
    assert_eq!(
        queries(&mut querier, t + ms(1020)),
        [(IF + 1, group4(), false)]
    );
    assert_eq!(querier.next_deadline(), Some(NOW + t + ms(3020)));
}

#[test]
fn mdns_continuous_a_link_watched_again_after_being_forgotten_is_asked_at_once() {
    let options = ContinuousOptions {
        unicast_first: true,
        ..ContinuousOptions::default()
    };
    let mut querier = watching_with(HOST, Type::A, options);
    run(&mut querier, secs(10_000), low);
    let t = secs(10_000);
    querier.forget_interface(IF);
    watch_host(&mut querier, link(IF, Family::V4), t);
    assert_eq!(querier.next_deadline(), Some(NOW + t + ms(20)));
    assert_eq!(queries(&mut querier, t + ms(20)), [(IF, group4(), true)]);
    assert_eq!(querier.next_deadline(), Some(NOW + t + ms(1020)));
    // Once only.
    watch_host(&mut querier, link(IF, Family::V4), t + ms(30));
    assert_eq!(querier.next_deadline(), Some(NOW + t + ms(1020)));
    // Not twice within a second, however soon the interface is back.
    querier.forget_interface(IF);
    watch_host(&mut querier, link(IF, Family::V4), t + ms(40));
    assert_eq!(querier.next_deadline(), Some(NOW + t + ms(1020)));
}

#[test]
fn mdns_cache_each_family_of_an_interface_asks_again() {
    let mut querier = watching(HOST, Type::A);
    querier.poll(NOW + ms(20), low);
    hear(&mut querier, 20, vec![host(20, 1000)], secs(1));
    // Added with a record cached that is past its first maintenance time: its delay still holds.
    let t = secs(820);
    querier.poll(NOW + secs(801), low);
    watch_host(&mut querier, link(IF, Family::V6), t);
    assert_eq!(queries(&mut querier, t), []);
    assert_eq!(
        queries(&mut querier, t + ms(20)),
        [(IF, group6_on(IF), false)]
    );
    // Both are asked at 85 percent.
    let mut asked = queries(&mut querier, secs(851));
    asked.sort_unstable();
    assert_eq!(asked, [(IF, group4(), false), (IF, group6_on(IF), false)]);
}

#[test]
fn mdns_cache_names_no_sender_whose_ttl_has_run_out() {
    let mut querier = watching(HOST, Type::A);
    hear(&mut querier, 20, vec![plain(host(20, 10))], secs(0));
    hear(&mut querier, 21, vec![plain(host(20, 100))], secs(0));
    let named = |at| {
        let cached: Vec<_> = querier.records(NOW + at).collect();
        assert_eq!(cached.len(), 1);
        cached[0].provenance.source
    };
    assert_eq!(named(ms(9_999)), from(20));
    assert_eq!(named(secs(10)), from(21));
}
