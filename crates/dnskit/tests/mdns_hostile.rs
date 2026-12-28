//! What one host on the link must not be able to do to another host's answers (RFC 6762 has no authentication, so this
//! bounds the damage and does not remove it), and the parts of RFC 6762 the querier has to get right.

#![cfg(feature = "mdns")]

mod mdns_common;

use std::net::SocketAddr;
use std::time::Duration;

use dnskit::mdns::{
    Accepted, Browse, Datagram, Family, Ignore, Link, OneShot, Options, Outgoing, Resolve,
    ServiceType,
};
use dnskit::wire::{Edns, Message, Name, Rdata, Record, Ttl, Type};
use mdns_common::*;

const INSTANCE: &str = "Printer._ipp._tcp.local";
const SERVICE: &str = "_ipp._tcp.local";

fn from(last: u8) -> SocketAddr {
    SocketAddr::new(v4(192, 0, 2, last), 5353)
}

fn browser(options: Options) -> (Browse, Outgoing) {
    let service = ServiceType::new("_ipp._tcp").unwrap();
    let mut browse = Browse::new(&service, &name("local"), options).unwrap();
    let query = browse.start(&links(), NOW).remove(0);
    (browse, query)
}

fn resolver() -> (Resolve, Vec<Outgoing>) {
    let mut resolve = Resolve::new(&name(INSTANCE), Options::default()).unwrap();
    let queries = resolve.start(&links(), NOW);
    (resolve, queries)
}

fn ptr(instance: &str) -> Record {
    record(SERVICE, 1, 10, Rdata::Ptr(name(instance)))
}

fn srv(port: u16, target: &str) -> Record {
    record(
        INSTANCE,
        CACHE_FLUSH | 1,
        120,
        Rdata::Srv {
            priority: 0,
            weight: 0,
            port,
            target: name(target),
        },
    )
}

fn txt(string: &[u8]) -> Record {
    record(INSTANCE, 1, 4500, Rdata::Txt(vec![string.to_vec()]))
}

fn gone(mut record: Record) -> Record {
    record.ttl = Ttl::from_wire(0);
    record
}

/// Hand `$lookup` a multicast response from 192.0.2.`$last`.
macro_rules! hear {
    ($lookup:expr, $last:expr, $answers:expr) => {{
        let bytes = multicast($answers, vec![]);
        records_accepted($lookup.receive(&datagram(&bytes, from($last), group4(), &[]), NOW));
    }};
}

fn asked(queries: &[Outgoing]) -> Vec<(Name, Type)> {
    queries
        .iter()
        .map(|q| {
            let question = Message::decode(&q.payload).unwrap().questions.remove(0);
            (question.name, question.qtype)
        })
        .collect()
}

fn asked_type(query: &Outgoing) -> Type {
    asked(core::slice::from_ref(query))[0].1
}

#[test]
fn goodbye_withdraws_only_what_its_sender_said() {
    let (mut browse, _) = browser(Options::default());
    let one = "one._ipp._tcp.local";
    hear!(browse, 20, vec![ptr(one)]);
    // Another host says goodbye for it: nothing happens.
    hear!(browse, 66, vec![gone(ptr(one))]);
    assert_eq!(browse.instances().len(), 1);
    // Another host says the same first and takes it back: the owner's word keeps it.
    let two = "two._ipp._tcp.local";
    hear!(browse, 66, vec![ptr(two)]);
    hear!(browse, 20, vec![ptr(two)]);
    hear!(browse, 66, vec![gone(ptr(two))]);
    assert_eq!(browse.instances().len(), 2);
    assert_eq!(browse.instances()[1].provenance().source, from(20));
    // The owner's goodbye still works.
    hear!(browse, 20, vec![gone(ptr(one)), gone(ptr(two))]);
    assert_eq!(browse.instances().len(), 0);
}

#[test]
fn one_host_does_not_keep_others_out_of_a_full_list() {
    let options = Options {
        max_results: 8,
        ..Options::default()
    };
    let (mut browse, _) = browser(options);
    let flood = (0..20).map(|n| ptr(&format!("f{n}._ipp._tcp.local")));
    hear!(browse, 66, flood.collect());
    assert_eq!(browse.instances().len(), 8);
    let real = (0..4).map(|n| ptr(&format!("r{n}._ipp._tcp.local")));
    hear!(browse, 20, real.collect());
    assert_eq!(browse.instances().len(), 8);
    let of = |last| {
        let found = browse.instances().iter();
        found
            .filter(|i| i.provenance().source == from(last))
            .count()
    };
    assert_eq!((of(66), of(20)), (4, 4));
    assert_eq!(browse.dropped(), 16);
    // The first host cannot push the second out again.
    hear!(browse, 66, vec![ptr("again._ipp._tcp.local")]);
    let kept = browse.instances().iter();
    assert_eq!(
        kept.filter(|i| i.provenance().source == from(20)).count(),
        4
    );

    let (mut resolve, _) = resolver();
    let texts = (0..20u8).map(|n| txt(&[n]));
    hear!(resolve, 66, texts.collect());
    hear!(resolve, 20, vec![txt(b"real")]);
    assert!(resolve.texts().iter().any(|t| t.strings[0] == b"real"));
}

#[test]
fn bogus_targets_do_not_spend_every_address_query() {
    let (mut resolve, _) = resolver();
    let bogus = (0..100).map(|n| srv(n, &format!("bogus{n}.local")));
    hear!(resolve, 66, bogus.collect());
    let first = resolve.follow_up(NOW).len();
    assert!(first <= 8, "{first} queries for one sender");
    hear!(resolve, 20, vec![srv(631, "real.local")]);
    assert_eq!(
        asked(&resolve.follow_up(NOW)),
        [
            (name("real.local"), Type::A),
            (name("real.local"), Type::AAAA)
        ]
    );
    // Starting again gives the queries back.
    resolve.start(&links(), NOW);
    assert_ne!(resolve.follow_up(NOW).len(), 0);
}

#[test]
fn another_hosts_nsec_or_address_does_not_stop_the_address_query() {
    let (mut resolve, _) = resolver();
    hear!(resolve, 20, vec![srv(631, "one.local")]);
    hear!(
        resolve,
        66,
        vec![
            a("one.local", 66),
            // A only, so it denies AAAA.
            nsec("one.local", "one.local", 120, &[0, 1, 0x40]),
        ]
    );
    assert_eq!(
        asked(&resolve.follow_up(NOW)),
        [
            (name("one.local"), Type::A),
            (name("one.local"), Type::AAAA)
        ]
    );
}

#[test]
fn one_target_on_two_interfaces_takes_both_unicast_replies() {
    let mut resolve = Resolve::new(&name(INSTANCE), Options::default()).unwrap();
    let both = [IF, IF + 1].map(|interface| Link {
        interface,
        family: Family::V4,
    });
    let queries = resolve.start(&both, NOW);
    let on_link = prefixes();
    for query in queries.iter().filter(|q| asked_type(q) == Type::SRV) {
        let bytes = legacy(query, vec![srv(631, "one.local")], vec![]);
        let d = Datagram {
            interface: query.interface,
            ..datagram(&bytes, from(20), me(), &on_link)
        };
        records_accepted(resolve.receive(&d, NOW));
    }
    let follow = resolve.follow_up(NOW);
    assert_eq!(follow.len(), 4);
    for query in follow.iter().filter(|q| asked_type(q) == Type::A) {
        let bytes = legacy(query, vec![a("one.local", 20)], vec![]);
        let d = Datagram {
            interface: query.interface,
            ..datagram(&bytes, from(20), me(), &on_link)
        };
        records_accepted(resolve.receive(&d, NOW));
    }
    assert_eq!(resolve.addresses().len(), 2);
}

/// A legacy reply to `query` with TC set, from `source`.
fn truncated(
    receive: impl FnOnce(&Datagram<'_>) -> Result<Accepted, Ignore>,
    query: &Outgoing,
    source: SocketAddr,
) -> Result<Accepted, Ignore> {
    let mut message = Message::decode(&legacy(query, vec![], vec![])).unwrap();
    message.header.tc = true;
    let bytes = encode(&message);
    let on_link = prefixes();
    receive(&datagram(&bytes, source, me(), &on_link))
}

#[test]
fn forged_truncated_replies_do_not_block_the_real_retry() {
    let (mut browse, query) = browser(Options::default());
    for last in 100..116 {
        let _ = truncated(|d| browse.receive(d, NOW), &query, from(last));
    }
    let real = truncated(|d| browse.receive(d, NOW), &query, from(20));
    assert!(matches!(real, Ok(Accepted::Truncated(_))), "{real:?}");
}

#[test]
fn one_peer_gets_a_bounded_number_of_tcp_retries() {
    let (mut resolve, mut queries) = resolver();
    let targets = (0..8).map(|n| srv(n, &format!("h{n}.local")));
    hear!(resolve, 20, targets.collect());
    queries.extend(resolve.follow_up(NOW));
    assert!(queries.len() > 6);
    let retries = queries
        .iter()
        .filter(|q| {
            let result = truncated(|d| resolve.receive(d, NOW), q, from(20));
            matches!(result, Ok(Accepted::Truncated(_)))
        })
        .count();
    assert_eq!(retries, 4);
}

#[test]
fn a_tcp_answer_does_not_earn_the_peer_another_retry() {
    let (mut browse, query) = browser(Options::default());
    let first = truncated(|d| browse.receive(d, NOW), &query, from(20));
    assert!(matches!(first, Ok(Accepted::Truncated(_))));
    let whole = legacy(&query, vec![ptr("one._ipp._tcp.local")], vec![]);
    assert_eq!(browse.receive_tcp(&whole, from(20), IF, NOW), Ok(()));
    assert_eq!(
        truncated(|d| browse.receive(d, NOW), &query, from(20)),
        Err(Ignore::RetryPending)
    );
}

#[test]
fn unavailable_when_every_interface_says_so() {
    let (mut resolve, _) = resolver();
    let none = multicast(vec![srv(0, ".")], vec![]);
    for interface in [IF, IF + 1] {
        let mut d = datagram(&none, from(20), group4(), &[]);
        d.interface = interface;
        let _ = resolve.receive(&d, NOW);
    }
    // Only interface IF was asked: ask on the other one too and hear it again.
    let other = Link {
        interface: IF + 1,
        family: Family::V4,
    };
    resolve.start(&[other], NOW);
    let mut d = datagram(&none, from(20), group4(), &[]);
    d.interface = IF + 1;
    records_accepted(resolve.receive(&d, NOW));
    assert_eq!(resolve.servers().len(), 2);
    assert!(resolve.unavailable());
    hear!(resolve, 20, vec![srv(631, "one.local")]);
    assert!(!resolve.unavailable());
}

#[test]
fn a_goodbye_for_the_server_and_its_address_removes_both() {
    let (mut resolve, _) = resolver();
    hear!(resolve, 20, vec![srv(631, "one.local"), a("one.local", 20)]);
    assert_eq!(resolve.addresses().len(), 1);
    hear!(
        resolve,
        20,
        vec![gone(srv(631, "one.local")), gone(a("one.local", 20))]
    );
    assert_eq!((resolve.servers().len(), resolve.addresses().len()), (0, 0));
}

#[test]
fn a_nonzero_extended_rcode_is_ignored() {
    let (mut browse, _) = browser(Options::default());
    let opt = Edns {
        udp_payload: 1440,
        extended_rcode: 1,
        version: 0,
        flags: 0,
        options: Vec::new(),
    };
    let bytes = multicast(vec![ptr("one._ipp._tcp.local")], vec![opt.to_record()]);
    assert_eq!(
        browse.receive(&datagram(&bytes, from(20), group4(), &[]), NOW),
        Err(Ignore::Rcode)
    );
    assert_eq!(browse.instances().len(), 0);
}

#[test]
fn an_address_behind_a_cname_is_kept() {
    let mut lookup = OneShot::new(name("host.local"), Type::A, Options::default()).unwrap();
    lookup.start(&links(), NOW);
    let cname = |from: &str, to: &str| record(from, 1, 120, Rdata::Cname(name(to)));
    hear!(
        lookup,
        20,
        vec![
            a("real.local", 20),
            cname("other.local", "stray.local"),
            cname("middle.local", "real.local"),
            cname("host.local", "middle.local"),
            a("stray.local", 66),
        ]
    );
    let owners: Vec<&Name> = lookup.records().iter().map(|f| &f.record.name).collect();
    assert_eq!(
        owners,
        [
            &name("real.local"),
            &name("middle.local"),
            &name("host.local")
        ]
    );
    // A later message for the target is read too, and its goodbye.
    hear!(lookup, 20, vec![a("real.local", 21)]);
    assert_eq!(lookup.records().len(), 4);
    hear!(lookup, 20, vec![gone(a("real.local", 21))]);
    assert_eq!(lookup.records().len(), 3);
    // Asked for the CNAME itself, the target's records are not an answer.
    let mut lookup = OneShot::new(name("host.local"), Type::CNAME, Options::default()).unwrap();
    lookup.start(&links(), NOW);
    hear!(
        lookup,
        20,
        vec![
            cname("host.local", "middle.local"),
            cname("middle.local", "real.local")
        ]
    );
    assert_eq!(lookup.records().len(), 1);
}

#[test]
fn names_that_are_not_utf8_are_not_asked() {
    let bad = name("\\255.local");
    assert!(OneShot::new(bad.clone(), Type::A, Options::default()).is_err());
    let bad_instance = name("\\255._ipp._tcp.local");
    assert!(Resolve::new(&bad_instance, Options::default()).is_err());
    let (mut resolve, _) = resolver();
    hear!(
        resolve,
        20,
        vec![record(
            INSTANCE,
            1,
            120,
            Rdata::Srv {
                priority: 0,
                weight: 0,
                port: 1,
                target: bad,
            }
        )]
    );
    assert_eq!(resolve.follow_up(NOW).len(), 0);
}

#[test]
fn a_tcp_answer_is_taken_only_for_a_while() {
    let (mut browse, query) = browser(Options::default());
    let asked = truncated(|d| browse.receive(d, NOW), &query, from(20));
    assert!(matches!(asked, Ok(Accepted::Truncated(_))));
    let whole = legacy(&query, vec![ptr("one._ipp._tcp.local")], vec![]);
    let window = Options::default().tcp_window;
    let late = NOW + window + Duration::from_millis(1);
    assert_eq!(
        browse.receive_tcp(&whole, from(20), IF, late),
        Err(Ignore::Unsolicited)
    );
    assert_eq!(
        browse.receive_tcp(&whole, from(20), IF, NOW + window),
        Ok(())
    );
}

#[test]
fn goodbyes_do_not_remove_a_record_with_more_senders_than_are_remembered() {
    let (mut browse, _) = browser(Options::default());
    let shared = "one._ipp._tcp.local";
    // Nine hosts share a record and eight say goodbye: the ninth still has it.
    for last in 100..109 {
        hear!(browse, last, vec![ptr(shared)]);
    }
    for last in 100..108 {
        hear!(browse, last, vec![gone(ptr(shared))]);
    }
    assert_eq!(browse.instances().len(), 1);
    // With no more senders than are remembered, the goodbyes of all of them remove it.
    let few = "two._ipp._tcp.local";
    for last in 100..108 {
        hear!(browse, last, vec![ptr(few)]);
    }
    for last in 100..108 {
        hear!(browse, last, vec![gone(ptr(few))]);
    }
    assert_eq!(browse.instances().len(), 1);
}

#[test]
fn many_addresses_do_not_evict_what_was_listed_first() {
    let options = Options {
        max_results: 16,
        ..Options::default()
    };
    let (mut browse, _) = browser(options);
    let real: Vec<String> = (0..8).map(|n| format!("r{n}._ipp._tcp.local")).collect();
    hear!(browse, 20, real.iter().map(|r| ptr(r)).collect());
    for last in 100..160 {
        let two = (0..2).map(|n| ptr(&format!("f{last}-{n}._ipp._tcp.local")));
        hear!(browse, last, two.collect());
    }
    assert_eq!(browse.instances().len(), 16);
    let kept = browse.instances().iter();
    assert_eq!(
        kept.filter(|i| i.provenance().source == from(20)).count(),
        8
    );
}
