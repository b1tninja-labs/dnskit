//! The DNS-SD rows of ROADMAP.md M7, `sd.browse`, `sd.resolve` and `sd.types`, and `link.hostile`.

#![cfg(feature = "mdns")]

mod mdns_common;

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use dnskit::mdns::{
    Accepted, Browse, Ignore, MAX_DATAGRAM, OneShot, Options, Outgoing, Resolve, ServiceType, Types,
};
use dnskit::wire::{Message, Name, Rdata, Record, Type};
use mdns_common::*;

const INSTANCE: &str = "Upstairs\\ Printer._ipp._tcp.local";

fn service() -> ServiceType {
    ServiceType::new("_ipp._tcp").unwrap()
}

fn local() -> Name {
    name("local")
}

fn ptr(owner: &str, target: Name) -> Record {
    record(owner, 1, 10, Rdata::Ptr(target))
}

fn srv(owner: &str, priority: u16, weight: u16, port: u16, target: &str) -> Record {
    record(
        owner,
        CACHE_FLUSH | 1,
        120,
        Rdata::Srv {
            priority,
            weight,
            port,
            target: name(target),
        },
    )
}

fn txt(owner: &str, strings: &[&[u8]]) -> Record {
    record(
        owner,
        CACHE_FLUSH | 1,
        4500,
        Rdata::Txt(strings.iter().map(|s| s.to_vec()).collect()),
    )
}

fn aaaa(owner: &str, address: &str) -> Record {
    record(owner, 1, 120, Rdata::Aaaa(address.parse().unwrap()))
}

fn from(last: u8) -> SocketAddr {
    SocketAddr::new(v4(192, 0, 2, last), 5353)
}

fn asked(query: &Outgoing) -> (Name, Type) {
    let message = Message::decode(&query.payload).unwrap();
    let question = message.questions[0].clone();
    (question.name, question.qtype)
}

/// Feed a legacy unicast reply to `query` from 192.0.2.`last` to a receiver.
fn reply(
    receive: impl FnOnce(&dnskit::mdns::Datagram<'_>, Duration) -> Result<Accepted, Ignore>,
    query: &Outgoing,
    last: u8,
    answers: Vec<Record>,
    additional: Vec<Record>,
) {
    let bytes = legacy(query, answers, additional);
    let on_link = prefixes();
    records_accepted(receive(&datagram(&bytes, from(last), me(), &on_link), NOW));
}

#[test]
fn sd_browse() {
    let mut browse = Browse::new(&service(), &local(), Options::default()).unwrap();
    let queries = browse.start(&links(), NOW);
    assert_eq!(queries.len(), 1);
    assert_eq!(asked(&queries[0]), (name("_ipp._tcp.local"), Type::PTR));

    // One label with a space, dots, a backslash and bytes that are not ASCII.
    let odd: &[u8] = b"Dr. Who's \\ lab.printer \xc3\xa9";
    let odd_name = service().instance(odd, &local()).unwrap();
    let long = [b'x'; 63];
    let long_name = service().instance(&long, &local()).unwrap();
    assert!(service().instance(&[b'x'; 64], &local()).is_err());
    let owner = "_IPP._tcp.local";
    let q = &queries[0];
    reply(
        |d, t| browse.receive(d, t),
        q,
        20,
        vec![ptr(owner, odd_name.clone()), ptr(owner, long_name.clone())],
        vec![],
    );
    // A second responder, and the first one again: every instance, each once.
    let second = service().instance(b"tab\there", &local()).unwrap();
    reply(
        |d, t| browse.receive(d, t),
        q,
        21,
        vec![ptr(owner, second), ptr(owner, odd_name.clone())],
        vec![],
    );
    let found = browse.instances();
    assert_eq!(found.len(), 3);
    assert_eq!(found[0].label(), odd);
    assert_eq!(found[1].label(), long);
    assert_eq!(found[2].label(), b"tab\there");
    assert_eq!(found[0].provenance().source, from(20));
    assert_eq!(found[2].provenance().source, from(21));
    assert!(!found[0].has_control_char());
    assert!(found[2].has_control_char());
    // Joined into a string the label is escaped, and reads back as the same name.
    let joined = found[0].escaped();
    assert!(
        joined.contains("Who's\\032\\\\\\032lab\\.printer"),
        "{joined}"
    );
    assert_eq!(Name::from_presentation(&joined).unwrap(), *found[0].name());
    assert!(
        found[2]
            .escaped()
            .starts_with("tab\\009here._ipp._tcp.local")
    );

    // Another owner, another type and a lone label are not instances.
    reply(
        |d, t| browse.receive(d, t),
        q,
        22,
        vec![
            ptr("_http._tcp.local", name("web._http._tcp.local")),
            txt("_ipp._tcp.local", &[b"x"]),
            ptr(owner, name("lonely")),
            ptr(owner, name(".")),
        ],
        vec![],
    );
    assert_eq!(browse.instances().len(), 3);
    // A goodbye takes the instance out once everyone who said it has taken it back.
    let mut bye = ptr(owner, odd_name);
    bye.ttl = dnskit::wire::Ttl::from_wire(0);
    let bye = multicast(vec![bye], vec![]);
    records_accepted(browse.receive(&datagram(&bye, from(20), group4(), &[]), NOW));
    assert_eq!(browse.instances().len(), 3);
    records_accepted(browse.receive(&datagram(&bye, from(21), group4(), &[]), NOW));
    assert_eq!(browse.instances().len(), 2);

    assert!(Browse::new(&service(), &name("example.com"), Options::default()).is_err());
    for bad in [
        "ipp._tcp",
        "_ipp._sctp",
        "_ipp",
        "_ipp._tcp.local",
        "_._tcp",
    ] {
        assert!(ServiceType::new(bad).is_err(), "{bad}");
    }
    assert_eq!(
        ServiceType::new("_IPP._TCP").unwrap().to_string(),
        "_IPP._TCP"
    );
}

#[test]
fn mdns_negative_host_is_not_asked_for_an_absent_type() {
    let instance = name(INSTANCE);
    let mut resolve = Resolve::new(&instance, Options::default()).unwrap();
    let queries = resolve.start(&links(), NOW);
    // The target has an IPv4 address only, and says so (RFC 6762 6.2).
    reply(
        |d, t| resolve.receive(d, t),
        &queries[0],
        20,
        vec![srv(INSTANCE, 0, 0, 631, "one.local")],
        vec![
            nsec("one.local", "one.local", 120, &[0, 1, 0x40]),
            nsec("stray.local", "stray.local", 120, &[0, 1, 0x40]),
        ],
    );
    let asked_next: Vec<(Name, Type)> = resolve.follow_up(NOW).iter().map(asked).collect();
    assert_eq!(asked_next, [(name("one.local"), Type::A)]);
    // The instance's own name is read too: it has no TXT record (bit 33, SRV, only).
    reply(
        |d, t| resolve.receive(d, t),
        &queries[1],
        20,
        vec![nsec(INSTANCE, INSTANCE, 4500, &[0, 5, 0, 0, 0, 0, 0x40])],
        vec![],
    );
    let denied: Vec<(&Name, bool)> = resolve
        .negatives()
        .iter()
        .map(|n| (n.name(), n.denies(Type::TXT)))
        .collect();
    assert_eq!(denied, [(&name("one.local"), true), (&instance, true)]);
}

#[test]
fn sd_resolve() {
    let instance = name(INSTANCE);
    let mut resolve = Resolve::new(&instance, Options::default()).unwrap();
    assert_eq!(resolve.follow_up(NOW).len(), 0, "nothing before start");
    let queries = resolve.start(&links(), NOW);
    assert_eq!(
        queries.iter().map(asked).collect::<Vec<_>>(),
        [(instance.clone(), Type::SRV), (instance.clone(), Type::TXT)]
    );
    // SRV with the addresses in the additional section: they are used, and nothing more is asked for that host.
    reply(
        |d, t| resolve.receive(d, t),
        &queries[0],
        20,
        vec![srv(INSTANCE, 10, 1, 631, "one.local")],
        vec![
            a("one.local", 20),
            aaaa("one.local", "fe80::20"),
            a("stray.local", 66),
        ],
    );
    assert_eq!(resolve.follow_up(NOW).len(), 0);
    let hosts: Vec<IpAddr> = resolve.addresses().iter().map(|x| x.ip).collect();
    assert_eq!(hosts, [v4(192, 0, 2, 20), "fe80::20".parse().unwrap()]);
    // More SRV records, one host with no address and one with only an IPv4 address.
    reply(
        |d, t| resolve.receive(d, t),
        &queries[0],
        21,
        vec![
            srv(INSTANCE, 10, 3, 632, "two.local"),
            srv(INSTANCE, 0, 0, 633, "three.local"),
            srv(INSTANCE, 10, 0, 634, "four.local"),
            srv(INSTANCE, 20, 0, 635, "far.example"),
        ],
        vec![a("three.local", 23)],
    );
    reply(
        |d, t| resolve.receive(d, t),
        &queries[1],
        20,
        vec![txt(INSTANCE, &[b"txtvers=1", b"note=Upstairs"])],
        vec![],
    );
    assert_eq!(resolve.texts().len(), 1);
    assert_eq!(resolve.texts()[0].strings[1], b"note=Upstairs");
    // Addresses not given are asked for, once, and only for link-local hosts.
    let follow = resolve.follow_up(NOW);
    assert_eq!(
        follow.iter().map(asked).collect::<Vec<_>>(),
        [
            (name("two.local"), Type::A),
            (name("two.local"), Type::AAAA),
            (name("three.local"), Type::AAAA),
            (name("four.local"), Type::A),
            (name("four.local"), Type::AAAA),
        ]
    );
    assert_eq!(resolve.follow_up(NOW).len(), 0);
    reply(
        |d, t| resolve.receive(d, t),
        &follow[0],
        22,
        vec![a("two.local", 22)],
        vec![],
    );
    assert_eq!(resolve.addresses().len(), 4);
    assert_eq!(resolve.addresses()[3].provenance.source, from(22));

    // RFC 2782: by priority, and within one by weight, the weight 0 records first in the list being drawn from.
    let ports = |draws: &[u64]| {
        let mut draws = draws.iter().copied();
        let mut ranges = Vec::new();
        let order: Vec<u16> = resolve
            .ordered(|sum| {
                ranges.push(sum);
                draws.next().unwrap_or(0)
            })
            .iter()
            .map(|s| s.port)
            .collect();
        (order, ranges)
    };
    // Priority 10 holds weights 1 (631), 3 (632) and 0 (634): the list is 634, 631, 632 with running sums 0, 1, 4.
    assert_eq!(ports(&[0, 0, 0, 0, 0]).0, [633, 634, 631, 632, 635]);
    assert_eq!(ports(&[0, 1, 0]).0, [633, 631, 634, 632, 635]);
    let (order, ranges) = ports(&[0, 2, 1]);
    assert_eq!(order, [633, 632, 631, 634, 635]);
    assert_eq!(ranges, [0, 4, 1, 0, 0]);
    // A value past the range is taken as the top of it.
    assert_eq!(ports(&[0, u64::MAX]).0[1], 632);
    assert!(!resolve.unavailable());

    // A single SRV record with the root as its target says the service is not available (RFC 2782).
    let mut none = Resolve::new(&instance, Options::default()).unwrap();
    let queries = none.start(&links(), NOW);
    reply(
        |d, t| none.receive(d, t),
        &queries[0],
        20,
        vec![srv(INSTANCE, 0, 0, 0, ".")],
        vec![],
    );
    assert!(none.unavailable());
    assert_eq!(none.ordered(|_| 0).len(), 0);
    assert_eq!(none.follow_up(NOW).len(), 0);

    assert!(Resolve::new(&name("local"), Options::default()).is_err());
    assert!(Resolve::new(&name("a._ipp._tcp.example"), Options::default()).is_err());
}

#[test]
fn sd_types() {
    let mut types = Types::new(&local(), Options::default()).unwrap();
    let queries = types.start(&links(), NOW);
    let meta = "_services._dns-sd._udp.local";
    assert_eq!(asked(&queries[0]), (name(meta), Type::PTR));
    reply(
        |d, t| types.receive(d, t),
        &queries[0],
        20,
        vec![
            ptr(meta, name("_ipp._tcp.local")),
            ptr(meta, name("_http._tcp.elsewhere.example")),
            ptr(meta, name("_IPP._TCP.other")),
            ptr(meta, name("_ssh._tcp")),
            ptr(meta, name("short")),
            ptr("_other._udp.local", name("_x._tcp.local")),
        ],
        vec![],
    );
    let found: Vec<String> = types
        .types()
        .iter()
        .map(|f| f.service.to_string())
        .collect();
    assert_eq!(found, ["_ipp._tcp", "_http._tcp", "_ssh._tcp"]);
    assert_eq!(types.types()[0].provenance.source, from(20));
    assert!(Types::new(&name("example"), Options::default()).is_err());
}

/// A small fixed-seed generator: the mutations are the same on every run.
struct Mutator(u64);

impl Mutator {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % n as u64).unwrap()
    }

    fn mutate(&mut self, seed: &[u8]) -> Vec<u8> {
        let mut bytes = seed.to_vec();
        for _ in 0..=self.below(4) {
            let at = self.below(bytes.len().max(1));
            match self.below(4) {
                0 if at < bytes.len() => bytes[at] ^= 1 << self.below(8),
                1 if at + 1 < bytes.len() => {
                    bytes[at] = 0xc0;
                    bytes[at + 1] = u8::try_from(self.below(256)).unwrap();
                }
                2 => bytes.truncate(at),
                _ => bytes.insert(at.min(bytes.len()), u8::try_from(self.below(256)).unwrap()),
            }
        }
        bytes
    }
}

#[test]
fn link_hostile() {
    let options = Options {
        max_results: 20,
        ..Options::default()
    };
    let instance = name(INSTANCE);
    let mut browse = Browse::new(&service(), &local(), options).unwrap();
    let mut resolve = Resolve::new(&instance, options).unwrap();
    let mut types = Types::new(&local(), options).unwrap();
    let mut one = OneShot::new(name("one.local"), Type::ANY, options).unwrap();
    let browse_query = browse.start(&links(), NOW).remove(0);
    let srv_query = resolve.start(&links(), NOW).remove(0);
    types.start(&links(), NOW);
    one.start(&links(), NOW);
    let records = vec![
        ptr("_ipp._tcp.local", instance.clone()),
        ptr("_services._dns-sd._udp.local", name("_ipp._tcp.local")),
        srv(INSTANCE, 0, 5, 631, "one.local"),
        txt(INSTANCE, &[b"k=v"]),
        a("one.local", 20),
        nsec("one.local", "one.local", 120, &[0, 4, 0x40, 0, 0, 0x08]),
    ];
    let seeds = [
        multicast(records.clone(), vec![]),
        legacy(&browse_query, records.clone(), vec![]),
        legacy(&srv_query, records.clone(), vec![]),
    ];
    let on_link = prefixes();
    let mut feed = |bytes: &[u8]| {
        for destination in [group4(), me()] {
            let d = datagram(bytes, from(20), destination, &on_link);
            let _ = browse.receive(&d, NOW);
            let _ = resolve.receive(&d, NOW);
            let _ = types.receive(&d, NOW);
            let _ = one.receive(&d, NOW);
        }
        let _ = browse.receive_tcp(bytes, from(20), IF, NOW);
        let _ = resolve.ordered(|sum| sum / 2).len();
        let _ = resolve.follow_up(NOW).len();
        for found in browse.instances() {
            let _ = (found.label(), found.escaped(), found.has_control_char());
        }
    };
    // Every prefix, then many mutants.
    for seed in &seeds {
        for end in 0..=seed.len() {
            feed(&seed[..end]);
        }
    }
    let mut mutator = Mutator(0x9e37_79b9_7f4a_7c15);
    for round in 0..6000 {
        let bytes = mutator.mutate(&seeds[round % seeds.len()]);
        feed(&bytes);
    }
    // Name loops: a name that is a pointer to itself, and two pointing at each other, as owner and in the RDATA.
    let header = [0, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0];
    let tail = [0, 12, 0, 1, 0, 0, 0, 10, 0, 2, 0xc0, 12];
    for owner in [&[0xc0, 12][..], &[0xc0, 14, 0xc0, 12]] {
        let looped = [&header[..], owner, &tail].concat();
        let d = datagram(&looped, from(20), group4(), &on_link);
        assert!(matches!(browse.receive(&d, NOW), Err(Ignore::Malformed(_))));
    }
    // An oversized datagram is not read, and counts that cannot fit are refused.
    let big = vec![0; MAX_DATAGRAM + 1];
    let d = datagram(&big, from(20), group4(), &on_link);
    assert_eq!(browse.receive(&d, NOW), Err(Ignore::TooLarge));
    let lying = [
        0, 0, 0x84, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    ];
    let d = datagram(&lying, from(20), group4(), &on_link);
    assert!(matches!(browse.receive(&d, NOW), Err(Ignore::Malformed(_))));

    // Floods of answers: what is kept stops at the limit and the rest is counted.
    for n in 0..200u32 {
        let label = format!("flood {n}");
        let target = service().instance(label.as_bytes(), &local()).unwrap();
        let host = format!("h{n}.local");
        let meta = name(&format!("_s{n}._tcp.local"));
        let flood = multicast(
            vec![
                ptr("_ipp._tcp.local", target),
                ptr("_services._dns-sd._udp.local", meta),
                srv(INSTANCE, 0, 1, 631, &host),
                txt(INSTANCE, &[label.as_bytes()]),
                a("one.local", u8::try_from(n % 256).unwrap()),
            ],
            vec![a(&host, 1), aaaa(&host, "fe80::1")],
        );
        let d = datagram(&flood, from(20), group4(), &on_link);
        records_accepted(browse.receive(&d, NOW));
        records_accepted(resolve.receive(&d, NOW));
        records_accepted(types.receive(&d, NOW));
        records_accepted(one.receive(&d, NOW));
    }
    assert_eq!(browse.instances().len(), 20);
    assert_eq!(resolve.servers().len(), 20);
    assert_eq!(resolve.addresses().len(), 20);
    assert!(resolve.texts().len() <= 20);
    assert_eq!(types.types().len(), 20);
    assert_eq!(one.records().len(), 20);
    assert!(browse.dropped() >= 180 && resolve.dropped() >= 180);
    assert!(types.dropped() >= 180 && one.dropped() >= 180);
    // The follow-up queries are bounded however many hosts were named.
    assert!(resolve.follow_up(NOW).len() <= 64);
}

#[test]
fn a_zero_length_txt_record_does_not_lose_a_resolve_reply() {
    // RFC 6763 6.1: a TXT record of zero length is read as one empty string. The encoder cannot write one, so the
    // last record's one-octet RDATA (an empty string) is cut off and its RDLENGTH set to zero.
    let mut resolve = Resolve::new(&name(INSTANCE), Options::default()).unwrap();
    let queries = resolve.start(&links(), NOW);
    let mut bytes = legacy(&queries[1], vec![txt(INSTANCE, &[b""])], vec![]);
    let end = bytes.len();
    assert_eq!(bytes[end - 3..], [0, 1, 0]);
    bytes[end - 2] = 0;
    bytes.truncate(end - 1);
    let on_link = prefixes();
    records_accepted(resolve.receive(&datagram(&bytes, from(20), me(), &on_link), NOW));
    assert_eq!(resolve.texts().len(), 1);
    assert_eq!(resolve.texts()[0].strings, [Vec::<u8>::new()]);
}
