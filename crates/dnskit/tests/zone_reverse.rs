//! Reverse zones (`in-addr.arpa`, `ip6.arpa`): loaded from master-file text and from the builder, then answered by the
//! `Responder`. The empty non-terminals between the nibbles of an `ip6.arpa` name answer NODATA, not NXDOMAIN
//! (RFC 8020 2, RFC 4592 2.2.2).

#[path = "lab/mod.rs"]
mod lab;

use dnskit::server::{Config, Responder};
use dnskit::wire::{Message, Name, Rcode, Rdata, Soa, Type};
use dnskit::zone::text::parse;
use dnskit::zone::{Zone, ZoneSet, ZoneWarningKind};
use lab::{Req, n, udp};
use std::fmt::Write as _;
use std::net::Ipv6Addr;

const V4_ORIGIN: &str = "2.0.192.in-addr.arpa";
const V6_ORIGIN: &str = "8.b.d.0.1.0.0.2.ip6.arpa";

/// The `ip6.arpa` name of an address, nibble by nibble, least significant first (RFC 3596 2.5).
fn ip6_name(a: Ipv6Addr) -> String {
    let mut s = String::new();
    for b in a.octets().iter().rev() {
        let _ = write!(s, "{:x}.{:x}.", b & 0xf, b >> 4);
    }
    s.push_str("ip6.arpa");
    s
}

/// The same name without the zone's own suffix.
fn ip6_rel(a: Ipv6Addr) -> String {
    let full = ip6_name(a);
    full.strip_suffix(&format!(".{V6_ORIGIN}"))
        .expect("inside 2001:db8::/32")
        .to_owned()
}

fn host6(last: u16) -> Ipv6Addr {
    Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, last)
}

fn soa_rdata(origin: &str) -> Rdata {
    Rdata::Soa(Soa {
        mname: n(&format!("ns.{origin}")),
        rname: n(&format!("hostmaster.{origin}")),
        serial: 2_026_120_501,
        refresh: 7200,
        retry: 900,
        expire: 1_209_600,
        minimum: 300,
    })
}

/// The IPv4 reverse zone in master-file text.
fn v4_text() -> String {
    format!(
        "$ORIGIN {V4_ORIGIN}.\n$TTL 3600\n\
         @   IN SOA ns hostmaster 2026120501 7200 900 1209600 300\n\
         @   IN NS  ns\n\
         1   IN PTR gw.example.net.\n\
         10  IN PTR www.example.net.\n\
         10  IN PTR web.example.net.\n\
         53  IN PTR ns.{V4_ORIGIN}.\n\
         ns  IN A   192.0.2.53\n"
    )
}

fn v4_builder() -> Zone {
    Zone::builder(n(V4_ORIGIN))
        .add(n(V4_ORIGIN), 3600, soa_rdata(V4_ORIGIN))
        .add(n(V4_ORIGIN), 3600, Rdata::Ns(n(&format!("ns.{V4_ORIGIN}"))))
        .add(
            n(&format!("1.{V4_ORIGIN}")),
            3600,
            Rdata::Ptr(n("gw.example.net")),
        )
        .add(
            n(&format!("10.{V4_ORIGIN}")),
            3600,
            Rdata::Ptr(n("www.example.net")),
        )
        .add(
            n(&format!("10.{V4_ORIGIN}")),
            3600,
            Rdata::Ptr(n("web.example.net")),
        )
        .add(
            n(&format!("53.{V4_ORIGIN}")),
            3600,
            Rdata::Ptr(n(&format!("ns.{V4_ORIGIN}"))),
        )
        .add(
            n(&format!("ns.{V4_ORIGIN}")),
            3600,
            Rdata::A("192.0.2.53".parse().unwrap()),
        )
        .allow_non_test_origin("reverse zone for the documentation prefix 192.0.2.0/24")
        .build()
        .unwrap_or_else(|e| panic!("{e:?}"))
}

/// The IPv6 reverse zone in master-file text: `2001:db8::10` and `2001:db8::1:0:0:25`, two nibble paths that share
/// their upper twenty-odd nibbles.
fn v6_text() -> String {
    let mut t = format!(
        "$ORIGIN {V6_ORIGIN}.\n$TTL 3600\n\
         @   IN SOA ns.example.net. hostmaster.example.net. 2026120501 7200 900 1209600 300\n\
         @   IN NS  ns.example.net.\n"
    );
    for (last, target) in v6_hosts() {
        let _ = writeln!(t, "{} IN PTR {target}", ip6_rel(last));
    }
    t
}

fn v6_hosts() -> [(Ipv6Addr, &'static str); 2] {
    [
        (host6(0x10), "host10.example.net."),
        (
            Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 1, 0, 0x25),
            "h25.example.net.",
        ),
    ]
}

fn v6_builder() -> Zone {
    let mut b = Zone::builder(n(V6_ORIGIN))
        .add(n(V6_ORIGIN), 3600, soa_rdata("example.net"))
        .add(n(V6_ORIGIN), 3600, Rdata::Ns(n("ns.example.net")));
    for (addr, target) in v6_hosts() {
        b = b.add(
            n(&ip6_name(addr)),
            3600,
            Rdata::Ptr(n(target.trim_end_matches('.'))),
        );
    }
    b.allow_non_test_origin("reverse zone for the documentation prefix 2001:db8::/32")
        .build()
        .unwrap_or_else(|e| panic!("{e:?}"))
}

fn responder(z: Zone) -> Responder {
    let mut set = ZoneSet::new();
    set.insert(z).unwrap();
    Responder::new(set, Config::default())
}

fn ask(r: &Responder, name: &str, t: Type) -> Message {
    lab::parse(&udp(r, &Req::new(name, t)))
}

fn load(text: &str) -> Zone {
    parse(text.as_bytes()).unwrap_or_else(|e| panic!("{e}"))
}

/// The one warning a text load carries: there is no way to say "not under .test" in master-file text.
fn only_origin_warning(z: &Zone) {
    let kinds: Vec<_> = z.warnings().iter().map(|w| &w.kind).collect();
    assert_eq!(kinds, [&ZoneWarningKind::OriginOutsideTestTld]);
}

/// Every owner, type and RDATA of a zone, for comparing two loads.
fn dump(z: &Zone) -> Vec<(Name, Type, u32, Vec<Rdata>)> {
    z.nodes()
        .flat_map(|node| {
            node.rrsets()
                .map(|s| {
                    (
                        node.name().clone(),
                        s.rtype(),
                        s.ttl().get(),
                        s.rdata().to_vec(),
                    )
                })
                .collect::<Vec<_>>()
        })
        .collect()
}

#[test]
fn v4_text_and_builder_agree() {
    let t = load(&v4_text());
    let b = v4_builder();
    assert_eq!(t.origin(), &n(V4_ORIGIN));
    assert_eq!(dump(&t), dump(&b));
    only_origin_warning(&t);
    assert!(b.warnings().is_empty(), "{:?}", b.warnings());
}

#[test]
fn v6_text_and_builder_agree() {
    let t = load(&v6_text());
    let b = v6_builder();
    assert_eq!(t.origin(), &n(V6_ORIGIN));
    assert_eq!(dump(&t), dump(&b));
    only_origin_warning(&t);
    assert!(b.warnings().is_empty(), "{:?}", b.warnings());
}

#[test]
fn v6_name_helper_is_the_rfc3596_form() {
    // RFC 3596 2.5 example: 4321:0:1:2:3:4:567:89ab.
    let a = Ipv6Addr::new(0x4321, 0, 1, 2, 3, 4, 0x567, 0x89ab);
    assert_eq!(
        ip6_name(a),
        "b.a.9.8.7.6.5.0.4.0.0.0.3.0.0.0.2.0.0.0.1.0.0.0.0.0.0.0.1.2.3.4.ip6.arpa"
    );
}

fn both_v4() -> [(&'static str, Responder); 2] {
    [
        ("text", responder(load(&v4_text()))),
        ("builder", responder(v4_builder())),
    ]
}

#[test]
fn v4_ptr_positive() {
    for (how, r) in both_v4() {
        let m = ask(&r, &format!("1.{V4_ORIGIN}"), Type::PTR);
        assert_eq!(m.header.rcode, Rcode::NOERROR, "{how}");
        assert!(m.header.aa, "{how}");
        assert_eq!(m.answers.len(), 1, "{how}");
        assert_eq!(m.answers[0].rdata, Rdata::Ptr(n("gw.example.net")), "{how}");
        assert_eq!(m.answers[0].ttl.get(), 3600, "{how}");
        // a two-record set, and case in the query does not matter.
        let m = ask(&r, "10.2.0.192.IN-ADDR.ARPA", Type::PTR);
        assert_eq!(m.answers.len(), 2, "{how}");
        assert!(m.answers.iter().all(|a| a.rtype() == Type::PTR), "{how}");
        // a PTR that points back into the zone is a plain answer.
        let m = ask(&r, &format!("53.{V4_ORIGIN}"), Type::PTR);
        assert_eq!(
            m.answers[0].rdata,
            Rdata::Ptr(n(&format!("ns.{V4_ORIGIN}"))),
            "{how}"
        );
        // the apex.
        let m = ask(&r, V4_ORIGIN, Type::SOA);
        assert_eq!(m.answers.len(), 1, "{how}");
        assert_eq!(ask(&r, V4_ORIGIN, Type::NS).answers.len(), 1, "{how}");
    }
}

#[test]
fn v4_nodata_and_nxdomain() {
    for (how, r) in both_v4() {
        // another type at an existing owner: NOERROR, no answer, SOA in authority at the negative TTL.
        for t in [Type::A, Type::AAAA, Type::TXT, Type::MX] {
            let m = ask(&r, &format!("1.{V4_ORIGIN}"), t);
            assert_eq!(m.header.rcode, Rcode::NOERROR, "{how} {t:?}");
            assert!(m.header.aa && m.answers.is_empty(), "{how} {t:?}");
            assert_eq!(m.authority.len(), 1, "{how} {t:?}");
            assert_eq!(m.authority[0].rtype(), Type::SOA, "{how}");
            assert_eq!(m.authority[0].ttl.get(), 300, "{how}");
        }
        // an address nobody has: NXDOMAIN with the SOA.
        let m = ask(&r, &format!("99.{V4_ORIGIN}"), Type::PTR);
        assert_eq!(m.header.rcode, Rcode::NXDOMAIN, "{how}");
        assert!(m.header.aa && m.answers.is_empty(), "{how}");
        assert_eq!(m.authority[0].rtype(), Type::SOA, "{how}");
        // beneath an existing leaf is still nothing.
        let m = ask(&r, &format!("5.1.{V4_ORIGIN}"), Type::PTR);
        assert_eq!(m.header.rcode, Rcode::NXDOMAIN, "{how}");
        // outside the zone: refused, as for any name this server does not serve.
        let m = ask(&r, "3.0.192.in-addr.arpa", Type::PTR);
        assert_eq!(m.header.rcode, Rcode::REFUSED, "{how}");
    }
}

fn both_v6() -> [(&'static str, Responder); 2] {
    [
        ("text", responder(load(&v6_text()))),
        ("builder", responder(v6_builder())),
    ]
}

#[test]
fn v6_ptr_positive_and_nodata() {
    for (how, r) in both_v6() {
        for (addr, target) in v6_hosts() {
            let m = ask(&r, &ip6_name(addr), Type::PTR);
            assert_eq!(m.header.rcode, Rcode::NOERROR, "{how} {addr}");
            assert!(m.header.aa, "{how} {addr}");
            assert_eq!(m.answers.len(), 1, "{how} {addr}");
            assert_eq!(
                m.answers[0].rdata,
                Rdata::Ptr(n(target.trim_end_matches('.'))),
                "{how} {addr}"
            );
            // upper-case hex digits in the query name are the same name.
            let m = ask(&r, &ip6_name(addr).to_uppercase(), Type::PTR);
            assert_eq!(m.answers.len(), 1, "{how} {addr} upper case");
            // another type at the owner.
            let m = ask(&r, &ip6_name(addr), Type::AAAA);
            assert_eq!(m.header.rcode, Rcode::NOERROR, "{how} {addr}");
            assert!(m.answers.is_empty(), "{how} {addr}");
            assert_eq!(m.authority[0].rtype(), Type::SOA, "{how} {addr}");
        }
        // the apex answers its own SOA and NS.
        assert_eq!(ask(&r, V6_ORIGIN, Type::SOA).answers.len(), 1, "{how}");
        assert_eq!(ask(&r, V6_ORIGIN, Type::NS).answers.len(), 1, "{how}");
    }
}

#[test]
fn v6_empty_non_terminals_are_nodata() {
    // RFC 8020 2 and RFC 4592 2.2.2: a name with a name beneath it exists, whatever it holds.
    for (how, r) in both_v6() {
        for (addr, _) in v6_hosts() {
            let owner = ip6_rel(addr);
            let labels: Vec<&str> = owner.split('.').collect();
            assert_eq!(labels.len(), 24, "32 nibbles less the zone's 8");
            // every ancestor from one nibble short up to the nibble just below the apex.
            for skip in 1..labels.len() {
                let ent = format!("{}.{V6_ORIGIN}", labels[skip..].join("."));
                for t in [Type::PTR, Type::A, Type::AAAA, Type::TXT, Type::MX] {
                    let m = ask(&r, &ent, t);
                    assert_eq!(m.header.rcode, Rcode::NOERROR, "{how} {ent} {t:?}");
                    assert!(m.header.aa, "{how} {ent}");
                    assert!(m.answers.is_empty(), "{how} {ent}");
                    assert_eq!(m.authority.len(), 1, "{how} {ent}");
                    assert_eq!(m.authority[0].rtype(), Type::SOA, "{how} {ent}");
                }
            }
        }
    }
}

#[test]
fn v6_nxdomain_beside_the_nibble_path() {
    for (how, r) in both_v6() {
        // 2001:db8::11 shares every nibble but the last with ::10, whose parent is an empty non-terminal; ::11 has no
        // node of its own.
        let m = ask(&r, &ip6_name(host6(0x11)), Type::PTR);
        assert_eq!(m.header.rcode, Rcode::NXDOMAIN, "{how}");
        assert!(m.header.aa && m.answers.is_empty(), "{how}");
        assert_eq!(m.authority[0].rtype(), Type::SOA, "{how}");
        // a host on a different branch altogether.
        let m = ask(
            &r,
            &ip6_name(Ipv6Addr::new(0x2001, 0x0db8, 0xffff, 0, 0, 0, 0, 1)),
            Type::PTR,
        );
        assert_eq!(m.header.rcode, Rcode::NXDOMAIN, "{how}");
        // one nibble below an existing PTR owner.
        let m = ask(&r, &format!("0.{}", ip6_name(host6(0x10))), Type::PTR);
        assert_eq!(m.header.rcode, Rcode::NXDOMAIN, "{how}");
        // outside the zone.
        let m = ask(&r, &ip6_name("2001:db9::1".parse().unwrap()), Type::PTR);
        assert_eq!(m.header.rcode, Rcode::REFUSED, "{how}");
    }
}

#[test]
fn v6_model_has_every_ancestor_node() {
    for z in [load(&v6_text()), v6_builder()] {
        let mut name = n(&ip6_name(host6(0x10)));
        let mut depth = 0usize;
        while name != *z.origin() {
            let node = z
                .node(&name)
                .unwrap_or_else(|| panic!("no node for {name:?}"));
            // the owner holds its PTR; each of the 23 names above it, short of the apex, is empty.
            assert_eq!(node.rrsets().count(), usize::from(depth == 0), "{name:?}");
            let labels: Vec<Vec<u8>> = name.labels().skip(1).map(<[u8]>::to_vec).collect();
            name = Name::from_labels(labels).unwrap();
            depth += 1;
        }
        assert_eq!(depth, 24);
    }
}
