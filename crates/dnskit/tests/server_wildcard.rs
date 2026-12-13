//! Row zone.wildcard at the responder (RFC 4592 3.3.3, 4.3, 4.9; RFC 1034 4.3.2 step 3c): synthesised answers,
//! owner rewrite, CNAME restart, NODATA, ANY, additional section, and the size and amplification rules.

use dnskit::server::{AnyPolicy, Config, MAX_CNAME_HOPS, Responder};
use dnskit::wire::{Message, Rcode, Rdata, Type};
use dnskit::zone::Zone;
use std::net::Ipv4Addr;

#[path = "lab/mod.rs"]
mod common;
#[path = "zone_wildcard_fixture/mod.rs"]
mod zw;

use common::{Req, parse, tcp, udp};
use zw::{n, rfc_zone_builder, set_of};

fn a(o: u8) -> Rdata {
    Rdata::A(Ipv4Addr::new(192, 0, 2, o))
}

fn rfc_responder(cfg: Config) -> Responder {
    Responder::new(
        set_of(rfc_zone_builder().enable_wildcards().build().unwrap()),
        cfg,
    )
}

fn ask(r: &Responder, name: &str, t: Type) -> Message {
    parse(&udp(r, &Req::new(name, t)))
}

#[test]
fn server_wildcard_synthesised_owner_is_qname() {
    let r = rfc_responder(Config::default());
    // The case of the query name is kept; the wildcard's own name never appears.
    let m = ask(&r, "Host3.EXAMPLE", Type::MX);
    assert_eq!(m.header.rcode, Rcode::NOERROR);
    assert!(m.header.aa);
    assert_eq!(m.answers.len(), 1);
    assert_eq!(m.answers[0].name.to_string(), "Host3.EXAMPLE.");
    assert_eq!(m.answers[0].ttl.get(), 3600);
    assert!(matches!(m.answers[0].rdata, Rdata::Mx { .. }));
    // Additional section as for an ordinary MX: the target's A record.
    assert_eq!(m.additional.len(), 1);
    // (Compressed against the QNAME, so the label case a decoder shows is the QNAME's.)
    assert!(
        m.additional[0]
            .name
            .to_string()
            .eq_ignore_ascii_case("host1.example.")
    );
    // A query for the literal `*` name keeps the `*` owner.
    let m = ask(&r, "*.example", Type::TXT);
    assert_eq!(m.answers[0].name.to_string(), "*.example.");
}

#[test]
fn server_wildcard_rfc4592_responses() {
    let r = rfc_responder(Config::default());
    let m = ask(&r, "foo.bar.example", Type::TXT);
    assert_eq!((m.header.rcode, m.answers.len()), (Rcode::NOERROR, 1));
    assert_eq!(m.answers[0].name.to_string(), "foo.bar.example.");
    // NODATA: no error, SOA in authority at the negative TTL (min of 3600 and MINIMUM 300).
    let m = ask(&r, "host3.example", Type::A);
    assert_eq!(m.header.rcode, Rcode::NOERROR);
    assert!(m.header.aa && m.answers.is_empty());
    assert_eq!(m.authority.len(), 1);
    assert_eq!(m.authority[0].ttl.get(), 300);
    assert_eq!(m.authority[0].name.to_string(), "example.");
    // Not synthesised: NXDOMAIN with the SOA, or NODATA when the name exists.
    for (q, t, rcode) in [
        ("_telnet._tcp.host1.example", Type(33), Rcode::NXDOMAIN),
        ("host.subdel.example", Type::A, Rcode::NXDOMAIN),
        ("ghost.*.example", Type::MX, Rcode::NXDOMAIN),
        ("host1.example", Type::MX, Rcode::NOERROR),
        ("sub.*.example", Type::MX, Rcode::NOERROR),
        ("_tcp.host1.example", Type::TXT, Rcode::NOERROR),
    ] {
        let m = ask(&r, q, t);
        assert_eq!(m.header.rcode, rcode, "{q}");
        assert!(m.answers.is_empty(), "{q}");
        assert_eq!(m.authority.len(), 1, "{q}");
    }
}

#[test]
fn server_wildcard_off_answers_nxdomain() {
    let z = rfc_zone_builder().build().unwrap();
    let r = Responder::new(set_of(z), Config::default());
    assert_eq!(
        ask(&r, "host3.example", Type::MX).header.rcode,
        Rcode::NXDOMAIN
    );
    assert_eq!(ask(&r, "*.example", Type::MX).answers.len(), 1);
}

fn cname_responder() -> Responder {
    let z = Zone::builder(n("w.test"))
        .enable_wildcards()
        .add(n("w.test"), 3600, common::soa(300))
        .add(n("*.alias.w.test"), 600, Rdata::Cname(n("target.w.test")))
        .add(n("target.w.test"), 300, a(5))
        .add(n("*.loop.w.test"), 60, Rdata::Cname(n("a.loop.w.test")))
        .add(
            n("*.out.w.test"),
            60,
            Rdata::Cname(n("www.elsewhere.example")),
        )
        .build()
        .unwrap();
    Responder::new(set_of(z), Config::default())
}

#[test]
fn server_wildcard_cname_is_copied_and_restarts() {
    let r = cname_responder();
    // RFC 4592 3.3.3: CNAME copied with owner QNAME, lookup restarts at the target.
    let m = ask(&r, "Foo.alias.w.test", Type::A);
    assert_eq!(m.header.rcode, Rcode::NOERROR);
    assert_eq!(m.answers.len(), 2);
    assert_eq!(m.answers[0].name.to_string(), "Foo.alias.w.test.");
    assert_eq!(m.answers[0].ttl.get(), 600);
    assert_eq!(m.answers[1].name.to_string(), "target.w.test.");
    assert_eq!(m.answers[1].rdata, a(5));
    // QTYPE CNAME: the copy only.
    let m = ask(&r, "x.alias.w.test", Type::CNAME);
    assert_eq!(m.answers.len(), 1);
    assert_eq!(m.answers[0].name.to_string(), "x.alias.w.test.");
    // A target outside the loaded zones ends the chain after the CNAME.
    let m = ask(&r, "x.out.w.test", Type::A);
    assert_eq!((m.header.rcode, m.answers.len()), (Rcode::NOERROR, 1));
    // A wildcard CNAME whose target is itself covered by the wildcard terminates.
    let m = ask(&r, "b.loop.w.test", Type::A);
    assert_eq!(m.header.rcode, Rcode::NOERROR);
    assert!(m.answers.len() <= MAX_CNAME_HOPS + 1);
    assert_eq!(m.answers[0].name.to_string(), "b.loop.w.test.");
    assert_eq!(m.answers.last().unwrap().name.to_string(), "a.loop.w.test.");
}

#[test]
fn server_wildcard_any() {
    let r = rfc_responder(Config::default());
    let m = ask(&r, "host3.example", Type::ANY);
    assert_eq!(m.header.rcode, Rcode::NOERROR);
    assert_eq!(m.answers.len(), 1);
    assert_eq!(m.answers[0].name.to_string(), "host3.example.");
    assert_eq!(m.answers[0].rdata.rtype(), Type::HINFO);
    let r = rfc_responder(Config {
        any: AnyPolicy::SingleRrset,
        ..Config::default()
    });
    let m = ask(&r, "host3.example", Type::ANY);
    assert_eq!(m.answers[0].name.to_string(), "host3.example.");
    assert_eq!(m.answers[0].rdata.rtype(), Type::MX);
    // ANY for a name that is neither present nor covered stays NXDOMAIN.
    assert_eq!(
        ask(&r, "ghost.*.example", Type::ANY).header.rcode,
        Rcode::NXDOMAIN
    );
}

#[test]
fn server_wildcard_hostile_deep_name() {
    let r = rfc_responder(Config::default());
    let deep = format!("{}example", "a.".repeat(110));
    let m = ask(&r, &deep, Type::TXT);
    assert_eq!(m.answers.len(), 1);
    assert_eq!(m.answers[0].name.to_string(), format!("{deep}."));
}

#[test]
fn server_wildcard_cannot_amplify() {
    // 14 TXT strings of 100 octets: far over any UDP limit, behind one wildcard label.
    let mut b =
        Zone::builder(n("amp.test"))
            .enable_wildcards()
            .add(n("amp.test"), 3600, common::soa(300));
    for i in 0..14u8 {
        b = b.add(n("*.amp.test"), 60, Rdata::Txt(vec![vec![b'a' + i; 100]]));
    }
    let r = Responder::new(set_of(b.build().unwrap()), Config::default());
    for (req, label) in [
        (Req::new("q.amp.test", Type::TXT), "no EDNS"),
        (Req::new("q.amp.test", Type::TXT).edns(4096), "EDNS 4096"),
    ] {
        let wire = req.bytes();
        let reply = udp(&r, &req);
        let m = parse(&reply);
        assert!(m.header.tc, "{label}");
        assert!(m.answers.is_empty(), "{label}: whole RRsets only");
        let limit = if req.opt.is_some() { 1232 } else { 512 };
        assert!(reply.len() <= limit, "{label}: {}", reply.len());
        assert!(
            reply.len() <= wire.len() * 4 + 64,
            "{label}: amplification cap, got {} for {}",
            reply.len(),
            wire.len()
        );
    }
    // TCP carries the whole synthesised RRset, every record owned by the QNAME.
    let m = parse(&tcp(&r, &Req::new("q.amp.test", Type::TXT)));
    assert!(!m.header.tc);
    assert_eq!(m.answers.len(), 14);
    assert!(
        m.answers
            .iter()
            .all(|x| x.name.to_string() == "q.amp.test.")
    );
}

#[test]
fn server_wildcard_any_on_a_wildcard_cname_is_the_cname() {
    // RFC 8482 4.2 forbids the HINFO here; RFC 4592 3.3.3 restarts only when QTYPE does not match CNAME.
    let r = cname_responder();
    let m = ask(&r, "Foo.alias.w.test", Type::ANY);
    assert_eq!(m.header.rcode, Rcode::NOERROR);
    assert!(m.header.aa && !m.header.tc);
    assert_eq!(m.answers.len(), 1);
    assert_eq!(m.answers[0].name.to_string(), "Foo.alias.w.test.");
    assert_eq!(m.answers[0].ttl.get(), 600);
    assert_eq!(m.answers[0].rdata, Rdata::Cname(n("target.w.test")));
    assert!(m.authority.is_empty() && m.additional.is_empty());
}
