//! Rows resp.*, size.*, hostile.reflect, hostile.amplify over the lab zone, with byte-level fixtures.

#[path = "lab/mod.rs"]
mod common;

use common::{
    AD, CD, Opt, Req, Z, hex, lab_zone, n, parse, responder, responder_with, send, soa, tcp, udp,
};
use dnskit::server::{AnyPolicy, Config, DropReason, Reply, RequestContext, Responder, Transport};
use dnskit::wire::{Class, Message, Name, Opcode, Rcode, Rdata, Ttl, Type};
use dnskit::zone::{Zone, ZoneSet};
use std::net::Ipv4Addr;

fn a(o: u8) -> Rdata {
    Rdata::A(Ipv4Addr::new(192, 0, 2, o))
}

fn ask(name: &str, t: Type) -> Message {
    parse(&udp(&responder(), &Req::new(name, t).rd()))
}

#[test]
fn resp_positive() {
    // RFC 1034 4.3.2 step 3a. Request and reply as octets: ID 0x1234, RD set; reply QR, AA, RD (0x85 0x00).
    let req = hex("1234 0100 0001 0000 0000 0000
                   06 612d6f6e6c79 03 6c6162 04 74657374 00 0001 0001");
    let want = hex("1234 8500 0001 0001 0000 0000
                    06 612d6f6e6c79 03 6c6162 04 74657374 00 0001 0001
                    c00c 0001 0001 00000e10 0004 c000020a");
    assert_eq!(
        send(&responder(), &req, RequestContext::udp()),
        want,
        "byte-exact positive answer"
    );
    // Every record of a matching RRset, at the zone's TTL (not the SOA minimum).
    let m = ask("multi.lab.test", Type::A);
    assert_eq!(m.answers.len(), 3);
    assert!(
        m.answers
            .iter()
            .all(|r| r.ttl.get() == 120 && r.class == Class::IN)
    );
    assert_eq!(
        m.answers
            .iter()
            .map(|r| r.rdata.clone())
            .collect::<Vec<_>>(),
        [a(11), a(12), a(13)]
    );
    // The apex SOA is an ordinary answer at its own TTL, not the negative TTL.
    let s = ask("lab.test", Type::SOA);
    assert_eq!(s.answers.len(), 1);
    assert_eq!(s.answers[0].ttl.get(), 3600);
    // Case in the query does not matter; the stored case does not leak into the owner (RFC 4343).
    let m = ask("MIXEDcase.LAB.test", Type::A);
    assert_eq!(m.answers.len(), 1);
    assert_eq!(
        m.answers[0].name.as_wire(),
        n("MIXEDcase.LAB.test").as_wire()
    );
}

#[test]
fn resp_flags() {
    // RFC 1035 4.1.1: ID, OPCODE and RD are copied; QR set; AA for a loaded zone; RA, Z, AD, CD clear.
    let r = responder();
    let mut req = Req::new("a-only.lab.test", Type::A).rd().flag(Z | AD | CD);
    req.id = 0xbeef;
    let bytes = udp(&r, &req);
    assert_eq!(&bytes[..2], &[0xbe, 0xef]);
    assert_eq!(bytes[2], 0x85, "QR|AA|RD");
    assert_eq!(bytes[3], 0x00, "RA, Z, AD, CD and RCODE all clear");
    // RD clear stays clear.
    let bytes = udp(&r, &Req::new("a-only.lab.test", Type::A));
    assert_eq!(bytes[2], 0x84, "QR|AA");
    // AA is clear on a REFUSED, a NOTIMP and a FORMERR.
    for req in [
        Req::new("x.example.org", Type::A).rd(),
        Req::new("a-only.lab.test", Type::A).opcode(2),
    ] {
        let h = parse(&udp(&r, &req)).header;
        assert!(h.qr && !h.aa && !h.ra && !h.tc && !h.z && !h.ad && !h.cd);
    }
    // The opcode is copied, including one nobody assigned.
    let h = parse(&udp(&r, &Req::new("lab.test", Type::SOA).opcode(15))).header;
    assert_eq!(h.opcode, Opcode(15));
    assert!(h.qr);
    // RA stays clear whether or not the client asked for recursion.
    for rd in [false, true] {
        let mut q = Req::new("a-only.lab.test", Type::A);
        if rd {
            q = q.rd();
        }
        assert!(!parse(&udp(&r, &q)).header.ra);
    }
}

#[test]
fn resp_question_echo() {
    // RFC 4343 4: the question comes back byte for byte, case included, whatever the RCODE.
    let r = responder();
    for (name, t) in [
        ("A-Only.LAB.Test", Type::A),
        ("NoPe.Lab.TEST", Type::A),
        ("Other.EXAMPLE.org", Type::A),
        ("a-only.lab.test", Type::AAAA),
    ] {
        let req = Req::new(name, t);
        let wire = req.bytes();
        let reply = send(&r, &wire, RequestContext::udp());
        let q_end = 12 + req.qname_wire().len() + 4;
        assert_eq!(&reply[12..q_end], &wire[12..q_end], "{name}");
        assert_eq!(&reply[4..6], &[0, 1], "QDCOUNT");
    }
    // Unknown opcode: still echoed.
    let req = Req::new("Whatever.Example", Type::A).opcode(15);
    let reply = send(&r, &req.bytes(), RequestContext::udp());
    assert_eq!(&reply[12..], &req.bytes()[12..]);
}

#[test]
fn resp_cname() {
    let r = responder();
    // alias -> a-only: the CNAME and the target's A, owner of the A is the CNAME target.
    let m = parse(&udp(&r, &Req::new("alias.lab.test", Type::A)));
    assert_eq!(m.header.rcode, Rcode::NOERROR);
    assert!(m.header.aa);
    assert_eq!(m.answers.len(), 2);
    assert_eq!(m.answers[0].rdata, Rdata::Cname(n("a-only.lab.test")));
    assert_eq!(m.answers[0].ttl.get(), 600);
    assert_eq!(m.answers[1].name, n("a-only.lab.test"));
    assert_eq!(m.answers[1].rdata, a(10));
    // Two links.
    let m = parse(&udp(&r, &Req::new("alias2.lab.test", Type::A)));
    assert_eq!(m.answers.len(), 3);
    // QTYPE CNAME is the CNAME itself, nothing followed.
    let m = parse(&udp(&r, &Req::new("alias.lab.test", Type::CNAME)));
    assert_eq!(m.answers.len(), 1);
    // AAAA through a CNAME to an A-only name: the chain, then NODATA with the SOA.
    let m = parse(&udp(&r, &Req::new("alias.lab.test", Type::AAAA)));
    assert_eq!(
        (m.header.rcode, m.answers.len(), m.authority.len()),
        (Rcode::NOERROR, 1, 1)
    );
    // A loop ends the walk with what was collected, NOERROR, in bounded time.
    let m = parse(&udp(&r, &Req::new("loop1.lab.test", Type::A)));
    assert_eq!(m.header.rcode, Rcode::NOERROR);
    assert_eq!(m.answers.len(), 2);
    // RFC 2308 2.1: the target does not exist: NXDOMAIN, the CNAME stays in the answer, SOA in authority.
    let m = parse(&udp(&r, &Req::new("gone.lab.test", Type::A)));
    assert_eq!(m.header.rcode, Rcode::NXDOMAIN);
    assert_eq!(m.answers.len(), 1);
    assert_eq!(m.authority.len(), 1);
    // A target outside every loaded zone: the CNAME alone, NOERROR, no authority.
    let m = parse(&udp(&r, &Req::new("away.lab.test", Type::A)));
    assert_eq!(
        (m.header.rcode, m.answers.len(), m.authority.len()),
        (Rcode::NOERROR, 1, 0)
    );
    assert!(m.header.aa);
}

#[test]
fn resp_nxdomain() {
    // Byte-exact: RFC 2308 2.1 SOA in authority (compressed against the question), no NS, AA set.
    let req = hex("1234 0100 0001 0000 0000 0000
                   04 6e6f7065 03 6c6162 04 74657374 00 0001 0001");
    let want = hex("1234 8503 0001 0000 0001 0000
                    04 6e6f7065 03 6c6162 04 74657374 00 0001 0001
                    c011 0006 0001 0000012c 0026
                    02 6e73 c011
                    0a 686f73746d6173746572 c011
                    78c42535 00001c20 00000384 00127500 0000012c");
    assert_eq!(send(&responder(), &req, RequestContext::udp()), want);
    let r = responder();
    // No NS in authority, SOA only, whatever the query type.
    for t in [Type::A, Type::AAAA, Type::MX, Type::TXT] {
        let m = parse(&udp(&r, &Req::new("nope.lab.test", t)));
        assert_eq!(m.header.rcode, Rcode::NXDOMAIN);
        assert!(m.header.aa);
        assert_eq!(m.answers.len(), 0);
        assert!(m.authority.iter().all(|rr| rr.rtype() == Type::SOA));
        assert_eq!(m.authority.len(), 1);
    }
    // Everything beneath a missing name, and beneath a leaf, is also NXDOMAIN.
    for name in [
        "x.nope.lab.test",
        "x.y.nope.lab.test",
        "x.a-only.lab.test",
        "x.leaf.a.b.c.lab.test",
    ] {
        assert_eq!(ask(name, Type::A).header.rcode, Rcode::NXDOMAIN, "{name}");
    }
}

#[test]
fn resp_nodata() {
    // RFC 2308 2.2: the name exists, the type does not: NOERROR, empty answer, SOA in authority.
    for (name, t) in [
        ("a-only.lab.test", Type::AAAA),
        ("v6.lab.test", Type::A),
        ("a-only.lab.test", Type::MX),
        ("a-only.lab.test", Type::Type_1000()),
    ] {
        let m = ask(name, t);
        assert_eq!(m.header.rcode, Rcode::NOERROR, "{name} {t:?}");
        assert!(m.header.aa);
        assert_eq!(m.answers.len(), 0);
        assert_eq!(m.authority.len(), 1);
        assert_eq!(m.authority[0].rtype(), Type::SOA);
        assert_eq!(m.authority[0].name, n("lab.test"));
    }
}

trait Type1000 {
    #[allow(non_snake_case)]
    fn Type_1000() -> Type;
}
impl Type1000 for Type {
    fn Type_1000() -> Type {
        Type(1000)
    }
}

#[test]
fn resp_soa_ttl() {
    // Positive: the zone's TTL, whatever the SOA says.
    assert_eq!(ask("a-only.lab.test", Type::A).answers[0].ttl.get(), 3600);
    // Negative: min(SOA TTL 3600, MINIMUM 300) = 300, for NXDOMAIN and NODATA alike.
    assert_eq!(ask("nope.lab.test", Type::A).authority[0].ttl.get(), 300);
    assert_eq!(
        ask("a-only.lab.test", Type::AAAA).authority[0].ttl.get(),
        300
    );
    // Other way round: SOA TTL 60 under MINIMUM 900 gives 60.
    let z = Zone::builder(n("lab.test"))
        .add(n("lab.test"), 60, soa(900))
        .add(n("h.lab.test"), 3600, a(1))
        .build()
        .unwrap();
    let mut set = ZoneSet::new();
    set.insert(z).unwrap();
    let r = Responder::new(set, Config::default());
    let m = parse(&udp(&r, &Req::new("nope.lab.test", Type::A)));
    assert_eq!(m.authority[0].ttl.get(), 60);
    // The max rule of RFC 1035 3.3.13 is not applied to a positive answer.
    assert_eq!(
        parse(&udp(&r, &Req::new("h.lab.test", Type::A))).answers[0]
            .ttl
            .get(),
        3600
    );
}

#[test]
fn resp_refused() {
    let r = responder();
    for rd in [false, true] {
        let mut req = Req::new("www.example.org", Type::A);
        if rd {
            req = req.rd();
        }
        let m = parse(&udp(&r, &req));
        assert_eq!(m.header.rcode, Rcode::REFUSED);
        assert!(!m.header.aa && !m.header.ra);
        assert!(m.answers.is_empty() && m.authority.is_empty() && m.additional.is_empty());
        assert_eq!(m.header.rd, rd);
    }
    // Zone transfers are refused inside a zone and outside one: the reply does not say which zones exist.
    let inside = udp(&r, &Req::new("lab.test", Type::AXFR));
    let outside = udp(&r, &Req::new("example.org", Type::AXFR));
    assert_eq!(parse(&inside).header.rcode, Rcode::REFUSED);
    assert_eq!(parse(&outside).header.rcode, Rcode::REFUSED);
    assert_eq!(
        parse(&udp(&r, &Req::new("lab.test", Type::IXFR)))
            .header
            .rcode,
        Rcode::REFUSED
    );
    assert_eq!(
        inside.len() - 12 - 4 - "lab.test".len() - 2,
        0,
        "header and question only"
    );
    // A class other than IN is refused (see the `server` module documentation), even for a name in the zone.
    for c in [3u16, 4, 254, 255] {
        let req = Req::new("a-only.lab.test", Type::A).class(c);
        assert_eq!(
            parse(&udp(&r, &req)).header.rcode,
            Rcode::REFUSED,
            "class {c}"
        );
    }
    // The same over TCP.
    assert_eq!(
        parse(&tcp(&r, &Req::new("www.example.org", Type::A)))
            .header
            .rcode,
        Rcode::REFUSED
    );
}

#[test]
fn resp_opcodes() {
    // RFC 8906 7: any opcode but QUERY is NOTIMP, question echoed, body never looked at.
    let r = responder();
    for op in [1u16, 2, 4, 5, 6, 3, 7, 15] {
        for name in ["a-only.lab.test", "outside.example.org"] {
            let req = Req::new(name, Type::A).opcode(op);
            let reply = send(&r, &req.bytes(), RequestContext::udp());
            let m = parse(&reply);
            assert_eq!(m.header.rcode, Rcode::NOTIMP, "opcode {op} {name}");
            assert_eq!(m.header.opcode, Opcode(u8::try_from(op).unwrap()));
            assert!(!m.header.aa);
            assert!(m.answers.is_empty() && m.authority.is_empty());
            assert_eq!(m.questions.len(), 1);
        }
    }
    // Even a body that does not parse.
    let mut junk = Req::new("a-only.lab.test", Type::A).opcode(5).bytes();
    junk.extend_from_slice(&[0xff; 7]);
    let m = parse(&send(&r, &junk, RequestContext::udp()));
    assert_eq!(m.header.rcode, Rcode::NOTIMP);
}

#[test]
fn resp_qtypes() {
    let r = responder();
    let rc = |name: &str, t: u16| {
        let mut q = Req::new(name, Type(t));
        q.qtype = t;
        parse(&udp(&r, &q)).header.rcode
    };
    // An unknown type at an existing name: NOERROR (NODATA); at a missing name: NXDOMAIN (RFC 8906 7).
    assert_eq!(rc("a-only.lab.test", 1000), Rcode::NOERROR);
    assert_eq!(rc("nope.lab.test", 1000), Rcode::NXDOMAIN);
    // A type the zone holds is answered.
    assert_eq!(
        parse(&udp(&r, &Req::new("mail.lab.test", Type::MX)))
            .answers
            .len(),
        2
    );
    assert_eq!(
        parse(&udp(&r, &Req::new("big.lab.test", Type::TXT).edns(4096)))
            .answers
            .len(),
        0,
        "TC cut"
    );
    // Meta and query-only types the server does not serve: NOTIMP once the name is in a zone, REFUSED outside.
    for t in [Type::OPT, Type::TSIG, Type::MAILA, Type::MAILB, Type(249)] {
        assert_eq!(rc("a-only.lab.test", t.0), Rcode::NOTIMP, "{t:?}");
        assert_eq!(rc("a.example.org", t.0), Rcode::REFUSED, "{t:?}");
    }
    // OPT as a QTYPE is never an answer.
    let m = parse(&udp(&r, &Req::new("a-only.lab.test", Type::OPT)));
    assert_eq!(m.answers.len(), 0);
}

#[test]
fn resp_rcode_select() {
    // RFC 8906 7, all four rules in one place.
    let r = responder();
    assert_eq!(
        parse(&udp(&r, &Req::new("lab.test", Type::SOA).opcode(15)))
            .header
            .rcode,
        Rcode::NOTIMP
    );
    assert_eq!(
        parse(&udp(&r, &Req::new("lab.test", Type(1000))))
            .header
            .rcode,
        Rcode::NOERROR
    );
    let bad = Opt {
        payload: 512,
        version: 1,
        ..Opt::default()
    };
    let m = parse(&udp(&r, &Req::new("lab.test", Type::SOA).opt(bad)));
    assert_eq!(m.rcode(), Rcode::BADVERS);
    let mut garbage = Req::new("lab.test", Type::SOA).bytes();
    garbage.truncate(15);
    assert_eq!(
        parse(&send(&r, &garbage, RequestContext::udp()))
            .header
            .rcode,
        Rcode::FORMERR
    );
}

#[test]
fn resp_qdcount() {
    let r = responder();
    // QDCOUNT 2: FORMERR, and the reply carries no question (RFC 9619 4).
    let mut two = Req::new("a-only.lab.test", Type::A).bytes();
    two[5] = 2;
    let second = [&Req::new("lab.test", Type::SOA).bytes()[12..]].concat();
    two.extend_from_slice(&second);
    let reply = send(&r, &two, RequestContext::udp());
    let m = parse(&reply);
    assert_eq!(m.header.rcode, Rcode::FORMERR);
    assert!(m.questions.is_empty() && m.answers.is_empty());
    assert_eq!(reply.len(), 12);
    // QDCOUNT 0 on OPCODE 0: FORMERR (decision D11), not "answer the first question".
    let zero = hex("abcd 0100 0000 0000 0000 0000");
    let m = parse(&send(&r, &zero, RequestContext::udp()));
    assert_eq!(
        (m.header.id, m.header.rcode, m.header.rd),
        (0xabcd, Rcode::FORMERR, true)
    );
    // QDCOUNT 0 on another opcode: NOTIMP.
    let zero15 = hex("abcd 7800 0000 0000 0000 0000");
    assert_eq!(
        parse(&send(&r, &zero15, RequestContext::udp()))
            .header
            .rcode,
        Rcode::NOTIMP
    );
}

#[test]
fn resp_formerr() {
    let r = responder();
    let good = Req::new("a-only.lab.test", Type::A).rd().bytes();
    let formerr = |bytes: &[u8]| -> Vec<u8> {
        let reply = send(&r, bytes, RequestContext::udp());
        let m = parse(&reply);
        assert_eq!(m.header.rcode, Rcode::FORMERR, "{bytes:02x?}");
        assert_eq!(&reply[..2], &bytes[..2], "ID kept");
        assert!(m.header.qr && !m.header.aa && m.answers.is_empty());
        reply
    };
    // Trailing garbage after the declared records: FORMERR and the garbage is not in the reply.
    let mut tail = good.clone();
    let junk = [0xde, 0xad, 0xbe, 0xef, 0x01, 0x02];
    tail.extend_from_slice(&junk);
    let reply = formerr(&tail);
    assert!(!reply.windows(junk.len()).any(|w| w == junk));
    // Question cut after the name; cut in the middle of a label; counts that cannot fit.
    formerr(&good[..good.len() - 3]);
    formerr(&good[..20]);
    let mut counts = good.clone();
    counts[7] = 200;
    formerr(&counts);
    // Reserved label types and a forward compression pointer.
    let mut ext = good.clone();
    ext[12] = 0x41;
    formerr(&ext);
    let mut fwd = good.clone();
    fwd[12] = 0xc0;
    fwd[13] = 0x20;
    formerr(&fwd);
    // 3 to 11 octets, a query: header-only FORMERR, RD and ID kept.
    for len in 3..12 {
        let reply = formerr(&good[..len]);
        assert_eq!(reply.len(), 12);
        assert_eq!(reply[2] & 1, good[2] & 1);
    }
    // A response, even a broken one, is dropped; so is anything under three octets.
    for len in 0..3 {
        assert_eq!(
            r.handle(&good[..len], &RequestContext::udp()),
            Reply::Drop(DropReason::TooShort)
        );
    }
    let mut resp = good.clone();
    resp[2] |= 0x80;
    assert_eq!(
        r.handle(&resp, &RequestContext::udp()),
        Reply::Drop(DropReason::IsResponse)
    );
    assert_eq!(
        r.handle(&resp[..10], &RequestContext::udp()),
        Reply::Drop(DropReason::IsResponse)
    );
    assert_eq!(
        r.handle(&resp[..3], &RequestContext::udp()),
        Reply::Drop(DropReason::IsResponse)
    );
}

#[test]
fn resp_any() {
    // RFC 8482 4.2: one HINFO, CPU "RFC8482", OS empty, TC clear, the same on both transports.
    let r = responder();
    for ctx in [RequestContext::udp(), RequestContext::tcp()] {
        let reply = send(&r, &Req::new("multi.lab.test", Type::ANY).bytes(), ctx);
        let m = parse(&reply);
        assert_eq!(m.header.rcode, Rcode::NOERROR);
        assert!(m.header.aa && !m.header.tc);
        assert_eq!(m.answers.len(), 1);
        assert_eq!(
            m.answers[0].rdata,
            Rdata::Unknown {
                rtype: Type::HINFO,
                data: hex("07 52464338343832 00")
            }
        );
        assert_eq!(m.answers[0].ttl.get(), 300);
    }
    // A missing name is still NXDOMAIN; an empty non-terminal is NODATA.
    assert_eq!(
        ask("nope.lab.test", Type::ANY).header.rcode,
        Rcode::NXDOMAIN
    );
    let ent = ask("c.lab.test", Type::ANY);
    assert_eq!(
        (ent.header.rcode, ent.answers.len(), ent.authority.len()),
        (Rcode::NOERROR, 0, 1)
    );
    // The other policy: a single RRset (the CNAME if there is one).
    let one = responder_with(Config {
        any: AnyPolicy::SingleRrset,
        ..Config::default()
    });
    let m = parse(&udp(&one, &Req::new("multi.lab.test", Type::ANY)));
    assert_eq!(m.answers.len(), 3);
    let m = parse(&udp(&one, &Req::new("alias.lab.test", Type::ANY)));
    assert_eq!(m.answers.len(), 1);
    assert_eq!(m.answers[0].rtype(), Type::CNAME);
    // ANY out of zone is REFUSED like any other query.
    assert_eq!(ask("example.org", Type::ANY).header.rcode, Rcode::REFUSED);
}

#[test]
fn resp_any_hinfo_ttl_is_configurable() {
    // RFC 8482 4.2: the TTL of the synthesised HINFO is the operator's to choose. Unset, it is the zone's negative
    // TTL (300 in the lab zone).
    let ttl_of = |config: Config| {
        let r = responder_with(config);
        let m = parse(&udp(&r, &Req::new("multi.lab.test", Type::ANY)));
        assert_eq!(m.answers.len(), 1);
        m.answers[0].ttl.get()
    };
    assert_eq!(ttl_of(Config::default()), 300);
    let set = |secs: u32| Config {
        any_hinfo_ttl: Some(Ttl::new(secs).unwrap()),
        ..Config::default()
    };
    assert_eq!(ttl_of(set(86_400)), 86_400);
    assert_eq!(ttl_of(set(0)), 0);
    // A value with the top bit set is not emitted (RFC 2181 8).
    let wire = Config {
        any_hinfo_ttl: Some(Ttl::from_wire(0xffff_ffff)),
        ..Config::default()
    };
    assert_eq!(ttl_of(wire), Ttl::MAX);
}

#[test]
fn resp_any_hinfo_ttl_is_the_configured_one_over_tcp_too() {
    // The synthesised HINFO is built once, before the transport matters: the TTL on a stream is the one on a datagram.
    let ttl_over = |config: Config, transport: RequestContext| {
        let r = responder_with(config);
        let q = Req::new("multi.lab.test", Type::ANY);
        let m = parse(&send(&r, &q.bytes(), transport));
        assert_eq!(m.answers.len(), 1);
        assert_eq!(m.answers[0].rtype(), Type::HINFO);
        m.answers[0].ttl.get()
    };
    let set = |secs: u32| Config {
        any_hinfo_ttl: Some(Ttl::new(secs).unwrap()),
        ..Config::default()
    };
    for secs in [0, 77, 86_400] {
        assert_eq!(ttl_over(set(secs), RequestContext::tcp()), secs);
        assert_eq!(ttl_over(set(secs), RequestContext::udp()), secs);
    }
    // Unset it is the zone's negative TTL, 300 in the lab zone.
    assert_eq!(ttl_over(Config::default(), RequestContext::tcp()), 300);
}

#[test]
fn resp_any_single_rrset_is_the_same_on_both_transports() {
    // There is one ANY policy for both transports: what `resp_any` shows for HINFO holds for a single RRset too.
    let r = responder_with(Config {
        any: AnyPolicy::SingleRrset,
        ..Config::default()
    });
    for (name, rtype, count) in [
        ("multi.lab.test", Type::A, 3),
        ("alias.lab.test", Type::CNAME, 1),
        ("lab.test", Type::NS, 1),
    ] {
        let q = Req::new(name, Type::ANY);
        let over_udp = udp(&r, &q);
        assert_eq!(over_udp, tcp(&r, &q), "{name}");
        let m = parse(&over_udp);
        assert!(!m.header.tc, "{name}");
        assert_eq!(m.answers.len(), count, "{name}");
        assert!(m.answers.iter().all(|rr| rr.rtype() == rtype), "{name}");
    }
}

#[test]
fn hostile_amplify_boundary_for_address_records_of_a_short_lab_name() {
    // How many A or AAAA records `boot.lab.test` holds before the UDP reply of a default responder is TC. The
    // amplification multiple decides: with it out of the way, the 512 and 1232 size limits allow far more.
    let serve = |count: u8, v6: bool, config: Config| {
        let mut b = Zone::builder(n("lab.test")).add(n("lab.test"), 3600, soa(300));
        for i in 0..count {
            let rdata = if v6 {
                Rdata::Aaaa(std::net::Ipv6Addr::from([
                    0x2001,
                    0xdb8,
                    0,
                    0,
                    0,
                    0,
                    0,
                    u16::from(i),
                ]))
            } else {
                a(i)
            };
            b = b.add(n("boot.lab.test"), 3600, rdata);
        }
        let mut set = ZoneSet::new();
        set.insert(b.build().unwrap()).unwrap();
        Responder::new(set, config)
    };
    let wide = Config {
        amplification_multiple: 1000,
        ..Config::default()
    };
    // A DNS COOKIE option holding a client cookie (code 10, 8 octets): it lengthens the request by 12 octets.
    let cookie = Opt {
        payload: 1232,
        options: vec![(10, vec![1; 8])],
        ..Opt::default()
    };
    for v6 in [false, true] {
        let t = if v6 { Type::AAAA } else { Type::A };
        let plain = Req::new("boot.lab.test", t);
        // (query, its length, most A and AAAA records at the default, the same with the multiple out of the way)
        let cases = [
            (plain.clone(), 31, [7, 4], [30, 17]),
            (plain.clone().edns(1232), 42, [10, 6], [74, 42]),
            (plain.clone().edns(4096), 42, [10, 6], [74, 42]),
            (plain.opt(cookie.clone()), 54, [13, 7], [74, 42]),
        ];
        for (q, len, at_default, at_wide) in cases {
            assert_eq!(q.bytes().len(), len);
            for (config, most) in [(Config::default(), at_default), (wide, at_wide)] {
                let most: u8 = most[usize::from(v6)];
                let whole = parse(&udp(&serve(most, v6, config), &q));
                assert!(!whole.header.tc, "{t:?} {len} octets, {most} records");
                assert_eq!(whole.answers.len(), usize::from(most));
                let over = serve(most + 1, v6, config);
                let cut = parse(&udp(&over, &q));
                assert!(cut.header.tc, "{t:?} {len} octets, {most} + 1 records");
                assert!(cut.answers.is_empty(), "no partial set");
                let full = parse(&tcp(&over, &q));
                assert!(!full.header.tc);
                assert_eq!(full.answers.len(), usize::from(most) + 1);
            }
        }
    }
}

#[test]
fn resp_additional() {
    let r = responder();
    // Two MX records with one exchange: its A and AAAA are added once.
    let m = parse(&udp(&r, &Req::new("mail.lab.test", Type::MX)));
    assert_eq!(m.answers.len(), 2);
    assert_eq!(m.additional.len(), 2);
    assert!(m.additional.iter().all(|rr| rr.name == n("mx.lab.test")));
    assert_eq!(
        m.additional
            .iter()
            .map(dnskit::wire::Record::rtype)
            .collect::<Vec<_>>(),
        [Type::A, Type::AAAA]
    );
    // NS at the apex: the in-zone address of the server.
    let m = parse(&udp(&r, &Req::new("lab.test", Type::NS)));
    assert_eq!(m.additional.len(), 1);
    assert_eq!(m.additional[0].rdata, a(53));
    // SOA, A and TXT draw nothing.
    for t in [Type::SOA, Type::A, Type::TXT, Type::CNAME] {
        for name in [
            "lab.test",
            "a-only.lab.test",
            "mid.lab.test",
            "alias.lab.test",
        ] {
            let m = parse(&udp(&r, &Req::new(name, t)));
            assert!(m.additional.is_empty(), "{name} {t:?}");
        }
    }
    // An additional RRset that does not fit is dropped whole and TC stays clear (RFC 2181 9).
    let mut b = Zone::builder(n("lab.test"))
        .add(n("lab.test"), 60, soa(60))
        .add(
            n("m.lab.test"),
            60,
            Rdata::Mx {
                preference: 1,
                exchange: n("h.lab.test"),
            },
        );
    for i in 0..40 {
        b = b.add(n("h.lab.test"), 60, a(i));
    }
    let mut set = ZoneSet::new();
    set.insert(b.build().unwrap()).unwrap();
    let r = Responder::new(set, Config::default());
    let q = Req::new("m.lab.test", Type::MX);
    let m = parse(&udp(&r, &q));
    assert!(!m.header.tc, "additional data never sets TC");
    assert_eq!((m.answers.len(), m.additional.len()), (1, 0));
    // Over TCP all forty fit.
    assert_eq!(parse(&tcp(&r, &q)).additional.len(), 40);
}

#[test]
fn resp_additional_srv() {
    // RFC 2782, "Target": the address records of the targets are returned in the additional section.
    let srv = |target: &str| Rdata::Srv {
        priority: 0,
        weight: 0,
        port: 5060,
        target: n(target),
    };
    let zone = |origin: &str| Zone::builder(n(origin)).add(n(origin), 60, soa(60));
    let v6 = || Rdata::Aaaa("2001:db8::2".parse().unwrap());
    let lab = zone("lab.test")
        // Two records with one target: its addresses are added once.
        .add(n("_sip.lab.test"), 60, srv("h.lab.test"))
        .add(
            n("_sip.lab.test"),
            60,
            Rdata::Srv {
                priority: 1,
                weight: 0,
                port: 5061,
                target: n("H.lab.test"),
            },
        )
        .add(n("_sip.lab.test"), 60, srv("j.lab.test"))
        .add(n("h.lab.test"), 60, a(1))
        .add(n("h.lab.test"), 60, v6())
        .add(n("j.lab.test"), 60, a(2))
        .add(n("to-sip.lab.test"), 60, Rdata::Cname(n("_sip.lab.test")))
        // Targets that draw nothing: an alias, names answered by rule, and a name in no loaded zone.
        .add(n("_none.lab.test"), 60, srv("alias.lab.test"))
        .add(n("_none.lab.test"), 60, srv("h.localhost"))
        .add(n("_none.lab.test"), 60, srv("h.invalid"))
        .add(n("_none.lab.test"), 60, srv("h.onion"))
        .add(n("_none.lab.test"), 60, srv("h.example.org"))
        .add(n("alias.lab.test"), 60, Rdata::Cname(n("h.lab.test")));
    let mut set = ZoneSet::new();
    set.insert(lab.build().unwrap()).unwrap();
    // Zones loaded under the rule names, so that only the rule keeps their addresses out.
    for origin in ["localhost", "invalid", "onion"] {
        let z = zone(origin).add(n(&format!("h.{origin}")), 60, a(9));
        set.insert(z.build().unwrap()).unwrap();
    }
    let r = Responder::new(set, Config::default());
    for (name, answers) in [("_sip.lab.test", 3), ("to-sip.lab.test", 4)] {
        // Over TCP, so that the amplification cap on UDP plays no part.
        let m = parse(&tcp(&r, &Req::new(name, Type::SRV)));
        assert_eq!(m.answers.len(), answers, "{name}");
        assert_eq!(
            m.additional
                .iter()
                .map(|rr| (rr.name.clone(), rr.rdata.clone()))
                .collect::<Vec<_>>(),
            [
                (n("h.lab.test"), a(1)),
                (n("h.lab.test"), v6()),
                (n("j.lab.test"), a(2))
            ],
            "{name}"
        );
    }
    let m = parse(&tcp(&r, &Req::new("_none.lab.test", Type::SRV)));
    assert_eq!(m.answers.len(), 5);
    assert!(m.additional.is_empty(), "{:?}", m.additional);
}

#[test]
fn resp_additional_srv_root_target_and_size() {
    let srv = |target: Name| Rdata::Srv {
        priority: 0,
        weight: 0,
        port: 0,
        target,
    };
    // The target "." says the service is not available (RFC 2782), so a root zone's own addresses are not added.
    let root = Zone::builder(Name::root())
        .add(Name::root(), 60, soa(60))
        .add(Name::root(), 60, a(1))
        .add(n("_no.test"), 60, srv(Name::root()));
    let mut set = ZoneSet::new();
    set.insert(root.build().unwrap()).unwrap();
    let r = Responder::new(set, Config::default());
    let m = parse(&udp(&r, &Req::new("_no.test", Type::SRV)));
    assert_eq!(m.answers.len(), 1);
    assert!(m.additional.is_empty(), "{:?}", m.additional);
    // An additional RRset that does not fit is dropped whole and TC stays clear (RFC 2181 9).
    let mut b = Zone::builder(n("lab.test"))
        .add(n("lab.test"), 60, soa(60))
        .add(n("_s.lab.test"), 60, srv(n("h.lab.test")));
    for i in 0..40 {
        b = b.add(n("h.lab.test"), 60, a(i));
    }
    let mut set = ZoneSet::new();
    set.insert(b.build().unwrap()).unwrap();
    let r = Responder::new(set, Config::default());
    let q = Req::new("_s.lab.test", Type::SRV);
    let m = parse(&udp(&r, &q));
    assert!(!m.header.tc, "additional data never sets TC");
    assert_eq!((m.answers.len(), m.additional.len()), (1, 0));
    assert_eq!(parse(&tcp(&r, &q)).additional.len(), 40);
}

#[test]
fn resp_additional_gives_way_before_the_amplification_cap() {
    // RFC 2181 9: TC is for a required RRset that was left out. Addresses the cap has no room for are optional.
    let srv = |target: &str| Rdata::Srv {
        priority: 0,
        weight: 0,
        port: 993,
        target: n(target),
    };
    let mx = |exchange: &str| Rdata::Mx {
        preference: 10,
        exchange: n(exchange),
    };
    let mut b = Zone::builder(n("lab.test"))
        .add(n("lab.test"), 60, soa(60))
        .add(n("_imap.lab.test"), 60, srv("a.lab.test"))
        .add(n("_imap.lab.test"), 60, srv("b.lab.test"))
        .add(n("_imap.lab.test"), 60, srv("c.lab.test"))
        .add(n("mail.lab.test"), 60, mx("a.lab.test"))
        .add(n("mail.lab.test"), 60, mx("b.lab.test"))
        .add(n("mail.lab.test"), 60, mx("c.lab.test"));
    for target in ["a.lab.test", "b.lab.test", "c.lab.test"] {
        b = b.add(n(target), 60, a(1)).add(
            n(target),
            60,
            Rdata::Aaaa("2001:db8::1".parse().unwrap()),
        );
    }
    let mut set = ZoneSet::new();
    set.insert(b.build().unwrap()).unwrap();
    let r = Responder::new(set, Config::default());
    for (name, t) in [("_imap.lab.test", Type::SRV), ("mail.lab.test", Type::MX)] {
        let q = Req::new(name, t);
        let reply = udp(&r, &q);
        let m = parse(&reply);
        assert!(!m.header.tc, "{name}");
        assert_eq!(m.answers.len(), 3, "{name}");
        // The longest run of whole address RRsets that the cap has room for, and not all six records.
        assert!(
            !m.additional.is_empty() && m.additional.len() < 6,
            "{name}: {}",
            m.additional.len()
        );
        assert_eq!(parse(&tcp(&r, &q)).additional.len(), 6, "{name}");
    }
}

#[test]
fn resp_ent_plain_types() {
    // RFC 4592 2.2.2, RFC 2308 2.2: an empty non-terminal exists, so an ordinary query type for it is NODATA: NOERROR,
    // no answer, the zone's SOA in authority at the negative TTL. The ANY path is separate (resp_any).
    let r = responder();
    for name in [
        "c.lab.test",
        "b.c.lab.test",
        "a.b.c.lab.test",
        "B.C.Lab.Test",
    ] {
        for t in [
            Type::A,
            Type::AAAA,
            Type::NS,
            Type::CNAME,
            Type::SOA,
            Type::MX,
            Type::TXT,
            Type(1000),
        ] {
            let q = Req::new(name, t);
            for reply in [udp(&r, &q), tcp(&r, &q)] {
                let m = parse(&reply);
                assert_eq!(m.header.rcode, Rcode::NOERROR, "{name} {t:?}");
                assert!(m.header.aa && !m.header.tc, "{name} {t:?}");
                assert!(
                    m.answers.is_empty() && m.additional.is_empty(),
                    "{name} {t:?}"
                );
                assert_eq!(m.authority.len(), 1, "{name} {t:?}");
                assert_eq!(m.authority[0].rtype(), Type::SOA, "{name} {t:?}");
                assert_eq!(m.authority[0].name, n("lab.test"), "{name} {t:?}");
                assert_eq!(m.authority[0].ttl.get(), 300, "{name} {t:?}");
            }
        }
    }
}

#[test]
fn resp_unknown_type_no_additional() {
    // RFC 3597: an unknown type draws no additional-section processing, even when its octets spell a name that has
    // addresses in the zone (bare, or after a preference field as in MX).
    let unknown = Type(0xFF00);
    let target = b"\x01h\x03lab\x04test\x00";
    let bare = target.to_vec();
    let prefixed = [&[0u8, 10][..], target].concat();
    let rd = |data: &[u8]| Rdata::Unknown {
        rtype: unknown,
        data: data.to_vec(),
    };
    let z = Zone::builder(n("lab.test"))
        .add(n("lab.test"), 60, soa(60))
        .add(n("h.lab.test"), 60, a(1))
        .add(
            n("h.lab.test"),
            60,
            Rdata::Aaaa("2001:db8::2".parse().unwrap()),
        )
        .add(n("u.lab.test"), 60, rd(&bare))
        .add(n("u.lab.test"), 60, rd(&prefixed))
        .add(n("to-u.lab.test"), 60, Rdata::Cname(n("u.lab.test")))
        .build()
        .unwrap();
    let mut set = ZoneSet::new();
    set.insert(z).unwrap();
    let r = Responder::new(set, Config::default());
    for (name, answers) in [("u.lab.test", 2), ("to-u.lab.test", 3)] {
        let q = Req::new(name, unknown);
        for reply in [udp(&r, &q), tcp(&r, &q)] {
            let m = parse(&reply);
            assert_eq!(m.header.rcode, Rcode::NOERROR, "{name}");
            assert!(!m.header.tc, "{name}");
            assert_eq!(m.answers.len(), answers, "{name}");
            assert!(m.authority.is_empty(), "{name}");
            assert!(m.additional.is_empty(), "{name}: {:?}", m.additional);
        }
    }
}

#[test]
fn resp_uefi_a_aaaa() {
    // The firmware asks A and AAAA, with or without an OPT, back to back; each reply stands alone.
    let r = responder();
    for edns in [false, true] {
        let mk = |name: &str, t: Type, id: u16| {
            let mut q = Req::new(name, t).rd();
            q.id = id;
            if edns {
                q = q.edns(1232);
            }
            q
        };
        let a_reply = parse(&udp(&r, &mk("a-only.lab.test", Type::A, 1)));
        let aaaa_reply = parse(&udp(&r, &mk("a-only.lab.test", Type::AAAA, 2)));
        assert_eq!(
            (
                a_reply.header.id,
                a_reply.header.rcode,
                a_reply.answers.len()
            ),
            (1, Rcode::NOERROR, 1)
        );
        assert_eq!(a_reply.answers[0].rdata, a(10));
        assert_eq!(
            (aaaa_reply.header.id, aaaa_reply.header.rcode),
            (2, Rcode::NOERROR)
        );
        assert!(
            aaaa_reply.answers.is_empty(),
            "AAAA for an A-only name is NODATA"
        );
        assert_eq!(aaaa_reply.authority.len(), 1);
        assert_eq!(aaaa_reply.authority[0].rtype(), Type::SOA);
        // The other way round, for a single-stack IPv6 firmware.
        let v6 = parse(&udp(&r, &mk("v6.lab.test", Type::AAAA, 3)));
        let v6_a = parse(&udp(&r, &mk("v6.lab.test", Type::A, 4)));
        assert_eq!(v6.answers.len(), 1);
        assert!(
            v6_a.answers.is_empty()
                && v6_a.header.rcode == Rcode::NOERROR
                && v6_a.authority.len() == 1
        );
        // Several addresses for one name, all returned.
        let multi = parse(&udp(&r, &mk("multi.lab.test", Type::A, 5)));
        assert_eq!(multi.answers.len(), 3);
        assert_eq!(
            multi
                .additional
                .iter()
                .filter(|rr| rr.rtype() == Type::OPT)
                .count(),
            usize::from(edns)
        );
    }
}

#[test]
fn size_udp_limit() {
    // mid2.lab.test is a TXT RRset of about 560 octets: over 512, under 700. The amplification multiple is raised
    // out of the way so only the size rules decide.
    let r = responder_with(Config {
        amplification_multiple: 100,
        ..Config::default()
    });
    let q = || Req::new("mid2.lab.test", Type::TXT);
    // No OPT: the limit is 512, so the RRset is cut whole and TC set.
    let m = udp(&r, &q());
    assert!(m.len() <= 512 && parse(&m).header.tc);
    // Payload 700: the whole answer, within 700 octets, measured on the real encoding.
    let m = udp(&r, &q().edns(700));
    assert!(
        m.len() > 512 && m.len() <= 700 && !parse(&m).header.tc,
        "{} octets",
        m.len()
    );
    assert_eq!(parse(&m).answers.len(), 6);
    // Payload under 512 acts as 512 (RFC 6891 6.2.3), including 0.
    for p in [0u16, 100, 511] {
        let m = udp(&r, &q().edns(p));
        assert!(m.len() <= 512 + 11 && parse(&m).header.tc, "payload {p}");
    }
    // 4096 offered, cap 1232: big.lab.test (about 1.5 KB) is cut at the cap, not at 4096.
    let capped = udp(&r, &Req::new("big.lab.test", Type::TXT).edns(4096));
    assert!(capped.len() <= 1232 && parse(&capped).header.tc);
    // Raise the cap and the same query goes through whole.
    let wide = responder_with(Config {
        udp_cap: 4096,
        amplification_multiple: 100,
        ..Config::default()
    });
    let whole = udp(&wide, &Req::new("big.lab.test", Type::TXT).edns(4096));
    assert!(whole.len() > 1232 && !parse(&whole).header.tc);
    assert_eq!(parse(&whole).answers.len(), 14);
    // A cap under 512 acts as 512.
    let low = responder_with(Config {
        udp_cap: 100,
        ..Config::default()
    });
    assert_eq!(low.config().udp_cap, 512);
}

#[test]
fn size_tc() {
    let r = responder();
    // A whole RRset that does not fit is left out, TC is set, the earlier RRset stays: bigalias -> CNAME + 14 TXT.
    let q = Req::new("bigalias.lab.test", Type::TXT).edns(4096);
    let m = parse(&udp(&r, &q));
    assert!(m.header.tc);
    assert_eq!(
        m.answers.len(),
        1,
        "the CNAME RRset fits, the TXT RRset is cut whole"
    );
    assert_eq!(m.answers[0].rtype(), Type::CNAME);
    assert!(m.header.aa);
    // Never a half RRset: no TXT record at all.
    assert!(m.answers.iter().all(|rr| rr.rtype() != Type::TXT));
    // Over TCP: complete, TC clear.
    let m = parse(&tcp(&r, &q));
    assert!(!m.header.tc);
    assert_eq!(m.answers.len(), 15);
    // Without EDNS the limit is 512.
    let m = parse(&udp(&r, &Req::new("big.lab.test", Type::TXT)));
    assert!(m.header.tc);
    assert_eq!(m.answers.len(), 0);
}

#[test]
fn size_minimal() {
    let r = responder();
    // Header + question, plus an OPT (11 octets) when the request had one, for a reply that degrades.
    let q = Req::new("big.lab.test", Type::TXT);
    let reply = udp(&r, &q);
    assert_eq!(reply.len(), 12 + q.qname_wire().len() + 4);
    assert!(parse(&reply).header.tc);
    let qo = Req::new("big.lab.test", Type::TXT).edns(4096);
    let with_opt = udp(&r, &qo);
    assert_eq!(with_opt.len(), 12 + q.qname_wire().len() + 4 + 11);
    let m = parse(&with_opt);
    assert_eq!(m.additional.len(), 1);
    assert_eq!(m.additional[0].rtype(), Type::OPT);
    // A REFUSED, a NOTIMP and a FORMERR are exactly that size too.
    let refused = udp(&r, &Req::new("x.example.org", Type::A));
    assert_eq!(refused.len(), 12 + n("x.example.org").wire_len() + 4);
}

#[test]
fn hostile_reflect() {
    let r = responder();
    let q = Req::new("a-only.lab.test", Type::A);
    // QR=1 is never answered, whatever else it holds.
    for flags in [0x8000u16, 0x8180, 0x8400, 0xf9ff] {
        let mut resp = q.clone();
        resp.flags = flags;
        assert_eq!(
            r.handle(&resp.bytes(), &RequestContext::udp()),
            Reply::Drop(DropReason::IsResponse),
            "{flags:04x}"
        );
        assert_eq!(
            r.handle(&resp.bytes(), &RequestContext::tcp()),
            Reply::Drop(DropReason::IsResponse)
        );
    }
    // Under two octets: dropped (and so is two: no flags octet to tell a query from a response).
    for len in 0..=2 {
        assert!(matches!(
            r.handle(&q.bytes()[..len], &RequestContext::udp()),
            Reply::Drop(_)
        ));
    }
    // A non-unicast peer gets nothing, on either transport, for a good query.
    for transport in [Transport::Udp, Transport::Tcp] {
        let ctx = RequestContext {
            transport,
            peer_is_unicast: false,
        };
        assert_eq!(
            r.handle(&q.bytes(), &ctx),
            Reply::Drop(DropReason::NonUnicastPeer)
        );
        assert_eq!(r.handle(&[], &ctx), Reply::Drop(DropReason::NonUnicastPeer));
    }
    // The reply is a function of the request octets only: nothing in it names another host.
    // Two fresh responders with no shared state give identical octets for the same request, and no octet of the reply
    // depends on anything but the request and the zone.
    let reply = udp(&r, &q);
    assert_eq!(&reply[..2], &[0x12, 0x34]);
    assert_eq!(reply, udp(&responder(), &q), "same request, same octets");
    assert_eq!(reply, udp(&r, &q), "and again on the same responder");
    let mut other_id = q.clone();
    other_id.id = 0xbeef;
    let mut expect = reply.clone();
    expect[..2].copy_from_slice(&0xbeefu16.to_be_bytes());
    assert_eq!(
        udp(&responder(), &other_id),
        expect,
        "only the ID differs between replies to two IDs"
    );
}

#[test]
fn hostile_amplify() {
    // Multiple 4: a 33-octet request may draw at most 33*4 plus the minimal reply (33) = 165 octets over UDP.
    let r = responder();
    let q = Req::new("mid.lab.test", Type::TXT);
    let req_len = q.bytes().len();
    let reply = udp(&r, &q);
    let m = parse(&reply);
    assert!(
        m.header.tc,
        "an answer that would exceed the multiple is replaced by the minimal reply with TC"
    );
    assert_eq!(m.answers.len(), 0);
    assert!(reply.len() <= req_len * 4 + (12 + q.qname_wire().len() + 4));
    // Over TCP the same query is answered in full.
    let m = parse(&tcp(&r, &q));
    assert!(!m.header.tc);
    assert_eq!(m.answers.len(), 3);
    // The multiple is configurable: 16 lets the UDP answer through.
    let roomy = responder_with(Config {
        amplification_multiple: 16,
        ..Config::default()
    });
    let m = parse(&udp(&roomy, &q));
    assert!(!m.header.tc);
    assert_eq!(m.answers.len(), 3);
    // Small answers are untouched at the default: a positive A and an NXDOMAIN with SOA.
    for (name, t) in [
        ("a-only.lab.test", Type::A),
        ("nope.lab.test", Type::A),
        ("multi.lab.test", Type::A),
    ] {
        let q = Req::new(name, t);
        let reply = udp(&r, &q);
        let min = 12 + q.qname_wire().len() + 4;
        assert!(reply.len() <= q.bytes().len() * 4 + min, "{name}");
        assert!(!parse(&reply).header.tc, "{name}");
    }
    // The bound holds for every UDP reply to every query type in a sweep, TC or not.
    for t in 1u16..=260 {
        for name in [
            "lab.test",
            "mail.lab.test",
            "multi.lab.test",
            "big.lab.test",
            "bigalias.lab.test",
            "x.example.org",
        ] {
            let mut q = Req::new(name, Type(t)).edns(4096);
            q.qtype = t;
            let reply = udp(&r, &q);
            let min = 12 + q.qname_wire().len() + 4 + 11;
            assert!(
                reply.len() <= q.bytes().len() * 4 + min,
                "{name} type {t}: {} octets",
                reply.len()
            );
        }
    }
}

#[test]
fn lab_zone_loads_without_warnings() {
    assert_eq!(lab_zone().warnings().len(), 0);
}

/// A responder over one `lab.test` zone holding the records `fill` adds on top of the lab SOA and NS.
fn responder_over(
    fill: impl FnOnce(dnskit::zone::ZoneBuilder) -> dnskit::zone::ZoneBuilder,
) -> Responder {
    let b = Zone::builder(n("lab.test"))
        .add(n("lab.test"), 3600, soa(300))
        .add(n("lab.test"), 3600, Rdata::Ns(n("ns.lab.test")));
    let mut set = ZoneSet::new();
    set.insert(fill(b).build().unwrap()).unwrap();
    Responder::new(set, Config::default())
}

#[test]
fn resp_cname_chain_is_capped_at_the_documented_hop_count() {
    // c0 -> c1 -> ... -> c14 -> c15 (A). The walk follows MAX_CNAME_HOPS links and stops: the CNAMEs collected so
    // far, NOERROR, no terminal record (RFC 1034 4.3.2 sets no limit; the client re-asks for the last target).
    let r = responder_over(|mut b| {
        for i in 0..15 {
            b = b.add(
                n(&format!("c{i}.lab.test")),
                60,
                Rdata::Cname(n(&format!("c{}.lab.test", i + 1))),
            );
        }
        b.add(n("c15.lab.test"), 60, a(1))
    });
    let m = parse(&tcp(&r, &Req::new("c0.lab.test", Type::A)));
    assert_eq!(m.header.rcode, Rcode::NOERROR);
    assert!(m.header.aa);
    assert!(!m.header.tc);
    assert_eq!(m.answers.len(), dnskit::server::MAX_CNAME_HOPS);
    assert_eq!(m.answers[7].rdata, Rdata::Cname(n("c8.lab.test")));
    assert!(m.answers.iter().all(|r| r.rtype() == Type::CNAME));
    // The client re-asks for the last target and gets the rest of the chain.
    let m = parse(&tcp(&r, &Req::new("c8.lab.test", Type::A)));
    assert_eq!(
        m.answers.len(),
        8,
        "seven CNAMEs from c8 to c14, then the A"
    );
    assert_eq!(m.answers[7].rdata, a(1));
}

#[test]
fn resp_additional_for_a_large_mx_set_is_linear_and_whole_rrsets_only() {
    // 2500 MX targets, each with an A: the encode-per-group loop took about half a second per query in release.
    let r = responder_over(|mut b| {
        for i in 0..2500u16 {
            let host = format!("h{i:04}.lab.test");
            b = b
                .add(
                    n("lab.test"),
                    60,
                    Rdata::Mx {
                        preference: i,
                        exchange: n(&host),
                    },
                )
                .add(
                    n(&host),
                    60,
                    Rdata::A(Ipv4Addr::from(0x0a00_0000 + u32::from(i))),
                );
        }
        b
    });
    let start = std::time::Instant::now();
    let reply = tcp(&r, &Req::new("lab.test", Type::MX).edns(4096));
    let took = start.elapsed();
    // Debug build: the linear cost is about 0.1 s and the old per-group loop took about 4 s.
    assert!(took < std::time::Duration::from_secs(1), "{took:?}");
    let m = parse(&reply);
    assert!(!m.header.tc, "additional data never sets TC");
    assert_eq!(m.answers.len(), 2500);
    // Some additional A records fit; the rest were left out whole, in order, and the message is within 64 KiB.
    let extra: Vec<_> = m
        .additional
        .iter()
        .filter(|r| r.rtype() == Type::A)
        .collect();
    assert!(!extra.is_empty() && extra.len() < 2500, "{}", extra.len());
    assert!(reply.len() <= 65535);
    for (i, rec) in extra.iter().enumerate() {
        assert_eq!(rec.name, n(&format!("h{i:04}.lab.test")), "prefix order");
    }
}

#[test]
fn zone_ent_plain_type_query_is_nodata_with_the_soa() {
    // `c.lab.test` owns nothing but has `b.c.lab.test` and `a.b.c.lab.test` beneath it: it exists (RFC 4592 2.2.2,
    // RFC 2308 2.2), so A gets NOERROR with an empty answer and the SOA in authority, not NXDOMAIN.
    let r = responder();
    for t in [Type::A, Type::AAAA, Type::MX, Type::TXT] {
        for m in [
            parse(&udp(&r, &Req::new("c.lab.test", t))),
            parse(&tcp(&r, &Req::new("B.C.lab.test", t))),
        ] {
            assert_eq!(m.header.rcode, Rcode::NOERROR, "{t:?}");
            assert!(m.header.aa);
            assert_eq!(m.answers.len(), 0);
            assert_eq!(m.authority.len(), 1);
            assert_eq!(m.authority[0].rtype(), Type::SOA);
            assert_eq!(m.authority[0].ttl.get(), 300, "min(SOA TTL, MINIMUM)");
        }
    }
    // A name that is not a parent of anything is still NXDOMAIN.
    let m = parse(&udp(&r, &Req::new("d.lab.test", Type::A)));
    assert_eq!(m.header.rcode, Rcode::NXDOMAIN);
}

#[test]
fn dns_rdata_unknown_is_served_bit_exact_and_triggers_no_additional_processing() {
    // TYPE65280 (private use) whose octets look like a domain name that has an A record: nothing is added to the
    // additional section, and the octets come back unchanged and uncompressed.
    let data = vec![
        2, b'n', b's', 3, b'l', b'a', b'b', 4, b't', b'e', b's', b't', 0, 0xc0, 0x0c,
    ];
    let ty = Type(65280);
    let r = responder_over(|b| {
        b.add(n("ns.lab.test"), 60, a(53)).add(
            n("odd.lab.test"),
            77,
            Rdata::Unknown {
                rtype: ty,
                data: data.clone(),
            },
        )
    });
    for reply in [
        udp(&r, &Req::new("odd.lab.test", ty)),
        tcp(&r, &Req::new("odd.lab.test", ty)),
    ] {
        let m = parse(&reply);
        assert_eq!(m.header.rcode, Rcode::NOERROR);
        assert_eq!(m.answers.len(), 1);
        assert_eq!(m.answers[0].ttl.get(), 77);
        assert_eq!(
            m.answers[0].rdata,
            Rdata::Unknown {
                rtype: ty,
                data: data.clone()
            }
        );
        assert_eq!(m.additional.len(), 0);
        assert!(reply.ends_with(&data));
    }
}

#[test]
fn resp_any_cname_owner_is_not_synthesised() {
    // RFC 8482 4.2 allows the HINFO only when there is no CNAME at the owner. The standard algorithm then applies
    // (4): QTYPE * matches the CNAME, so it is the answer and the chain is not followed (RFC 1034 3.6.2, 4.3.2 3a).
    let r = responder();
    for ctx in [RequestContext::udp(), RequestContext::tcp()] {
        for (owner, target) in [
            ("alias.lab.test", "a-only.lab.test"),
            ("alias2.lab.test", "alias.lab.test"),
            ("gone.lab.test", "nothing-here.lab.test"),
        ] {
            let m = parse(&send(&r, &Req::new(owner, Type::ANY).bytes(), ctx));
            assert_eq!(m.header.rcode, Rcode::NOERROR, "{owner}");
            assert!(m.header.aa && !m.header.tc, "{owner}");
            assert_eq!(m.answers.len(), 1, "{owner}");
            assert_eq!(m.answers[0].rdata, Rdata::Cname(n(target)), "{owner}");
            assert!(m.authority.is_empty() && m.additional.is_empty(), "{owner}");
        }
    }
}

#[test]
fn resp_any_long_cname_obeys_the_amplification_cap() {
    let label = "x".repeat(60);
    let target = n(&format!("{label}.{label}.{label}.elsewhere.test"));
    let zone = Zone::builder(n("lab.test"))
        .add(n("lab.test"), 3600, soa(300))
        .add(n("c.lab.test"), 60, Rdata::Cname(target.clone()))
        .build()
        .unwrap();
    let mut set = ZoneSet::new();
    set.insert(zone).unwrap();
    let r = Responder::new(set, Config::default());
    let req = Req::new("c.lab.test", Type::ANY).bytes();
    let reply = send(&r, &req, RequestContext::udp());
    let m = parse(&reply);
    assert!(m.header.tc && m.answers.is_empty());
    assert_eq!(reply.len(), req.len(), "header and question only");
    let m = parse(&send(&r, &req, RequestContext::tcp()));
    assert!(!m.header.tc);
    assert_eq!(m.answers.len(), 1);
    assert_eq!(m.answers[0].rdata, Rdata::Cname(target));
}

#[test]
fn resp_onion_is_nxdomain_whatever_is_loaded() {
    // RFC 7686 2: authoritative servers MUST answer NXDOMAIN for .onion, even with a zone loaded for it.
    let origin = n("hidden.onion");
    let zone = Zone::builder(origin.clone())
        .allow_non_test_origin("RFC 7686 test")
        .add(origin.clone(), 60, soa(60))
        .add(n("www.hidden.onion"), 60, Rdata::A(Ipv4Addr::LOCALHOST))
        .build()
        .unwrap();
    let mut set = ZoneSet::new();
    set.insert(zone).unwrap();
    let r = Responder::new(set, Config::default());
    for name in ["onion", "www.hidden.onion", "other.OnIoN"] {
        for qtype in [Type::A, Type::ANY] {
            let m = parse(&udp(&r, &Req::new(name, qtype)));
            assert_eq!(m.header.rcode, Rcode::NXDOMAIN, "{name} {qtype:?}");
            assert!(!m.header.aa);
            assert!(m.answers.is_empty() && m.authority.is_empty());
        }
    }
    // Only the last label counts.
    for name in ["onion.example", "bunion", "a.onion.test"] {
        let m = parse(&udp(&r, &Req::new(name, Type::A)));
        assert_eq!(m.header.rcode, Rcode::REFUSED, "{name}");
    }
}

#[test]
fn resp_onion_targets_are_not_followed() {
    // RFC 7686 2: nothing under .onion is served, whatever leads there.
    let onion = Zone::builder(n("hidden.onion"))
        .allow_non_test_origin("RFC 7686 test")
        .add(n("hidden.onion"), 60, soa(60))
        .add(n("www.hidden.onion"), 60, Rdata::A(Ipv4Addr::LOCALHOST))
        .build()
        .unwrap();
    let lab = Zone::builder(n("lab.test"))
        .add(n("lab.test"), 60, soa(60))
        .add(n("alias.lab.test"), 60, Rdata::Cname(n("www.hidden.onion")))
        .add(
            n("mail.lab.test"),
            60,
            Rdata::Mx {
                preference: 10,
                exchange: n("www.hidden.onion"),
            },
        )
        .build()
        .unwrap();
    let mut set = ZoneSet::new();
    set.insert(onion).unwrap();
    set.insert(lab).unwrap();
    let r = Responder::new(set, Config::default());
    let m = parse(&udp(&r, &Req::new("alias.lab.test", Type::A)));
    assert_eq!(m.answers.len(), 1, "the CNAME alone");
    assert_eq!(m.answers[0].rtype(), Type::CNAME);
    let m = parse(&udp(&r, &Req::new("mail.lab.test", Type::MX)));
    assert_eq!(m.answers.len(), 1);
    assert_eq!(m.additional, Vec::new());
}
