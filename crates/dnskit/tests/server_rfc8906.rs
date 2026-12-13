//! Row conf.rfc8906: the RFC 8906 section 8 battery as a table over the responder.
//!
//! Source of the cases: RFC 8906 (BCP 231) 8.1 (B1 to B8) and 8.2 (E1 to E10), expectations from 3 and 7.
//!
//! Where RFC 8906 conflicts with itself: a request with only the reserved header bit set (B5, 8.1.3.3) is expected
//! to get NOERROR with the bit not echoed, but 3.1.3 says an unintelligible request "should" get FORMERR with the
//! unknown flags zeroed. This table uses the section 8 expectation (NOERROR, bit cleared).
//!
//! E7 (8.2.7, a DNSKEY record set over 512 octets forcing TC with an OPT) is outside the table, in
//! `conf_rfc8906_e7_truncated_reply_keeps_the_opt`: the zone is unsigned and holds the DNSKEY records as opaque RDATA,
//! which is enough for what the case is after, the OPT in a truncated reply.
//!
//! Not applicable, because they need DNSSEC support this unsigned static server does not have:
//! - the DO echo in E8 and E9 (the reply may carry DO only "if the server supports DNSSEC"; this one does not, so
//!   the table asserts that no flag other than DO is set and that DO is absent),
//! - the AD semantics in B4 (8.1.3.2 does not check the value of AD in the reply; this server clears it).
//!
//! B3 is applicable: 8.1.3.1 expects CD clear from a server without DNSSEC, and the table asserts it.
//!
//! E10 asks for options the server does not implement (NSID, COOKIE, ECS, EDNS Expire); the RFC allows but does
//! not require returning them, and this server returns none.

#[path = "lab/mod.rs"]
mod common;

use common::{AD, CD, DO, Opt, RD, Req, Z, n, parse, responder, send, soa, udp};
use dnskit::server::{Config, RequestContext, Responder, Transport};
use dnskit::wire::{Opcode, Rcode, Rdata, Type};
use dnskit::zone::{Zone, ZoneSet};

/// What a correct reply looks like.
struct Expect {
    rcode: Rcode,
    aa: bool,
    /// Types of the records in the answer section.
    answer: &'static [Type],
    /// `None`: no OPT. `Some(flags)`: one OPT, version 0, no options, these flags exactly.
    opt: Option<u16>,
    opcode: Opcode,
    rd: bool,
}

struct Case {
    id: &'static str,
    req: Req,
    raw: Option<Vec<u8>>,
    transport: Transport,
    expect: Expect,
}

fn ok(rd: bool, opt: Option<u16>) -> Expect {
    Expect {
        rcode: Rcode::NOERROR,
        aa: true,
        answer: &[Type::SOA],
        opt,
        opcode: Opcode::QUERY,
        rd,
    }
}

fn badvers() -> Expect {
    Expect {
        rcode: Rcode::BADVERS,
        aa: false,
        answer: &[],
        opt: Some(0),
        opcode: Opcode::QUERY,
        rd: false,
    }
}

fn apex(t: Type) -> Req {
    Req::new("lab.test", t)
}

fn edns(version: u8, flags: u16, options: Vec<(u16, Vec<u8>)>) -> Opt {
    Opt {
        payload: 1232,
        version,
        flags,
        options,
    }
}

fn case(id: &'static str, req: Req, expect: Expect) -> Case {
    Case {
        id,
        req,
        raw: None,
        transport: Transport::Udp,
        expect,
    }
}

fn cases() -> Vec<Case> {
    let mut v = vec![
        // 8.1.1 zone configured.
        case("B1", apex(Type::SOA), ok(false, None)),
        // 8.1.2 unknown type: NOERROR, empty answer.
        case(
            "B2",
            apex(Type(1000)),
            Expect {
                answer: &[],
                ..ok(false, None)
            },
        ),
        // 8.1.3.1 CD=1 (this server has no DNSSEC, so CD must be clear in the reply).
        case("B3", apex(Type::SOA).flag(CD), ok(false, None)),
        // 8.1.3.2 AD=1 (the value of AD in the reply is not checked by the RFC).
        case("B4", apex(Type::SOA).flag(AD), ok(false, None)),
        // 8.1.3.3 reserved bit: section 8 expects NOERROR (see the module comment on 3.1.3).
        case("B5", apex(Type::SOA).flag(Z), ok(false, None)),
        // 8.1.3.4 RD=1: copied back.
        case("B6", apex(Type::SOA).flag(RD), ok(true, None)),
        // 8.1.5 TCP.
        Case {
            transport: Transport::Tcp,
            ..case("B8", apex(Type::SOA), ok(false, None))
        },
        // 8.2.1 minimal EDNS.
        case(
            "E1",
            apex(Type::SOA).opt(edns(0, 0, vec![])),
            ok(false, Some(0)),
        ),
        // 8.2.2 version negotiation.
        case("E2", apex(Type::SOA).opt(edns(1, 0, vec![])), badvers()),
        // 8.2.3 unknown option.
        case(
            "E3",
            apex(Type::SOA).opt(edns(0, 0, vec![(100, vec![])])),
            ok(false, Some(0)),
        ),
        // 8.2.4 unknown EDNS flag 0x40: not echoed.
        case(
            "E4",
            apex(Type::SOA).opt(edns(0, 0x0040, vec![])),
            ok(false, Some(0)),
        ),
        // 8.2.5 version negotiation with an unknown flag.
        case(
            "E5",
            apex(Type::SOA).opt(edns(1, 0x0040, vec![])),
            badvers(),
        ),
        // 8.2.6 version negotiation with an unknown option.
        case(
            "E6",
            apex(Type::SOA).opt(edns(1, 0, vec![(100, vec![])])),
            badvers(),
        ),
        // 8.2.8 DO=1: no DNSSEC here, so DO is not echoed and nothing else is set.
        case(
            "E8",
            apex(Type::SOA).opt(edns(0, 0x8000, vec![])),
            ok(false, Some(0)),
        ),
        // 8.2.9 version negotiation with DO=1.
        case(
            "E9",
            apex(Type::SOA).opt(edns(1, 0x8000, vec![])),
            badvers(),
        ),
        // 8.2.10 several defined options: NSID, COOKIE (client cookie), ECS 0.0.0.0/0, EDNS Expire.
        case(
            "E10",
            apex(Type::SOA).opt(edns(
                0,
                0,
                vec![
                    (3, vec![]),
                    (10, vec![1, 2, 3, 4, 5, 6, 7, 8]),
                    (8, vec![0, 1, 0, 0]),
                    (9, vec![]),
                ],
            )),
            ok(false, Some(0)),
        ),
    ];
    // 8.1.4 unknown opcode: header only, opcode 15, no question.
    v.push(Case {
        id: "B7",
        req: apex(Type::SOA),
        raw: Some(vec![0x00, 0x07, 0x78, 0x00, 0, 0, 0, 0, 0, 0, 0, 0]),
        transport: Transport::Udp,
        expect: Expect {
            rcode: Rcode::NOTIMP,
            aa: false,
            answer: &[],
            opt: None,
            opcode: Opcode(15),
            rd: false,
        },
    });
    // EDNS over TCP (the roadmap row lists it): E1 on a stream.
    v.push(Case {
        transport: Transport::Tcp,
        ..case(
            "E1-tcp",
            apex(Type::SOA).opt(edns(0, 0, vec![])),
            ok(false, Some(0)),
        )
    });
    v
}

#[test]
fn conf_rfc8906_e7_truncated_reply_keeps_the_opt() {
    // 8.2.7: DNSKEY at the apex, DO set, a 512-octet buffer, an answer too big for it.
    let dnskey = Type(48);
    let mut b = Zone::builder(n("lab.test")).add(n("lab.test"), 3600, soa(300));
    for i in 0..3u8 {
        b = b.add(
            n("lab.test"),
            3600,
            Rdata::Unknown {
                rtype: dnskey,
                data: vec![i; 260],
            },
        );
    }
    let mut set = ZoneSet::new();
    set.insert(b.build().unwrap()).unwrap();
    let q = apex(dnskey).opt(Opt {
        payload: 512,
        flags: DO,
        ..Opt::default()
    });
    // The default multiple truncates this query, and so does the 512 limit on its own with the multiple raised.
    for amplification_multiple in [Config::default().amplification_multiple, 1000] {
        let config = Config {
            amplification_multiple,
            ..Config::default()
        };
        let r = Responder::new(set.clone(), config);
        let reply = udp(&r, &q);
        let msg = parse(&reply);
        assert!(reply.len() <= 512);
        assert_eq!(msg.rcode(), Rcode::NOERROR);
        assert!(msg.header.qr && msg.header.aa && msg.header.tc);
        assert!(!msg.header.ad);
        assert_eq!(msg.additional.len(), 1, "one OPT in the truncated reply");
        let opt = msg.edns().unwrap().expect("OPT");
        assert_eq!(
            (opt.version, opt.flags),
            (0, 0),
            "no DNSSEC here: DO is clear"
        );
        assert!(opt.options.is_empty(), "no option in the reply");
    }
}

#[test]
fn conf_rfc8906() {
    let r = responder();
    let table = cases();
    assert_eq!(
        table.len(),
        18,
        "B1 to B8 (8), E1 to E10 less E7 (9), and E1 over TCP"
    );
    for c in &table {
        let bytes = c.raw.clone().unwrap_or_else(|| c.req.bytes());
        let ctx = RequestContext {
            transport: c.transport,
            peer_is_unicast: true,
        };
        let reply = send(&r, &bytes, ctx);
        let m = parse(&reply);
        let id = c.id;
        let e = &c.expect;
        assert!(m.header.qr, "{id}: QR");
        assert_eq!(m.rcode(), e.rcode, "{id}: RCODE");
        assert_eq!(m.header.aa, e.aa, "{id}: AA");
        assert_eq!(m.header.opcode, e.opcode, "{id}: opcode echoed");
        assert_eq!(m.header.rd, e.rd, "{id}: RD");
        assert!(!m.header.ad, "{id}: AD");
        assert!(!m.header.cd, "{id}: CD");
        assert!(!m.header.z, "{id}: the reserved bit is not echoed");
        assert!(!m.header.tc, "{id}: TC");
        assert_eq!(
            m.answers
                .iter()
                .map(dnskit::wire::Record::rtype)
                .collect::<Vec<_>>(),
            e.answer,
            "{id}: answer"
        );
        match e.opt {
            None => assert!(m.additional.is_empty(), "{id}: no OPT"),
            Some(flags) => {
                assert_eq!(m.additional.len(), 1, "{id}: one OPT");
                let o = m.edns().unwrap().unwrap();
                assert_eq!(o.version, 0, "{id}: OPT version");
                assert_eq!(o.flags, flags, "{id}: OPT flags (nothing unknown echoed)");
                assert!(o.options.is_empty(), "{id}: no option echoed");
            }
        }
        if e.opcode == Opcode::QUERY {
            assert_eq!(m.questions.len(), 1, "{id}: question echoed");
        }
        // 8.1.2 and E-cases that are NODATA carry the SOA in authority so the answer can be cached.
        if id == "B2" {
            assert_eq!(m.authority.len(), 1, "{id}: SOA in authority");
        }
        // BADVERS is carried in the OPT: upper octet 1, header low bits 0.
        if e.rcode == Rcode::BADVERS {
            assert_eq!(m.header.rcode, Rcode(0), "{id}");
            assert_eq!(m.edns().unwrap().unwrap().extended_rcode, 1, "{id}");
        }
    }
}
