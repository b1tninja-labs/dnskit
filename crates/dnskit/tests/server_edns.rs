//! Rows edns.version, edns.payload, edns.options.ignored, edns.absent, edns.formerr, edns.do (RFC 6891).

#[path = "lab/mod.rs"]
mod common;

use common::{DO, Opt, Req, parse, responder, responder_with, send, soa, udp};
use dnskit::server::{Config, RequestContext, Responder};
use dnskit::wire::{Edns, Message, Name, Rcode, Rdata, Type};
use dnskit::zone::{Zone, ZoneSet};

fn opt_of(m: &Message) -> Edns {
    let all: Vec<_> = m
        .additional
        .iter()
        .filter(|r| matches!(r.rdata, Rdata::Opt(_)))
        .collect();
    assert_eq!(all.len(), 1, "exactly one OPT: {:?}", m.additional);
    m.edns().unwrap().unwrap()
}

#[test]
fn edns_udp_cap_is_clamped_to_what_a_socket_can_send() {
    // 65535 less the 8-octet UDP header and the 20-octet IPv4 header is 65507: a larger cap could be advertised and
    // used as the limit, yet no datagram that long can be sent.
    for asked in [65_507u16, 65_508, u16::MAX] {
        let r = responder_with(Config {
            udp_cap: asked,
            ..Config::default()
        });
        assert_eq!(r.config().udp_cap, 65_507, "asked {asked}");
        let m = parse(&udp(
            &r,
            &Req::new("a-only.lab.test", Type::A).edns(u16::MAX),
        ));
        assert_eq!(opt_of(&m).udp_payload, 65_507, "asked {asked}");
    }
    let r = responder_with(Config {
        udp_cap: 65_506,
        ..Config::default()
    });
    assert_eq!(r.config().udp_cap, 65_506);
}

/// A responder whose zone holds a chain of seven CNAMEs and, at the end of it, 235 TXT strings of 255 octets and one more
/// of `last` octets (231 makes the reply the largest a zone allows).
///
/// A single `RRset` cannot come near 65507 octets (a zone refuses one over 63487), so the reply is padded with the
/// chain: eight names of 255 octets, each in full, since no two share a label. Returns the responder and the first name.
fn chain_responder(config: Config, last: usize) -> (Responder, String) {
    let n = |s: &str| Name::from_dotted(s).unwrap();
    let name = |i: usize| {
        let fill = |c: char, len: usize| c.to_string().repeat(len);
        let c = char::from(b'a' + u8::try_from(i).unwrap());
        format!(
            "{}.{}.{}.{}.lab.test",
            fill(c, 63),
            fill(c.to_ascii_uppercase(), 63),
            fill(char::from(b'0' + u8::try_from(i).unwrap()), 63),
            fill(c, 50),
        )
    };
    let mut z = Zone::builder(n("lab.test"))
        .add(n("lab.test"), 3600, soa(300))
        .add(n("lab.test"), 3600, Rdata::Ns(n("ns.lab.test")))
        .add(n("ns.lab.test"), 3600, Rdata::A([192, 0, 2, 53].into()));
    for i in 0..7 {
        z = z.add(n(&name(i)), 60, Rdata::Cname(n(&name(i + 1))));
    }
    for i in 0..235u8 {
        let mut text = vec![b'x'; 255];
        text[0] = i;
        z = z.add(n(&name(7)), 60, Rdata::Txt(vec![text]));
    }
    z = z.add(n(&name(7)), 60, Rdata::Txt(vec![vec![b'z'; last]]));
    let mut set = ZoneSet::new();
    set.insert(z.build().unwrap()).unwrap();
    (Responder::new(set, config), name(0))
}

#[test]
fn edns_udp_cap_up_to_65507_carries_the_largest_reply_a_zone_can_make() {
    // A zone refuses an RRset over 63487 octets, so the largest reply it can make is this chain and a full RRset:
    // 65303 octets. At the largest cap the reply is whole and fits a datagram; a cap of its exact size still carries it,
    // and one octet less cuts the RRset that no longer fits, whole, and sets TC, keeping the chain.
    const LARGEST: usize = 65_303;
    let ask = |cap: u16, transport: RequestContext| {
        let config = Config {
            udp_cap: cap,
            amplification_multiple: 100_000,
            ..Config::default()
        };
        let (r, first) = chain_responder(config, 231);
        send(
            &r,
            &Req::new(&first, Type::TXT).edns(u16::MAX).bytes(),
            transport,
        )
    };
    for cap in [u16::MAX, 65_507, 65_304, 65_303] {
        let reply = ask(cap, RequestContext::udp());
        let m = parse(&reply);
        assert!(!m.header.tc, "cap {cap}");
        assert_eq!(m.answers.len(), 7 + 236, "cap {cap}");
        assert_eq!(reply.len(), LARGEST, "cap {cap}");
        assert!(reply.len() <= 65_507);
    }
    let reply = ask(65_302, RequestContext::udp());
    let m = parse(&reply);
    assert!(m.header.tc, "{} octets would not fit", reply.len());
    assert!(reply.len() <= 65_302);
    assert_eq!(m.answers.len(), 7, "the chain stays, the RRset is not cut");
    // Over TCP the same reply is whole whatever the cap.
    let reply = ask(512, RequestContext::tcp());
    assert!(!parse(&reply).header.tc);
    assert_eq!(reply.len(), LARGEST);
}

/// An OPT RR with an empty RDATA (RFC 6891 6.1.2), as 11 octets.
const EMPTY_OPT: [u8; 11] = [0, 0, 41, 0x02, 0x00, 0, 0, 0, 0, 0, 0];

#[test]
fn edns_version() {
    // RFC 6891 6.1.3: a version above 0 is BADVERS (extended RCODE 16 = OPT upper octet 1, header low bits 0), the
    // reply OPT is version 0, nothing is answered, AA is clear, the question is echoed.
    let r = responder();
    for version in [1u8, 2, 255] {
        let req = Req::new("a-only.lab.test", Type::A).opt(Opt {
            payload: 1232,
            version,
            ..Opt::default()
        });
        for reply in [udp(&r, &req), common::tcp(&r, &req)] {
            let m = parse(&reply);
            assert_eq!(m.header.rcode, Rcode(0), "low four bits");
            assert_eq!(m.rcode(), Rcode::BADVERS, "extended value");
            let e = opt_of(&m);
            assert_eq!((e.extended_rcode, e.version, e.flags), (1, 0, 0));
            assert!(m.answers.is_empty() && m.authority.is_empty());
            assert!(!m.header.aa);
            assert_eq!(m.questions.len(), 1);
        }
    }
    // Version 0 is served.
    let m = parse(&udp(&r, &Req::new("a-only.lab.test", Type::A).edns(1232)));
    assert_eq!(m.rcode(), Rcode::NOERROR);
    assert_eq!(m.answers.len(), 1);
    assert_eq!(opt_of(&m).version, 0);
}

#[test]
fn edns_payload() {
    // The responder advertises its configured cap in the OPT CLASS, whatever the requestor offered.
    let r = responder();
    for offered in [0u16, 512, 4096, 65535] {
        let m = parse(&udp(
            &r,
            &Req::new("a-only.lab.test", Type::A).edns(offered),
        ));
        assert_eq!(opt_of(&m).udp_payload, 1232, "offered {offered}");
    }
    let r4k = responder_with(Config {
        udp_cap: 4000,
        ..Config::default()
    });
    let m = parse(&udp(&r4k, &Req::new("a-only.lab.test", Type::A).edns(512)));
    assert_eq!(opt_of(&m).udp_payload, 4000);
    // The requestor's size is a property of one transaction: a 4096 offer followed by a 600 offer is limited to
    // 600 the second time (mid2 is about 560 octets and the multiple is out of the way).
    let r = responder_with(Config {
        amplification_multiple: 100,
        ..Config::default()
    });
    let q = |p| Req::new("mid2.lab.test", Type::TXT).edns(p);
    assert!(!parse(&udp(&r, &q(4096))).header.tc);
    assert!(!parse(&udp(&r, &q(600))).header.tc);
    assert!(
        parse(&udp(&r, &q(520))).header.tc,
        "520 is too small for it"
    );
    assert!(
        !parse(&udp(&r, &q(4096))).header.tc,
        "nothing was remembered"
    );
}

#[test]
fn edns_options_ignored() {
    let r = responder();
    // RFC 6891 6.1.2: unknown options, in any order, are ignored and never echoed.
    let options = vec![
        (65001u16, vec![1, 2, 3]),
        (100, vec![]),
        (10, vec![7; 8]), // COOKIE: not implemented here, so ignored like the rest
        (3, vec![]),      // NSID
    ];
    for order in [options.clone(), options.iter().rev().cloned().collect()] {
        let req = Req::new("a-only.lab.test", Type::A).opt(Opt {
            payload: 1232,
            options: order,
            ..Opt::default()
        });
        let m = parse(&udp(&r, &req));
        assert_eq!(m.rcode(), Rcode::NOERROR);
        assert_eq!(m.answers.len(), 1);
        let Rdata::Opt(opts) = &m.additional[0].rdata else {
            panic!("OPT last")
        };
        assert!(opts.is_empty(), "no option is echoed");
    }
    // A malformed option (its length runs past RDLENGTH): FORMERR with an OPT, so the requestor can tell.
    let mut bytes = Req::new("a-only.lab.test", Type::A)
        .opt(Opt {
            payload: 1232,
            options: vec![(100, vec![1, 2, 3])],
            ..Opt::default()
        })
        .bytes();
    let at = bytes.len() - 5;
    bytes[at..at + 2].copy_from_slice(&9u16.to_be_bytes());
    let m = parse(&send(&r, &bytes, RequestContext::udp()));
    assert_eq!(m.header.rcode, Rcode::FORMERR);
    assert_eq!(opt_of(&m).version, 0);
    assert_eq!(m.questions.len(), 1, "question echoed");
    assert_eq!(m.answers.len(), 0);
}

#[test]
fn edns_absent() {
    // RFC 6891 7: no OPT in, no OPT out; an OPT in, exactly one OPT out, on every kind of reply.
    let r = responder();
    let cases: Vec<(&str, Req)> = vec![
        ("positive", Req::new("a-only.lab.test", Type::A)),
        ("nodata", Req::new("a-only.lab.test", Type::AAAA)),
        ("nxdomain", Req::new("nope.lab.test", Type::A)),
        ("refused", Req::new("x.example.org", Type::A)),
        ("class", Req::new("a-only.lab.test", Type::A).class(3)),
        ("notimp", Req::new("a-only.lab.test", Type::A).opcode(2)),
        ("meta", Req::new("a-only.lab.test", Type::OPT)),
        ("any", Req::new("a-only.lab.test", Type::ANY)),
        ("truncated", Req::new("big.lab.test", Type::TXT)),
    ];
    for (what, req) in cases {
        let plain = parse(&udp(&r, &req));
        assert!(
            plain.additional.iter().all(|rr| rr.rtype() != Type::OPT),
            "{what}: no OPT without one in the request"
        );
        let with = parse(&udp(&r, &req.clone().edns(1232)));
        let e = opt_of(&with);
        assert_eq!(e.version, 0, "{what}");
        assert_eq!(with.header.rcode, plain.header.rcode, "{what}");
    }
    // A FORMERR for QDCOUNT 2 carries the OPT when the request had one.
    let req = Req::new("a-only.lab.test", Type::A).edns(1232);
    let mut two = req.bytes();
    let q_end = 12 + req.qname_wire().len() + 4;
    let second = two[12..q_end].to_vec();
    two.splice(q_end..q_end, second);
    two[5] = 2;
    let m = parse(&send(&r, &two, RequestContext::udp()));
    assert_eq!(m.header.rcode, Rcode::FORMERR);
    assert_eq!(opt_of(&m).udp_payload, 1232);
    // And a FORMERR with no OPT stays without one.
    let req = Req::new("a-only.lab.test", Type::A);
    let mut two = req.bytes();
    let second = two[12..].to_vec();
    two.extend_from_slice(&second);
    two[5] = 2;
    let m = parse(&send(&r, &two, RequestContext::udp()));
    assert_eq!(m.header.rcode, Rcode::FORMERR);
    assert_eq!(m.additional.len(), 0);
}

#[test]
fn edns_formerr() {
    // RFC 6891 7: this server implements EDNS, so an OPT-bearing request never gets the FORMERR-without-OPT form.
    let r = responder();
    let good = Req::new("a-only.lab.test", Type::A).edns(1232).bytes();
    // Two OPT records (6.1.1).
    let mut two = good.clone();
    two.extend_from_slice(&EMPTY_OPT);
    two[11] = 2;
    let m = parse(&send(&r, &two, RequestContext::udp()));
    assert_eq!(m.header.rcode, Rcode::FORMERR);
    assert_eq!(opt_of(&m).version, 0);
    assert_eq!(m.answers.len(), 0);
    // An OPT whose owner is not the root (6.1.2): the owner byte 0 becomes a label "x".
    let at = good.len() - 11;
    let mut owner = good[..at].to_vec();
    owner.extend_from_slice(&[1, b'x']);
    owner.extend_from_slice(&good[at..]);
    let m = parse(&send(&r, &owner, RequestContext::udp()));
    assert_eq!(m.header.rcode, Rcode::FORMERR);
    assert_eq!(opt_of(&m).version, 0);
    // A message that is broken somewhere else but whose OPT can still be found: FORMERR, with the OPT.
    let mut trailing = good.clone();
    trailing.extend_from_slice(&[0xaa, 0xbb]);
    let m = parse(&send(&r, &trailing, RequestContext::udp()));
    assert_eq!(m.header.rcode, Rcode::FORMERR);
    assert_eq!(opt_of(&m).udp_payload, 1232);
    // Broken before any OPT can be found: FORMERR without one, and no panic.
    let m = parse(&send(&r, &good[..20], RequestContext::udp()));
    assert_eq!(m.header.rcode, Rcode::FORMERR);
    assert_eq!(m.additional.len(), 0);
}

#[test]
fn edns_do() {
    // RFC 6891 6.1.4: DO is parsed; the answer comes from the unsigned zone, with no DNSSEC records and no
    // DNSSEC flag set (no AD, no DO echo).
    let r = responder();
    let plain = parse(&udp(&r, &Req::new("multi.lab.test", Type::A).edns(1232)));
    let dnssec = parse(&udp(
        &r,
        &Req::new("multi.lab.test", Type::A).opt(Opt {
            payload: 1232,
            flags: DO,
            ..Opt::default()
        }),
    ));
    assert_eq!(dnssec.answers, plain.answers);
    assert_eq!(dnssec.authority, plain.authority);
    assert!(dnssec.answers.iter().all(|rr| rr.rtype() == Type::A));
    assert!(!dnssec.header.ad);
    assert_eq!(opt_of(&dnssec).flags, 0);
    // Negative answers carry the SOA and nothing else (no NSEC).
    let m = parse(&udp(
        &r,
        &Req::new("nope.lab.test", Type::A).opt(Opt {
            payload: 1232,
            flags: DO,
            ..Opt::default()
        }),
    ));
    assert_eq!(m.rcode(), Rcode::NXDOMAIN);
    assert_eq!(m.authority.len(), 1);
    assert_eq!(m.authority[0].rtype(), Type::SOA);
}

#[test]
fn edns_is_judged_before_opcode_and_question_count() {
    // RFC 6891 6.1.3: an unimplemented VERSION MUST be BADVERS; 6.1.1: a second OPT MUST be FORMERR. Neither waits
    // for a standard opcode or a single question.
    let r = responder();
    let versioned = Req::new("a-only.lab.test", Type::A).opt(Opt {
        payload: 1232,
        version: 1,
        ..Opt::default()
    });
    let m = parse(&udp(&r, &versioned.clone().opcode(2)));
    assert_eq!(m.rcode(), Rcode::BADVERS, "opcode 2");

    let mut two_questions = versioned.bytes();
    let q_end = 12 + versioned.qname_wire().len() + 4;
    let second = two_questions[12..q_end].to_vec();
    two_questions.splice(q_end..q_end, second);
    two_questions[5] = 2;
    let m = parse(&send(&r, &two_questions, RequestContext::udp()));
    assert_eq!(m.rcode(), Rcode::BADVERS, "QDCOUNT 2");
    assert_eq!(opt_of(&m).version, 0);

    let mut two_opts = Req::new("a-only.lab.test", Type::A)
        .edns(1232)
        .opcode(2)
        .bytes();
    two_opts.extend_from_slice(&EMPTY_OPT);
    two_opts[11] = 2;
    let m = parse(&send(&r, &two_opts, RequestContext::udp()));
    assert_eq!(m.header.rcode, Rcode::FORMERR, "two OPTs, opcode 2");

    // A version this server implements still leaves the opcode to NOTIMP.
    let m = parse(&udp(
        &r,
        &Req::new("a-only.lab.test", Type::A).edns(1232).opcode(2),
    ));
    assert_eq!(m.rcode(), Rcode::NOTIMP);
}
