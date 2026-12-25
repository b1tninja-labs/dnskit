//! ROADMAP `dns.rdata.mail`: typed SRV (RFC 2782) and TLSA (RFC 6698 2), on the wire and in zone text.

use dnskit::wire::{EncodeOptions, Error, Message, Name, Question, Rdata, Record, Ttl, Type};
use dnskit::zone::text::{self, TextErrorKind};
use dnskit::zone::{Zone, ZoneErrorKind};

fn n(s: &str) -> Name {
    Name::from_dotted(s).unwrap()
}

/// A response with no question and one root-owned answer of type `rtype`.
fn message(rtype: u16, rdata: &[u8]) -> Vec<u8> {
    let mut m = vec![0, 1, 0x80, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0];
    m.extend_from_slice(&rtype.to_be_bytes());
    m.extend_from_slice(&[0, 1, 0, 0, 0, 60]);
    m.extend_from_slice(&u16::try_from(rdata.len()).unwrap().to_be_bytes());
    m.extend_from_slice(rdata);
    m
}

fn srv(target: &str) -> Rdata {
    Rdata::Srv {
        priority: 0x0102,
        weight: 0x0304,
        port: 25,
        target: n(target),
    }
}

fn tlsa(data: &[u8]) -> Rdata {
    Rdata::Tlsa {
        usage: 3,
        selector: 1,
        matching: 2,
        data: data.to_vec(),
    }
}

/// Priority, weight, port and `mail.test`, by hand (RFC 2782).
const SRV_WIRE: &[u8] = b"\x01\x02\x03\x04\x00\x19\x04mail\x04test\x00";
/// Usage, selector, matching type and the association data, by hand (RFC 6698 2.1).
const TLSA_WIRE: &[u8] = &[3, 1, 2, 0xAB, 0xCD, 0xEF];

#[test]
fn mail_srv_and_tlsa_round_trip() {
    for (t, wire, rdata) in [
        (Type::SRV, SRV_WIRE, srv("mail.test")),
        (Type::TLSA, TLSA_WIRE, tlsa(&[0xAB, 0xCD, 0xEF])),
    ] {
        let raw = message(t.0, wire);
        let m = Message::decode(&raw).unwrap();
        assert_eq!(m.answers[0].rdata, rdata);
        assert_eq!(m.answers[0].rtype(), t);
        assert_eq!(m.encode(&EncodeOptions::default()).unwrap().bytes, raw);
    }
    assert_eq!((Type::SRV.0, Type::TLSA.0), (33, 52));
}

#[test]
fn mail_malformed_rdata_is_a_decode_error() {
    let mismatch = |t: u16| Err(Error::RdataLengthMismatch { rtype: t });
    for len in 0..3 {
        assert_eq!(
            Message::decode(&message(52, &TLSA_WIRE[..len])),
            mismatch(52),
            "TLSA of {len} octets"
        );
    }
    assert_eq!(Message::decode(&message(33, &SRV_WIRE[..5])), mismatch(33));
    assert!(Message::decode(&message(33, &SRV_WIRE[..SRV_WIRE.len() - 1])).is_err());
    assert_eq!(
        Message::decode(&message(33, &[SRV_WIRE, &[0]].concat())),
        mismatch(33)
    );
}

#[test]
fn mail_empty_association_data_is_accepted_on_the_wire() {
    // RFC 6698 states no minimum length; only zone text refuses it.
    let raw = message(52, &[3, 1, 2]);
    let m = Message::decode(&raw).unwrap();
    assert_eq!(m.answers[0].rdata, tlsa(&[]));
    assert_eq!(m.encode(&EncodeOptions::default()).unwrap().bytes, raw);
}

#[test]
fn mail_srv_target_is_decompressed_and_never_compressed() {
    let record = |rdata| Record {
        name: n("mail.test"),
        class: dnskit::wire::Class::IN,
        ttl: Ttl::new(60).unwrap(),
        rdata,
    };
    let m = Message {
        questions: vec![Question {
            name: n("mail.test"),
            qtype: Type::SRV,
            qclass: dnskit::wire::Class::IN,
        }],
        answers: vec![record(srv("mail.test")), record(Rdata::Ns(n("mail.test")))],
        ..Message::default()
    };
    let bytes = m.encode(&EncodeOptions::default()).unwrap().bytes;
    assert_eq!(
        bytes
            .windows(SRV_WIRE.len())
            .filter(|w| *w == SRV_WIRE)
            .count(),
        1,
        "the SRV target is written in full (RFC 3597 4)"
    );
    // The NS target, an RFC 1035 type, still points at the question.
    assert_eq!(&bytes[bytes.len() - 4..], &[0, 2, 0xC0, 12]);
    // A sender that compresses it (RFC 2052) is still understood.
    let mut old = vec![0, 1, 0x80, 0, 0, 1, 0, 1, 0, 0, 0, 0];
    old.extend_from_slice(b"\x04mail\x04test\x00\x00\x21\x00\x01");
    old.extend_from_slice(b"\xC0\x0C\x00\x21\x00\x01\x00\x00\x00\x3C\x00\x08");
    old.extend_from_slice(b"\x01\x02\x03\x04\x00\x19\xC0\x0C");
    let got = Message::decode(&old).unwrap();
    assert_eq!(got.answers[0].rdata, srv("mail.test"));
}

const HEAD: &str = "$ORIGIN lab.test.\n$TTL 60\n@ SOA ns host 1 2 3 4 5\n";

fn zone(line: &str) -> Result<Zone, TextErrorKind> {
    text::parse(format!("{HEAD}{line}\n").as_bytes()).map_err(|e| e.kind)
}

fn loaded(line: &str, t: Type) -> Rdata {
    let zone = zone(line).unwrap_or_else(|e| panic!("{line}: {e:?}"));
    let node = zone.node(&n("x.lab.test")).expect("owner");
    node.rrset(t).expect("rrset").rdata()[0].clone()
}

#[test]
fn mail_zone_text_srv() {
    let want = Rdata::Srv {
        priority: 10,
        weight: 20,
        port: 587,
        target: n("mail.lab.test"),
    };
    for line in [
        "x SRV 10 20 587 mail",
        "x srv 10 20 587 mail.lab.test.",
        "x TYPE33 10 20 587 mail",
        "x TYPE33 \\# 21 000a0014024b 046d61696c 036c6162 0474657374 00",
    ] {
        assert_eq!(loaded(line, Type::SRV), want, "{line}");
    }
    // A target of "." says the service is not available (RFC 2782).
    assert_eq!(
        loaded("x SRV 0 0 0 .", Type::SRV),
        Rdata::Srv {
            priority: 0,
            weight: 0,
            port: 0,
            target: Name::root()
        }
    );
    assert_eq!(
        zone("x SRV 0 0 65536 a").err(),
        Some(TextErrorKind::BadNumber("SRV port"))
    );
    assert_eq!(
        zone("x SRV 0 0 25").err(),
        Some(TextErrorKind::MissingRdata("domain name"))
    );
    for hex in [
        "5 0001000200",
        "10 000100020003 c00c 0000",
        "8 0001000200030000",
    ] {
        assert_eq!(
            zone(&format!("x TYPE33 \\# {hex}")).err(),
            Some(TextErrorKind::BadRdata(if hex.contains("c00c") {
                "domain name"
            } else {
                "SRV"
            })),
            "{hex}"
        );
    }
    // Targets that differ only in case are one record (RFC 4343).
    let twice = zone("x SRV 1 1 25 mail\nx SRV 1 1 25 MAIL");
    assert!(
        matches!(&twice, Err(TextErrorKind::Zone(e)) if e.kind == ZoneErrorKind::DuplicateRecord),
        "{twice:?}"
    );
}

#[test]
fn mail_zone_text_tlsa() {
    let want = tlsa(&[0xAB, 0xCD, 0xEF, 0x01]);
    for line in [
        "x TLSA 3 1 2 abcdef01",
        // Whitespace may fall anywhere in the hex, inside an octet too (RFC 6698 2.2).
        "x TLSA 3 1 2 ( a\n bcd E\n F01 )",
        "x TYPE52 3 1 2 ABCDEF01",
        "x TYPE52 \\# 7 030102 abcdef01",
    ] {
        assert_eq!(loaded(line, Type::TLSA), want, "{line}");
    }
    let missing = Some(TextErrorKind::MissingRdata("certificate association data"));
    assert_eq!(zone("x TLSA 3 1 1").err(), missing);
    // The wire form allows no association data, and only the generic form can write it (RFC 3597 5).
    assert_eq!(loaded("x TYPE52 \\# 3 030102", Type::TLSA), tlsa(&[]));
    assert_eq!(
        zone("x TYPE52 \\# 2 0301").err(),
        Some(TextErrorKind::BadRdata("TLSA"))
    );
    for bad in ["abc", "zz", "\"abcd\""] {
        assert_eq!(
            zone(&format!("x TLSA 3 1 1 {bad}")).err(),
            Some(TextErrorKind::BadHex),
            "{bad}"
        );
    }
    assert_eq!(
        zone("x TLSA 256 1 1 ab").err(),
        Some(TextErrorKind::BadNumber("TLSA certificate usage"))
    );
}
