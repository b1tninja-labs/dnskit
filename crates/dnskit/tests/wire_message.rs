//! Header, question, records, RDATA, EDNS and whole messages (rows dns.header .. edns.opt.single).

use dnskit::wire::{
    Class, Counts, Edns, EdnsOption, EncodeOptions, Error, HEADER_LEN, Header, Message, Name,
    Opcode, OptionCode, Rcode, Rdata, Record, Soa, Ttl, Type,
};
use std::net::{Ipv4Addr, Ipv6Addr};

fn n(s: &str) -> Name {
    Name::from_dotted(s).unwrap()
}

fn rec(owner: &str, ttl: u32, rdata: Rdata) -> Record {
    Record {
        name: n(owner),
        class: Class::IN,
        ttl: Ttl::new(ttl).unwrap(),
        rdata,
    }
}

/// A query for www.example.test A IN, ID 0x1234, RD set (RFC 1035 4.1.1, 4.1.2).
const QUERY: &[u8] = &[
    0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // header
    3, b'w', b'w', b'w', 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 4, b't', b'e', b's', b't',
    0, // QNAME
    0, 1, 0, 1, // QTYPE A, QCLASS IN
];

#[test]
fn header_decodes_every_bit_and_round_trips() {
    // RFC 1035 4.1.1 layout: QR|OPCODE|AA|TC|RD  RA|Z|AD|CD|RCODE.
    let raw = [0xAB, 0xCD, 0xFD, 0xFB, 0, 1, 0, 2, 0, 3, 0, 4];
    let (h, c) = Header::decode(&raw).unwrap();
    assert_eq!(h.id, 0xABCD);
    assert!(h.qr);
    assert_eq!(h.opcode, Opcode(15)); // 0xFD = 1 1111 1 0 1
    assert!(h.aa && !h.tc && h.rd);
    assert!(h.ra && h.z && h.ad && h.cd);
    assert_eq!(h.rcode, Rcode(0xB));
    assert_eq!(
        c,
        Counts {
            qd: 1,
            an: 2,
            ns: 3,
            ar: 4
        }
    );
    assert_eq!(h.encode(c), raw);
}

#[test]
fn header_flag_bits_individually() {
    // Each flag sits in its documented bit.
    for (byte, bit, get) in [
        (2usize, 0x80u8, (|h: &Header| h.qr) as fn(&Header) -> bool),
        (2, 0x04, |h| h.aa),
        (2, 0x02, |h| h.tc),
        (2, 0x01, |h| h.rd),
        (3, 0x80, |h| h.ra),
        (3, 0x40, |h| h.z),
        (3, 0x20, |h| h.ad),
        (3, 0x10, |h| h.cd),
    ] {
        let mut raw = [0u8; 12];
        raw[byte] = bit;
        let (h, c) = Header::decode(&raw).unwrap();
        assert!(get(&h), "byte {byte} bit {bit:#x}");
        assert_eq!(h.encode(c), raw);
    }
}

#[test]
fn header_short_input_recovers_id() {
    assert_eq!(
        Header::decode(&[0x12, 0x34, 0x01]),
        Err(Error::ShortHeader { id: Some(0x1234) })
    );
    assert_eq!(
        Header::decode(&[0x12]),
        Err(Error::ShortHeader { id: None })
    );
    assert_eq!(Header::decode(&[]), Err(Error::ShortHeader { id: None }));
    assert_eq!(Header::peek_id(&[7, 8, 9]), Some(0x0708));
    assert_eq!(HEADER_LEN, 12);
}

#[test]
fn header_codes_named_and_raw() {
    // IANA registry values: opcodes 4 Notify, 5 Update, 6 DSO; RCODE 16 is BADVERS and BADSIG.
    assert_eq!(Opcode::NOTIFY.0, 4);
    assert_eq!(Opcode::UPDATE.0, 5);
    assert_eq!(Opcode::DSO.0, 6);
    assert_eq!(Rcode::BADVERS, Rcode::BADSIG);
    assert_eq!(Rcode::BADVERS.0, 16);
    assert_eq!(Rcode::REFUSED.mnemonic(), Some("Refused"));
    assert_eq!(Opcode(3).mnemonic(), None);
    assert_eq!(Opcode(9), Opcode(9)); // unknown values stay representable
    assert_eq!(Type::AAAA.0, 28);
    assert_eq!(Type::OPT.0, 41);
    assert_eq!(OptionCode::COOKIE.0, 10);
    assert_eq!(OptionCode::EXTENDED_DNS_ERROR.0, 15);
    // Unknown opcode and rcode survive a decode/encode.
    let raw = [0, 1, 0x38, 0x07, 0, 0, 0, 0, 0, 0, 0, 0];
    let (h, c) = Header::decode(&raw).unwrap();
    assert_eq!(h.opcode, Opcode(7));
    assert_eq!(h.rcode, Rcode(7));
    assert_eq!(h.encode(c), raw);
}

#[test]
fn question_round_trips_byte_exactly() {
    let m = Message::decode(QUERY).unwrap();
    assert_eq!(m.header.id, 0x1234);
    assert!(m.header.rd && !m.header.qr);
    assert_eq!(m.questions.len(), 1);
    assert_eq!(m.questions[0].name.to_string(), "www.example.test.");
    assert_eq!(m.questions[0].qtype, Type::A);
    assert_eq!(m.questions[0].qclass, Class::IN);
    for compress in [true, false] {
        let out = m
            .encode(&EncodeOptions {
                compress,
                max_size: None,
            })
            .unwrap();
        assert_eq!(out.bytes, QUERY);
        assert!(out.complete);
    }
}

#[test]
fn question_odd_length_name_and_truncation() {
    // QNAME "a" is 3 octets (odd): no padding before QTYPE.
    let mut q = vec![0u8; 12];
    q[5] = 1;
    q.extend_from_slice(&[1, b'a', 0, 0, 28, 0, 1]);
    let m = Message::decode(&q).unwrap();
    assert_eq!(m.questions[0].qtype, Type::AAAA);
    // Truncated after the name: counts check fires first (needs 5 octets).
    let cut = &q[..q.len() - 4];
    assert!(Message::decode(cut).is_err());
}

#[test]
fn rr_round_trips_with_rdlength_checks() {
    // RFC 1035 4.1.3 with a hand-built answer using a pointer to the question name (4.1.4).
    let mut r = QUERY.to_vec();
    r[2] = 0x81;
    r[3] = 0x80;
    r[7] = 1;
    r.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0x01, 0x2C, 0, 4, 192, 0, 2, 1]);
    let m = Message::decode(&r).unwrap();
    assert_eq!(m.answers[0].ttl.get(), 300);
    assert_eq!(m.answers[0].rdata, Rdata::A(Ipv4Addr::new(192, 0, 2, 1)));
    assert!(m.header.qr && m.header.ra);
    // Re-encode with compression: byte identical.
    assert_eq!(m.encode(&EncodeOptions::default()).unwrap().bytes, r);
    // RDLENGTH past the datagram.
    let mut bad = r.clone();
    let l = bad.len();
    bad[l - 5] = 9;
    assert_eq!(Message::decode(&bad), Err(Error::RdataLengthOverrun));
    // RDLENGTH of 3 for an A record.
    let mut bad = r.clone();
    bad[l - 5] = 3;
    bad.pop();
    assert_eq!(
        Message::decode(&bad),
        Err(Error::RdataLengthMismatch { rtype: 1 })
    );
    // Trailing bytes inside a known type's RDATA (RDLENGTH 5).
    let mut bad = r.clone();
    bad[l - 5] = 5;
    bad.push(0);
    assert_eq!(
        Message::decode(&bad),
        Err(Error::RdataLengthMismatch { rtype: 1 })
    );
    // Trailing bytes after the last record.
    let mut bad = r.clone();
    bad.push(0);
    assert_eq!(Message::decode(&bad), Err(Error::TrailingData));
}

#[test]
fn ttl_checked_constructor_and_raw_wire_values() {
    assert_eq!(Ttl::new(0).unwrap().get(), 0);
    assert_eq!(Ttl::new(2_147_483_647).unwrap().get(), 2_147_483_647);
    assert_eq!(
        Ttl::new(2_147_483_648),
        Err(Error::TtlOutOfRange(2_147_483_648))
    );
    // A wire value with the top bit set is read raw; the client may clamp (RFC 8767).
    let t = Ttl::from_wire(0xFFFF_FFFF);
    assert!(!t.is_valid());
    assert_eq!(t.capped(604_800).get(), 604_800);
    assert_eq!(Ttl::from_wire(10).capped(604_800).get(), 10);
    // Decode keeps it.
    let mut r = QUERY.to_vec();
    r[7] = 1;
    r.extend_from_slice(&[
        0xC0, 0x0C, 0, 1, 0, 1, 0xFF, 0xFF, 0xFF, 0xFF, 0, 4, 1, 2, 3, 4,
    ]);
    assert_eq!(Message::decode(&r).unwrap().answers[0].ttl.get(), u32::MAX);
}

fn soa() -> Soa {
    Soa {
        mname: n("ns1.example.test"),
        rname: n("hostmaster.example.test"),
        serial: 20_261_205,
        refresh: 3600,
        retry: 600,
        expire: 86400,
        minimum: 300,
    }
}

fn known_records() -> Vec<Record> {
    vec![
        rec("a.example.test", 60, Rdata::A(Ipv4Addr::new(10, 0, 0, 1))),
        rec(
            "a.example.test",
            60,
            Rdata::Aaaa("2001:db8::1".parse::<Ipv6Addr>().unwrap()),
        ),
        rec("example.test", 60, Rdata::Ns(n("ns1.example.test"))),
        rec("www.example.test", 60, Rdata::Cname(n("a.example.test"))),
        rec("1.0.0.10.in-addr.arpa", 60, Rdata::Ptr(n("a.example.test"))),
        rec(
            "example.test",
            60,
            Rdata::Mx {
                preference: 10,
                exchange: n("mail.example.test"),
            },
        ),
        rec("example.test", 60, Rdata::Soa(soa())),
        rec(
            "example.test",
            60,
            Rdata::Txt(vec![b"v=lab".to_vec(), vec![], vec![b'x'; 255]]),
        ),
    ]
}

#[test]
fn rdata_known_types_round_trip_compressed_and_not() {
    // RFC 1035 3.3.9, 3.3.11-14, 3.4.1; RFC 3596 2.1, 2.2.
    let m = Message {
        answers: known_records(),
        ..Message::default()
    };
    for compress in [true, false] {
        let bytes = m
            .encode(&EncodeOptions {
                compress,
                max_size: None,
            })
            .unwrap()
            .bytes;
        assert_eq!(Message::decode(&bytes).unwrap(), m, "compress={compress}");
    }
    let on = m.encode(&EncodeOptions::default()).unwrap().bytes;
    let off = m
        .encode(&EncodeOptions {
            compress: false,
            max_size: None,
        })
        .unwrap()
        .bytes;
    assert!(on.len() < off.len());
}

#[test]
fn rdata_wrong_lengths_are_errors() {
    let wrong = |rtype: u16, data: &[u8]| {
        let mut m = vec![0u8; 12];
        m[7] = 1;
        m.push(0); // root owner
        m.extend_from_slice(&rtype.to_be_bytes());
        m.extend_from_slice(&[0, 1, 0, 0, 0, 1]);
        m.extend_from_slice(&u16::try_from(data.len()).unwrap().to_be_bytes());
        m.extend_from_slice(data);
        Message::decode(&m)
    };
    assert!(wrong(1, &[1, 2, 3]).is_err()); // A
    assert!(wrong(28, &[0; 15]).is_err()); // AAAA
    assert!(wrong(28, &[0; 17]).is_err());
    assert!(wrong(15, &[0]).is_err()); // MX: preference truncated
    assert!(wrong(6, &[0, 0, 0]).is_err()); // SOA
    assert_eq!(wrong(16, &[]), Err(Error::EmptyTxt));
    assert!(wrong(16, &[5, b'a']).is_err()); // character-string overruns RDATA
    assert!(wrong(2, &[1, b'a']).is_err()); // NS name unterminated inside window
    assert!(wrong(28, &[0; 16]).is_ok());
}

#[test]
fn rdata_unknown_is_opaque_and_bit_exact() {
    // RFC 3597 3, 5: the type is unknown to the codec; even bytes that look like a compression pointer are untouched.
    let mut r = vec![0u8; 12];
    r[7] = 1;
    r.extend_from_slice(&[
        0, 0xFF, 0x00, 0, 1, 0, 0, 0, 5, 0, 4, 0xC0, 0x0C, 0xDE, 0xAD,
    ]);
    let m = Message::decode(&r).unwrap();
    assert_eq!(
        m.answers[0].rdata,
        Rdata::Unknown {
            rtype: Type(0xFF00),
            data: vec![0xC0, 0x0C, 0xDE, 0xAD]
        }
    );
    assert_eq!(m.encode(&EncodeOptions::default()).unwrap().bytes, r);
}

#[test]
fn rdata_compress_rules_only_rfc1035_types() {
    // RFC 3597 4: names inside RDATA of other types are never compressed on output. Type 0xFF00 holds a name as
    // opaque bytes; "example.test" appears earlier so a compressor could (wrongly) point at it.
    let mut inner = Vec::new();
    inner.extend_from_slice(b"\x07example\x04test\x00");
    let m = Message {
        answers: vec![
            rec("example.test", 1, Rdata::A(Ipv4Addr::LOCALHOST)),
            rec(
                "example.test",
                1,
                Rdata::Unknown {
                    rtype: Type(0xFF00),
                    data: inner.clone(),
                },
            ),
            rec("example.test", 1, Rdata::Ns(n("example.test"))),
        ],
        ..Message::default()
    };
    let bytes = m.encode(&EncodeOptions::default()).unwrap().bytes;
    let hit = bytes
        .windows(inner.len())
        .filter(|w| *w == inner.as_slice())
        .count();
    assert_eq!(
        hit, 2,
        "the opaque copy and the first owner stay uncompressed"
    );
    // The NS target (RFC 1035 type) is compressed: its RDATA is just a pointer.
    assert_eq!(&bytes[bytes.len() - 4..], &[0, 2, 0xC0, 12]);
    // MB / MINFO style names are decompressed on read.
    let mut r = vec![0u8; 12];
    r[7] = 2;
    r.extend_from_slice(&[1, b'a', 0, 0, 7, 0, 1, 0, 0, 0, 1, 0, 2, 0xC0, 12]); // MB a. -> ptr to 12 ("a.")
    r.extend_from_slice(&[0xC0, 12, 0, 14, 0, 1, 0, 0, 0, 1, 0, 4, 0xC0, 12, 0xC0, 12]); // MINFO
    let m = Message::decode(&r).unwrap();
    assert_eq!(
        m.answers[0].rdata,
        Rdata::Names {
            rtype: Type::MB,
            names: vec![n("a")]
        }
    );
    assert_eq!(
        m.answers[1].rdata,
        Rdata::Names {
            rtype: Type::MINFO,
            names: vec![n("a"), n("a")]
        }
    );
}

fn edns_query(extra: &[Record]) -> Message {
    let mut m = Message::decode(QUERY).unwrap();
    m.additional.extend_from_slice(extra);
    m
}

#[test]
fn edns_opt_parses_fields_and_options() {
    // RFC 6891 6.1.2: owner root, CLASS payload size, TTL = ext-rcode | version | DO+Z. Options (code, len, data).
    let mut r = QUERY.to_vec();
    r[11] = 1;
    r.extend_from_slice(&[
        0, 0, 41, 0x10, 0x00, 0x01, 0x00, 0x80, 0x00, 0,
        12, // root, OPT, 4096, ext=1 ver=0 flags=0x8000, rdlen
        0, 10, 0, 4, 1, 2, 3, 4, // COOKIE (code 10)
        0xFD, 0xE9, 0, 0, // local-use code 65001, empty
    ]);
    let m = Message::decode(&r).unwrap();
    let e = m.edns().unwrap().unwrap();
    assert_eq!(e.udp_payload, 4096);
    assert_eq!(e.extended_rcode, 1);
    assert_eq!(e.version, 0);
    assert!(e.dnssec_ok());
    assert_eq!(e.flags, 0x8000);
    assert_eq!(
        e.options,
        vec![
            EdnsOption {
                code: OptionCode::COOKIE,
                data: vec![1, 2, 3, 4]
            },
            EdnsOption {
                code: OptionCode(65001),
                data: vec![]
            }
        ]
    );
    // Extended RCODE combines with the header's four bits.
    assert_eq!(m.rcode(), Rcode(16));
    assert_eq!(m.encode(&EncodeOptions::default()).unwrap().bytes, r);
    assert_eq!(e.to_record(), m.additional[0]);
}

#[test]
fn edns_flag_bits_other_than_do_stay_raw() {
    let e = Edns {
        udp_payload: 1232,
        extended_rcode: 0,
        version: 0,
        flags: 0x0001,
        options: vec![],
    };
    assert!(!e.dnssec_ok());
    let back = Edns::from_record(&e.to_record()).unwrap().unwrap();
    assert_eq!(back, e);
}

#[test]
fn edns_option_length_past_rdlength_is_error() {
    let mut r = QUERY.to_vec();
    r[11] = 1;
    // option claims 8 data octets but RDLENGTH covers 4+2.
    r.extend_from_slice(&[0, 0, 41, 4, 0xD0, 0, 0, 0, 0, 0, 6, 0, 10, 0, 8, 1, 2]);
    assert_eq!(Message::decode(&r), Err(Error::OptionOverrun));
    // Dangling 3 octets (less than an option header).
    let mut r = QUERY.to_vec();
    r[11] = 1;
    r.extend_from_slice(&[0, 0, 41, 4, 0xD0, 0, 0, 0, 0, 0, 3, 0, 10, 0]);
    assert_eq!(Message::decode(&r), Err(Error::OptionOverrun));
}

#[test]
fn edns_single_opt_wherever_it_sits_and_duplicates_are_reported() {
    let opt = Edns {
        udp_payload: 512,
        extended_rcode: 0,
        version: 0,
        flags: 0,
        options: vec![],
    }
    .to_record();
    let other = rec("x.test", 1, Rdata::A(Ipv4Addr::LOCALHOST));
    // OPT in the middle of the additional section is found.
    let m = edns_query(&[other.clone(), opt.clone(), other.clone()]);
    assert_eq!(m.edns().unwrap().unwrap().udp_payload, 512);
    // A TSIG-typed record is not an OPT.
    let tsig = Record {
        name: n("k"),
        class: Class::ANY,
        ttl: Ttl::new(0).unwrap(),
        rdata: Rdata::Unknown {
            rtype: Type::TSIG,
            data: vec![1, 2],
        },
    };
    assert_eq!(edns_query(&[tsig]).edns(), Ok(None));
    // Two OPTs: error; survives an encode/decode round trip as a message.
    let dup = edns_query(&[opt.clone(), opt.clone()]);
    assert_eq!(dup.edns(), Err(Error::MultipleOpt));
    let bytes = dup.encode(&EncodeOptions::default()).unwrap().bytes;
    assert_eq!(
        Message::decode(&bytes).unwrap().edns(),
        Err(Error::MultipleOpt)
    );
    // Non-root owner.
    let mut bad = opt;
    bad.name = n("x.test");
    assert_eq!(edns_query(&[bad]).edns(), Err(Error::OptOwnerNotRoot));
    // No OPT.
    assert_eq!(edns_query(&[]).edns(), Ok(None));
}

#[test]
fn encode_size_cap_cuts_at_record_boundary_and_reports() {
    let recs: Vec<Record> = (0..5)
        .map(|i| rec("big.example.test", 1, Rdata::A(Ipv4Addr::new(10, 0, 0, i))))
        .collect();
    let mut m = Message::decode(QUERY).unwrap();
    m.header.qr = true;
    m.answers = recs;
    let full = m.encode(&EncodeOptions::default()).unwrap();
    assert!(full.complete);
    assert_eq!(full.answers, 5);
    let one = Message {
        answers: m.answers[..1].to_vec(),
        ..m.clone()
    }
    .encode(&EncodeOptions::default())
    .unwrap();
    let three = Message {
        answers: m.answers[..3].to_vec(),
        ..m.clone()
    }
    .encode(&EncodeOptions::default())
    .unwrap();
    // Cap one octet short of three records: exactly two fit.
    let cut = m
        .encode(&EncodeOptions {
            compress: true,
            max_size: Some(three.bytes.len() - 1),
        })
        .unwrap();
    assert!(!cut.complete);
    assert_eq!(cut.answers, 2);
    let back = Message::decode(&cut.bytes).unwrap();
    assert_eq!(back.answers, m.answers[..2]);
    // Cap exactly at the size keeps three.
    let exact = m
        .encode(&EncodeOptions {
            compress: true,
            max_size: Some(three.bytes.len()),
        })
        .unwrap();
    assert_eq!(exact.answers, 3);
    assert_eq!(exact.bytes, three.bytes);
    assert!(one.bytes.len() < three.bytes.len());
    // Records after the first cut-off in later sections are left out too.
    m.additional = vec![rec("x.test", 1, Rdata::A(Ipv4Addr::LOCALHOST))];
    let cut = m
        .encode(&EncodeOptions {
            compress: true,
            max_size: Some(60),
        })
        .unwrap();
    assert_eq!(cut.additional, 0);
    // Cap smaller than header + question is an error.
    assert_eq!(
        m.encode(&EncodeOptions {
            compress: true,
            max_size: Some(20)
        }),
        Err(Error::CapTooSmall)
    );
}

#[test]
fn encode_refuses_values_decode_would_reject() {
    // Message::encode refuses what decode would reject instead of emitting bytes that fail on the other side.
    let one = |rdata| Message {
        answers: vec![rec("example.test", 1, rdata)],
        ..Message::default()
    };
    let enc = |m: &Message| m.encode(&EncodeOptions::default());
    // Empty TXT.
    assert_eq!(enc(&one(Rdata::Txt(vec![]))), Err(Error::EmptyTxt));
    // Opaque data under a structured type with the wrong length.
    for (t, len) in [(Type::A, 3), (Type::AAAA, 4), (Type::NS, 3), (Type::TXT, 0)] {
        let r = enc(&one(Rdata::Unknown {
            rtype: t,
            data: vec![1; len],
        }));
        assert!(r.is_err(), "{t:?} with {len} octets");
    }
    assert_eq!(
        enc(&one(Rdata::Unknown {
            rtype: Type::A,
            data: vec![1; 3]
        })),
        Err(Error::RdataLengthMismatch { rtype: Type::A.0 })
    );
    // Wrong arity: MINFO needs two names, MR one; a non-names type has no arity at all.
    for (t, count) in [
        (Type::MINFO, 1),
        (Type::MINFO, 3),
        (Type::MR, 0),
        (Type::MR, 2),
        (Type::A, 1),
    ] {
        let r = enc(&one(Rdata::Names {
            rtype: t,
            names: vec![n("a.test"); count],
        }));
        assert_eq!(
            r,
            Err(Error::RdataLengthMismatch { rtype: t.0 }),
            "{t:?} x{count}"
        );
    }
    // Controls that must still encode.
    let good = Message {
        answers: vec![
            rec("example.test", 1, Rdata::Txt(vec![vec![]])),
            rec(
                "example.test",
                1,
                Rdata::Unknown {
                    rtype: Type::A,
                    data: vec![1, 2, 3, 4],
                },
            ),
            rec(
                "example.test",
                1,
                Rdata::Unknown {
                    rtype: Type(65280),
                    data: vec![],
                },
            ),
            rec(
                "example.test",
                1,
                Rdata::Names {
                    rtype: Type::MINFO,
                    names: vec![n("a.test"), n("b.test")],
                },
            ),
            rec(
                "example.test",
                1,
                Rdata::Names {
                    rtype: Type::MR,
                    names: vec![n("a.test")],
                },
            ),
        ],
        ..Message::default()
    };
    let bytes = enc(&good).unwrap().bytes;
    // Unknown{A} decodes to the typed form, so compare wire forms after a second pass.
    let back = Message::decode(&bytes).unwrap();
    assert_eq!(enc(&back).unwrap().bytes, bytes);
}

#[test]
fn error_display_is_a_distinct_readable_message_per_variant() {
    let all = [
        Error::ShortHeader { id: Some(7) },
        Error::ShortHeader { id: None },
        Error::Truncated,
        Error::ExtendedLabelType,
        Error::ReservedLabelType,
        Error::LabelTooLong,
        Error::EmptyLabel,
        Error::NameTooLong,
        Error::PointerSelf,
        Error::PointerForward,
        Error::PointerIntoHeader,
        Error::PointerOutOfBounds,
        Error::PointerLoop,
        Error::TooManyPointers,
        Error::CountsExceedMessage,
        Error::RdataLengthOverrun,
        Error::RdataLengthMismatch { rtype: 1 },
        Error::EmptyTxt,
        Error::CharStringTooLong,
        Error::RdataTooLong,
        Error::OptOwnerNotRoot,
        Error::MultipleOpt,
        Error::OptionOverrun,
        Error::TtlOutOfRange(0x8000_0000),
        Error::TrailingData,
        Error::CapTooSmall,
        Error::TooManyRecords,
    ];
    // Exhaustive without a wildcard: a new variant fails to compile here until it is listed above.
    let covered = |e: &Error| match e {
        Error::ShortHeader { .. }
        | Error::Truncated
        | Error::ExtendedLabelType
        | Error::ReservedLabelType
        | Error::LabelTooLong
        | Error::EmptyLabel
        | Error::NameTooLong
        | Error::PointerSelf
        | Error::PointerForward
        | Error::PointerIntoHeader
        | Error::PointerOutOfBounds
        | Error::PointerLoop
        | Error::TooManyPointers
        | Error::CountsExceedMessage
        | Error::RdataLengthOverrun
        | Error::RdataLengthMismatch { .. }
        | Error::EmptyTxt
        | Error::CharStringTooLong
        | Error::RdataTooLong
        | Error::OptOwnerNotRoot
        | Error::MultipleOpt
        | Error::OptionOverrun
        | Error::TtlOutOfRange(_)
        | Error::TrailingData
        | Error::CapTooSmall
        | Error::TooManyRecords => (),
    };
    all.iter().for_each(covered);
    let mut seen = std::collections::BTreeSet::new();
    for e in &all {
        let text = e.to_string();
        assert!(!text.is_empty(), "{e:?}");
        assert_ne!(text, format!("{e:?}"), "Display is not Debug: {e:?}");
        assert!(seen.insert(text.clone()), "duplicate message {text:?}");
    }
    // Data-carrying variants show their data.
    assert!(
        Error::TtlOutOfRange(0x8000_0000)
            .to_string()
            .contains("2147483648")
    );
    assert!(
        Error::RdataLengthMismatch { rtype: 15 }
            .to_string()
            .contains("15")
    );
}
