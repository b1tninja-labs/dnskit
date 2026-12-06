//! Hostile input: truncation, allocation bounds and pointer loops (rows hostile.truncate, hostile.alloc,
//! hostile.loops). The loop corpus follows the cases RFC 9267 section 2 describes, as byte arrays.

use dnskit::wire::{
    Class, EncodeOptions, Error, Header, Message, Name, Question, Rdata, Record, Soa, Ttl, Type,
};

fn n(s: &str) -> Name {
    Name::from_dotted(s).unwrap()
}

fn rich_message() -> Vec<u8> {
    let r = |rdata| Record {
        name: n("example.test"),
        class: Class::IN,
        ttl: Ttl::new(30).unwrap(),
        rdata,
    };
    let m = Message {
        questions: vec![Question {
            name: n("www.example.test"),
            qtype: Type::A,
            qclass: Class::IN,
        }],
        answers: vec![
            r(Rdata::Cname(n("a.example.test"))),
            r(Rdata::A([1, 2, 3, 4].into())),
            r(Rdata::Aaaa([0; 16].into())),
            r(Rdata::Mx {
                preference: 1,
                exchange: n("mx.example.test"),
            }),
        ],
        authority: vec![r(Rdata::Soa(Soa {
            mname: n("ns.example.test"),
            rname: n("h.example.test"),
            serial: 1,
            refresh: 2,
            retry: 3,
            expire: 4,
            minimum: 5,
        }))],
        additional: vec![
            r(Rdata::Txt(vec![b"hi".to_vec()])),
            r(Rdata::Unknown {
                rtype: Type(0xFF00),
                data: vec![9; 7],
            }),
            dnskit::wire::Edns {
                udp_payload: 1232,
                extended_rcode: 0,
                version: 0,
                flags: 0,
                options: vec![dnskit::wire::EdnsOption {
                    code: dnskit::wire::OptionCode::COOKIE,
                    data: vec![1; 8],
                }],
            }
            .to_record(),
        ],
        ..Message::default()
    };
    m.encode(&EncodeOptions::default()).unwrap().bytes
}

#[test]
fn truncate_every_prefix_of_a_valid_message_is_an_error() {
    let full = rich_message();
    assert!(Message::decode(&full).is_ok());
    let (_, name_end) = Name::decode(&full, 12, full.len()).unwrap();
    assert_eq!(name_end, 30);
    for len in 0..full.len() {
        let prefix = &full[..len];
        assert!(
            Message::decode(prefix).is_err(),
            "prefix of {len} octets decoded"
        );
        // The header and name parsers take every prefix without panicking, and answer exactly: a header needs 12
        // octets; the question name (18 octets from 12) is readable only when the limit covers all of it.
        assert_eq!(Header::decode(prefix).is_ok(), len >= 12, "header, {len}");
        assert_eq!(
            Name::decode(prefix, 12, prefix.len()).is_ok(),
            len >= name_end,
            "prefix name, {len}"
        );
        assert_eq!(
            Name::decode(&full, 12, len).is_ok(),
            len >= name_end,
            "window name, {len}"
        );
    }
}

#[test]
fn truncate_mutated_bytes_never_panic() {
    // Deterministic byte sweep: every position set to a few extreme values must return, Ok or Err.
    let full = rich_message();
    for i in 0..full.len() {
        for v in [0x00, 0x3F, 0x40, 0x80, 0xC0, 0xFF] {
            let mut m = full.clone();
            m[i] = v;
            let _ = Message::decode(&m);
        }
    }
}

#[test]
fn alloc_counts_are_checked_against_remaining_octets_first() {
    // 12-octet header claiming 65535 of everything and nothing behind it: must be refused, not allocated.
    let mut h = vec![0u8; 12];
    for b in &mut h[4..] {
        *b = 0xFF;
    }
    assert_eq!(Message::decode(&h), Err(Error::CountsExceedMessage));
    // Five octets per question: QDCOUNT 2 with room for one question (5 octets) is refused.
    let mut m = vec![0u8; 12];
    m[5] = 2;
    m.extend_from_slice(&[0, 0, 1, 0, 1]);
    assert_eq!(Message::decode(&m), Err(Error::CountsExceedMessage));
    m[5] = 1;
    assert!(Message::decode(&m).is_ok());
    // Eleven per record: ANCOUNT 1 with 10 octets behind the header is refused; with 11 it is parsed.
    let mut r = vec![0u8; 12];
    r[7] = 1;
    r.extend_from_slice(&[0, 0, 0xFF, 0, 1, 0, 0, 0, 0, 0]);
    assert_eq!(Message::decode(&r), Err(Error::CountsExceedMessage));
    r.push(0);
    assert!(Message::decode(&r).is_ok());
    // ARCOUNT counts too.
    let mut r = vec![0u8; 12];
    r[11] = 2;
    r.extend_from_slice(&[0; 21]);
    assert_eq!(Message::decode(&r), Err(Error::CountsExceedMessage));
}

#[test]
fn alloc_rdlength_is_checked_before_use() {
    let mut r = vec![0u8; 12];
    r[7] = 1;
    r.extend_from_slice(&[0, 0xFF, 0, 0, 1, 0, 0, 0, 0, 0xFF, 0xFF]); // RDLENGTH 65535, nothing follows
    assert_eq!(Message::decode(&r), Err(Error::RdataLengthOverrun));
}

fn header_with_question() -> Vec<u8> {
    let mut m = vec![0u8; 12];
    m[5] = 1;
    m
}

/// Decode the QNAME of a question whose name bytes are `name`, followed by QTYPE and QCLASS.
fn decode_qname(name: &[u8]) -> Result<Message, Error> {
    let mut m = header_with_question();
    m.extend_from_slice(name);
    m.extend_from_slice(&[0, 1, 0, 1]);
    Message::decode(&m)
}

#[test]
fn loops_self_pointer() {
    assert_eq!(decode_qname(&[0xC0, 12]).unwrap_err(), Error::PointerSelf);
}

#[test]
fn loops_forward_pointer() {
    assert_eq!(
        decode_qname(&[0xC0, 14, 0, 0]).unwrap_err(),
        Error::PointerForward
    );
}

#[test]
fn loops_pointer_into_header() {
    for target in [0u8, 6, 11] {
        assert_eq!(
            decode_qname(&[1, b'a', 0xC0, target]).unwrap_err(),
            Error::PointerIntoHeader,
            "target {target}"
        );
    }
}

#[test]
fn loops_two_name_cycle_is_refused_at_its_forward_edge() {
    // Name A at 12: "x" then pointer to 17; name B at 17: "y" then pointer to 12. Each is the other's suffix.
    let mut m = header_with_question();
    m[5] = 2;
    m.extend_from_slice(&[1, b'x', 0xC0, 17, 0]); // 12..17: A (plus padding octet)
    m.extend_from_slice(&[1, b'y', 0xC0, 12]); // 17..21: B
    m.extend_from_slice(&[0, 1, 0, 1]);
    // Decoding either name fails in bounded time; the forward edge is what is refused.
    assert_eq!(Name::decode(&m, 12, m.len()), Err(Error::PointerForward));
    assert_eq!(Name::decode(&m, 17, m.len()), Err(Error::PointerForward));
    assert!(Message::decode(&m).is_err());
}

#[test]
fn loops_deep_chain() {
    let mut m = header_with_question();
    m.extend_from_slice(&[1, b'a', 0]); // 12..15
    let mut prev = 12u16;
    let mut last = 0usize;
    for _ in 0..300 {
        last = m.len();
        m.extend_from_slice(&(0xC000 | prev).to_be_bytes());
        prev = u16::try_from(last).unwrap();
    }
    assert_eq!(Name::decode(&m, last, m.len()), Err(Error::TooManyPointers));
}

#[test]
fn loops_max_offset_past_short_datagram() {
    assert_eq!(
        decode_qname(&[0xFF, 0xFF]).unwrap_err(),
        Error::PointerOutOfBounds
    );
    assert_eq!(
        decode_qname(&[0xC0, 0x7F]).unwrap_err(),
        Error::PointerOutOfBounds
    );
}

#[test]
fn loops_expansion_past_255() {
    // Five 63-octet labels reached through pointers: 5 * 64 + 1 > 255.
    let mut m = header_with_question();
    let mut prev: Option<usize> = None;
    let mut last = 0;
    for i in 0..5u8 {
        last = m.len();
        m.push(63);
        m.extend(vec![b'a' + i; 63]);
        match prev {
            None => m.push(0),
            Some(p) => m.extend_from_slice(&(0xC000 | u16::try_from(p).unwrap()).to_be_bytes()),
        }
        prev = Some(last);
    }
    assert_eq!(Name::decode(&m, last, m.len()), Err(Error::NameTooLong));
    // Four labels (4 * 64 + 1 = 257 > 255) too, and three is fine (193).
    let third = 12 + 64 + 1 + (64 + 2);
    assert!(Name::decode(&m, third, m.len()).is_ok());
}

#[test]
fn loops_reserved_label_types_inside_messages() {
    assert_eq!(
        decode_qname(&[0x40, 0]).unwrap_err(),
        Error::ExtendedLabelType
    );
    assert_eq!(
        decode_qname(&[0x80, 0]).unwrap_err(),
        Error::ReservedLabelType
    );
}

#[test]
fn loops_rdata_pointer_past_the_message_is_out_of_bounds() {
    // An NS RDATA whose name is a pointer to offset 0x30, past this 25-octet message.
    let mut m = vec![0u8; 12];
    m[7] = 1;
    m.extend_from_slice(&[0, 0, 2, 0, 1, 0, 0, 0, 1, 0, 2, 0xC0, 0x30]);
    assert_eq!(m.len(), 25);
    assert_eq!(Message::decode(&m), Err(Error::PointerOutOfBounds));
}

/// Two records: an NS whose RDATA is the two octets `rdata`, then an A record starting at offset 25 (owner root).
fn ns_then_a(rdata: [u8; 2]) -> Vec<u8> {
    let mut m = vec![0u8; 12];
    m[7] = 2;
    m.extend_from_slice(&[0, 0, 2, 0, 1, 0, 0, 0, 1, 0, 2]); // owner root, NS, IN, TTL 1, RDLENGTH 2: 12..23
    m.extend_from_slice(&rdata); // 23..25
    m.extend_from_slice(&[0, 0, 1, 0, 1, 0, 0, 0, 1, 0, 4, 1, 2, 3, 4]); // 25..: A record
    m
}

#[test]
fn loops_rdata_pointer_into_a_later_record_is_refused_as_forward() {
    // Offset 25 exists (it is the second record's owner), so this is a forward pointer, not an out-of-bounds one.
    assert_eq!(
        Message::decode(&ns_then_a([0xC0, 25])),
        Err(Error::PointerForward)
    );
    // A pointer at the start of its own RDATA window, aimed at itself.
    assert_eq!(
        Message::decode(&ns_then_a([0xC0, 23])),
        Err(Error::PointerSelf)
    );
    // Control: the same shape with a root name (RDLENGTH 1) decodes.
    let mut m = ns_then_a([0, 0]);
    m[22] = 1; // RDLENGTH 1
    m.remove(24);
    assert!(Message::decode(&m).is_ok());
}

#[test]
fn rdata_window_stops_names_at_the_window_end() {
    // Octets after the RDATA window must never be read as part of a name inside it. Each case has a name that
    // would complete only by reading past RDLENGTH; the answer is Truncated, not a length mismatch.
    // NS with RDLENGTH 2 = [1, 'a'], the terminator 0 sits outside the window (it is the next record's owner).
    let mut m = vec![0u8; 12];
    m[7] = 2;
    m.extend_from_slice(&[0, 0, 2, 0, 1, 0, 0, 0, 1, 0, 2, 1, b'a']);
    m.extend_from_slice(&[0, 0, 1, 0, 1, 0, 0, 0, 1, 0, 4, 1, 2, 3, 4]);
    assert_eq!(Message::decode(&m), Err(Error::Truncated));
    // Control: RDLENGTH 3 holds the whole name.
    m[22] = 3;
    m.insert(25, 0);
    assert!(Message::decode(&m).is_ok(), "{m:?}");
}

#[test]
fn rdata_window_cuts_a_compression_pointer_in_half() {
    // Question "a." at 12..15 (+4). An NS record whose RDLENGTH 1 holds only the first octet of a pointer to it;
    // the pointer's second octet is outside the window (it is the next byte of the message).
    let mut m = vec![0u8; 12];
    m[5] = 1;
    m[7] = 1;
    m.extend_from_slice(&[1, b'a', 0, 0, 1, 0, 1]); // question 12..19
    m.extend_from_slice(&[0xC0, 12, 0, 2, 0, 1, 0, 0, 0, 1, 0, 1, 0xC0]); // owner ptr, NS, IN, TTL, RDLENGTH 1, 0xC0
    m.push(12); // the octet outside the window
    assert_eq!(Message::decode(&m), Err(Error::Truncated));
}

#[test]
fn rdata_names_ending_exactly_at_the_window_end_decode() {
    // MX and SOA whose last name ends on the final octet of RDLENGTH, with another record behind: no spill, no error.
    let rec = |rdata| Record {
        name: n("example.test"),
        class: Class::IN,
        ttl: Ttl::new(30).unwrap(),
        rdata,
    };
    let m = Message {
        answers: vec![
            rec(Rdata::Mx {
                preference: 5,
                exchange: n("mx.example.test"),
            }),
            rec(Rdata::Soa(Soa {
                mname: n("ns.example.test"),
                rname: n("h.example.test"),
                serial: 1,
                refresh: 2,
                retry: 3,
                expire: 4,
                minimum: 5,
            })),
            rec(Rdata::A([1, 2, 3, 4].into())),
        ],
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
        assert_eq!(Message::decode(&bytes).unwrap(), m, "compress {compress}");
    }
}
