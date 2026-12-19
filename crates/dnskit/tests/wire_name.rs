//! Names: labels, limits, case, compression read and write (rows dns.name.*).

use dnskit::wire::{
    Class, EncodeOptions, Error, Message, Name, Question, Rdata, Record, Ttl, Type,
};
use std::collections::BTreeMap;

fn n(s: &str) -> Name {
    Name::from_dotted(s).unwrap()
}

#[test]
fn labels_reject_reserved_types() {
    // RFC 1035 4.1.4: top bits 10 and 01 are reserved; RFC 6891 5 deprecates 01 (extended labels).
    let mut m = vec![0u8; 12];
    m.extend_from_slice(&[0x80, 0x00]);
    assert_eq!(Name::decode(&m, 12, m.len()), Err(Error::ReservedLabelType));
    m[12] = 0x41;
    assert_eq!(Name::decode(&m, 12, m.len()), Err(Error::ExtendedLabelType));
}

#[test]
fn labels_decode_plain_and_terminator() {
    // RFC 1035 4.1.2: length-prefixed labels, zero terminator.
    let mut m = vec![0u8; 12];
    m.extend_from_slice(b"\x03www\x07example\x04test\x00");
    let (name, next) = Name::decode(&m, 12, m.len()).unwrap();
    assert_eq!(next, m.len());
    assert_eq!(
        name.labels().collect::<Vec<_>>(),
        [&b"www"[..], b"example", b"test"]
    );
    assert_eq!(name.to_string(), "www.example.test.");
}

#[test]
fn limits_label_63_ok_64_rejected() {
    // RFC 1035 2.3.4: labels 63 octets or less.
    assert!(Name::from_labels([vec![b'a'; 63]]).is_ok());
    assert_eq!(
        Name::from_labels([vec![b'a'; 64]]),
        Err(Error::LabelTooLong)
    );
    assert_eq!(Name::from_labels([&b""[..]]), Err(Error::EmptyLabel));
}

#[test]
fn limits_name_255_ok_256_rejected() {
    // 3 labels of 63 (64 each = 192) + one of 61 (62) + zero = 255.
    let ok = Name::from_labels([
        vec![b'a'; 63],
        vec![b'b'; 63],
        vec![b'c'; 63],
        vec![b'd'; 61],
    ])
    .unwrap();
    assert_eq!(ok.wire_len(), 255);
    let bad = Name::from_labels([
        vec![b'a'; 63],
        vec![b'b'; 63],
        vec![b'c'; 63],
        vec![b'd'; 62],
    ]);
    assert_eq!(bad, Err(Error::NameTooLong));
}

#[test]
#[allow(clippy::many_single_char_names)]
fn limits_apply_to_expanded_name_on_decode() {
    // RFC 2181 11 / RFC 1035 2.3.4. Build 4 x 63-octet-label names chained through pointers: the expansion is > 255.
    let mut m = vec![0u8; 12];
    let l = |c: u8| {
        let mut v = vec![63];
        v.extend(vec![c; 63]);
        v
    };
    let a = m.len();
    m.extend(l(b'a'));
    m.push(0);
    let b = m.len();
    m.extend(l(b'b'));
    m.extend_from_slice(&(0xC000u16 | u16::try_from(a).unwrap()).to_be_bytes());
    let c = m.len();
    m.extend(l(b'c'));
    m.extend_from_slice(&(0xC000u16 | u16::try_from(b).unwrap()).to_be_bytes());
    let d = m.len();
    m.extend(l(b'd'));
    m.extend_from_slice(&(0xC000u16 | u16::try_from(c).unwrap()).to_be_bytes());
    let e = m.len();
    m.extend(l(b'e'));
    m.extend_from_slice(&(0xC000u16 | u16::try_from(d).unwrap()).to_be_bytes());
    // c expands to 3*64 + 1 = 193: fine. e expands to 5*64+1: too long.
    assert!(Name::decode(&m, c, m.len()).is_ok());
    assert_eq!(Name::decode(&m, e, m.len()), Err(Error::NameTooLong));
}

#[test]
fn limits_binary_labels_round_trip() {
    // RFC 2181 11: any octet value in a label, dots and underscores and high bits included.
    let name = Name::from_labels([&b"_sip"[..], b"a.b", &[0xff, 0x00, 0x80]]).unwrap();
    let q = Message {
        questions: vec![Question {
            name: name.clone(),
            qtype: Type::A,
            qclass: Class::IN,
        }],
        ..Message::default()
    };
    let bytes = q.encode(&EncodeOptions::default()).unwrap().bytes;
    let back = Message::decode(&bytes).unwrap();
    assert!(back.questions[0].name.exact_eq(&name));
    assert_eq!(back.questions[0].name.labels().nth(1), Some(&b"a.b"[..]));
}

#[test]
fn case_folds_ascii_only_and_preserves() {
    // RFC 4343 3, 4.
    assert_eq!(n("WWW.Example.TEST"), n("www.example.test"));
    assert!(!n("WWW.Example.TEST").exact_eq(&n("www.example.test")));
    // Non-ASCII bytes are not folded: 0xC9 (E-acute in Latin-1) != 0xE9.
    let upper = Name::from_labels([&[0xC9u8][..]]).unwrap();
    let lower = Name::from_labels([&[0xE9u8][..]]).unwrap();
    assert_ne!(upper, lower);
    // '@' (0x40) and '`' (0x60) bracket the letters and must not fold together.
    assert_ne!(
        Name::from_labels([&b"@"[..]]).unwrap(),
        Name::from_labels([&b"`"[..]]).unwrap()
    );
    // Ordered map keys respect folding.
    let mut m = BTreeMap::new();
    m.insert(n("Example.test"), 1);
    assert_eq!(m.get(&n("EXAMPLE.TEST")), Some(&1));
    // Case survives encode/decode.
    let bytes = Message {
        questions: vec![Question {
            name: n("WwW.ExAmPlE.test"),
            qtype: Type::A,
            qclass: Class::IN,
        }],
        ..Message::default()
    }
    .encode(&EncodeOptions::default())
    .unwrap()
    .bytes;
    assert_eq!(&bytes[13..16], b"WwW");
}

fn p(s: &str) -> Name {
    Name::from_presentation(s).unwrap()
}

#[test]
fn canonical_order_is_the_rfc4034_section_6_1_list() {
    let sorted = [
        "example",
        "a.example",
        "yljkjljk.a.example",
        "Z.a.example",
        "zABC.a.EXAMPLE",
        "z.example",
        "\\001.z.example",
        "*.z.example",
        "\\200.z.example",
    ];
    let names: Vec<Name> = sorted.iter().map(|s| p(s)).collect();
    for (i, a) in names.iter().enumerate() {
        for (j, b) in names.iter().enumerate() {
            assert_eq!(a.canonical_cmp(b), i.cmp(&j), "{a} against {b}");
        }
    }
    // Sorting any permutation gives the list back.
    let mut reversed: Vec<Name> = names.iter().rev().cloned().collect();
    reversed.sort_by(Name::canonical_cmp);
    assert!(reversed.iter().zip(&names).all(|(a, b)| a.exact_eq(b)));
}

#[test]
fn canonical_order_folds_case_and_puts_the_root_first() {
    use std::cmp::Ordering::{Equal, Greater, Less};
    assert_eq!(
        p("WWW.Example.TEST").canonical_cmp(&p("www.example.test")),
        Equal
    );
    assert_eq!(Name::root().canonical_cmp(&Name::root()), Equal);
    assert_eq!(Name::root().canonical_cmp(&p("a")), Less);
    assert_eq!(p("a").canonical_cmp(&Name::root()), Greater);
    // Only ASCII letters fold: '@' (0x40) and '`' (0x60) bracket them, and Z (0x5A) is z, above '`'.
    assert_eq!(p("Z").canonical_cmp(&p("`")), Greater);
    assert_eq!(p("Z").canonical_cmp(&p("@")), Greater);
    assert_eq!(p("\\200").canonical_cmp(&p("\\255")), Less);
}

#[test]
fn canonical_order_differs_from_the_ord_of_name() {
    // Ord compares the wire form from its first octet; the canonical order starts at the root.
    let (a, b) = (n("z.a"), n("b"));
    assert_eq!(a.canonical_cmp(&b), std::cmp::Ordering::Less);
    assert_eq!(a.cmp(&b), std::cmp::Ordering::Greater);
}

#[test]
fn compress_read_follows_backward_pointer() {
    // RFC 1035 4.1.4: pointer to a prior occurrence. Name "a.test" at 12, "b" + ptr(12) at 20.
    let mut m = vec![0u8; 12];
    m.extend_from_slice(b"\x01a\x04test\x00"); // 12..20
    m.extend_from_slice(&[1, b'b', 0xC0, 12]); // 20..24
    let (name, next) = Name::decode(&m, 20, m.len()).unwrap();
    assert_eq!(name.to_string(), "b.a.test.");
    assert_eq!(next, 24, "the returned offset is past the first pointer");
}

fn msg_with(tail: &[u8]) -> Vec<u8> {
    let mut m = vec![0u8; 12];
    m.extend_from_slice(tail);
    m
}

#[test]
fn compress_read_rejects_each_bad_pointer_distinctly() {
    // Self pointer at 12.
    let m = msg_with(&[0xC0, 12]);
    assert_eq!(Name::decode(&m, 12, m.len()), Err(Error::PointerSelf));
    // Forward pointer: at 12 pointing to 14.
    let m = msg_with(&[0xC0, 14, 0, 0]);
    assert_eq!(Name::decode(&m, 12, m.len()), Err(Error::PointerForward));
    // Into the header: name at 12 is "a" then pointer to 4.
    let m = msg_with(&[1, b'a', 0xC0, 4]);
    assert_eq!(Name::decode(&m, 12, m.len()), Err(Error::PointerIntoHeader));
    // Past the datagram.
    let m = msg_with(&[0xC0, 0xFF, 0, 0]);
    assert_eq!(
        Name::decode(&m, 12, m.len()),
        Err(Error::PointerOutOfBounds)
    );
    // Truncated pointer (one octet).
    let m = msg_with(&[0xC0]);
    assert_eq!(Name::decode(&m, 12, m.len()), Err(Error::Truncated));
}

#[test]
fn compress_read_chain_cannot_loop_even_with_each_pointer_lowering() {
    // Pointer at 30 targets 25, whose labels run on to the pointer at 30 again. Each pointer is "strictly lower than
    // its own position", yet it loops; the read-bound rule catches it.
    let mut m = vec![0u8; 12];
    m.extend_from_slice(&[0u8; 13]); // 12..25 filler (never read)
    m.extend_from_slice(&[4, b'x', b'y', b'z', b'w']); // 25..30
    m.extend_from_slice(&[0xC0, 25]); // 30..32: pointer to 25
    assert_eq!(Name::decode(&m, 25, m.len()), Err(Error::PointerLoop));
}

/// A message whose name "a" sits at 12 and is followed by `count` pointers, each aimed at the one before it (the
/// first at the name). Returns the message and the offset of pointer number `k` (1-based): decoding from there takes
/// exactly `k` hops, because hops run downward through the chain.
fn pointer_chain(count: usize) -> (Vec<u8>, impl Fn(usize) -> usize) {
    let mut m = vec![0u8; 12];
    m.extend_from_slice(&[1, b'a', 0]); // 12..15
    let mut prev = 12u16;
    for _ in 0..count {
        let at = m.len();
        m.extend_from_slice(&(0xC000 | prev).to_be_bytes());
        prev = u16::try_from(at).unwrap();
    }
    (m, |k| 15 + 2 * (k - 1))
}

#[test]
fn compress_read_hop_cap_is_exactly_127() {
    // The decoder's cap is 127 hops (the most a legitimate name can need: at most 127 labels). 127 hops decode,
    // 128 are refused; a larger cap (or none) fails the second assertion.
    let (m, at) = pointer_chain(130);
    for k in [1, 2, 64, 126, 127] {
        let (name, next) = Name::decode(&m, at(k), m.len()).unwrap();
        assert_eq!(name.to_string(), "a.", "{k} hops");
        assert_eq!(next, at(k) + 2);
    }
    for k in [128, 129, 130] {
        assert_eq!(
            Name::decode(&m, at(k), m.len()),
            Err(Error::TooManyPointers),
            "{k} hops"
        );
    }
}

/// Raw wire bytes of a name made of labels filled with the given letters, each `len` octets, terminated by zero.
fn labels_of(parts: &[(u8, usize)]) -> Vec<u8> {
    let mut v = Vec::new();
    for &(c, len) in parts {
        v.push(u8::try_from(len).unwrap());
        v.extend(std::iter::repeat_n(c, len));
    }
    v
}

#[test]
fn limits_decode_255_ok_256_rejected_direct() {
    // RFC 1035 2.3.4: 255 octets of wire form (length octets and the terminating zero included) is the longest name.
    let mut m = vec![0u8; 12];
    m.extend(labels_of(&[(b'a', 63), (b'b', 63), (b'c', 63), (b'd', 61)]));
    m.push(0);
    let (name, next) = Name::decode(&m, 12, m.len()).unwrap();
    assert_eq!(name.wire_len(), 255);
    assert_eq!(next, m.len());
    // A whole message carrying it also decodes.
    let mut q = vec![0u8; 12];
    q[5] = 1;
    q.extend_from_slice(&m[12..]);
    q.extend_from_slice(&[0, 1, 0, 1]);
    assert_eq!(
        Message::decode(&q).unwrap().questions[0].name.wire_len(),
        255
    );
    // One more octet in the last label: 256.
    let mut m = vec![0u8; 12];
    m.extend(labels_of(&[(b'a', 63), (b'b', 63), (b'c', 63), (b'd', 62)]));
    m.push(0);
    assert_eq!(Name::decode(&m, 12, m.len()), Err(Error::NameTooLong));
    q.truncate(12);
    q.extend_from_slice(&m[12..]);
    q.extend_from_slice(&[0, 1, 0, 1]);
    assert_eq!(Message::decode(&q), Err(Error::NameTooLong));
}

#[test]
fn limits_decode_255_ok_256_rejected_through_compression() {
    // The limit applies to the expanded name. Tail at 12: two 63-octet labels (129 octets). "mid" adds one label and a
    // pointer (193 expanded). A last label of 61 gives exactly 255, one of 62 gives 256.
    let mut m = vec![0u8; 12];
    m.extend(labels_of(&[(b'a', 63), (b'b', 63)]));
    m.push(0);
    let mid = m.len();
    m.extend(labels_of(&[(b'c', 63)]));
    m.extend_from_slice(&(0xC000 | 0x000Cu16).to_be_bytes());
    let ok = m.len();
    m.extend(labels_of(&[(b'd', 61)]));
    m.extend_from_slice(&(0xC000 | u16::try_from(mid).unwrap()).to_be_bytes());
    let bad = m.len();
    m.extend(labels_of(&[(b'd', 62)]));
    m.extend_from_slice(&(0xC000 | u16::try_from(mid).unwrap()).to_be_bytes());
    assert_eq!(Name::decode(&m, mid, m.len()).unwrap().0.wire_len(), 193);
    let (name, next) = Name::decode(&m, ok, m.len()).unwrap();
    assert_eq!(name.wire_len(), 255);
    assert_eq!(next, ok + 62 + 2);
    assert_eq!(Name::decode(&m, bad, m.len()), Err(Error::NameTooLong));
}

#[test]
fn compress_write_never_points_past_14_bits() {
    // Names first written at offset >= 16384 get no pointer entry. With the first "far.test" at exactly 0x3fff the
    // second is a pointer to it; at 0x4000 and 0x4001 the offset does not fit in 14 bits, so it is written in full.
    // (Offset 0x4000 masked to 14 bits is 0, a pointer into the header, which the decoder refuses.)
    let record_len = 10 + 10 + 4; // owner "far.test" (10), type/class/ttl/rdlen (10), RDATA (4)
    for (first, pointer) in [
        (0x3ffeusize, true),
        (0x3fff, true),
        (0x4000, false),
        (0x4001, false),
    ] {
        // Header (12) + filler owner root (1) + fixed fields (10) + data = `first`.
        let data_len = first - 23;
        let filler = Record {
            name: Name::root(),
            class: Class::IN,
            ttl: Ttl::new(1).unwrap(),
            rdata: Rdata::Unknown {
                rtype: Type(65280),
                data: vec![0; data_len],
            },
        };
        let probe = || Record {
            name: n("far.test"),
            class: Class::IN,
            ttl: Ttl::new(1).unwrap(),
            rdata: Rdata::A([1, 2, 3, 4].into()),
        };
        let m = Message {
            answers: vec![filler, probe(), probe()],
            ..Message::default()
        };
        let bytes = m.encode(&EncodeOptions::default()).unwrap().bytes;
        let full = b"\x03far\x04test\x00";
        assert_eq!(&bytes[first..first + 10], full, "first copy at {first:#x}");
        let second = first + record_len;
        if pointer {
            let want = (0xC000u16 | u16::try_from(first).unwrap()).to_be_bytes();
            assert_eq!(&bytes[second..second + 2], &want, "pointer at {first:#x}");
            assert_eq!(bytes.len(), second + 2 + 14);
        } else {
            assert_eq!(&bytes[second..second + 10], full, "full copy at {first:#x}");
            assert_eq!(bytes.len(), second + 10 + 14);
        }
        let back = Message::decode(&bytes).unwrap();
        assert_eq!(back.answers[1].name, n("far.test"));
        assert_eq!(back.answers[2].name, n("far.test"));
        assert_eq!(back, m, "round trip at {first:#x}");
    }
}

#[test]
fn compress_write_points_at_first_occurrence() {
    // RFC 1035 4.1.4: second "www.example.test" becomes a pointer to the first (offset 12); the suffix of another name
    // points into the middle of it.
    let rec = |owner: &str| Record {
        name: n(owner),
        class: Class::IN,
        ttl: Ttl::new(60).unwrap(),
        rdata: Rdata::A([192, 0, 2, 1].into()),
    };
    let m = Message {
        questions: vec![Question {
            name: n("www.example.test"),
            qtype: Type::A,
            qclass: Class::IN,
        }],
        answers: vec![rec("WWW.EXAMPLE.TEST"), rec("mail.example.test")],
        ..Message::default()
    };
    let on = m.encode(&EncodeOptions::default()).unwrap().bytes;
    // question: 12 + 18 + 4 = 34; first answer name is a pointer c0 0c.
    assert_eq!(&on[34..36], &[0xC0, 0x0C]);
    // second answer owner: 4mail then pointer to "example.test" (offset 12 + 4 = 16).
    let second = 36 + 10 + 4;
    assert_eq!(
        &on[second..second + 7],
        &[4, b'm', b'a', b'i', b'l', 0xC0, 16]
    );
    let off = m
        .encode(&EncodeOptions {
            compress: false,
            max_size: None,
        })
        .unwrap()
        .bytes;
    assert!(on.len() < off.len());
    // Both decode to identical names (case-insensitively; the compressed one adopts the first occurrence's case).
    for bytes in [&on, &off] {
        let back = Message::decode(bytes).unwrap();
        assert_eq!(back.answers[0].name, n("www.example.test"));
        assert_eq!(back.answers[1].name, n("mail.example.test"));
    }
    assert_eq!(Message::decode(&off).unwrap(), {
        let mut x = m.clone();
        x.answers[0].name = n("WWW.EXAMPLE.TEST");
        x
    });
}

#[test]
fn compress_write_far_names_are_written_in_full() {
    // Names first written at offset >= 16384 get no pointer entry. Fill with TXT records to push offsets past 0x4000.
    let filler = Record {
        name: Name::root(),
        class: Class::IN,
        ttl: Ttl::new(1).unwrap(),
        rdata: Rdata::Unknown {
            rtype: Type(65280),
            data: vec![0; 60000],
        },
    };
    let probe = |o: &str| Record {
        name: n(o),
        class: Class::IN,
        ttl: Ttl::new(1).unwrap(),
        rdata: Rdata::A([1, 2, 3, 4].into()),
    };
    let m = Message {
        answers: vec![filler, probe("far.test"), probe("far.test")],
        ..Message::default()
    };
    let bytes = m.encode(&EncodeOptions::default()).unwrap().bytes;
    // The first "far.test" is at an offset > 0x3fff, so the second must be written in full, not as a pointer.
    let back = Message::decode(&bytes).unwrap();
    assert_eq!(back.answers[2].name, n("far.test"));
    let full = b"\x03far\x04test\x00";
    let hits = bytes.windows(full.len()).filter(|w| *w == full).count();
    assert_eq!(hits, 2);
}

#[test]
fn case_is_preserved_byte_for_byte_uncompressed_and_adopted_when_compressed() {
    // Uncompressed: every name keeps its own case, on the wire and after decode.
    let rec = |owner: &str, rdata| Record {
        name: n(owner),
        class: Class::IN,
        ttl: Ttl::new(60).unwrap(),
        rdata,
    };
    let m = Message {
        questions: vec![Question {
            name: n("www.example.test"),
            qtype: Type::A,
            qclass: Class::IN,
        }],
        answers: vec![
            rec("WWW.EXAMPLE.TEST", Rdata::Ns(n("NS.Example.TEST"))),
            rec("Www.Example.Test", Rdata::A([1, 2, 3, 4].into())),
        ],
        ..Message::default()
    };
    let off = m
        .encode(&EncodeOptions {
            compress: false,
            max_size: None,
        })
        .unwrap()
        .bytes;
    for needle in [
        &b"\x03WWW\x07EXAMPLE\x04TEST\x00"[..],
        b"\x03Www\x07Example\x04Test\x00",
        b"\x02NS\x07Example\x04TEST\x00",
        b"\x03www\x07example\x04test\x00",
    ] {
        assert!(off.windows(needle.len()).any(|w| w == needle), "{needle:?}");
    }
    let back = Message::decode(&off).unwrap();
    assert!(back.questions[0].name.exact_eq(&m.questions[0].name));
    assert!(back.answers[0].name.exact_eq(&m.answers[0].name));
    assert!(back.answers[1].name.exact_eq(&m.answers[1].name));
    let Rdata::Ns(ns) = &back.answers[0].rdata else {
        panic!("not NS");
    };
    assert!(ns.exact_eq(&n("NS.Example.TEST")));

    // Compressed: a later name equal to an earlier one except for case is written as a pointer, so decoding gives it
    // the earlier occurrence's case (documented, dns.name.compress-write); the first occurrence keeps its own.
    let on = m.encode(&EncodeOptions::default()).unwrap().bytes;
    assert_eq!(&on[34..36], &[0xC0, 0x0C]);
    assert!(!on.windows(3).any(|w| w == b"WWW" || w == b"Www"));
    let back = Message::decode(&on).unwrap();
    assert!(back.questions[0].name.exact_eq(&n("www.example.test")));
    assert!(back.answers[0].name.exact_eq(&n("www.example.test")));
    assert!(!back.answers[0].name.exact_eq(&m.answers[0].name));
    assert!(back.answers[1].name.exact_eq(&n("www.example.test")));
    // The first occurrence is never rewritten: a differently-cased question keeps its case and the answer adopts it.
    let m2 = Message {
        questions: vec![Question {
            name: n("WWW.Example.TEST"),
            qtype: Type::A,
            qclass: Class::IN,
        }],
        answers: vec![rec("www.example.test", Rdata::A([1, 2, 3, 4].into()))],
        ..Message::default()
    };
    let bytes = m2.encode(&EncodeOptions::default()).unwrap().bytes;
    let back = Message::decode(&bytes).unwrap();
    assert!(back.questions[0].name.exact_eq(&n("WWW.Example.TEST")));
    assert!(back.answers[0].name.exact_eq(&n("WWW.Example.TEST")));
}

#[test]
fn display_escapes_the_master_file_specials() {
    // RFC 1035 5.1: `;` starts a comment, parentheses group lines and `"` opens a string, so each is quoted with a
    // backslash; a leading `$` would start a control entry.
    let name = Name::from_labels([
        b"a;b".to_vec(),
        b"(c)".to_vec(),
        b"\"d\"".to_vec(),
        b"test".to_vec(),
    ])
    .unwrap();
    assert_eq!(name.to_string(), "a\\;b.\\(c\\).\\\"d\\\".test.");
    let name = Name::from_labels([b"$x".to_vec(), b"y$".to_vec()]).unwrap();
    assert_eq!(name.to_string(), "\\$x.y$.");
    assert_eq!(Name::from_presentation(&name.to_string()).unwrap(), name);
}

/// A fixed-seed xorshift64*, so the "random" names are the same on every run and no dependency is needed.
struct Xorshift(u64);

impl Xorshift {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    /// Bytes biased toward the ones the presentation form has to quote.
    fn byte(&mut self) -> u8 {
        const AWKWARD: &[u8] = b".\\;()\"$@ \t\r\n\x00\x7f\x80\xff\x1f";
        if self.below(3) == 0 {
            AWKWARD[usize::try_from(self.below(AWKWARD.len() as u64)).unwrap()]
        } else {
            u8::try_from(self.below(256)).unwrap()
        }
    }

    fn label(&mut self, max: u64) -> Vec<u8> {
        let len = 1 + self.below(max);
        (0..len).map(|_| self.byte()).collect()
    }
}

#[test]
fn display_reads_back_through_presentation_for_random_labels() {
    // RFC 1035 5.1 / RFC 4343 2.1: whatever octets a label holds, the written form names the same label.
    let mut rng = Xorshift(0x9E37_79B9_7F4A_7C15);
    for _ in 0..2000 {
        let count = 1 + rng.below(4);
        let labels: Vec<Vec<u8>> = (0..count).map(|_| rng.label(20)).collect();
        let name = Name::from_labels(&labels).unwrap();
        let text = name.to_string();
        let back = Name::from_presentation(&text).unwrap_or_else(|e| panic!("{text:?}: {e}"));
        assert_eq!(back.as_wire(), name.as_wire(), "{text:?}");
        // The written form carries no raw byte a master file would split on or drop.
        assert!(text.bytes().all(|b| (0x21..=0x7e).contains(&b)), "{text:?}");
    }
}

#[test]
fn display_reads_back_as_a_zone_owner_for_random_labels() {
    use dnskit::zone::text::parse;
    let mut rng = Xorshift(0x0123_4567_89AB_CDEF);
    for _ in 0..500 {
        let count = 1 + rng.below(3);
        let mut labels: Vec<Vec<u8>> = (0..count).map(|_| rng.label(12)).collect();
        labels.push(b"z".to_vec());
        labels.push(b"test".to_vec());
        let owner = Name::from_labels(&labels).unwrap();
        let text = format!("$ORIGIN z.test.\n$TTL 60\n@ SOA n h 1 2 3 4 5\n{owner} A 192.0.2.1\n");
        let zone = parse(text.as_bytes()).unwrap_or_else(|e| panic!("{owner}: {e}"));
        let node = zone.node(&owner).unwrap_or_else(|| panic!("{owner}"));
        // The case and every octet come back as written.
        assert_eq!(node.name().as_wire(), owner.as_wire(), "{owner}");
        assert!(node.rrset(Type::A).is_some(), "{owner}");
    }
}

#[test]
fn display_quotes_a_control_byte_and_reads_it_back() {
    let name = Name::from_labels([b"a\x00b".as_slice(), b"\x1f", b"\x7f\n", b"test"]).unwrap();
    assert_eq!(name.to_string(), "a\\000b.\\031.\\127\\010.test.");
    let back = Name::from_presentation(&name.to_string()).unwrap();
    assert_eq!(back.as_wire(), name.as_wire());
}

#[test]
fn display_of_the_edge_names_reads_back() {
    // The root is the empty name and writes as ".".
    assert_eq!(Name::root().to_string(), ".");
    assert!(Name::from_presentation(".").unwrap().is_root());
    assert!(Name::from_presentation("").unwrap().is_root());
    // A first label that is a single awkward byte.
    for byte in [b'$', b'@', b' ', b'.', b'\\', 0, 0xff] {
        let name = Name::from_labels([[byte].as_slice(), b"test"]).unwrap();
        let back = Name::from_presentation(&name.to_string()).unwrap();
        assert_eq!(back.as_wire(), name.as_wire(), "{name}");
    }
    // The longest label and the longest name, every byte needing a quote.
    let long =
        Name::from_labels([vec![b'.'; 63], vec![0xff; 63], vec![b'\\'; 63], vec![0; 61]]).unwrap();
    assert_eq!(long.wire_len(), 255);
    let back = Name::from_presentation(&long.to_string()).unwrap();
    assert_eq!(back.as_wire(), long.as_wire());
}
