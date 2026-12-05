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

#[test]
fn compress_read_hop_cap_exists() {
    // 200 pointers each aimed at the one before: 12: "a",0 ; then ptr->12, ptr->prev ...
    let mut m = vec![0u8; 12];
    m.extend_from_slice(&[1, b'a', 0]); // 12..15
    let mut prev = 12u16;
    let mut last = 0usize;
    for _ in 0..200 {
        last = m.len();
        m.extend_from_slice(&(0xC000 | prev).to_be_bytes());
        prev = u16::try_from(last).unwrap();
    }
    assert_eq!(Name::decode(&m, last, m.len()), Err(Error::TooManyPointers));
    // A short chain is fine.
    let short = m.len() - 2 * 195;
    assert!(Name::decode(&m, short, m.len()).is_ok());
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
fn compress_write_never_points_past_14_bits() {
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
