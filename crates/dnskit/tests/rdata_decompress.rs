//! ROADMAP `dns.rdata.decompress`: names inside the RDATA of the types RFC 3597 4 says a receiver SHOULD decompress
//! (RP, AFSDB, RT, SIG, PX, NXT, NAPTR, SRV) are expanded on receipt and are never sent or stored compressed.

use dnskit::wire::{EncodeOptions, Error, Message, Name, Question, Rdata, Soa, Type};
use dnskit::zone::{Zone, ZoneErrorKind};

fn n(s: &str) -> Name {
    Name::from_dotted(s).unwrap()
}

/// `example.test` in wire form, which is also the question name at offset 12 of [`message`].
const EXAMPLE: &[u8] = b"\x07example\x04test\x00";
/// A pointer to the question name.
const PTR: &[u8] = &[0xC0, 0x0C];
/// `foo` followed by a pointer to the question name.
const FOO_PTR: &[u8] = b"\x03foo\xC0\x0C";
const FOO: &[u8] = b"\x03foo\x07example\x04test\x00";

/// A response to `example.test` A with one answer of type `rtype`, its owner a pointer to the question.
fn message(rtype: u16, rdata: &[u8]) -> Vec<u8> {
    let mut m = vec![0, 1, 0x80, 0, 0, 1, 0, 1, 0, 0, 0, 0];
    m.extend_from_slice(EXAMPLE);
    m.extend_from_slice(&[0, 1, 0, 1]);
    m.extend_from_slice(PTR);
    m.extend_from_slice(&rtype.to_be_bytes());
    m.extend_from_slice(&[0, 1, 0, 0, 0, 60]);
    m.extend_from_slice(&u16::try_from(rdata.len()).unwrap().to_be_bytes());
    m.extend_from_slice(rdata);
    m
}

/// The record as it must be held: SRV is structured (row `dns.rdata.mail`), the others stay opaque.
fn held_as(t: u16, data: Vec<u8>) -> Rdata {
    if t == 33 {
        return Rdata::Srv {
            priority: 1,
            weight: 2,
            port: 3,
            target: n("foo.example.test"),
        };
    }
    Rdata::Unknown {
        rtype: Type(t),
        data,
    }
}

/// (type, RDATA as received, RDATA as it must be held).
fn compressed_cases() -> Vec<(u16, Vec<u8>, Vec<u8>)> {
    let sig_fixed: &[u8] = &[0, 1, 5, 2, 0, 0, 0, 60, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10];
    // Signature and bit map octets that look like a pointer are not names.
    let tail: &[u8] = &[0xC0, 0x0C, 0xFF];
    let naptr_fixed: &[u8] = b"\x00\x64\x00\x0a\x01s\x07SIP+D2U\x00";
    let cat = |parts: &[&[u8]]| parts.concat();
    vec![
        (17, cat(&[PTR, FOO_PTR]), cat(&[EXAMPLE, FOO])), // RP
        (18, cat(&[&[0, 1], FOO_PTR]), cat(&[&[0, 1], FOO])), // AFSDB
        (21, cat(&[&[0, 2], PTR]), cat(&[&[0, 2], EXAMPLE])), // RT
        (
            24,
            cat(&[sig_fixed, PTR, tail]),
            cat(&[sig_fixed, EXAMPLE, tail]),
        ), // SIG
        (
            26,
            cat(&[&[0, 10], PTR, FOO_PTR]),
            cat(&[&[0, 10], EXAMPLE, FOO]),
        ), // PX
        (30, cat(&[FOO_PTR, tail]), cat(&[FOO, tail])),   // NXT
        (
            33,
            cat(&[&[0, 1, 0, 2, 0, 3], FOO_PTR]),
            cat(&[&[0, 1, 0, 2, 0, 3], FOO]),
        ), // SRV
        (35, cat(&[naptr_fixed, PTR]), cat(&[naptr_fixed, EXAMPLE])), // NAPTR
    ]
}

#[test]
fn decompress_expands_names_on_receipt() {
    for (t, received, held) in compressed_cases() {
        let m = Message::decode(&message(t, &received)).unwrap();
        assert_eq!(m.answers[0].rdata, held_as(t, held), "type {t}");
    }
}

#[test]
fn decompress_survives_reencoding_at_other_offsets() {
    for (t, received, held) in compressed_cases() {
        let mut m = Message::decode(&message(t, &received)).unwrap();
        // A longer first question moves every offset a copied pointer would have relied on.
        m.questions = vec![Question {
            name: n("a-much-longer-name.another.example.test"),
            ..m.questions[0].clone()
        }];
        let bytes = m.encode(&EncodeOptions::default()).unwrap().bytes;
        let again = Message::decode(&bytes).unwrap();
        assert_eq!(again.answers[0].rdata, held_as(t, held), "type {t}");
    }
}

#[test]
fn decompress_rejects_malformed_rdata() {
    let mismatch = |t: u16| Err(Error::RdataLengthMismatch { rtype: t });
    // A pointer to a later offset: the target starts at octet 48 of the message and points at octet 50.
    assert_eq!(
        Message::decode(&message(33, &[0, 1, 0, 2, 0, 3, 0xC0, 50, 0])),
        Err(Error::PointerForward)
    );
    // NAPTR cut inside a character-string.
    assert_eq!(
        Message::decode(&message(35, b"\x00\x64\x00\x0a\x05s")),
        mismatch(35)
    );
    // Octets after the last field.
    assert_eq!(
        Message::decode(&message(33, &[0, 1, 0, 2, 0, 3, 0, 9])),
        mismatch(33)
    );
    // Too short for the fixed fields, or a name that runs out of the RDATA window.
    for (t, data) in [
        (17, &[0u8][..]),
        (18, &[0]),
        (21, &[0, 1, 3, b'f']),
        (24, &[0; 17]),
        (26, &[0, 1, 0]),
        (30, &[]),
        (33, &[0; 5]),
        (35, &[0; 3]),
    ] {
        assert!(Message::decode(&message(t, data)).is_err(), "type {t}");
    }
}

fn soa() -> Rdata {
    Rdata::Soa(Soa {
        mname: n("ns.lab.test"),
        rname: n("admin.lab.test"),
        serial: 1,
        refresh: 2,
        retry: 3,
        expire: 4,
        minimum: 5,
    })
}

/// SRV RDATA whose target ends in a pointer back into the RDATA itself, which decodes when the RDATA is read alone
/// and would point at unrelated octets inside a message.
const SELF_POINTER_SRV: &[u8] = &[
    0, 1, 0, 2, 0, 3, 8, b'a', b'a', b'a', b'a', b'a', 0, b'a', b'a', 0xC0, 0x0C,
];

#[test]
fn decompress_compressed_opaque_rdata_is_not_sent_or_stored() {
    let px_bad_shape: &[u8] = &[0, 1, 0];
    for (t, data) in [
        (33, [&[0, 1, 0, 2, 0, 3], PTR].concat()),
        (33, SELF_POINTER_SRV.to_vec()),
        (26, px_bad_shape.to_vec()),
    ] {
        let rdata = Rdata::Unknown {
            rtype: Type(t),
            data: data.clone(),
        };
        let mut m = Message::decode(&message(65280, &[])).unwrap();
        m.answers[0].rdata = rdata.clone();
        assert!(
            m.encode(&EncodeOptions::default()).is_err(),
            "type {t} {data:?} encoded"
        );
        let refused = Zone::builder(n("lab.test"))
            .add(n("lab.test"), 60, soa())
            .add(n("x.lab.test"), 60, rdata)
            .build()
            .unwrap_err();
        assert_eq!(refused.kind, ZoneErrorKind::InvalidType, "type {t}");
    }
    // Controls: the uncompressed form of each type is sent and stored.
    for (t, _, held) in compressed_cases() {
        let rdata = Rdata::Unknown {
            rtype: Type(t),
            data: held,
        };
        let mut m = Message::decode(&message(65280, &[])).unwrap();
        m.answers[0].rdata = rdata.clone();
        assert!(m.encode(&EncodeOptions::default()).is_ok(), "type {t}");
        let zone = Zone::builder(n("lab.test"))
            .add(n("lab.test"), 60, soa())
            .add(n("x.lab.test"), 60, rdata)
            .build();
        // SRV is structured, and the builder takes a structured type only in its typed form.
        assert_eq!(zone.is_ok(), t != 33, "type {t}: {zone:?}");
    }
}

#[test]
fn decompress_leaves_other_types_bit_exact() {
    let data = [PTR, &[0xDE, 0xAD]].concat();
    let raw = message(65280, &data);
    let m = Message::decode(&raw).unwrap();
    assert_eq!(
        m.answers[0].rdata,
        Rdata::Unknown {
            rtype: Type(65280),
            data
        }
    );
}

/// A response whose question name is 255 octets and whose one answer, of type `rtype`, is `fixed`, a pointer to that
/// name and `tail` octets, so the name is 253 octets longer held than received.
fn message_with_long_name(rtype: u16, fixed: usize, tail: usize) -> Vec<u8> {
    let labels = [[b'a'; 63], [b'b'; 63], [b'c'; 63]];
    let mut name = Name::from_labels(labels).unwrap().as_wire().to_vec();
    name.pop();
    name.push(61);
    name.extend_from_slice(&[b'd'; 61]);
    name.push(0);
    assert_eq!(name.len(), 255);
    let mut m = vec![0, 1, 0x80, 0, 0, 1, 0, 1, 0, 0, 0, 0];
    m.extend_from_slice(&name);
    m.extend_from_slice(&[0, 1, 0, 1]);
    m.extend_from_slice(PTR);
    m.extend_from_slice(&rtype.to_be_bytes());
    m.extend_from_slice(&[0, 1, 0, 0, 0, 60]);
    m.extend_from_slice(&u16::try_from(fixed + 2 + tail).unwrap().to_be_bytes());
    m.resize(m.len() + fixed, 1);
    m.extend_from_slice(PTR);
    m.resize(m.len() + tail, 2);
    m
}

#[test]
fn decompress_refuses_an_expansion_past_rdlength() {
    // SIG and NXT end in opaque octets, so expanding their name can take RDATA past what RDLENGTH can say. Only a
    // buffer longer than a transport delivers holds such a record, but whatever decodes must encode.
    for (t, fixed) in [(24u16, 18usize), (30, 0)] {
        let largest = 65_535 - fixed - 255;
        let m = Message::decode(&message_with_long_name(t, fixed, largest)).unwrap();
        let bytes = m.encode(&EncodeOptions::default()).unwrap().bytes;
        assert_eq!(Message::decode(&bytes).unwrap(), m, "type {t}");
        assert_eq!(
            Message::decode(&message_with_long_name(t, fixed, largest + 1)),
            Err(Error::RdataTooLong),
            "type {t}"
        );
    }
}
