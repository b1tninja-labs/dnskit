//! Parsing of the DNSSEC record types from the opaque RDATA `dnskit` carries them in.

#![cfg(feature = "dnssec")]

use std::net::Ipv4Addr;

use dnskit::dnssec::{Dnskey, Ds, Nsec, Nsec3, Nsec3Param, ParseError, Rrsig, TypeBitmap, types};
use dnskit::wire::{Name, Rdata, Type};

fn unknown(rtype: Type, data: &[u8]) -> Rdata {
    Rdata::Unknown {
        rtype,
        data: data.to_vec(),
    }
}

fn name(s: &str) -> Name {
    Name::from_dotted(s).expect("name")
}

/// RFC 4034 4.3: the RDATA of `alfa.example.com. NSEC host.example.com. A MX RRSIG NSEC TYPE1234`.
fn rfc4034_nsec_rdata() -> Vec<u8> {
    let mut v = vec![4, b'h', b'o', b's', b't', 7];
    v.extend_from_slice(b"example");
    v.extend_from_slice(&[3, b'c', b'o', b'm', 0]);
    v.extend_from_slice(&[0x00, 0x06, 0x40, 0x01, 0x00, 0x00, 0x00, 0x03]);
    v.extend_from_slice(&[0x04, 0x1b]);
    v.extend_from_slice(&[0; 26]);
    v.push(0x20);
    v
}

fn rrsig_rdata() -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&1u16.to_be_bytes());
    v.extend_from_slice(&[5, 3]);
    v.extend_from_slice(&86400u32.to_be_bytes());
    v.extend_from_slice(&1_048_000_000u32.to_be_bytes());
    v.extend_from_slice(&1_045_000_000u32.to_be_bytes());
    v.extend_from_slice(&2642u16.to_be_bytes());
    v.extend_from_slice(&[7]);
    v.extend_from_slice(b"example");
    v.extend_from_slice(&[3, b'c', b'o', b'm', 0]);
    v.extend_from_slice(&[0xaa; 8]);
    v
}

#[test]
fn the_rfc_4034_nsec_example_parses() {
    let nsec = Nsec::from_rdata(&unknown(types::NSEC, &rfc4034_nsec_rdata())).expect("parses");
    assert_eq!(nsec.next, name("host.example.com"));
    assert_eq!(
        nsec.types.types(),
        vec![Type::A, Type::MX, types::RRSIG, types::NSEC, Type(1234)]
    );
    assert!(nsec.types.contains(Type::MX));
    assert!(nsec.types.contains(Type(1234)));
    assert!(!nsec.types.contains(Type::AAAA));
    assert!(!nsec.types.contains(Type(1235)));
    assert!(!nsec.types.contains(Type(0)));
}

#[test]
fn nsec_keeps_the_case_of_the_next_name() {
    let mut v = vec![4, b'H', b'o', b'S', b't', 0];
    v.extend_from_slice(&[0, 1, 0x40]);
    let nsec = Nsec::from_bytes(&v).expect("parses");
    assert!(
        nsec.next
            .exact_eq(&Name::from_labels(["HoSt"]).expect("name"))
    );
}

#[test]
fn nsec_malformations_are_typed() {
    let ok = rfc4034_nsec_rdata();
    // A compression pointer where the name should be written out.
    assert_eq!(
        Nsec::from_bytes(&[0xc0, 0x0c, 0, 1, 0x40]),
        Err(ParseError::BadName)
    );
    // The name never ends.
    assert!(matches!(
        Nsec::from_bytes(&[3, b'a', b'b']),
        Err(ParseError::Truncated { .. })
    ));
    // A label length of 64 is not a label.
    assert_eq!(Nsec::from_bytes(&[64]), Err(ParseError::BadName));
    // Windows out of order, a window repeated, a bitmap length of 0 and of 33, a bitmap cut short.
    let tail = |t: &[u8]| {
        let mut v = vec![0];
        v.extend_from_slice(t);
        v
    };
    assert_eq!(
        Nsec::from_bytes(&tail(&[1, 1, 0x40, 0, 1, 0x40])),
        Err(ParseError::BadBitmap)
    );
    assert_eq!(
        Nsec::from_bytes(&tail(&[0, 1, 0x40, 0, 1, 0x40])),
        Err(ParseError::BadBitmap)
    );
    assert_eq!(Nsec::from_bytes(&tail(&[0, 0])), Err(ParseError::BadBitmap));
    let mut long = vec![0, 33];
    long.extend_from_slice(&[0; 33]);
    assert_eq!(Nsec::from_bytes(&tail(&long)), Err(ParseError::BadBitmap));
    assert!(matches!(
        Nsec::from_bytes(&tail(&[0, 4, 0x40])),
        Err(ParseError::Truncated { .. })
    ));
    // A single window octet is not a block.
    assert!(matches!(
        Nsec::from_bytes(&tail(&[0])),
        Err(ParseError::Truncated { .. })
    ));
    // The good one still parses.
    assert!(Nsec::from_bytes(&ok).is_ok());
}

#[test]
fn an_empty_bitmap_is_allowed() {
    // An NSEC3 for an empty non-terminal lists no types (RFC 5155 7.1 gives such names an NSEC3 of their own).
    let bm = TypeBitmap::parse(&[]).expect("empty");
    assert_eq!(bm.types(), Vec::<Type>::new());
}

#[test]
fn every_parser_names_the_type_it_expected() {
    let a = Rdata::A(Ipv4Addr::new(192, 0, 2, 1));
    let want = |t: Type| ParseError::WrongType {
        expected: t,
        found: Type::A,
    };
    assert_eq!(Rrsig::from_rdata(&a), Err(want(types::RRSIG)));
    assert_eq!(Dnskey::from_rdata(&a), Err(want(types::DNSKEY)));
    assert_eq!(Ds::from_rdata(&a), Err(want(types::DS)));
    assert_eq!(Nsec::from_rdata(&a), Err(want(types::NSEC)));
    assert_eq!(Nsec3::from_rdata(&a), Err(want(types::NSEC3)));
    assert_eq!(Nsec3Param::from_rdata(&a), Err(want(types::NSEC3PARAM)));
    // Opaque RDATA of another type is refused too.
    assert_eq!(
        Ds::from_rdata(&unknown(types::DNSKEY, &[0; 8])),
        Err(ParseError::WrongType {
            expected: types::DS,
            found: types::DNSKEY
        })
    );
}

#[test]
fn rrsig_parses_every_field() {
    let sig = Rrsig::from_rdata(&unknown(types::RRSIG, &rrsig_rdata())).expect("parses");
    assert_eq!(sig.type_covered, Type::A);
    assert_eq!(sig.algorithm, 5);
    assert_eq!(sig.labels, 3);
    assert_eq!(sig.original_ttl, 86400);
    assert_eq!(sig.expiration, 1_048_000_000);
    assert_eq!(sig.inception, 1_045_000_000);
    assert_eq!(sig.key_tag, 2642);
    assert_eq!(sig.signer, name("example.com"));
    assert_eq!(sig.signature, vec![0xaa; 8]);
}

#[test]
fn rrsig_malformations_are_typed() {
    let ok = rrsig_rdata();
    // Every cut before the signature fails, and fails as a truncation or an empty signature, never a panic.
    for cut in 0..ok.len() - 8 {
        let err = Rrsig::from_bytes(&ok[..cut]).expect_err("cut");
        assert!(
            matches!(err, ParseError::Truncated { .. }),
            "cut {cut}: {err:?}"
        );
    }
    // The signer ends and nothing follows: no signature.
    assert_eq!(
        Rrsig::from_bytes(&ok[..ok.len() - 8]),
        Err(ParseError::EmptySignature)
    );
    // A compressed signer.
    let mut compressed = ok[..18].to_vec();
    compressed.extend_from_slice(&[0xc0, 0x0c, 1, 2, 3]);
    assert_eq!(Rrsig::from_bytes(&compressed), Err(ParseError::BadName));
}

#[test]
fn dnskey_parses_and_reports_its_flags() {
    let mut v = vec![0x01, 0x01, 3, 8];
    v.extend_from_slice(&[1, 2, 3, 4]);
    let key = Dnskey::from_rdata(&unknown(types::DNSKEY, &v)).expect("parses");
    assert_eq!(key.flags, 257);
    assert!(key.is_zone_key());
    assert!(key.is_sep());
    assert_eq!(key.protocol, 3);
    assert_eq!(key.algorithm, 8);
    assert_eq!(key.public_key, vec![1, 2, 3, 4]);
    assert_eq!(key.to_rdata(), v);
    let zsk = Dnskey::from_bytes(&[0x01, 0x00, 3, 8]).expect("empty key still parses");
    assert!(zsk.is_zone_key() && !zsk.is_sep());
    let other = Dnskey::from_bytes(&[0x00, 0x01, 3, 8, 9]).expect("parses");
    assert!(!other.is_zone_key() && other.is_sep());
    assert!(matches!(
        Dnskey::from_bytes(&[1, 1, 3]),
        Err(ParseError::Truncated { .. })
    ));
}

#[test]
fn ds_checks_the_length_of_the_digests_it_knows() {
    let mut v = vec![0xec, 0x45, 5, 1];
    v.extend_from_slice(&[0x2b; 20]);
    let ds = Ds::from_rdata(&unknown(types::DS, &v)).expect("SHA-1");
    assert_eq!((ds.key_tag, ds.algorithm, ds.digest_type), (60485, 5, 1));
    assert_eq!(ds.digest.len(), 20);
    for (digest_type, good) in [(1u8, 20usize), (2, 32), (4, 48)] {
        let mut ok = vec![0, 1, 8, digest_type];
        ok.extend(std::iter::repeat_n(7, good));
        assert!(Ds::from_bytes(&ok).is_ok());
        ok.push(7);
        assert_eq!(
            Ds::from_bytes(&ok),
            Err(ParseError::BadDigestLength {
                digest_type,
                len: good + 1
            })
        );
        ok.truncate(ok.len() - 2);
        assert_eq!(
            Ds::from_bytes(&ok),
            Err(ParseError::BadDigestLength {
                digest_type,
                len: good - 1
            })
        );
    }
    // A digest type nobody here knows keeps its digest, whatever length (RFC 6840 5.2: it is disregarded later).
    let unknown_type = Ds::from_bytes(&[0, 1, 8, 99, 1, 2, 3]).expect("kept");
    assert_eq!(unknown_type.digest, vec![1, 2, 3]);
    assert!(matches!(
        Ds::from_bytes(&[0, 1, 8]),
        Err(ParseError::Truncated { .. })
    ));
}

fn nsec3_rdata(salt: &[u8], hash: &[u8], bitmap: &[u8]) -> Vec<u8> {
    let mut v = vec![1, 1, 0, 10, u8::try_from(salt.len()).expect("salt")];
    v.extend_from_slice(salt);
    v.push(u8::try_from(hash.len()).expect("hash"));
    v.extend_from_slice(hash);
    v.extend_from_slice(bitmap);
    v
}

#[test]
fn nsec3_parses_and_flags_opt_out() {
    let v = nsec3_rdata(&[0xaa, 0xbb, 0xcc, 0xdd], &[9; 20], &[0, 2, 0x62, 0x00]);
    let n3 = Nsec3::from_rdata(&unknown(types::NSEC3, &v)).expect("parses");
    assert_eq!((n3.hash_algorithm, n3.flags, n3.iterations), (1, 1, 10));
    assert!(n3.opt_out());
    assert_eq!(n3.salt, vec![0xaa, 0xbb, 0xcc, 0xdd]);
    assert_eq!(n3.next_hashed, vec![9; 20]);
    assert_eq!(n3.types.types(), vec![Type::A, Type::NS, Type::SOA]);
    let mut clear = v.clone();
    clear[1] = 0;
    assert!(!Nsec3::from_bytes(&clear).expect("parses").opt_out());
    // No salt, and an empty bitmap.
    let bare = Nsec3::from_bytes(&nsec3_rdata(&[], &[1], &[])).expect("parses");
    assert!(bare.salt.is_empty() && bare.types.types().is_empty());
}

#[test]
fn nsec3_malformations_are_typed() {
    assert_eq!(
        Nsec3::from_bytes(&nsec3_rdata(&[], &[], &[])),
        Err(ParseError::EmptyHash)
    );
    let ok = nsec3_rdata(&[1, 2], &[9; 20], &[0, 1, 0x40]);
    for cut in 0..ok.len() - 3 {
        assert!(Nsec3::from_bytes(&ok[..cut]).is_err(), "cut {cut}");
    }
    assert_eq!(
        Nsec3::from_bytes(&nsec3_rdata(&[1, 2], &[9; 20], &[0, 0])),
        Err(ParseError::BadBitmap)
    );
    // A salt length that runs past the end.
    assert!(matches!(
        Nsec3::from_bytes(&[1, 0, 0, 1, 200, 1]),
        Err(ParseError::Truncated { field: "salt" })
    ));
}

#[test]
fn nsec3param_is_exact() {
    let n = Nsec3Param::from_rdata(&unknown(types::NSEC3PARAM, &[1, 0, 0, 5, 2, 0xab, 0xcd]))
        .expect("parses");
    assert_eq!((n.hash_algorithm, n.flags, n.iterations), (1, 0, 5));
    assert_eq!(n.salt, vec![0xab, 0xcd]);
    assert_eq!(
        Nsec3Param::from_bytes(&[1, 0, 0, 5, 2, 0xab, 0xcd, 0]),
        Err(ParseError::TrailingData)
    );
    assert!(matches!(
        Nsec3Param::from_bytes(&[1, 0, 0, 5, 2, 0xab]),
        Err(ParseError::Truncated { .. })
    ));
    assert_eq!(
        Nsec3Param::from_bytes(&[1, 0, 0, 0, 0])
            .expect("no salt")
            .salt,
        Vec::<u8>::new()
    );
}
