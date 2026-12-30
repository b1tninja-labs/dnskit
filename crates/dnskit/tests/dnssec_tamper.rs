//! A valid RRset from RFC 6605 6.1 (ECDSA P-256), changed one way at a time. Each change must fail, and for the right
//! reason.

#![cfg(feature = "dnssec")]

#[path = "dnssec_common/mod.rs"]
mod common;

use std::net::Ipv4Addr;

use common::{
    RFC6605_P256_KEY, dnskey, dnskey_record, name, record, rrsig, rrsig_record, unix, unknown,
};
use dnskit::dnssec::{
    CanonicalError, Dnskey, Policy, Rrsig, SignatureProblem, Verified, VerifyError, types,
    verify_rrset,
};
use dnskit::wire::{Class, Rdata, Record, Ttl, Type};

const SIG: &str =
    "qx6wLYqmh+l9oCKTN6qIc+bw6ya+KJ8oMz0YP107epXAyGmt+3SNruPFKG7tZoLBLlUzGGus7ZwmwWep666VCw==";

struct Case {
    rrset: Vec<Record>,
    sig: Rrsig,
    sig_record: Record,
    keys: Vec<Record>,
    now: u64,
}

impl Case {
    fn new() -> Self {
        let sig = rrsig(
            Type::A,
            13,
            3,
            3600,
            unix(2010, 9, 9, 10, 4, 39),
            unix(2010, 8, 12, 10, 4, 39),
            55648,
            "example.net",
            SIG,
        );
        Self {
            rrset: vec![record(
                "www.example.net",
                3600,
                Rdata::A(Ipv4Addr::new(192, 0, 2, 1)),
            )],
            sig_record: rrsig_record("www.example.net", 3600, &sig),
            sig,
            keys: vec![dnskey_record(
                "example.net",
                3600,
                &dnskey(257, 13, RFC6605_P256_KEY),
            )],
            now: u64::from(unix(2010, 8, 20, 0, 0, 0)),
        }
    }

    /// Put `sig` into the case, keeping its record in step.
    fn with_sig(mut self, f: impl FnOnce(&mut Rrsig)) -> Self {
        f(&mut self.sig);
        self.sig_record = rrsig_record("www.example.net", 3600, &self.sig);
        self
    }

    fn run(&self) -> Result<Verified, VerifyError> {
        verify_rrset(
            &self.rrset,
            std::slice::from_ref(&self.sig_record),
            &self.keys,
            self.now,
            &Policy::default(),
        )
    }

    fn problems(&self) -> Vec<SignatureProblem> {
        self.run()
            .expect_err("must fail")
            .problems()
            .into_iter()
            .cloned()
            .collect()
    }
}

#[test]
fn the_untouched_case_verifies() {
    let v = Case::new().run().expect("verifies");
    assert_eq!(
        (v.rrsig_index, v.key_index, v.key_tag, v.verifications),
        (0, 0, 55648, 1)
    );
    assert!(!v.wildcard_expanded);
}

#[test]
fn a_flipped_bit_in_the_signature_is_a_bad_signature() {
    for byte in [0, 31, 32, 63] {
        let case = Case::new().with_sig(|s| s.signature[byte] ^= 0x01);
        assert_eq!(
            case.problems(),
            vec![SignatureProblem::BadSignature],
            "byte {byte}"
        );
    }
    // A signature of the wrong length is just as bad.
    let short = Case::new().with_sig(|s| {
        s.signature.pop();
    });
    assert_eq!(short.problems(), vec![SignatureProblem::BadSignature]);
    let long = Case::new().with_sig(|s| s.signature.push(0));
    assert_eq!(long.problems(), vec![SignatureProblem::BadSignature]);
}

#[test]
fn a_changed_rdata_is_a_bad_signature() {
    let mut case = Case::new();
    case.rrset = vec![record(
        "www.example.net",
        3600,
        Rdata::A(Ipv4Addr::new(192, 0, 2, 2)),
    )];
    assert_eq!(case.problems(), vec![SignatureProblem::BadSignature]);
    // An extra record in the set is a change too.
    let mut case = Case::new();
    case.rrset.push(record(
        "www.example.net",
        3600,
        Rdata::A(Ipv4Addr::new(192, 0, 2, 7)),
    ));
    assert_eq!(case.problems(), vec![SignatureProblem::BadSignature]);
}

#[test]
fn a_changed_owner_is_a_bad_signature_or_no_signature_at_all() {
    // The RRSIG moves with the records: the signature no longer matches the owner it covered.
    let mut case = Case::new();
    case.rrset = vec![record(
        "ftp.example.net",
        3600,
        Rdata::A(Ipv4Addr::new(192, 0, 2, 1)),
    )];
    case.sig_record = rrsig_record("ftp.example.net", 3600, &case.sig);
    assert_eq!(case.problems(), vec![SignatureProblem::BadSignature]);
    // The records move and the RRSIG stays: the RRSIG is not about this RRset.
    let mut case = Case::new();
    case.rrset = vec![record(
        "ftp.example.net",
        3600,
        Rdata::A(Ipv4Addr::new(192, 0, 2, 1)),
    )];
    assert_eq!(case.run(), Err(VerifyError::NoRrsig));
    // The owner's case is not part of the signature (RFC 4034 6.2): this one verifies.
    let mut case = Case::new();
    case.rrset = vec![record(
        "WWW.Example.NET",
        3600,
        Rdata::A(Ipv4Addr::new(192, 0, 2, 1)),
    )];
    case.sig_record = rrsig_record("WWW.Example.NET", 3600, &case.sig);
    assert!(case.run().is_ok());
}

#[test]
fn the_ttl_is_the_original_ttl() {
    // A changed Original TTL is a changed signed text.
    assert_eq!(
        Case::new().with_sig(|s| s.original_ttl = 3601).problems(),
        vec![SignatureProblem::BadSignature]
    );
    // The TTL of the records, decremented by a cache, is not signed.
    let mut case = Case::new();
    case.rrset[0].ttl = Ttl::from_wire(17);
    assert_eq!(case.run().expect("verifies").ttl_cap, 17);
}

#[test]
fn the_labels_field_is_signed() {
    // Two labels would sign `*.example.net`: not what was signed.
    assert_eq!(
        Case::new().with_sig(|s| s.labels = 2).problems(),
        vec![SignatureProblem::BadSignature]
    );
    assert_eq!(
        Case::new().with_sig(|s| s.labels = 0).problems(),
        vec![SignatureProblem::BadSignature]
    );
    // More labels than the owner has: the RRSIG may not be used (RFC 4035 5.3.1).
    assert_eq!(
        Case::new().with_sig(|s| s.labels = 4).problems(),
        vec![SignatureProblem::LabelsExceedOwner]
    );
}

#[test]
fn a_wrong_key_tag_algorithm_or_signer_finds_no_key() {
    assert_eq!(
        Case::new().with_sig(|s| s.key_tag ^= 1).problems(),
        vec![SignatureProblem::NoMatchingKey]
    );
    // Another algorithm number that is supported finds no key of that algorithm.
    for alg in [8, 14, 15] {
        assert_eq!(
            Case::new().with_sig(|s| s.algorithm = alg).problems(),
            vec![SignatureProblem::NoMatchingKey],
            "algorithm {alg}"
        );
    }
    // An enclosing zone with no DNSKEY in the set.
    assert_eq!(
        Case::new().with_sig(|s| s.signer = name("net")).problems(),
        vec![SignatureProblem::NoMatchingKey]
    );
    // A signer that is not an ancestor of the owner is not the zone that holds the RRset.
    assert_eq!(
        Case::new()
            .with_sig(|s| s.signer = name("example.org"))
            .problems(),
        vec![SignatureProblem::SignerNotEnclosing]
    );
    assert_eq!(
        Case::new()
            .with_sig(|s| s.signer = name("www.example.net.example.net"))
            .problems(),
        vec![SignatureProblem::SignerNotEnclosing]
    );
    // The signer's case is folded, the signature is over the lowercase name.
    assert!(
        Case::new()
            .with_sig(|s| s.signer = name("EXAMPLE.Net"))
            .run()
            .is_ok()
    );
    // A DNSKEY at another owner name does not count, nor one of another class.
    let mut case = Case::new();
    case.keys = vec![dnskey_record(
        "other.net",
        3600,
        &dnskey(257, 13, RFC6605_P256_KEY),
    )];
    assert_eq!(case.problems(), vec![SignatureProblem::NoMatchingKey]);
    let mut case = Case::new();
    case.keys[0].class = Class::CH;
    assert_eq!(case.problems(), vec![SignatureProblem::NoMatchingKey]);
    // No keys at all.
    let mut case = Case::new();
    case.keys.clear();
    assert_eq!(case.problems(), vec![SignatureProblem::NoMatchingKey]);
}

/// A copy of `key` whose key tag is the same although a field changed: `f` changes the field and says how many units
/// of 0x0100 it added to the sum of high octets; the first public key octet pays it back (index 4 of the RDATA is a
/// high octet, so the sum of the 16-bit groups, and with it the tag, does not move).
fn same_tag(key: &Dnskey, f: impl FnOnce(&mut Dnskey) -> i16) -> Dnskey {
    let mut k = key.clone();
    let added = f(&mut k);
    k.public_key[0] =
        u8::try_from(i16::from(k.public_key[0]) - added).expect("first octet stays a byte");
    assert_eq!(
        k.key_tag(),
        key.key_tag(),
        "the tag must be unchanged for the test to mean anything"
    );
    k
}

#[test]
fn a_key_that_is_not_a_zone_key_or_not_protocol_3_is_not_used() {
    let good = dnskey(257, 13, RFC6605_P256_KEY);
    // Zone key flag cleared (flags 257 to 1 takes 0x0100 off the sum), tag unchanged.
    let not_zone = same_tag(&good, |k| {
        k.flags = 1;
        -1
    });
    assert!(!not_zone.is_zone_key());
    let mut case = Case::new();
    case.keys = vec![dnskey_record("example.net", 3600, &not_zone)];
    assert_eq!(case.problems(), vec![SignatureProblem::NoMatchingKey]);
    // Protocol 4: adds 0x0100.
    let proto = same_tag(&good, |k| {
        k.protocol = 4;
        1
    });
    let mut case = Case::new();
    case.keys = vec![dnskey_record("example.net", 3600, &proto)];
    assert_eq!(case.problems(), vec![SignatureProblem::NoMatchingKey]);
}

#[test]
fn an_altered_public_key_is_refused() {
    // Same tag, different key. Two octets of the key at odd offsets of the RDATA, one up and one down.
    let good = dnskey(257, 13, RFC6605_P256_KEY);
    let mut k = good.clone();
    // RDATA index of public_key[i] is 4 + i; odd index means a low octet.
    let (up, down) = (1usize, 3usize);
    assert_eq!((4 + up) % 2, 1);
    assert_eq!((4 + down) % 2, 1);
    assert!(k.public_key[up] < 255 && k.public_key[down] > 0);
    k.public_key[up] += 1;
    k.public_key[down] -= 1;
    assert_eq!(k.key_tag(), good.key_tag());
    let mut case = Case::new();
    case.keys = vec![dnskey_record("example.net", 3600, &k)];
    // The moved point is not on the curve.
    assert_eq!(case.problems(), vec![SignatureProblem::BadKey]);
    // A key of the wrong length for its algorithm.
    let mut short = good.clone();
    short.public_key.truncate(63);
    let mut case = Case::new().with_sig(|s| s.key_tag = short.key_tag());
    case.keys = vec![dnskey_record("example.net", 3600, &short)];
    assert_eq!(case.problems(), vec![SignatureProblem::BadKey]);
}

#[test]
fn outside_the_validity_interval_it_is_expired_or_not_yet_valid() {
    let mut case = Case::new();
    case.now = u64::from(unix(2010, 8, 12, 10, 4, 38));
    assert_eq!(case.problems(), vec![SignatureProblem::NotYetValid]);
    case.now = u64::from(unix(2010, 8, 12, 10, 4, 39));
    assert!(case.run().is_ok());
    case.now = u64::from(unix(2010, 9, 9, 10, 4, 39));
    assert!(case.run().is_ok());
    case.now = u64::from(unix(2010, 9, 9, 10, 4, 40));
    assert_eq!(case.problems(), vec![SignatureProblem::Expired]);
}

#[test]
fn algorithms_that_are_never_or_not_implemented_are_unsupported() {
    for alg in [
        0u8, 1, 2, 3, 4, 6, 9, 11, 12, 17, 18, 19, 23, 123, 252, 253, 254, 255,
    ] {
        assert_eq!(
            Case::new().with_sig(|s| s.algorithm = alg).problems(),
            vec![SignatureProblem::UnsupportedAlgorithm(alg)],
            "algorithm {alg}"
        );
    }
    // The SHA-1 algorithms are implemented and off.
    for alg in [5u8, 7] {
        assert_eq!(
            Case::new().with_sig(|s| s.algorithm = alg).problems(),
            vec![SignatureProblem::DisabledAlgorithm(alg)]
        );
    }
}

#[test]
fn one_good_signature_among_bad_ones_is_enough() {
    let case = Case::new();
    let mut bad = case.sig.clone();
    bad.signature[5] ^= 0x40;
    let mut expired = case.sig.clone();
    expired.expiration = unix(2010, 8, 13, 0, 0, 0);
    let sigs = [
        rrsig_record("www.example.net", 3600, &bad),
        rrsig_record("www.example.net", 3600, &expired),
        rrsig_record("www.example.net", 3600, &case.sig),
    ];
    let v = verify_rrset(&case.rrset, &sigs, &case.keys, case.now, &Policy::default())
        .expect("verifies");
    assert_eq!(v.rrsig_index, 2);
    // Without the good one, each failure is reported with its place.
    let err = verify_rrset(
        &case.rrset,
        &sigs[..2],
        &case.keys,
        case.now,
        &Policy::default(),
    )
    .expect_err("fails");
    assert_eq!(
        err.problems(),
        vec![&SignatureProblem::BadSignature, &SignatureProblem::Expired]
    );
    match err {
        VerifyError::NoValidSignature(f) => assert_eq!(
            f.iter().map(|f| f.rrsig_index).collect::<Vec<_>>(),
            vec![0, 1]
        ),
        other => panic!("{other:?}"),
    }
}

#[test]
fn rrsigs_that_are_not_about_this_rrset_are_not_counted() {
    let case = Case::new();
    let other_type = Rrsig {
        type_covered: Type::AAAA,
        ..case.sig.clone()
    };
    let mut other_class = rrsig_record("www.example.net", 3600, &case.sig);
    other_class.class = Class::CH;
    let elsewhere = rrsig_record("ftp.example.net", 3600, &case.sig);
    let not_an_rrsig = record(
        "www.example.net",
        3600,
        Rdata::A(Ipv4Addr::new(192, 0, 2, 1)),
    );
    let sigs = [
        rrsig_record("www.example.net", 3600, &other_type),
        other_class,
        elsewhere,
        not_an_rrsig,
    ];
    assert_eq!(
        verify_rrset(&case.rrset, &sigs, &case.keys, case.now, &Policy::default()),
        Err(VerifyError::NoRrsig)
    );
    assert_eq!(
        verify_rrset(&case.rrset, &[], &case.keys, case.now, &Policy::default()),
        Err(VerifyError::NoRrsig)
    );
}

#[test]
fn a_malformed_rrsig_is_a_failure_of_its_own() {
    let case = Case::new();
    let truncated = record(
        "www.example.net",
        3600,
        unknown(types::RRSIG, vec![0, 1, 13, 3]),
    );
    let err = verify_rrset(
        &case.rrset,
        &[truncated],
        &case.keys,
        case.now,
        &Policy::default(),
    )
    .expect_err("fails");
    assert!(
        matches!(err.problems().as_slice(), [SignatureProblem::Malformed(_)]),
        "{err:?}"
    );
    // It does not stop a good one after it.
    let truncated = record(
        "www.example.net",
        3600,
        unknown(types::RRSIG, vec![0, 1, 13, 3]),
    );
    assert!(
        verify_rrset(
            &case.rrset,
            &[truncated, case.sig_record.clone()],
            &case.keys,
            case.now,
            &Policy::default()
        )
        .is_ok()
    );
}

#[test]
fn an_rrset_that_is_not_one_is_refused() {
    let case = Case::new();
    let p = Policy::default();
    assert_eq!(
        verify_rrset(
            &[],
            std::slice::from_ref(&case.sig_record),
            &case.keys,
            case.now,
            &p
        ),
        Err(VerifyError::Rrset(CanonicalError::Empty))
    );
    let mixed = [
        case.rrset[0].clone(),
        record(
            "ftp.example.net",
            3600,
            Rdata::A(Ipv4Addr::new(192, 0, 2, 1)),
        ),
    ];
    assert_eq!(
        verify_rrset(
            &mixed,
            std::slice::from_ref(&case.sig_record),
            &case.keys,
            case.now,
            &p
        ),
        Err(VerifyError::Rrset(CanonicalError::Mixed))
    );
}

#[test]
fn the_sha1_switch_is_the_only_thing_between_a_sha1_signature_and_acceptance() {
    // Covered with the RFC 4035 signatures in vectors.rs; here, that the switch does not widen anything else.
    let mut on = Policy::default();
    on.allow_sha1_signatures = true;
    let case = Case::new().with_sig(|s| s.algorithm = 12);
    let err = verify_rrset(
        &case.rrset,
        std::slice::from_ref(&case.sig_record),
        &case.keys,
        case.now,
        &on,
    )
    .expect_err("fails");
    assert_eq!(
        err.problems(),
        vec![&SignatureProblem::UnsupportedAlgorithm(12)]
    );
}
