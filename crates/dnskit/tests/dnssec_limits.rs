//! The limits of `Limits` against hostile input: each one is a typed failure at one past, and no failure at the limit.

#![cfg(feature = "dnssec")]

#[path = "dnssec_common/mod.rs"]
mod common;

use std::net::Ipv4Addr;

use common::{RFC6605_P256_KEY, dnskey, dnskey_record, record, rrsig, rrsig_record, unix, unknown};
use dnskit::dnssec::{
    Dnskey, Limits, Policy, Rrsig, SignatureProblem, VerifyError, types, verify_rrset,
};
use dnskit::wire::{Rdata, Record, Type};

const SIG: &str =
    "qx6wLYqmh+l9oCKTN6qIc+bw6ya+KJ8oMz0YP107epXAyGmt+3SNruPFKG7tZoLBLlUzGGus7ZwmwWep666VCw==";

fn good_sig() -> Rrsig {
    rrsig(
        Type::A,
        13,
        3,
        3600,
        unix(2010, 9, 9, 10, 4, 39),
        unix(2010, 8, 12, 10, 4, 39),
        55648,
        "example.net",
        SIG,
    )
}

fn a_record() -> Record {
    record(
        "www.example.net",
        3600,
        Rdata::A(Ipv4Addr::new(192, 0, 2, 1)),
    )
}

fn now() -> u64 {
    u64::from(unix(2010, 8, 20, 0, 0, 0))
}

fn key_record(key: &Dnskey) -> Record {
    dnskey_record("example.net", 3600, key)
}

fn sig_record(sig: &Rrsig) -> Record {
    rrsig_record("www.example.net", 3600, sig)
}

fn bad_sig() -> Rrsig {
    let mut s = good_sig();
    s.signature[0] ^= 1;
    s
}

/// `n` distinct keys with the key tag of the RFC 6605 key, the first being that key. The others move one octet of the
/// public key up and another down, both low octets of the RDATA, so the sum that makes the tag does not change.
fn colliding(n: usize) -> Vec<Dnskey> {
    let good = dnskey(257, 13, RFC6605_P256_KEY);
    (0..n)
        .map(|d| {
            let mut k = good.clone();
            let d = u8::try_from(d).expect("small");
            k.public_key[1] += d;
            k.public_key[3] -= d;
            assert_eq!(k.key_tag(), good.key_tag());
            k
        })
        .collect()
}

#[test]
fn the_defaults_are_the_design_limits() {
    let l = Limits::default();
    assert_eq!(
        (
            l.max_records,
            l.max_rrsigs,
            l.max_dnskeys,
            l.max_keys_per_tag,
            l.max_verifications
        ),
        (256, 8, 16, 2, 32)
    );
    assert_eq!(
        (l.min_rsa_bits, l.max_rsa_bits, l.max_rsa_exponent_bits),
        (1024, 4096, 32)
    );
}

#[test]
fn at_most_256_records() {
    let set = |n: u32| -> Vec<Record> {
        (0..n)
            .map(|i| record("x.net", 60, unknown(Type(99), i.to_be_bytes().to_vec())))
            .collect()
    };
    let p = Policy::default();
    assert_eq!(
        verify_rrset(&set(256), &[], &[], now(), &p),
        Err(VerifyError::NoRrsig)
    );
    assert_eq!(
        verify_rrset(&set(257), &[], &[], now(), &p),
        Err(VerifyError::TooManyRecords {
            count: 257,
            max: 256
        })
    );
    let mut roomy = Policy::default();
    roomy.limits.max_records = 300;
    assert_eq!(
        verify_rrset(&set(257), &[], &[], now(), &roomy),
        Err(VerifyError::NoRrsig)
    );
}

#[test]
fn at_most_8_rrsigs_that_apply() {
    let p = Policy::default();
    let keys = [key_record(&dnskey(257, 13, RFC6605_P256_KEY))];
    let rrset = [a_record()];
    let bad: Vec<Record> = (0..8).map(|_| sig_record(&bad_sig())).collect();
    let err = verify_rrset(&rrset, &bad, &keys, now(), &p).expect_err("all bad");
    assert_eq!(err.problems().len(), 8);
    // One more is too many, whatever it is, a malformed one included.
    let mut nine = bad.clone();
    nine.push(sig_record(&bad_sig()));
    assert_eq!(
        verify_rrset(&rrset, &nine, &keys, now(), &p),
        Err(VerifyError::TooManyRrsigs { count: 9, max: 8 })
    );
    let mut with_junk = bad.clone();
    with_junk.push(record(
        "www.example.net",
        1,
        unknown(types::RRSIG, vec![1, 2, 3]),
    ));
    assert_eq!(
        verify_rrset(&rrset, &with_junk, &keys, now(), &p),
        Err(VerifyError::TooManyRrsigs { count: 9, max: 8 })
    );
    // The good one among nine is not looked at: the cost is bounded before any signature is.
    let mut with_good = bad.clone();
    with_good.push(sig_record(&good_sig()));
    assert_eq!(
        verify_rrset(&rrset, &with_good, &keys, now(), &p),
        Err(VerifyError::TooManyRrsigs { count: 9, max: 8 })
    );
    // RRSIGs of other types, other owners and records of other types do not count.
    let other_type = Rrsig {
        type_covered: Type::AAAA,
        ..good_sig()
    };
    let mut mixed = bad.clone();
    mixed.push(sig_record(&other_type));
    mixed.push(rrsig_record("ftp.example.net", 3600, &good_sig()));
    mixed.push(a_record());
    assert_eq!(
        verify_rrset(&rrset, &mixed, &keys, now(), &p)
            .expect_err("bad")
            .problems()
            .len(),
        8
    );
    // A good one within the limit still wins, after the failures before it, which count against the check budget.
    let mut last = bad.clone();
    last.truncate(7);
    last.push(sig_record(&good_sig()));
    let v = verify_rrset(&rrset, &last, &keys, now(), &p).expect("verifies");
    assert_eq!((v.rrsig_index, v.verifications), (7, 8));
}

#[test]
fn at_most_16_dnskeys() {
    let p = Policy::default();
    let rrset = [a_record()];
    let sigs = [sig_record(&good_sig())];
    let key = dnskey(257, 13, RFC6605_P256_KEY);
    // Sixteen keys, the good one among them but not colliding: the other fifteen have other tags.
    let mut keys: Vec<Record> = (1..16u8)
        .map(|i| {
            let mut k = dnskey(257, 13, RFC6605_P256_KEY);
            k.public_key[0] ^= i;
            key_record(&k)
        })
        .collect();
    keys.push(key_record(&key));
    assert_eq!(keys.len(), 16);
    assert!(verify_rrset(&rrset, &sigs, &keys, now(), &p).is_ok());
    keys.push(key_record(&dnskey(256, 13, RFC6605_P256_KEY)));
    assert_eq!(
        verify_rrset(&rrset, &sigs, &keys, now(), &p),
        Err(VerifyError::TooManyDnskeys { count: 17, max: 16 })
    );
    // Only DNSKEY records are counted.
    keys.pop();
    keys.push(a_record());
    assert!(verify_rrset(&rrset, &sigs, &keys, now(), &p).is_ok());
}

#[test]
fn at_most_2_keys_share_a_tag() {
    let p = Policy::default();
    let rrset = [a_record()];
    let sigs = [sig_record(&good_sig())];
    let keys = colliding(3);
    let recs: Vec<Record> = keys.iter().map(key_record).collect();
    // Three keys with the tag: refused before any is tried.
    let err = verify_rrset(&rrset, &sigs, &recs, now(), &p).expect_err("collision");
    assert_eq!(
        err.problems(),
        vec![&SignatureProblem::KeyTagCollision { count: 3, max: 2 }]
    );
    // Two are tried in order, and the good one second still verifies, at the cost of two checks.
    let mut two = vec![recs[1].clone(), recs[0].clone()];
    let v = verify_rrset(&rrset, &sigs, &two, now(), &p).expect("verifies");
    assert_eq!((v.key_index, v.verifications), (1, 2));
    two.reverse();
    let v = verify_rrset(&rrset, &sigs, &two, now(), &p).expect("verifies");
    assert_eq!((v.key_index, v.verifications), (0, 1));
    // The limit is the policy's.
    let mut roomy = Policy::default();
    roomy.limits.max_keys_per_tag = 3;
    assert!(verify_rrset(&rrset, &sigs, &recs, now(), &roomy).is_ok());
    let mut strict = Policy::default();
    strict.limits.max_keys_per_tag = 1;
    assert_eq!(
        verify_rrset(&rrset, &sigs, &two, now(), &strict)
            .expect_err("two")
            .problems(),
        vec![&SignatureProblem::KeyTagCollision { count: 2, max: 1 }]
    );
}

#[test]
fn at_most_32_signature_checks() {
    let rrset = [a_record()];
    let keys: Vec<Record> = colliding(2).iter().map(key_record).collect();
    // Eight bad RRSIGs against two keys each is sixteen checks; the good one after them would be the seventeenth.
    let mut sigs: Vec<Record> = (0..7).map(|_| sig_record(&bad_sig())).collect();
    sigs.push(sig_record(&good_sig()));
    let mut p = Policy::default();
    let v = verify_rrset(&rrset, &sigs, &keys, now(), &p).expect("verifies");
    // Seven bad RRSIGs cost two checks each, the good one one (it is the first key).
    assert_eq!(v.verifications, 15);
    // A budget that runs out turns the RRSIG it stops, and the rest, into a typed failure: the second RRSIG gets one
    // check of its two, which is not enough to call it bad.
    p.limits.max_verifications = 3;
    let err = verify_rrset(&rrset, &sigs, &keys, now(), &p).expect_err("budget");
    let problems = err.problems();
    assert_eq!(problems.len(), 8);
    assert_eq!(problems[0], &SignatureProblem::BadSignature);
    assert!(
        problems[2..]
            .iter()
            .all(|p| **p == SignatureProblem::VerificationBudget),
        "{problems:?}"
    );
    p.limits.max_verifications = 15;
    assert!(verify_rrset(&rrset, &sigs, &keys, now(), &p).is_ok());
    p.limits.max_verifications = 14;
    assert!(verify_rrset(&rrset, &sigs, &keys, now(), &p).is_err());
}

#[test]
fn revoked_keys_with_the_tag_do_not_count_toward_the_tag_limit() {
    // Keys with the REVOKE bit never verify (RFC 5011 2.1), so they cost no check and do not push a zone over
    // `max_keys_per_tag`. Each decoy has the bit set and the tag of the good key: the flag adds 0x80 to the sum, and an
    // odd octet of the public key gives it back.
    let p = Policy::default();
    let rrset = [a_record()];
    let sigs = [sig_record(&good_sig())];
    let good = dnskey(257, 13, RFC6605_P256_KEY);
    let decoys: Vec<Dnskey> = (0..4u8)
        .map(|d| {
            let mut k = good.clone();
            k.flags |= Dnskey::REVOKE;
            k.public_key[1] -= 0x80;
            k.public_key[3] -= d;
            k.public_key[5] += d;
            assert_eq!(k.key_tag(), good.key_tag());
            assert!(k.is_revoked());
            k
        })
        .collect();
    let mut recs: Vec<Record> = decoys.iter().map(key_record).collect();
    recs.push(key_record(&good));
    let v = verify_rrset(&rrset, &sigs, &recs, now(), &p).expect("verifies");
    assert_eq!(v.verifications, 1);
    // Without the good key nothing matches at all.
    recs.pop();
    let err = verify_rrset(&rrset, &sigs, &recs, now(), &p).expect_err("only revoked keys");
    assert_eq!(err.problems(), vec![&SignatureProblem::NoMatchingKey]);
}
