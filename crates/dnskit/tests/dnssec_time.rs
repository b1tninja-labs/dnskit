//! The validity interval of an RRSIG, with serial number arithmetic (RFC 4034 3.1.5, RFC 1982 3.2).

#![cfg(feature = "dnssec")]

#[path = "dnssec_common/mod.rs"]
mod common;

use dnskit::dnssec::{Rrsig, ValidityError, serial_le};
use dnskit::wire::Type;

fn sig(inception: u32, expiration: u32) -> Rrsig {
    Rrsig {
        type_covered: Type::A,
        algorithm: 13,
        labels: 2,
        original_ttl: 3600,
        expiration,
        inception,
        key_tag: 1,
        signer: common::name("example.net"),
        signature: vec![0; 64],
    }
}

#[test]
fn the_interval_is_closed_at_both_ends() {
    let s = sig(1000, 2000);
    assert_eq!(s.check_validity(999, 0), Err(ValidityError::NotYetValid));
    assert_eq!(s.check_validity(1000, 0), Ok(()));
    assert_eq!(s.check_validity(1500, 0), Ok(()));
    assert_eq!(s.check_validity(2000, 0), Ok(()));
    assert_eq!(s.check_validity(2001, 0), Err(ValidityError::Expired));
}

#[test]
fn skew_moves_each_end_by_that_many_seconds() {
    let s = sig(1000, 2000);
    assert_eq!(s.check_validity(990, 10), Ok(()));
    assert_eq!(s.check_validity(989, 10), Err(ValidityError::NotYetValid));
    assert_eq!(s.check_validity(2010, 10), Ok(()));
    assert_eq!(s.check_validity(2011, 10), Err(ValidityError::Expired));
}

#[test]
fn the_interval_may_wrap_past_the_32_bit_limit() {
    // Inception near 2^32 and an expiration after the wrap: the expiration is numerically smaller (RFC 4034 3.1.5).
    let s = sig(u32::MAX - 100, 100);
    assert_eq!(
        s.check_validity(u64::from(u32::MAX) - 101, 0),
        Err(ValidityError::NotYetValid)
    );
    assert_eq!(s.check_validity(u64::from(u32::MAX) - 100, 0), Ok(()));
    assert_eq!(s.check_validity(u64::from(u32::MAX), 0), Ok(()));
    // Unix time 2^32 reads as 0 once reduced to 32 bits.
    assert_eq!(s.check_validity(1 << 32, 0), Ok(()));
    assert_eq!(s.check_validity((1 << 32) + 100, 0), Ok(()));
    assert_eq!(
        s.check_validity((1 << 32) + 101, 0),
        Err(ValidityError::Expired)
    );
    // Skew across the wrap.
    assert_eq!(s.check_validity(u64::from(u32::MAX) - 105, 5), Ok(()));
    assert_eq!(s.check_validity((1 << 32) + 105, 5), Ok(()));
}

#[test]
fn serial_comparison_follows_rfc_1982() {
    assert!(serial_le(1, 1));
    assert!(serial_le(1, 2));
    assert!(!serial_le(2, 1));
    assert!(serial_le(u32::MAX, 0));
    assert!(!serial_le(0, u32::MAX));
    // Exactly half the range apart is undefined in the RFC; here it is false both ways.
    assert!(!serial_le(0, 1 << 31));
    assert!(!serial_le(1 << 31, 0));
    assert!(serial_le(0, (1 << 31) - 1));
    assert!(serial_le(1 << 31, u32::MAX));
}

#[test]
fn seconds_left_counts_down_to_the_expiration() {
    let s = sig(1000, 2000);
    assert_eq!(s.seconds_left(1500), 500);
    assert_eq!(s.seconds_left(2000), 0);
    assert_eq!(s.seconds_left(2500), 0);
    assert_eq!(sig(1, 100).seconds_left((1 << 32) + 40), 60);
}
