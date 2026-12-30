//! The captured responses of `tests/dnssec_fixtures` (see its README), decoded.
#![allow(dead_code)]

use std::fs;
use std::path::PathBuf;

use dnskit::dnssec::{Dnskey, Ds, Rrsig, types};
use dnskit::wire::{Message, Name, Record, Type};

/// 2026-12-19T14:50:00Z, inside the capture window. Every test that checks a signature pins this time.
pub const CAPTURE_TIME: u64 = 1_797_691_800;

pub fn path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("dnssec_fixtures")
        .join(format!("{name}.hex"))
}

/// The raw octets of the captured message `name`.
pub fn raw(name: &str) -> Vec<u8> {
    let text = fs::read_to_string(path(name)).expect("fixture");
    super::hex(text.trim())
}

/// The captured message `name`, decoded.
pub fn message(name: &str) -> Message {
    Message::decode(&raw(name)).expect("fixture decodes")
}

/// The answer section of the captured message.
pub fn answers(name: &str) -> Vec<Record> {
    message(name).answers
}

pub fn records_of(records: &[Record], owner: &Name, rtype: Type) -> Vec<Record> {
    records
        .iter()
        .filter(|r| r.name == *owner && r.rtype() == rtype)
        .cloned()
        .collect()
}

/// The DS data in the answer section of the captured message.
pub fn ds_of(name: &str) -> Vec<Ds> {
    answers(name)
        .iter()
        .filter(|r| r.rtype() == types::DS)
        .map(|r| Ds::from_rdata(&r.rdata).expect("DS"))
        .collect()
}

/// The DNSKEYs in the answer section of the captured message.
pub fn keys_of(name: &str) -> Vec<Dnskey> {
    answers(name)
        .iter()
        .filter(|r| r.rtype() == types::DNSKEY)
        .map(|r| Dnskey::from_rdata(&r.rdata).expect("DNSKEY"))
        .collect()
}

/// The RRSIGs in the answer section that cover `covered`.
pub fn rrsigs_covering(records: &[Record], covered: Type) -> Vec<Rrsig> {
    records
        .iter()
        .filter(|r| r.rtype() == types::RRSIG)
        .filter_map(|r| Rrsig::from_rdata(&r.rdata).ok())
        .filter(|s| s.type_covered == covered)
        .collect()
}
