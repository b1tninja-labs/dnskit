//! Builders for the denial tests: names, bit maps and NSEC records.
#![allow(dead_code)]

use dnskit::wire::Name;
use dnskit_dnssec::denial::{DenialRecord, NsecRecord};
use dnskit_dnssec::{Nsec, TypeBitmap};

pub const A: u16 = 1;
pub const NS: u16 = 2;
pub const CNAME: u16 = 5;
pub const SOA: u16 = 6;
pub const HINFO: u16 = 13;
pub const MX: u16 = 15;
pub const TXT: u16 = 16;
pub const AAAA: u16 = 28;
pub const DNAME: u16 = 39;
pub const DS: u16 = 43;
pub const RRSIG: u16 = 46;
pub const NSEC: u16 = 47;
pub const DNSKEY: u16 = 48;
pub const NSEC3PARAM: u16 = 51;
pub const NXNAME: u16 = 128;

pub fn n(s: &str) -> Name {
    Name::from_presentation(s).expect("name")
}

/// The NSEC type bit map holding `types`, in the wire form of RFC 4034 4.1.2.
pub fn bitmap(types: &[u16]) -> TypeBitmap {
    let mut sorted = types.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    let mut out = Vec::new();
    let mut window = None;
    let mut map = [0u8; 32];
    let mut len = 0usize;
    let flush = |out: &mut Vec<u8>, window: Option<u8>, map: &[u8; 32], len: usize| {
        if let Some(w) = window {
            out.push(w);
            out.push(u8::try_from(len).expect("len"));
            out.extend_from_slice(&map[..len]);
        }
    };
    for t in sorted {
        let [w, bit] = t.to_be_bytes();
        if window != Some(w) {
            flush(&mut out, window, &map, len);
            window = Some(w);
            map = [0; 32];
            len = 0;
        }
        map[usize::from(bit / 8)] |= 0x80 >> (bit % 8);
        len = len.max(usize::from(bit / 8) + 1);
    }
    flush(&mut out, window, &map, len);
    TypeBitmap::parse(&out).expect("bitmap")
}

/// The RRSIG Labels field an owner name takes: its label count, a leading `*` not counted.
pub fn labels_of(owner: &Name) -> u8 {
    let mut it = owner.labels();
    let first_is_star = it.next().is_some_and(|l| l == b"*");
    let total = owner.labels().count();
    u8::try_from(total - usize::from(first_is_star)).expect("labels")
}

/// An NSEC record whose RRSIG has the Labels field `labels`.
pub fn nsec_l(owner: &str, next: &str, types: &[u16], labels: u8) -> DenialRecord {
    DenialRecord::Nsec(NsecRecord {
        owner: n(owner),
        rdata: Nsec {
            next: n(next),
            types: bitmap(types),
        },
        rrsig_labels: labels,
    })
}

/// An NSEC record with the Labels field its owner name implies.
pub fn nsec(owner: &str, next: &str, types: &[u16]) -> DenialRecord {
    nsec_l(owner, next, types, labels_of(&n(owner)))
}

/// The owner of an NSEC record.
pub fn owner_of(r: &DenialRecord) -> Name {
    match r {
        DenialRecord::Nsec(r) => r.owner.clone(),
        other => panic!("not an NSEC: {other:?}"),
    }
}

/// The records of `zone` whose owner is one of `owners`.
pub fn pick(zone: &[DenialRecord], owners: &[&str]) -> Vec<DenialRecord> {
    owners
        .iter()
        .map(|o| {
            let o = n(o);
            zone.iter()
                .find(|r| owner_of(r) == o)
                .unwrap_or_else(|| panic!("no record at {o}"))
                .clone()
        })
        .collect()
}

/// The NSEC chain of the zone of RFC 4035 appendix A.
pub fn rfc4035_zone() -> Vec<DenialRecord> {
    vec![
        nsec(
            "example.",
            "a.example.",
            &[NS, SOA, MX, RRSIG, NSEC, DNSKEY],
        ),
        nsec("a.example.", "ai.example.", &[NS, DS, RRSIG, NSEC]),
        nsec("ai.example.", "b.example.", &[A, HINFO, AAAA, RRSIG, NSEC]),
        nsec("b.example.", "ns1.example.", &[NS, RRSIG, NSEC]),
        nsec("ns1.example.", "ns2.example.", &[A, RRSIG, NSEC]),
        nsec("ns2.example.", "*.w.example.", &[A, RRSIG, NSEC]),
        nsec("*.w.example.", "x.w.example.", &[MX, RRSIG, NSEC]),
        nsec("x.w.example.", "x.y.w.example.", &[MX, RRSIG, NSEC]),
        nsec("x.y.w.example.", "xx.example.", &[MX, RRSIG, NSEC]),
        nsec("xx.example.", "example.", &[A, HINFO, AAAA, RRSIG, NSEC]),
    ]
}
