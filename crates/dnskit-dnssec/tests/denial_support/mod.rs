//! Builders for the denial tests: names, bit maps and NSEC records.
#![allow(dead_code)]

use dnskit::wire::Name;
use dnskit_dnssec::denial::{DenialRecord, Nsec3Record, NsecRecord, base32hex_decode};
use dnskit_dnssec::{Nsec, Nsec3, TypeBitmap};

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
        DenialRecord::Nsec3(r) => r.owner.clone(),
        other => panic!("unknown record: {other:?}"),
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

/// An NSEC3 record in `zone` whose owner label is `label` and whose RRSIG has the Labels field `labels`.
#[allow(clippy::too_many_arguments)]
pub fn nsec3_l(
    label: &str,
    zone: &str,
    (hash_algorithm, flags, iterations): (u8, u8, u16),
    salt: &[u8],
    next: &str,
    types: &[u16],
    labels: u8,
) -> DenialRecord {
    let owner = n(&format!("{label}.{zone}"));
    DenialRecord::Nsec3(Nsec3Record {
        owner,
        rdata: Nsec3 {
            hash_algorithm,
            flags,
            iterations,
            salt: salt.to_vec(),
            next_hashed: base32hex_decode(next.as_bytes()).expect("next hash"),
            types: bitmap(types),
        },
        rrsig_labels: labels,
    })
}

/// An NSEC3 record with the Labels field its owner implies: the zone's label count plus one.
pub fn nsec3(
    label: &str,
    zone: &str,
    params: (u8, u8, u16),
    salt: &[u8],
    next: &str,
    types: &[u16],
) -> DenialRecord {
    let labels = labels_of(&n(zone)) + 1;
    nsec3_l(label, zone, params, salt, next, types, labels)
}

pub const SALT_5155: [u8; 4] = [0xaa, 0xbb, 0xcc, 0xdd];

/// The NSEC3 chain of the zone of RFC 5155 appendix A, with the given Opt-Out flag on every record.
pub fn rfc5155_zone(flags: u8) -> Vec<DenialRecord> {
    let r = |owner: &str, next: &str, types: &[u16]| {
        nsec3(owner, "example.", (1, flags, 12), &SALT_5155, next, types)
    };
    vec![
        r(
            "0p9mhaveqvm6t7vbl5lop2u3t2rp3tom",
            "2t7b4g4vsa5smi47k61mv5bv1a22bojr",
            &[MX, DNSKEY, NS, SOA, NSEC3PARAM, RRSIG],
        ),
        r(
            "2t7b4g4vsa5smi47k61mv5bv1a22bojr",
            "2vptu5timamqttgl4luu9kg21e0aor3s",
            &[A, RRSIG],
        ),
        r(
            "2vptu5timamqttgl4luu9kg21e0aor3s",
            "35mthgpgcu1qg68fab165klnsnk3dpvl",
            &[MX, RRSIG],
        ),
        r(
            "35mthgpgcu1qg68fab165klnsnk3dpvl",
            "b4um86eghhds6nea196smvmlo4ors995",
            &[NS, DS, RRSIG],
        ),
        r(
            "b4um86eghhds6nea196smvmlo4ors995",
            "gjeqe526plbf1g8mklp59enfd789njgi",
            &[MX, RRSIG],
        ),
        r(
            "gjeqe526plbf1g8mklp59enfd789njgi",
            "ji6neoaepv8b5o6k4ev33abha8ht9fgc",
            &[HINFO, A, AAAA, RRSIG],
        ),
        r(
            "ji6neoaepv8b5o6k4ev33abha8ht9fgc",
            "k8udemvp1j2f7eg6jebps17vp3n8i58h",
            &[],
        ),
        r(
            "k8udemvp1j2f7eg6jebps17vp3n8i58h",
            "kohar7mbb8dc2ce8a9qvl8hon4k53uhi",
            &[],
        ),
        r(
            "kohar7mbb8dc2ce8a9qvl8hon4k53uhi",
            "q04jkcevqvmu85r014c7dkba38o0ji5r",
            &[A, RRSIG],
        ),
        r(
            "q04jkcevqvmu85r014c7dkba38o0ji5r",
            "r53bq7cc2uvmubfu5ocmm6pers9tk9en",
            &[A, RRSIG],
        ),
        r(
            "r53bq7cc2uvmubfu5ocmm6pers9tk9en",
            "t644ebqk9bibcna874givr6joj62mlhv",
            &[MX, RRSIG],
        ),
        r(
            "t644ebqk9bibcna874givr6joj62mlhv",
            "0p9mhaveqvm6t7vbl5lop2u3t2rp3tom",
            &[HINFO, A, AAAA, RRSIG],
        ),
    ]
}

/// The records of an NSEC3 `zone` whose owner label is one of `labels` (a prefix of the 32 characters is enough).
pub fn pick3(zone: &[DenialRecord], labels: &[&str]) -> Vec<DenialRecord> {
    labels
        .iter()
        .map(|l| {
            zone.iter()
                .find(|r| {
                    owner_of(r)
                        .labels()
                        .next()
                        .is_some_and(|x| x.starts_with(l.as_bytes()))
                })
                .unwrap_or_else(|| panic!("no record {l}"))
                .clone()
        })
        .collect()
}

/// `records` with `edit` applied to the NSEC3 data of the record whose owner label starts with `label`.
pub fn edit3(
    records: &[DenialRecord],
    label: &str,
    edit: impl FnOnce(&mut Nsec3Record),
) -> Vec<DenialRecord> {
    let mut out = records.to_vec();
    let mut edit = Some(edit);
    for r in &mut out {
        if let DenialRecord::Nsec3(x) = r {
            if x.owner
                .labels()
                .next()
                .is_some_and(|l| l.starts_with(label.as_bytes()))
            {
                (edit.take().expect("one record"))(x);
            }
        }
    }
    assert!(edit.is_none(), "no record {label}");
    out
}
