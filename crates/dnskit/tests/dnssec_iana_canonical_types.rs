//! The record type numbers the canonical form writes as bare numbers, held to a snapshot of the IANA `dns-parameters`
//! registry (`https://www.iana.org/assignments/dns-parameters`, "Resource Record (RR) TYPEs", updated 2026-12-07, read
//! 2026-12-25 with the `primarysource` `iana_*` tools). No file is read.

#![cfg(feature = "dnssec")]

use dnskit::dnssec::canonical_rdata;
use dnskit::wire::{Rdata, Type};

/// The canonical form names types by bare number: each one here, with its mnemonic from `dns-parameters-4`, has the
/// names in its RDATA lowercased, and no other type does. Which types those are is not the registry's matter: RFC 3597
/// section 7 closes the list at the types published before it (its verified erratum 1063 points to the fuller list of
/// RFC 4034 section 6.2, which adds RRSIG and NSEC), and RFC 6840 section 5.1 takes NSEC and HINFO back out of it.
#[test]
fn canonical_form_type_numbers_match_the_registry_snapshot() {
    // (mnemonic, number, octets before the names, names, octets after them)
    let rows: [(&str, u16, &[u8], usize, usize); 22] = [
        ("NS", 2, &[], 1, 0),
        ("MD", 3, &[], 1, 0),
        ("MF", 4, &[], 1, 0),
        ("CNAME", 5, &[], 1, 0),
        ("SOA", 6, &[], 2, 20),
        ("MB", 7, &[], 1, 0),
        ("MG", 8, &[], 1, 0),
        ("MR", 9, &[], 1, 0),
        ("PTR", 12, &[], 1, 0),
        ("MINFO", 14, &[], 2, 0),
        ("MX", 15, &[0; 2], 1, 0),
        ("RP", 17, &[], 2, 0),
        ("AFSDB", 18, &[0; 2], 1, 0),
        ("RT", 21, &[0; 2], 1, 0),
        ("SIG", 24, &[0; 18], 1, 1),
        ("PX", 26, &[0; 2], 2, 0),
        ("NXT", 30, &[], 1, 1),
        ("SRV", 33, &[0; 6], 1, 0),
        ("NAPTR", 35, &[0; 7], 1, 0),
        ("KX", 36, &[0; 2], 1, 0),
        ("A6", 38, &[128], 1, 0),
        ("DNAME", 39, &[], 1, 0),
    ];
    let rdata = |number: u16, prefix: &[u8], label: u8, names: usize, tail: usize| {
        let mut data = prefix.to_vec();
        for _ in 0..names {
            data.extend_from_slice(&[1, label, 0]);
        }
        data.resize(data.len() + tail, 0);
        Rdata::Unknown {
            rtype: Type(number),
            data,
        }
    };
    let bytes = |r: &Rdata| match r {
        Rdata::Unknown { data, .. } => data.clone(),
        other => panic!("{other:?}"),
    };
    let rrsig = ("RRSIG", 46, &[0; 18][..], 1, 1);
    let all: Vec<_> = rows.into_iter().chain([rrsig]).collect();
    for &(name, number, prefix, names, tail) in &all {
        let got = canonical_rdata(&rdata(number, prefix, b'A', names, tail))
            .unwrap_or_else(|e| panic!("{name}: {e:?}"));
        let want = bytes(&rdata(number, prefix, b'a', names, tail));
        assert_eq!(got, want, "{name}");
    }
    // Every other type keeps its octets, whatever they are. One octet 0xff fits no layout with a name in it (too long a
    // label, too short a prefix or fixed field), so the types that refuse it are exactly those the form reads names in.
    // OPT has no canonical form at all.
    let mut listed: Vec<u16> = all.iter().map(|row| row.1).collect();
    listed.sort_unstable();
    let mut read = Vec::new();
    for number in (0..=u16::MAX).filter(|&n| n != 41) {
        let probe = Rdata::Unknown {
            rtype: Type(number),
            data: vec![0xff],
        };
        match canonical_rdata(&probe) {
            Ok(got) => assert_eq!(got, [0xff], "type {number}"),
            Err(_) => read.push(number),
        }
    }
    assert_eq!(read, listed);
}
