//! The record type numbers the canonical form writes as bare numbers, held to a snapshot of the IANA `dns-parameters`
//! registry (`https://www.iana.org/assignments/dns-parameters`, "Resource Record (RR) TYPEs", updated 2026-12-07, read
//! 2026-12-25 with the `primarysource` `iana_*` tools). No file is read.

use dnskit::wire::{Rdata, Type};
use dnskit_dnssec::canonical_rdata;

/// The canonical form names types by bare number: each one here, with its mnemonic from `dns-parameters-4`, has the
/// names in its RDATA lowercased (which types those are is RFC 4034 6.2 and RFC 6840 5.1, not the registry).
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
    for (name, number, prefix, names, tail) in rows.into_iter().chain([rrsig]) {
        let got = canonical_rdata(&rdata(number, prefix, b'A', names, tail))
            .unwrap_or_else(|e| panic!("{name}: {e:?}"));
        let want = bytes(&rdata(number, prefix, b'a', names, tail));
        assert_eq!(got, want, "{name}");
    }
    // Types outside the list keep their octets, NSEC among them.
    for (name, number) in [("TXT", 16), ("NSEC", 47), ("SVCB", 64)] {
        let input = rdata(number, &[], b'A', 1, 1);
        assert_eq!(canonical_rdata(&input).unwrap(), bytes(&input), "{name}");
    }
}
