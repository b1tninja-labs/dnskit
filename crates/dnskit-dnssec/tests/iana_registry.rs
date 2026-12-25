//! Stage 5 registry check: the numbers the validator uses agree with IANA's registries.
//!
//! Two parts, as in `dnskit`'s own `tests/iana_registry.rs`:
//!
//! * always-on tests that pin every number the crate writes down;
//! * registry tests that scan the XML files (std only) and check the same numbers: `dns-sec-alg-numbers.xml`,
//!   `ds-rr-types.xml`, `dnskey-flags.xml`, `dnssec-nsec3-parameters.xml`, `dns-parameters.xml` and, for the built-in
//!   anchors, `root-anchors.xml`. Each is SKIPPED, with a message and a passing result, when the file is absent from the
//!   default directory (CI machines). `DNSKIT_IANA_DIR` points at another directory, and every file asked for there
//!   must be readable, except `root-anchors.xml`, which is skipped when absent either way.

use std::fmt::Write as _;

use dnskit_dnssec::{
    Algorithm, AlgorithmStatus, DigestType, Dnskey, Nsec3, Policy, root_anchors, types,
};

const DEFAULT_DIR: &str = r"D:\reference\iana";

/// (number, mnemonic) of every algorithm the crate implements.
const ALGORITHMS: [(u8, &str); 8] = [
    (5, "RSASHA1"),
    (7, "RSASHA1-NSEC3-SHA1"),
    (8, "RSASHA256"),
    (10, "RSASHA512"),
    (13, "ECDSAP256SHA256"),
    (14, "ECDSAP384SHA384"),
    (15, "ED25519"),
    (16, "ED448"),
];

/// (number, description in the registry) of every digest type the crate implements.
const DIGESTS: [(u8, &str); 3] = [(1, "SHA-1"), (2, "SHA-256"), (4, "SHA-384")];

/// Algorithms the crate never validates with.
const NEVER: [u8; 4] = [1, 3, 6, 12];

/// (name in the registry, the crate's constant).
fn record_types() -> [(&'static str, u16); 6] {
    [
        ("DS", types::DS.0),
        ("RRSIG", types::RRSIG.0),
        ("NSEC", types::NSEC.0),
        ("DNSKEY", types::DNSKEY.0),
        ("NSEC3", types::NSEC3.0),
        ("NSEC3PARAM", types::NSEC3PARAM.0),
    ]
}

fn sha1_allowed() -> Policy {
    let mut p = Policy::default();
    p.allow_sha1_signatures = true;
    p
}

fn implemented(n: u8, policy: &Policy) -> bool {
    matches!(policy.algorithm_status(n), AlgorithmStatus::Supported(_))
}

#[test]
fn the_numbers_the_crate_writes_down_are_pinned() {
    for (n, mnemonic) in ALGORITHMS {
        let a = Algorithm::from_number(n).unwrap_or_else(|| panic!("algorithm {n}"));
        assert_eq!((a.number(), a.mnemonic()), (n, mnemonic));
    }
    let known: Vec<u8> = (0..=255)
        .filter(|&n| Algorithm::from_number(n).is_some())
        .collect();
    assert_eq!(known, ALGORITHMS.map(|(n, _)| n));
    for n in NEVER {
        assert_eq!(
            sha1_allowed().algorithm_status(n),
            AlgorithmStatus::Never,
            "algorithm {n}"
        );
    }
    for (n, _) in DIGESTS {
        assert_eq!(DigestType::from_number(n).map(DigestType::number), Some(n));
    }
    let digests: Vec<u8> = (0..=255)
        .filter(|&n| DigestType::from_number(n).is_some())
        .collect();
    assert_eq!(digests, DIGESTS.map(|(n, _)| n));
    assert_eq!(record_types().map(|(_, v)| v), [43, 46, 47, 48, 50, 51]);
    assert_eq!(
        (Dnskey::ZONE_KEY, Dnskey::REVOKE, Dnskey::SEP),
        (0x0100, 0x0080, 0x0001)
    );
    assert_eq!(Nsec3::OPT_OUT, 0x01);
}

/// The text of the file, or `None` after saying why the check is skipped.
fn registry(file: &str, optional: bool) -> Option<String> {
    let chosen = std::env::var("DNSKIT_IANA_DIR").ok();
    let path = std::path::Path::new(chosen.as_deref().unwrap_or(DEFAULT_DIR)).join(file);
    match std::fs::read_to_string(&path) {
        Ok(text) => Some(text),
        Err(e) if optional || chosen.is_none() => {
            eprintln!("SKIPPED {file}: {} ({e})", path.display());
            None
        }
        Err(e) => panic!("{}: {e}", path.display()),
    }
}

/// The `<record>` blocks of the sub-registry with this id, or of the whole file when `id` is empty.
fn records<'a>(xml: &'a str, id: &str) -> Vec<&'a str> {
    let section = if id.is_empty() {
        xml
    } else {
        let start = xml
            .find(&format!("<registry id=\"{id}\""))
            .unwrap_or_else(|| panic!("no registry {id}"));
        let rest = &xml[start..];
        &rest[..rest.find("</registry>").expect("registry end")]
    };
    section
        .split("<record")
        .skip(1)
        .filter_map(|block| block.split_once("</record>").map(|(b, _)| b))
        .collect()
}

/// The text of the first `<tag>` in a block.
fn tag<'a>(block: &'a str, tag: &str) -> Option<&'a str> {
    let (_, rest) = block.split_once(&format!("<{tag}>"))?;
    let (text, _) = rest.split_once(&format!("</{tag}>"))?;
    Some(text.trim())
}

fn row<'a>(rows: &[&'a str], key: &str, value: &str) -> &'a str {
    rows.iter()
        .copied()
        .find(|r| tag(r, key) == Some(value))
        .unwrap_or_else(|| panic!("no row with {key} {value}"))
}

#[test]
fn iana_algorithm_numbers() {
    let Some(xml) = registry("dns-sec-alg-numbers.xml", false) else {
        return;
    };
    let rows = records(&xml, "dns-sec-alg-numbers-1");
    for (n, mnemonic) in ALGORITHMS {
        assert_eq!(
            tag(row(&rows, "number", &n.to_string()), "mnemonic"),
            Some(mnemonic),
            "algorithm {n}"
        );
    }
    for r in &rows {
        let Some(n) = tag(r, "number").and_then(|v| v.parse::<u8>().ok()) else {
            continue;
        };
        if tag(r, "usevalid") == Some("MUST NOT") {
            assert!(
                !implemented(n, &sha1_allowed()),
                "{n} MUST NOT be used to validate"
            );
        }
        if tag(r, "impvalid") == Some("MUST") {
            assert!(
                implemented(n, &sha1_allowed()),
                "{n} MUST be implemented for validation"
            );
        }
    }
    for n in NEVER {
        assert_eq!(
            tag(row(&rows, "number", &n.to_string()), "usevalid"),
            Some("MUST NOT"),
            "algorithm {n}"
        );
    }
}

#[test]
fn iana_ds_digest_types() {
    let Some(xml) = registry("ds-rr-types.xml", false) else {
        return;
    };
    let rows = records(&xml, "ds-rr-types-1");
    for (n, name) in DIGESTS {
        assert_eq!(
            tag(row(&rows, "value", &n.to_string()), "description"),
            Some(name),
            "digest {n}"
        );
    }
    for r in &rows {
        let Some(n) = tag(r, "value").and_then(|v| v.parse::<u8>().ok()) else {
            continue;
        };
        if tag(r, "usevalid") == Some("MUST NOT") {
            assert_eq!(
                DigestType::from_number(n),
                None,
                "{n} MUST NOT be used to validate"
            );
        }
        if tag(r, "impvalid") == Some("MUST") {
            assert!(
                DigestType::from_number(n).is_some(),
                "{n} MUST be implemented for validation"
            );
        }
    }
}

#[test]
fn iana_flags_and_nsec3_parameters() {
    if let Some(xml) = registry("dnskey-flags.xml", false) {
        let rows = records(&xml, "dnskey-flags-1");
        // Bit 0 is the most significant of the 16.
        for (name, mask) in [
            ("ZONE", Dnskey::ZONE_KEY),
            ("REVOKE", Dnskey::REVOKE),
            ("Secure Entry Point (SEP)", Dnskey::SEP),
        ] {
            let bit = tag(row(&rows, "description", name), "value").expect("bit");
            assert_eq!(
                bit.parse::<u32>().ok(),
                Some(mask.leading_zeros()),
                "{name}"
            );
        }
    }
    if let Some(xml) = registry("dnssec-nsec3-parameters.xml", false) {
        let flags = records(&xml, "dnssec-nsec3-parameters-1");
        let bit = tag(row(&flags, "description", "Opt-Out"), "value").expect("bit");
        assert_eq!(
            bit.parse::<u32>().ok(),
            Some(Nsec3::OPT_OUT.leading_zeros())
        );
        let hashes = records(&xml, "dnssec-nsec3-parameters-3");
        assert_eq!(
            tag(row(&hashes, "description", "SHA-1"), "value"),
            Some("1")
        );
    }
}

#[test]
fn iana_record_types() {
    let Some(xml) = registry("dns-parameters.xml", false) else {
        return;
    };
    let rows = records(&xml, "dns-parameters-4");
    for (name, value) in record_types() {
        assert_eq!(
            tag(row(&rows, "type", name), "value"),
            Some(value.to_string().as_str()),
            "{name}"
        );
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut out, b| {
        // Writing to a String cannot fail.
        let _ = write!(out, "{b:02X}");
        out
    })
}

/// Every anchor built in is a `KeyDigest` IANA lists and has not ended, and every such digest is built in.
#[test]
fn iana_root_anchors() {
    let Some(xml) = registry("root-anchors.xml", true) else {
        return;
    };
    let mut current: Vec<(u16, u8, u8, String)> = xml
        .split("<KeyDigest")
        .skip(1)
        .filter_map(|block| block.split_once("</KeyDigest>"))
        .filter(|(block, _)| {
            !block
                .split('>')
                .next()
                .unwrap_or_default()
                .contains("validUntil")
        })
        .map(|(block, _)| {
            let num = |t: &str| {
                tag(block, t)
                    .and_then(|v| v.parse::<u16>().ok())
                    .expect("number")
            };
            (
                num("KeyTag"),
                u8::try_from(num("Algorithm")).expect("algorithm"),
                u8::try_from(num("DigestType")).expect("digest type"),
                tag(block, "Digest").expect("digest").to_ascii_uppercase(),
            )
        })
        .collect();
    current.sort();
    let mut ours: Vec<(u16, u8, u8, String)> = root_anchors()
        .as_slice()
        .iter()
        .map(|a| match a {
            dnskit_dnssec::TrustAnchor::Ds { ds, .. } => {
                (ds.key_tag, ds.algorithm, ds.digest_type, hex(&ds.digest))
            }
            other => panic!("built-in anchors are DS records: {other:?}"),
        })
        .collect();
    ours.sort();
    assert_eq!(ours, current);
}
