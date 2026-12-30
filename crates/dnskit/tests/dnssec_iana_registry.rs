//! Stage 5 registry check: the numbers the validator uses agree with IANA's registries.
//!
//! Two parts, as in `dnskit`'s own `tests/iana_registry.rs`:
//!
//! * always-on tests that pin the registry numbers, digest lengths and built-in anchors that can be seen from outside the
//!   crate. Numbers behind private constants are pinned by unit tests beside them (DNAME, NXNAME and the meta types in
//!   `src/denial/mod.rs`, DNAME and NXNAME in `src/validator.rs`); the two fixed by an RFC rather than a registry are
//!   pinned by behaviour (DNSKEY protocol 3 in `tests/dnssec_keys.rs` and `tests/dnssec_tamper.rs`, the NSEC3 flags bound in
//!   `tests/dnssec_denial_nsec3.rs`);
//! * registry tests that scan the XML files (std only) and check the same numbers: `dns-sec-alg-numbers.xml`,
//!   `ds-rr-types.xml`, `dnskey-flags.xml`, `dnssec-nsec3-parameters.xml`, `dns-parameters.xml` and, for the built-in
//!   anchors, `root-anchors.xml`. Each but the last is SKIPPED, with a message and a passing result, when the file is
//!   absent from the default directory (CI machines). `DNSKIT_IANA_DIR` points at another directory, and every file
//!   asked for there must be readable. A passing run therefore does not show that a file was read: run with
//!   `--nocapture` and look for `SKIPPED`.
//! * `iana_root_anchors` is `#[ignore]`d, so that a run reports it as not run instead of passed: `root-anchors.xml` is
//!   not part of the usual download. Run it with `-- --ignored` when you have the file; it fails without it. Until then
//!   the built-in anchors are not compared with IANA's current list, only with the copy pinned here and the root keys
//!   captured when they were taken (`tests/dnssec_anchors.rs`).
//!
//! The release workflow does not run these: `dnskit::dnssec` is not published (`publish = false`), so a release ships
//! none of these numbers.

#![cfg(feature = "dnssec")]

use std::fmt::Write as _;

use dnskit::dnssec::denial::{SHA1, SHA1_LEN, nsec3_hash};
use dnskit::dnssec::{
    Algorithm, AlgorithmStatus, DigestType, Dnskey, Ds, Nsec3, Policy, root_anchors, types,
};
use dnskit::wire::Name;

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
    // The only NSEC3 hash algorithm there is (RFC 5155 section 11).
    assert_eq!((SHA1, SHA1_LEN), (1, 20));
    let hashes: Vec<u8> = (0..=255)
        .filter(|&n| nsec3_hash(&Name::root(), n, 0, &[]).is_some())
        .collect();
    assert_eq!(hashes, [1]);
}

/// The digest lengths of RFC 4034 5.1.4, RFC 4509 2 and RFC 6605 6.2: a DS of one of these types has no other length.
#[test]
fn digest_lengths_are_pinned() {
    for (n, len) in [(1, 20), (2, 32), (4, 48)] {
        assert_eq!(DigestType::from_number(n).map(DigestType::len), Some(len));
        for sent in [len - 1, len, len + 1] {
            // Key tag 1, algorithm 8, the digest type and `sent` octets of digest.
            let mut rdata = vec![0, 1, 8, n];
            rdata.resize(4 + sent, 0);
            assert_eq!(
                Ds::from_bytes(&rdata).is_ok(),
                sent == len,
                "type {n}, {sent} octets"
            );
        }
    }
}

/// Key tag, algorithm, digest type and digest (upper-case hex) of each built-in anchor, sorted.
fn built_in_anchors() -> Vec<(u16, u8, u8, String)> {
    let mut ours: Vec<(u16, u8, u8, String)> = root_anchors()
        .as_slice()
        .iter()
        .map(|a| match a {
            dnskit::dnssec::TrustAnchor::Ds { ds, .. } => {
                (ds.key_tag, ds.algorithm, ds.digest_type, hex(&ds.digest))
            }
            other => panic!("built-in anchors are DS records: {other:?}"),
        })
        .collect();
    ours.sort();
    ours
}

/// A second copy of the built-in anchors, so that a change to them is made on purpose and in two places.
#[test]
fn the_built_in_anchors_are_pinned() {
    let pinned = [
        (
            20326,
            8,
            2,
            "E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D",
        ),
        (
            38696,
            8,
            2,
            "683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16",
        ),
    ]
    .map(|(tag, algorithm, digest_type, digest)| (tag, algorithm, digest_type, digest.to_owned()));
    assert_eq!(built_in_anchors(), pinned);
}

/// The text of the file, or `None` after saying why the check is skipped.
fn registry(file: &str) -> Option<String> {
    let chosen = std::env::var("DNSKIT_IANA_DIR").ok();
    let path = std::path::Path::new(chosen.as_deref().unwrap_or(DEFAULT_DIR)).join(file);
    match std::fs::read_to_string(&path) {
        Ok(text) => Some(text),
        Err(e) if chosen.is_none() => {
            eprintln!(
                "SKIPPED {file}: not checked against IANA, this test passes without it: {} ({e})",
                path.display()
            );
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
    let Some(xml) = registry("dns-sec-alg-numbers.xml") else {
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
    let Some(xml) = registry("ds-rr-types.xml") else {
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
    if let Some(xml) = registry("dnskey-flags.xml") {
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
    if let Some(xml) = registry("dnssec-nsec3-parameters.xml") {
        let flags = records(&xml, "dnssec-nsec3-parameters-1");
        let bit = tag(row(&flags, "description", "Opt-Out"), "value").expect("bit");
        assert_eq!(
            bit.parse::<u32>().ok(),
            Some(Nsec3::OPT_OUT.leading_zeros())
        );
        let hashes = records(&xml, "dnssec-nsec3-parameters-3");
        assert_eq!(
            tag(row(&hashes, "description", "SHA-1"), "value"),
            Some(SHA1.to_string().as_str())
        );
    }
}

#[test]
fn iana_record_types() {
    let Some(xml) = registry("dns-parameters.xml") else {
        return;
    };
    let rows = records(&xml, "dns-parameters-4");
    // DNAME and NXNAME are private constants of the crate; unit tests pin them to the same numbers.
    for (name, value) in record_types()
        .into_iter()
        .chain([("DNAME", 39), ("NXNAME", 128)])
    {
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

/// Key tag, algorithm, digest type and digest of each `KeyDigest` with no `validUntil`, sorted.
fn current_anchors(xml: &str) -> Vec<(u16, u8, u8, String)> {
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
    current
}

/// The reading `iana_root_anchors` relies on, over made-up entries, since that test needs a file.
#[test]
fn an_ended_key_digest_is_not_a_current_anchor() {
    let entry = |attributes: &str, tag: u16| {
        format!(
            "<KeyDigest {attributes}><KeyTag>{tag}</KeyTag><Algorithm>8</Algorithm>\
             <DigestType>2</DigestType><Digest>ab{tag}</Digest></KeyDigest>"
        )
    };
    let xml = format!(
        "<TrustAnchor>{}{}{}</TrustAnchor>",
        entry("id=\"b\" validFrom=\"2024-07-18\"", 3),
        entry(
            "id=\"a\" validFrom=\"2010-07-15\" validUntil=\"2019-01-11\"",
            2
        ),
        entry("id=\"c\" validFrom=\"2017-02-02\"", 1),
    );
    assert_eq!(
        current_anchors(&xml),
        [(1, 8, 2, "AB1".to_owned()), (3, 8, 2, "AB3".to_owned())]
    );
}

/// Every anchor built in is a `KeyDigest` IANA lists and has not ended, and every such digest is built in.
#[test]
#[ignore = "needs IANA's root-anchors.xml in DNSKIT_IANA_DIR or the default directory"]
fn iana_root_anchors() {
    let dir = std::env::var("DNSKIT_IANA_DIR").unwrap_or_else(|_| DEFAULT_DIR.to_owned());
    let path = std::path::Path::new(&dir).join("root-anchors.xml");
    let xml = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    assert_eq!(built_in_anchors(), current_anchors(&xml));
}
