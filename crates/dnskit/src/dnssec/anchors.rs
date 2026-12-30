//! The built-in trust anchors: the DS records of the root's key signing keys.
//!
//! They come from IANA's `root-anchors.xml` (RFC 9718), fetched over HTTPS from `data.iana.org` on the date below, and
//! each digest was recomputed from the root DNSKEY RRset captured on that date through two resolvers, which must hold
//! the key (`tests/dnssec_anchors.rs` does the second check). Only the keys IANA lists as valid on that date are here: key tag
//! 19036, valid until 2019-01-11, is not. A release must check them again against IANA's file, and nothing does that by
//! itself: `tests/dnssec_iana_registry.rs` compares them only when `root-anchors.xml` has been put in the directory it reads, and
//! passes without it. A caller who knows better replaces them with [`crate::dnssec::TrustAnchors::new`] and its own.

use crate::wire::Name;

use crate::dnssec::chain::TrustAnchors;
use crate::dnssec::records::Ds;

/// The date the anchors below were taken from IANA's file.
pub const ROOT_ANCHORS_RETRIEVED: &str = "2026-12-19";

/// The key tag, algorithm, digest type and digest of each root key signing key valid on
/// [`ROOT_ANCHORS_RETRIEVED`].
const ROOT_KSK_DS: [(u16, u8, u8, &str); 2] = [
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
];

/// Hex digits to octets; the input is the constants above, so a bad digit is a bug the tests catch.
fn unhex(s: &str) -> Vec<u8> {
    let digit = |c: u8| match c {
        b'0'..=b'9' => c - b'0',
        b'A'..=b'F' => c - b'A' + 10,
        b'a'..=b'f' => c - b'a' + 10,
        _ => 0,
    };
    s.as_bytes()
        .chunks(2)
        .map(|p| (digit(p[0]) << 4) | digit(*p.get(1).unwrap_or(&b'0')))
        .collect()
}

/// IANA's root trust anchors as of [`ROOT_ANCHORS_RETRIEVED`]: the DS records of the two root key signing keys, tags
/// 20326 and 38696. A replaceable default: a caller who wants other anchors builds a [`TrustAnchors`] itself.
#[must_use]
pub fn root_anchors() -> TrustAnchors {
    let mut anchors = TrustAnchors::new();
    for (key_tag, algorithm, digest_type, digest) in ROOT_KSK_DS {
        anchors.push_ds(
            Name::root(),
            Ds {
                key_tag,
                algorithm,
                digest_type,
                digest: unhex(digest),
            },
        );
    }
    anchors
}
