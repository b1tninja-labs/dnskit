//! Helpers and the key material of the RFC test vectors, shared by the integration tests.
#![allow(dead_code)]

pub mod capture;
pub mod net;
pub mod signer;

use dnskit::dnssec::{Dnskey, Rrsig, types};
use dnskit::wire::{Class, Name, Rdata, Record, Ttl, Type};

/// Standard base64, whitespace ignored.
pub fn b64(s: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in s.bytes().filter(|c| !c.is_ascii_whitespace() && *c != b'=') {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => panic!("not base64: {}", char::from(c)),
        };
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((acc >> bits) & 0xff).expect("byte"));
        }
    }
    out
}

/// Hex digits, whitespace ignored.
pub fn hex(s: &str) -> Vec<u8> {
    let digits: Vec<u8> = s
        .bytes()
        .filter(|c| !c.is_ascii_whitespace())
        .map(|c| match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            b'A'..=b'F' => c - b'A' + 10,
            _ => panic!("not hex"),
        })
        .collect();
    digits.chunks(2).map(|p| (p[0] << 4) | p[1]).collect()
}

pub fn name(s: &str) -> Name {
    Name::from_dotted(s).expect("name")
}

pub fn dnskey(flags: u16, algorithm: u8, key_b64: &str) -> Dnskey {
    Dnskey {
        flags,
        protocol: 3,
        algorithm,
        public_key: b64(key_b64),
    }
}

pub fn unknown(rtype: Type, data: Vec<u8>) -> Rdata {
    Rdata::Unknown { rtype, data }
}

/// `owner TTL IN rdata`.
pub fn record(owner: &str, ttl: u32, rdata: Rdata) -> Record {
    Record {
        name: name(owner),
        class: Class::IN,
        ttl: Ttl::from_wire(ttl),
        rdata,
    }
}

pub fn dnskey_record(owner: &str, ttl: u32, key: &Dnskey) -> Record {
    record(owner, ttl, unknown(types::DNSKEY, key.to_rdata()))
}

/// The wire RDATA of an RRSIG.
pub fn rrsig_rdata(sig: &Rrsig) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&sig.type_covered.0.to_be_bytes());
    v.push(sig.algorithm);
    v.push(sig.labels);
    v.extend_from_slice(&sig.original_ttl.to_be_bytes());
    v.extend_from_slice(&sig.expiration.to_be_bytes());
    v.extend_from_slice(&sig.inception.to_be_bytes());
    v.extend_from_slice(&sig.key_tag.to_be_bytes());
    v.extend_from_slice(sig.signer.as_wire());
    v.extend_from_slice(&sig.signature);
    v
}

pub fn rrsig_record(owner: &str, ttl: u32, sig: &Rrsig) -> Record {
    record(owner, ttl, unknown(types::RRSIG, rrsig_rdata(sig)))
}

/// Seconds since the epoch of a UTC date, as in the `YYYYMMDDHHmmSS` form of an RRSIG (RFC 4034 3.2).
pub fn unix(y: i64, mo: i64, d: i64, h: i64, mi: i64, s: i64) -> u32 {
    // Days from civil, after Howard Hinnant.
    let y = if mo <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (mo + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    u32::try_from(days * 86_400 + h * 3600 + mi * 60 + s).expect("fits 32 bits")
}

// RFC 4034 5.4, and RFC 4509 2.3 for the SHA-256 digest of the same key.
pub const RFC4034_DSKEY: &str = "AQOeiiR0GOMYkDshWoSKz9Xz fwJr1AYtsmx3TGkJaNXVbfi/ 2pHm822aJ5iI9BMzNXxeYCmZ DRD99WYwYqUSdjMmmAphXdvx egXd/M5+X7OrzKBaMbCVdFLU Uh6DhweJBjEVv5f2wwjM9Xzc nOf+EPbtG9DMBmADjFDc2w/r ljwvFw==";

// RFC 4035 appendix A: the zone keys of example., a ZSK (key tag 38519) and a KSK (key tag 9465).
pub const RFC4035_ZSK: &str = "AQOy1bZVvpPqhg4j7EJoM9rI3ZmyEx2OzDBV rZy/lvI5CQePxXHZS4i8dANH4DX3tbHol61e k8EFMcsGXxKciJFHyhl94C+NwILQdzsUlSFo vBZsyl/NX6yEbtw/xN9ZNcrbYvgjjZ/UVPZI ySFNsgEYvh0z2542lzMKR4Dh8uZffQ==";
pub const RFC4035_KSK: &str = "AQOeX7+baTmvpVHb2CcLnL1dMRWbuscRvHXl LnXwDzvqp4tZVKp1sZMepFb8MvxhhW3y/0QZ syCjczGJ1qk8vJe52iOhInKROVLRwxGpMfzP RLMlGybr51bOV/1se0ODacj3DomyB4QB5gKT Yot/K9alk5/j8vfd4jWCWD+E1Sze0Q==";

// RFC 5702 6.1 (512 bits, key tag 9033) and 6.2 (1024 bits, key tag 3740), both for example.net.
pub const RFC5702_SHA256_KEY: &str = "AwEAAcFcGsaxxdgiuuGmCkVI my4h99CqT7jwY3pexPGcnUFtR2Fh36BponcwtkZ4cAgtvd4Qs8P kxUdp6p/DlUmObdk=";
pub const RFC5702_SHA512_KEY: &str = "AwEAAdHoNTOW+et86KuJOWRD p1pndvwb6Y83nSVXXyLA3DLroROUkN6X0O6pnWnjJQujX/AyhqFD xj13tOnD9u/1kTg7cV6rklMrZDtJCQ5PCl/D7QNPsgVsMu1J2Q8g pMpztNFLpPBz1bWXjDtaR7ZQBlZ3PFY12ZTSncorffcGmhOL";

// RFC 6605 6: example.net. (key tags 55648 and 10771).
pub const RFC6605_P256_KEY: &str =
    "GojIhhXUN/u4v54ZQqGSnyhWJwaubCvTmeexv7bR6edb krSqQpF64cYbcB7wNcP+e+MAnLr+Wi9xMWyQLc8NAA==";
pub const RFC6605_P384_KEY: &str = "xKYaNhWdGOfJ+nPrL8/arkwf2EY3MDJ+SErKivBVSum1 w/egsXvSADtNJhyem5RCOpgQ6K8X1DRSEkrbYQ+OB+v8 /uX45NBwY8rp65F6Glur8I/mlVNgF6W/qTI37m40";

// RFC 8080 6: example.com. Ed25519 (key tags 3613 and 35217) and Ed448 (9713 and 38353).
pub const RFC8080_ED25519_1: &str = "l02Woi0iS8Aa25FQkUd9RMzZHJpBoRQwAQEX1SxZJA4=";
pub const RFC8080_ED25519_2: &str = "zPnZ/QwEe7S8C5SPz2OfS5RR40ATk2/rYnE9xHIEijs=";
pub const RFC8080_ED448_1: &str =
    "3kgROaDjrh0H2iuixWBrc8g2EpBBLCdGzHmn+G2MpTPhpj/OiBVHHSfPodx 1FYYUcJKm1MDpJtIA";
pub const RFC8080_ED448_2: &str =
    "kkreGWoccSDmUBGAe7+zsbG6ZAFQp+syPmYUurBRQc3tDjeMCJcVMRDmgcN Lp5HlHAMy12VoISsA";

/// An RRSIG from its fields, the signature in base64.
#[allow(clippy::too_many_arguments)]
pub fn rrsig(
    type_covered: Type,
    algorithm: u8,
    labels: u8,
    original_ttl: u32,
    expiration: u32,
    inception: u32,
    key_tag: u16,
    signer: &str,
    signature_b64: &str,
) -> Rrsig {
    Rrsig {
        type_covered,
        algorithm,
        labels,
        original_ttl,
        expiration,
        inception,
        key_tag,
        signer: name(signer),
        signature: b64(signature_b64),
    }
}
