//! NSEC3: the hash of a name, the base32hex form of a hash, and the ring of hashed owner names (RFC 5155 sections 1.3,
//! 3 and 5, with verified erratum 3544).

use cryptokit::sha1;
use dnskit::wire::Name;

/// The only hash algorithm RFC 5155 defines: SHA-1 (section 11).
pub const SHA1: u8 = 1;
/// The length of a SHA-1 hash in octets.
pub const SHA1_LEN: usize = 20;

/// The NSEC3 hash of `name`, `IH(salt, name, iterations)` of RFC 5155 section 5: SHA-1 of the name's canonical wire
/// form (fully expanded, uppercase ASCII folded to lowercase, a wildcard left as `*`) and the salt, then `iterations`
/// more rounds of SHA-1 over the previous hash and the salt.
///
/// Returns `None` for a hash algorithm other than 1 (RFC 5155 section 8.1: a validator ignores those). The cost is
/// `iterations + 1` SHA-1 invocations, up to 65536; the proof functions bound it with
/// [`crate::denial::DenialConfig`], this one does not.
#[must_use]
pub fn nsec3_hash(
    name: &Name,
    hash_algorithm: u8,
    iterations: u16,
    salt: &[u8],
) -> Option<[u8; SHA1_LEN]> {
    if hash_algorithm != SHA1 {
        return None;
    }
    // The label length octets are at most 63, so folding the whole wire form folds only letters.
    let mut buf = name.as_wire().to_ascii_lowercase();
    buf.extend_from_slice(salt);
    let mut digest = sha1::sha1(&buf);
    for _ in 0..iterations {
        buf.clear();
        buf.extend_from_slice(&digest);
        buf.extend_from_slice(salt);
        digest = sha1::sha1(&buf);
    }
    Some(digest)
}

const ALPHABET: &[u8; 32] = b"0123456789abcdefghijklmnopqrstuv";

/// Encode `bytes` in base32hex (RFC 4648 section 7), lowercase and without padding: the form of the first label of an
/// NSEC3 owner name. RFC 5155 says "base32" where it means this alphabet (verified erratum 3544); the hash order is the
/// order of these strings only for this alphabet.
#[must_use]
pub fn base32hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity((bytes.len() * 8).div_ceil(5));
    let (mut acc, mut bits) = (0u32, 0u32);
    for &b in bytes {
        acc = (acc << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(ALPHABET[((acc >> bits) & 31) as usize]));
        }
    }
    if bits > 0 {
        out.push(char::from(ALPHABET[((acc << (5 - bits)) & 31) as usize]));
    }
    out
}

/// Decode base32hex without padding, in either case. `None` for a character outside the alphabet, for padding, and for a
/// length that no whole number of octets encodes (the bits left over must be zero).
#[must_use]
pub fn base32hex_decode(text: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() * 5 / 8);
    let (mut acc, mut bits) = (0u32, 0u32);
    for &c in text {
        let v = match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'v' => c - b'a' + 10,
            b'A'..=b'V' => c - b'A' + 10,
            _ => return None,
        };
        acc = (acc << 5) | u32::from(v);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((acc >> bits) & 0xff).ok()?);
        }
    }
    (bits < 5 && acc & ((1 << bits) - 1) == 0).then_some(out)
}

/// Whether an NSEC3 record with hashed owner name `owner` and next hashed owner name `next` covers `hash`: whether
/// `hash` falls strictly between them in hash order, the numeric order with the first octet most significant
/// (RFC 5155 section 1.3). The last record of the ring has the first one's hash as `next`, which sorts before it, and
/// covers everything after `owner` and before `next`; a ring of one record covers every hash but its own. A hash equal
/// to `owner` is matched, not covered, and one equal to `next` is the next record's.
///
/// The three must be the same length for the answer to mean anything; unequal lengths cover nothing.
#[must_use]
pub fn nsec3_covers(owner: &[u8], next: &[u8], hash: &[u8]) -> bool {
    if owner.len() != next.len() || owner.len() != hash.len() {
        return false;
    }
    if owner < next {
        owner < hash && hash < next
    } else {
        hash > owner || hash < next
    }
}
