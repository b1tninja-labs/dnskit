//! Key tags (RFC 4034 appendix B) and DS digests (RFC 4034 5, RFC 4509, RFC 6605).

use crate::wire::Name;
use cryptokit::{sha1, sha2};

use crate::dnssec::algorithm::AlgorithmStatus;
use crate::dnssec::algorithm::DigestType;
use crate::dnssec::policy::Policy;
use crate::dnssec::records::{Dnskey, Ds};

impl Dnskey {
    /// The key tag (RFC 4034 appendix B).
    ///
    /// The sum of the RDATA as 16-bit groups is kept with at least 32 bits, and the carry out of the low 16 bits is
    /// added once before the low 16 bits are taken. That is the reference code of the RFC and what verified erratum
    /// 4552 says in words: not a ones-complement checksum, and not always the sum modulo 65535 (a sum of 65535 gives
    /// the tag 65535, not 0).
    ///
    /// For algorithm 1 it is the third-to-last and second-to-last octets of the public key, which end in the modulus
    /// (RFC 6840 5.5 and verified erratum 193 correct appendix B.1 of RFC 4034, which says fourth-to-last and
    /// third-to-last). A key under three octets gives 0 there. Algorithm 1 is never verified by this crate; the value
    /// exists so a DS or RRSIG that names it can be recognised and refused for the right reason.
    #[must_use]
    pub fn key_tag(&self) -> u16 {
        if self.algorithm == 1 {
            return match self.public_key.as_slice() {
                [.., a, b, _] => u16::from_be_bytes([*a, *b]),
                _ => 0,
            };
        }
        let mut sum: u32 = 0;
        for (i, b) in self.to_rdata().into_iter().enumerate() {
            let b = u32::from(b);
            sum = sum.wrapping_add(if i % 2 == 0 { b << 8 } else { b });
        }
        sum = sum.wrapping_add((sum >> 16) & 0xffff);
        // The mask keeps 16 bits.
        u16::try_from(sum & 0xffff).unwrap_or(0)
    }
}

/// The DS digest of `dnskey` at `owner` for `digest_type`: `digest(owner name | DNSKEY RDATA)` with the owner name in
/// canonical form, lowercase (RFC 4034 5.1.4, RFC 4509 2.1). `None` for a digest type this crate does not compute.
#[must_use]
pub fn ds_digest(owner: &Name, dnskey: &Dnskey, digest_type: u8) -> Option<Vec<u8>> {
    let kind = DigestType::from_number(digest_type)?;
    let mut input = owner.as_wire().to_ascii_lowercase();
    input.extend_from_slice(&dnskey.to_rdata());
    Some(match kind {
        DigestType::Sha1 => sha1::sha1(&input).to_vec(),
        DigestType::Sha256 => sha2::sha256(&input).to_vec(),
        DigestType::Sha384 => sha2::sha384(&input).to_vec(),
    })
}

impl Ds {
    /// Whether this DS names `dnskey`, whose owner name is `owner`: the key tag, the algorithm and the digest all
    /// match (RFC 4034 5.1). A key that is not a zone key (RFC 4034 5.2) or whose protocol is not 3 (RFC 4034 2.1.2)
    /// never matches, and neither does a revoked key (RFC 5011 2.1: it must not be used as a trust anchor) or a digest
    /// type this crate does not compute.
    #[must_use]
    pub fn matches(&self, owner: &Name, dnskey: &Dnskey) -> bool {
        dnskey.is_zone_key()
            && !dnskey.is_revoked()
            && dnskey.protocol == 3
            && self.algorithm == dnskey.algorithm
            && self.key_tag == dnskey.key_tag()
            && ds_digest(owner, dnskey, self.digest_type).is_some_and(|d| d == self.digest)
    }
}

/// The DS records of a set that a validator may use under `policy`, in their order.
///
/// - A digest type this crate does not compute is disregarded, like a DS for an unknown algorithm (RFC 6840 5.2).
/// - A DS whose algorithm the policy does not verify is disregarded (RFC 6840 5.2). That covers the SHA-1
///   algorithms 5 and 7 while [`Policy::allow_sha1_signatures`] is off, which is RFC 9905 2: such DS records are
///   treated as insecure.
/// - A SHA-1 digest is disregarded when the set holds a SHA-256 or SHA-384 digest of an algorithm the policy verifies,
///   unless [`Policy::ignore_sha1_ds_when_stronger`] is off (RFC 4509 3 says SHA-256 and SHOULD; the design applies it
///   to the stronger digests alike, and to the set, not to the key each DS names). A stronger DS that is itself
///   disregarded is not "present" and takes nothing with it, or `{alg 8 SHA-1, alg 12 SHA-256}` would leave nothing and
///   make a zone that has a usable DS Insecure (RFC 6840 5.2). Whether a key matches the stronger DS is not asked here:
///   RFC 4509 3 asks only that it be present, and a DS that names no key is Bogus, not a reason to try a weaker one.
///
/// An empty result means that nothing in the set authenticates a key; per RFC 6840 5.2 the zone is then treated as
/// unsigned, which is for the caller to decide (stage 3).
#[must_use]
pub fn usable_ds<'a>(set: &'a [Ds], policy: &Policy) -> Vec<&'a Ds> {
    let stronger = policy.ignore_sha1_ds_when_stronger
        && set.iter().any(|d| {
            matches!(
                DigestType::from_number(d.digest_type),
                Some(DigestType::Sha256 | DigestType::Sha384)
            ) && matches!(
                policy.algorithm_status(d.algorithm),
                AlgorithmStatus::Supported(_)
            )
        });
    set.iter()
        .filter(|d| match DigestType::from_number(d.digest_type) {
            None => false,
            Some(DigestType::Sha1) if stronger => false,
            Some(_) => matches!(
                policy.algorithm_status(d.algorithm),
                AlgorithmStatus::Supported(_)
            ),
        })
        .collect()
}
