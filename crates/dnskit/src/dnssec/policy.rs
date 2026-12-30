//! What this crate accepts, as the caller sets it.

use crate::dnssec::algorithm::{Algorithm, AlgorithmStatus};

/// The caller's choices. Build one with [`Policy::default`] and change the fields you want to.
///
/// The type is `non_exhaustive`, so a field added later does not break code that builds it this way.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Policy {
    /// Verify RSASHA1 (5) and RSASHA1-NSEC3-SHA1 (7) signatures. Off by default: RFC 9905 2 says an operator treats
    /// them as unsupported, while a validator "MUST continue to support validation using these algorithms". Turning
    /// this on is a departure from the default, and a caller that does should say so in its own reporting.
    pub allow_sha1_signatures: bool,
    /// Ignore a DS with a SHA-1 digest when its DS RRset also holds a usable DS with a SHA-256 or SHA-384 digest,
    /// whichever key either names. On by default: RFC 4509 section 3 says validators SHOULD ignore SHA-1 DS RRs if
    /// SHA-256 DS RRs are present in the DS RRset (the extension to SHA-384 is this crate's). The RFC says nothing of
    /// the key, so a zone with two KSKs, one of them named only by a SHA-1 DS, cannot be entered through that key.
    /// RFC 9904 section 4 still has validators implement SHA-1 DS digests (MUST) and recommends using them, so a
    /// caller that wants every DS in the set to count, SHA-1 or not, turns this off.
    pub ignore_sha1_ds_when_stronger: bool,
    /// Seconds of clock error to forgive at each end of a signature's validity interval. Zero by default, so the
    /// interval is exactly the RRSIG's (RFC 4035 5.3.1).
    pub clock_skew: u32,
    /// The size limits of keys and RRsets.
    pub limits: Limits,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            allow_sha1_signatures: false,
            ignore_sha1_ds_when_stronger: true,
            clock_skew: 0,
            limits: Limits::default(),
        }
    }
}

/// Bounds against hostile zones (docs/dnssec-design.md, "Limits"): key tags that collide on purpose, RRsets and
/// signature sets built to cost a validator CPU. Running into one is a typed failure, never a silent truncation.
///
/// The design budgets some of these per validation (64 queries, 32 signature verifications, an NSEC3 hash budget, 8
/// CNAME links); a caller that runs many [`crate::dnssec::verify_rrset`] calls for one validation adds up
/// [`crate::dnssec::Verified::verifications`] and lowers `max_verifications` for the next call by what is left.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Limits {
    /// The smallest RSA modulus, in bits: a local policy choice, 1024 by default. RFC 5702 section 2.1 says only that
    /// RSA/SHA-256 keys MUST NOT be under 512 bits, and a zone that signs with one validates only when this is lowered to 512 (the RFC 5702
    /// section 6.1 example is such a zone); keys under 1024 bits are no longer safe against a determined attacker, so
    /// the default refuses them. RSASHA512 keys are never under 1024 bits (RFC 5702 2.2) whatever this says.
    pub min_rsa_bits: usize,
    /// The largest RSA modulus, in bits: 4096, the limit of RFC 3110 2 and RFC 5702 2.
    pub max_rsa_bits: usize,
    /// The longest RSA public exponent, in bits. RFC 3110 2 lets it run to 4096 bits, and the verification cost grows
    /// with it, so the default is a short exponent: 32 bits.
    pub max_rsa_exponent_bits: usize,
    /// The most records in an RRset: 256.
    pub max_records: usize,
    /// The most RRSIGs that apply to an RRset (same owner and class, covering its type, or too malformed to say):
    /// 8.
    pub max_rrsigs: usize,
    /// The most DNSKEY records in the set passed in: 16.
    pub max_dnskeys: usize,
    /// The most distinct DS records in a delegation's DS RRset: 8. Identical records count once (RFC 4034 6.3). The
    /// validator refuses a larger set as [`crate::dnssec::LimitKind::Rrset`].
    pub max_ds: usize,
    /// The most DNSKEYs that may share an owner name, algorithm and key tag (RFC 4034 appendix B says tags collide)
    /// before an RRSIG naming them is refused: 2.
    pub max_keys_per_tag: usize,
    /// The most signature checks one call may make: 32.
    pub max_verifications: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            min_rsa_bits: 1024,
            max_rsa_bits: 4096,
            max_rsa_exponent_bits: 32,
            max_records: 256,
            max_rrsigs: 8,
            max_dnskeys: 16,
            max_ds: 8,
            max_keys_per_tag: 2,
            max_verifications: 32,
        }
    }
}

impl Policy {
    /// What this policy does with the algorithm `number` found in an RRSIG, DNSKEY or DS.
    ///
    /// The IANA registry (updated 2026-12-03) gives 1, 3, 6 and 12 "MUST NOT" for use and for validation, which is
    /// [`AlgorithmStatus::Never`]. It gives 5 and 7 "RECOMMENDED" for validation, and RFC 9905 2 says to treat them as
    /// unsupported while continuing to implement them; that is the [`Policy::allow_sha1_signatures`] switch.
    #[must_use]
    pub const fn algorithm_status(&self, number: u8) -> AlgorithmStatus {
        match Algorithm::from_number(number) {
            Some(a) if a.is_sha1() && !self.allow_sha1_signatures => AlgorithmStatus::Disabled(a),
            Some(a) => AlgorithmStatus::Supported(a),
            None => match number {
                1 | 3 | 6 | 12 => AlgorithmStatus::Never,
                _ => AlgorithmStatus::Unsupported,
            },
        }
    }
}
