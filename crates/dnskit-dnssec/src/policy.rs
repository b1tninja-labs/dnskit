//! What this crate accepts, as the caller sets it.

use crate::algorithm::{Algorithm, AlgorithmStatus};

/// The caller's choices. Build one with [`Policy::default`] and change the fields you want to.
///
/// The type is `non_exhaustive`, so a field added later does not break code that builds it this way.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Policy {
    /// Verify RSASHA1 (5) and RSASHA1-NSEC3-SHA1 (7) signatures. Off by default: RFC 9905 2 says an operator treats
    /// them as unsupported, while a validator "MUST continue to support validation using these algorithms". Turning
    /// this on is a departure from the default, and a caller that does should say so in its own reporting.
    pub allow_sha1_signatures: bool,
    /// Seconds of clock error to forgive at each end of a signature's validity interval. Zero by default, so the
    /// interval is exactly the RRSIG's (RFC 4035 5.3.1).
    pub clock_skew: u32,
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
