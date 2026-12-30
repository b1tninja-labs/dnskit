//! Serial number arithmetic (RFC 1982) for the validity times of an RRSIG (RFC 4034 3.1.5).

use crate::dnssec::records::Rrsig;

/// `a < b` as serial numbers of 32 bits (RFC 1982 3.2).
const fn serial_lt(a: u32, b: u32) -> bool {
    const HALF: u64 = 1 << 31;
    let (a, b) = (a as u64, b as u64);
    (a < b && b - a < HALF) || (a > b && a - b > HALF)
}

/// `a <= b` as serial numbers of 32 bits (RFC 1982 3.2). A pair a half-range apart is neither less nor greater; the
/// RFC leaves it undefined, and this answers `false`, so a time that cannot be ordered never passes a check.
#[must_use]
pub const fn serial_le(a: u32, b: u32) -> bool {
    a == b || serial_lt(a, b)
}

/// Why a signature is outside its validity interval.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ValidityError {
    /// The time is before the inception.
    NotYetValid,
    /// The time is after the expiration.
    Expired,
}

impl core::fmt::Display for ValidityError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::NotYetValid => "the signature is not yet valid",
            Self::Expired => "the signature has expired",
        })
    }
}

impl std::error::Error for ValidityError {}

/// `now` modulo 2^32, the form RRSIG times take (RFC 4034 3.1.5).
const fn wire_time(now: u64) -> u32 {
    (now & 0xffff_ffff) as u32
}

impl Rrsig {
    /// Whether Unix time `now` lies in the signature's validity interval, `inception <= now <= expiration`, compared
    /// with serial number arithmetic (RFC 4034 3.1.5, RFC 4035 5.3.1). `now` is reduced modulo 2^32 like the RRSIG
    /// fields, so a time more than 68 years from the interval is not told apart from one inside it, as the RFC
    /// warns. `skew` seconds are forgiven at each end: the inception may be up to `skew` seconds ahead of `now`, and
    /// the expiration up to `skew` seconds behind it. The default [`crate::dnssec::Policy`] has none.
    ///
    /// # Errors
    /// [`ValidityError::NotYetValid`] is tested before [`ValidityError::Expired`].
    pub const fn check_validity(&self, now: u64, skew: u32) -> Result<(), ValidityError> {
        let now = wire_time(now);
        if !serial_le(self.inception, now.wrapping_add(skew)) {
            return Err(ValidityError::NotYetValid);
        }
        if !serial_le(now.wrapping_sub(skew), self.expiration) {
            return Err(ValidityError::Expired);
        }
        Ok(())
    }

    /// The seconds from Unix time `now` to the expiration, 0 once it has passed. A resolver caps the TTLs of what it
    /// authenticated by this (RFC 4035 5.3.3).
    #[must_use]
    pub const fn seconds_left(&self, now: u64) -> u32 {
        let now = wire_time(now);
        if serial_le(now, self.expiration) {
            self.expiration.wrapping_sub(now)
        } else {
            0
        }
    }
}
