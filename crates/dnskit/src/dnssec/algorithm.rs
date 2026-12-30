//! The algorithm numbers this crate knows and what it does with each.
//!
//! The IANA "DNS Security Algorithm Numbers" registry (file updated 2026-12-03) is the authority (RFC 9904).

/// A DNSSEC signature algorithm this crate can verify.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Algorithm {
    /// 5, RSASHA1 (RFC 3110). Off unless the [`crate::dnssec::Policy`] turns it on (RFC 9905 2).
    RsaSha1,
    /// 7, RSASHA1-NSEC3-SHA1 (RFC 5155). Off like [`Algorithm::RsaSha1`].
    RsaSha1Nsec3Sha1,
    /// 8, RSASHA256 (RFC 5702).
    RsaSha256,
    /// 10, RSASHA512 (RFC 5702).
    RsaSha512,
    /// 13, ECDSAP256SHA256 (RFC 6605).
    EcdsaP256Sha256,
    /// 14, ECDSAP384SHA384 (RFC 6605).
    EcdsaP384Sha384,
    /// 15, Ed25519 (RFC 8080).
    Ed25519,
    /// 16, Ed448 (RFC 8080).
    Ed448,
}

impl Algorithm {
    /// The algorithm for a registry number, if this crate implements it.
    #[must_use]
    pub const fn from_number(n: u8) -> Option<Self> {
        Some(match n {
            5 => Self::RsaSha1,
            7 => Self::RsaSha1Nsec3Sha1,
            8 => Self::RsaSha256,
            10 => Self::RsaSha512,
            13 => Self::EcdsaP256Sha256,
            14 => Self::EcdsaP384Sha384,
            15 => Self::Ed25519,
            16 => Self::Ed448,
            _ => return None,
        })
    }

    /// The registry number.
    #[must_use]
    pub const fn number(self) -> u8 {
        match self {
            Self::RsaSha1 => 5,
            Self::RsaSha1Nsec3Sha1 => 7,
            Self::RsaSha256 => 8,
            Self::RsaSha512 => 10,
            Self::EcdsaP256Sha256 => 13,
            Self::EcdsaP384Sha384 => 14,
            Self::Ed25519 => 15,
            Self::Ed448 => 16,
        }
    }

    /// The registry mnemonic.
    #[must_use]
    pub const fn mnemonic(self) -> &'static str {
        match self {
            Self::RsaSha1 => "RSASHA1",
            Self::RsaSha1Nsec3Sha1 => "RSASHA1-NSEC3-SHA1",
            Self::RsaSha256 => "RSASHA256",
            Self::RsaSha512 => "RSASHA512",
            Self::EcdsaP256Sha256 => "ECDSAP256SHA256",
            Self::EcdsaP384Sha384 => "ECDSAP384SHA384",
            Self::Ed25519 => "ED25519",
            Self::Ed448 => "ED448",
        }
    }

    /// Whether the signature hash is SHA-1.
    #[must_use]
    pub const fn is_sha1(self) -> bool {
        matches!(self, Self::RsaSha1 | Self::RsaSha1Nsec3Sha1)
    }
}

/// What a [`crate::dnssec::Policy`] does with an algorithm number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum AlgorithmStatus {
    /// Signatures of this algorithm are verified.
    Supported(Algorithm),
    /// Implemented, but the policy has it off: the SHA-1 algorithms 5 and 7 (RFC 9905 2).
    Disabled(Algorithm),
    /// An algorithm the registry says MUST NOT be used to validate: 1 (RSAMD5), 3 (DSA), 6 (DSA-NSEC3-SHA1) and 12
    /// (GOST R 34.10-2001). No policy turns it on.
    Never,
    /// Any other number: assigned but not implemented here (2, 17, 18, 19, 23, the private algorithms 253 and 254),
    /// reserved or unassigned.
    Unsupported,
}

/// A DS digest type this crate can compute (IANA "DS RR Type Digest Algorithms", file updated 2026-01-13).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DigestType {
    /// 1, SHA-1, 20 octets (RFC 4034 5.1.4). Ignored when the set has a stronger digest (RFC 4509 3), unless [`crate::dnssec::Policy::ignore_sha1_ds_when_stronger`] is off.
    Sha1,
    /// 2, SHA-256, 32 octets (RFC 4509).
    Sha256,
    /// 4, SHA-384, 48 octets (RFC 6605 6.2).
    Sha384,
}

impl DigestType {
    /// The digest type for a registry number, if this crate implements it.
    #[must_use]
    pub const fn from_number(n: u8) -> Option<Self> {
        match n {
            1 => Some(Self::Sha1),
            2 => Some(Self::Sha256),
            4 => Some(Self::Sha384),
            _ => None,
        }
    }

    /// The registry number.
    #[must_use]
    pub const fn number(self) -> u8 {
        match self {
            Self::Sha1 => 1,
            Self::Sha256 => 2,
            Self::Sha384 => 4,
        }
    }

    /// The digest length in octets.
    #[must_use]
    pub const fn len(self) -> usize {
        match self {
            Self::Sha1 => 20,
            Self::Sha256 => 32,
            Self::Sha384 => 48,
        }
    }

    /// Never true; a digest is never empty. Here so `len` has its usual companion.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        false
    }
}
