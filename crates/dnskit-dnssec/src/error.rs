use core::fmt;

use dnskit::wire::Type;

/// Why DNSSEC RDATA was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ParseError {
    /// The RDATA is not of the type the parser reads (or is a typed variant that is not that type).
    WrongType {
        /// The type the parser reads.
        expected: Type,
        /// The type of the RDATA it was given.
        found: Type,
    },
    /// The RDATA ends before the named field does.
    Truncated {
        /// The field that did not fit.
        field: &'static str,
    },
    /// Octets follow the last field of a type whose RDATA has a fixed end.
    TrailingData,
    /// A domain name that is compressed, has a reserved label type, or is too long. DNSSEC RDATA never compresses
    /// names (RFC 4034 3.1.7, 4.1.1).
    BadName,
    /// An RRSIG with an empty signature.
    EmptySignature,
    /// A DS whose digest is not the length its digest type defines.
    BadDigestLength {
        /// The digest type.
        digest_type: u8,
        /// The digest length found.
        len: usize,
    },
    /// An NSEC or NSEC3 type bit map that breaks RFC 4034 4.1.2: a window out of order, or a bitmap length of 0 or
    /// over 32.
    BadBitmap,
    /// An NSEC3 with a next hashed owner name of length 0 (RFC 5155 3.1.6 gives 1 to 255).
    EmptyHash,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WrongType { expected, found } => {
                write!(f, "RDATA of type {} is not type {}", found.0, expected.0)
            }
            Self::Truncated { field } => write!(f, "RDATA ends inside the {field} field"),
            Self::TrailingData => f.write_str("octets after the last field"),
            Self::BadName => f.write_str("a domain name that is compressed, malformed or too long"),
            Self::EmptySignature => f.write_str("an empty signature"),
            Self::BadDigestLength { digest_type, len } => {
                write!(
                    f,
                    "a DS digest of {len} octets is wrong for digest type {digest_type}"
                )
            }
            Self::BadBitmap => f.write_str("a malformed type bit map"),
            Self::EmptyHash => f.write_str("an NSEC3 next hashed owner name of length 0"),
        }
    }
}

impl std::error::Error for ParseError {}
