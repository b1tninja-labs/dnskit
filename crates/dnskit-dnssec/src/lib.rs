//! Offline DNSSEC building blocks for `dnskit`: typed DNSSEC records, key tags and DS digests, the canonical form of an
//! RRset, and RRset signature verification. There is no network, no resolver and no clock: the caller passes the Unix
//! time. This is stage 2 of `docs/dnssec-design.md`; the chain of trust, denial of existence and the validator state
//! machine are not here.
//!
//! No `cryptokit` type appears in the public API.
//!
//! [`Rrsig`], [`Dnskey`], [`Ds`], [`Nsec`], [`Nsec3`] and [`Nsec3Param`] parse from [`dnskit::wire::Rdata`] and refuse
//! malformed RDATA with a [`ParseError`].

mod error;
mod records;

pub use error::ParseError;
pub use records::{Dnskey, Ds, Nsec, Nsec3, Nsec3Param, Rrsig, TypeBitmap, types};
