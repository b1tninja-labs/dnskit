//! Offline DNSSEC building blocks for `dnskit`: typed DNSSEC records, key tags and DS digests, the canonical form of an
//! RRset, and RRset signature verification. There is no network, no resolver and no clock: the caller passes the Unix
//! time. This is stage 2 of `docs/dnssec-design.md`; the chain of trust, denial of existence and the validator state
//! machine are not here.
//!
//! No `cryptokit` type appears in the public API.
//!
//! [`Rrsig`], [`Dnskey`], [`Ds`], [`Nsec`], [`Nsec3`] and [`Nsec3Param`] parse from [`dnskit::wire::Rdata`] and refuse
//! malformed RDATA with a [`ParseError`]. [`Dnskey::key_tag`], [`ds_digest`] and [`Ds::matches`] follow RFC 4034 with
//! its verified errata; [`Policy`] says which algorithms are on.

mod algorithm;
mod error;
mod keys;
mod policy;
mod records;
mod time;

pub use algorithm::{Algorithm, AlgorithmStatus, DigestType};
pub use error::ParseError;
pub use keys::{ds_digest, usable_ds};
pub use policy::Policy;
pub use records::{Dnskey, Ds, Nsec, Nsec3, Nsec3Param, Rrsig, TypeBitmap, types};
pub use time::{ValidityError, serial_le};
