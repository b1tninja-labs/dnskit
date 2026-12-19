//! Offline DNSSEC building blocks for `dnskit`: typed DNSSEC records, key tags and DS digests, the canonical form of an
//! RRset, and RRset signature verification. There is no network, no resolver and no clock: the caller passes the Unix
//! time. This is stage 2 of `docs/dnssec-design.md`; the chain of trust, denial of existence and the validator state
//! machine are not here.
//!
//! No `cryptokit` type appears in the public API.
//!
//! [`Rrsig`], [`Dnskey`], [`Ds`], [`Nsec`], [`Nsec3`] and [`Nsec3Param`] parse from [`dnskit::wire::Rdata`] and refuse
//! malformed RDATA with a [`ParseError`]. [`Dnskey::key_tag`], [`ds_digest`] and [`Ds::matches`] follow RFC 4034 with
//! its verified errata; [`Policy`] says which algorithms are on. [`canonical_name_cmp`], [`canonical_rrset`] and
//! [`signed_data`] are the canonical form of RFC 4034 6 with RFC 6840 5.1, and [`verify_rrset`] checks an RRset against
//! its RRSIGs and DNSKEYs.

mod algorithm;
mod canonical;
mod crypto;
mod error;
mod keys;
mod policy;
mod records;
mod time;
mod verify;

pub use algorithm::{Algorithm, AlgorithmStatus, DigestType};
pub use canonical::{
    CanonicalError, CanonicalRrset, canonical_name_cmp, canonical_rdata, canonical_rrset,
    signed_data, signing_owner,
};
pub use error::ParseError;
pub use keys::{ds_digest, usable_ds};
pub use policy::{Limits, Policy};
pub use records::{Dnskey, Ds, Nsec, Nsec3, Nsec3Param, Rrsig, TypeBitmap, types};
pub use time::{ValidityError, serial_le};
pub use verify::{SignatureFailure, SignatureProblem, Verified, VerifyError, verify_rrset};
