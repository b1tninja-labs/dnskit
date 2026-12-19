//! Offline DNSSEC building blocks for `dnskit`: typed DNSSEC records, key tags and DS digests, the canonical form of an
//! RRset, and RRset signature verification. There is no network, no resolver and no clock: the caller passes the Unix
//! time. This is stage 2 of `docs/dnssec-design.md`; the chain of trust, denial of existence and the validator state
//! machine are not here.
//!
//! No `cryptokit` type appears in the public API.
//!
//! - [`Rrsig`], [`Dnskey`], [`Ds`], [`Nsec`], [`Nsec3`] and [`Nsec3Param`] parse from [`dnskit::wire::Rdata`] and refuse
//!   malformed RDATA with a [`ParseError`].
//! - [`Dnskey::key_tag`], [`ds_digest`], [`Ds::matches`] and [`usable_ds`] follow RFC 4034 with its verified errata.
//! - [`canonical_name_cmp`], [`canonical_rrset`] and [`signed_data`] are the canonical form of RFC 4034 section 6 with
//!   RFC 6840 section 5.1.
//! - [`verify_rrset`] checks an RRset against its RRSIGs and DNSKEYs under a [`Policy`] and its [`Limits`], and says why
//!   it failed with a [`VerifyError`].
//!
//! # What it does not do
//!
//! It does not decide that a DNSKEY is trusted (a DS or a trust anchor is the caller's), prove a wildcard expansion
//! ([`Verified::wildcard_expanded`] tells the caller to), check NSEC or NSEC3 proofs, hash NSEC3 names, or read RFC 5011
//! revocation. Signature algorithms 5 and 7 (SHA-1) verify only when [`Policy::allow_sha1_signatures`] is set, a departure
//! from RFC 9905 section 2 that a caller should report; 1, 3, 6 and 12 never verify.

mod algorithm;
mod anchors;
mod cache;
mod canonical;
mod chain;
mod crypto;
mod error;
mod keys;
mod names;
mod policy;
mod proofs;
mod records;
mod time;
mod validator;
mod verify;

pub use algorithm::{Algorithm, AlgorithmStatus, DigestType};
pub use anchors::{ROOT_ANCHORS_RETRIEVED, root_anchors};
pub use canonical::{
    CanonicalError, CanonicalRrset, canonical_name_cmp, canonical_rdata, canonical_rrset,
    signed_data, signing_owner,
};
pub use chain::{
    BogusReason, Budget, IndeterminateReason, InsecureReason, KeyTrust, KeyTrustFailure, LimitKind,
    SecureZone, TrustAnchor, TrustAnchors, ZoneStatus, combine_any_success, validate_dnskey_set,
};
pub use error::ParseError;
pub use keys::{ds_digest, usable_ds};
pub use policy::{Limits, Policy};
pub use records::{Dnskey, Ds, Nsec, Nsec3, Nsec3Param, Rrsig, TypeBitmap, types};
pub use time::{ValidityError, serial_le};
pub use validator::{
    AnswerKind, Security, ValStep, Validated, Validation, ValidationError, Validator,
    ValidatorConfig, ValidatorError,
};
pub use verify::{SignatureFailure, SignatureProblem, Verified, VerifyError, verify_rrset};

#[cfg(test)]
extern crate self as dnskit_dnssec;
#[cfg(test)]
#[path = "../tests/common/mod.rs"]
mod common;
#[cfg(test)]
mod validator_tests;
