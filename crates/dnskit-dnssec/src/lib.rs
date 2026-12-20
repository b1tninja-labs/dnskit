//! DNSSEC for `dnskit`, sans-I/O: typed DNSSEC records, key tags and DS digests, the canonical form of an RRset,
//! RRset signature verification, the chain of trust, and a validator state machine. There is no socket and no clock: the
//! caller moves the bytes, and passes the monotonic time and the Unix time. This is stages 2 to 4 of
//! `docs/dnssec-design.md`: the denial proofs of stage 4 are wired into the validator.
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
//! - [`TrustAnchors`] hold the caller's anchors, DS or DNSKEY ([`root_anchors`] has IANA's, dated and replaceable), and
//!   [`validate_dnskey_set`] decides whether a zone's DNSKEY RRset is authenticated by a DS set or an anchor, with a
//!   [`ZoneStatus`] and typed [`BogusReason`], [`InsecureReason`] and [`IndeterminateReason`].
//! - [`Validator`] and [`Validation`] run a whole question: the same `step` and `receive` loop as the stub resolver's
//!   `Resolution`, over [`dnskit::client::stub::StubResolver::resolve_raw`]. The answer is [`Validated`] with
//!   [`Security::Secure`] or [`Security::Insecure`], or a [`ValidationError`]: Bogus, which carries no records, or
//!   Indeterminate, a lookup that failed.
//! - [`prove_denial`] (and [`prove_denial_for_response`], which also reads the response code for an Opt-Out name error
//!   under NSEC3), [`prove_no_ds`] and [`prove_wildcard_answer`] read NSEC and NSEC3 records the caller has verified
//!   and say what they prove: a name error, no data, a wildcard, an insecure delegation or an Opt-Out span. The
//!   [`Validator`] uses them for every negative, unsigned and wildcard answer.
//!
//! # What it does not do
//!
//! DNAME is not validated: an answer with one is Bogus. There is no RFC 5011 rollover. Signature algorithms 5 and 7
//! (SHA-1) verify only when [`Policy::allow_sha1_signatures`] is set, a departure from RFC 9905 section 2 that a caller should report; 1, 3,
//! 6 and 12 never verify.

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
pub mod denial;
#[cfg(test)]
mod validator_tests;

pub use denial::{
    Denial, DenialConfig, DenialRecord, InvalidProof, ProofKind, prove_denial,
    prove_denial_for_response, prove_no_ds, prove_wildcard_answer, select_denial_records,
};
