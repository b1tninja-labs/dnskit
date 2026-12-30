//! The denial-of-existence proofs the validator needs and does not contain: what stage 4 of `docs/dnssec-design.md`
//! supplies.
//!
//! The validator does the part that is the same for every proof. It finds the zone that answered, authenticates that
//! zone's keys, verifies the signatures of the SOA, NSEC and NSEC3 RRsets of the Authority section, and discards any
//! that do not verify (RFC 4035 5.4: an unauthenticated proof RRset proves nothing). What is left reaches the
//! [`DenialProofs`] as a [`VerifiedDenial`]: records whose signatures are good, nothing more. Reading the NSEC and
//! NSEC3 chains, hashing names, the closest encloser proof and Opt-Out are the trait's.
//!
//! An NSEC or NSEC3 RRset whose RRSIG shows a wildcard expansion is discarded before the trait sees it: those
//! owner names are never expanded (RFC 4035 5.4, the label check of docs/dnssec-design.md).
#![allow(
    dead_code,
    reason = "the fields and variants are read by the denial proof functions of stage 4"
)]

use crate::wire::{Name, Rcode, Type};

use crate::dnssec::chain::InsecureReason;
use crate::dnssec::denial::{
    Denial, DenialConfig, DenialRecord, Nsec3Record, NsecRecord, ProofKind,
    prove_denial_for_response, prove_no_ds, prove_wildcard_answer,
};
use crate::dnssec::records::{Nsec, Nsec3};

/// One NSEC record whose RRset verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct VerifiedNsec {
    /// The owner name.
    pub owner: Name,
    /// The RDATA.
    pub nsec: Nsec,
}

/// One NSEC3 record whose RRset verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct VerifiedNsec3 {
    /// The owner name: the base32hex hash as the first label, then the zone.
    pub owner: Name,
    /// The RDATA.
    pub nsec3: Nsec3,
}

/// The authenticated records of one negative response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct VerifiedDenial {
    /// The zone that issued the proof: its keys verified every record below, and the SOA owner (when the response had
    /// one) is this name.
    pub zone: Name,
    /// The response code, which is not authenticated (RFC 9824 8). It decides one thing, and only between Bogus and
    /// Insecure: whether an NSEC3 name error under an Opt-Out span must show the wildcard record (RFC 5155 8.4). An
    /// active resolver can choose it, so it is never what makes an answer Secure.
    pub rcode_hint: Rcode,
    /// The NSEC records that verified.
    pub nsec: Vec<VerifiedNsec>,
    /// The NSEC3 records that verified.
    pub nsec3: Vec<VerifiedNsec3>,
    /// The most seconds the proof may be cached: the least cap among its RRsets and the zone's own.
    pub ttl_cap: u32,
}

/// What the absence of a DS at a name means (RFC 4035 5.2, RFC 6840 4.4, RFC 5155 8.6 and 8.9).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DsAbsence {
    /// A matching NSEC or NSEC3 with NS set and DS, SOA and CNAME clear: an insecure delegation.
    InsecureDelegation,
    /// An Opt-Out NSEC3 span covers the name: nothing proves the delegation is signed or unsigned. Never Secure.
    OptOut,
    /// The name is not a delegation: it does not exist, or exists without NS.
    NoCut,
}

/// What a negative answer proved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NegativeKind {
    /// The name exists, with no records of the type (and no CNAME).
    NoData,
    /// The name does not exist.
    NxDomain,
}

/// A proof of a negative answer to a question.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct NegativeProof {
    /// What it proves, taken from the proof and not from the response code (RFC 9824 8).
    pub kind: NegativeKind,
    /// An Opt-Out span was part of it: the result is Insecure, never Secure (RFC 5155 9.2).
    pub opt_out: bool,
}

/// A proof that no closer name than a wildcard's expansion exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct WildcardProof {
    /// The closer name may be an unsigned delegation hidden by an Opt-Out span.
    pub opt_out: bool,
}

/// Why a proof failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DenialFailure {
    /// The proof is incomplete or inconsistent: Bogus, with a short reason.
    Bogus(&'static str),
    /// The proof is sound and the zone is Insecure for a reason of its own, as [`InsecureReason::Nsec3Iterations`]:
    /// the iteration count is over the limit and the NSEC3 signature verified (RFC 9276 3.2).
    Insecure(InsecureReason),
}

/// The proofs of nonexistence of stage 4. Every method gets only authenticated records.
pub(crate) trait DenialProofs: Send + Sync {
    /// The response to a DS query for `name` had no DS RRset. What does the proof say about a delegation at `name`?
    ///
    /// The proof is [`DsAbsence::InsecureDelegation`] when a matching record shows NS set and DS, SOA and CNAME clear
    /// (RFC 6840 4.4). A record with SOA set is the child's, not the parent's, and is [`DenialFailure::Bogus`]
    /// (RFC 4035 5.2). [`DsAbsence::NoCut`] is for a name that does not exist or has no NS. For NSEC3 this is the
    /// matching-record case and the closest provable encloser case with Opt-Out (RFC 5155 8.6, 8.9).
    ///
    /// # Errors
    /// [`DenialFailure`].
    fn prove_ds_absent(
        &self,
        name: &Name,
        proof: &VerifiedDenial,
    ) -> Result<DsAbsence, DenialFailure>;

    /// The response to a question for `qtype` at `qname` had no records. Does the proof show that the name does not
    /// exist, or exists without that type?
    ///
    /// # Errors
    /// [`DenialFailure`].
    fn prove_negative(
        &self,
        qname: &Name,
        qtype: Type,
        proof: &VerifiedDenial,
    ) -> Result<NegativeProof, DenialFailure>;

    /// An RRset at `owner` verified with an RRSIG whose Labels field is `rrsig_labels`, fewer than the labels of
    /// `owner`: a wildcard expansion. Does the proof show that no closer name exists (RFC 4035 5.3.4, RFC 5155 8.8)?
    ///
    /// # Errors
    /// [`DenialFailure`].
    fn prove_wildcard_expansion(
        &self,
        owner: &Name,
        rrsig_labels: u8,
        proof: &VerifiedDenial,
    ) -> Result<WildcardProof, DenialFailure>;
}

/// The proofs until stage 4 is wired in: none can be made, so every response that needs one is Bogus. A validator
/// built with it validates positive answers whose zones are signed or proved unsigned by a DS, and nothing that needs
/// an NSEC or NSEC3 proof.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct NoProofs;

impl DenialProofs for NoProofs {
    fn prove_ds_absent(&self, _: &Name, _: &VerifiedDenial) -> Result<DsAbsence, DenialFailure> {
        Err(DenialFailure::Bogus("denial proofs are not available"))
    }

    fn prove_negative(
        &self,
        _: &Name,
        _: Type,
        _: &VerifiedDenial,
    ) -> Result<NegativeProof, DenialFailure> {
        Err(DenialFailure::Bogus("denial proofs are not available"))
    }

    fn prove_wildcard_expansion(
        &self,
        _: &Name,
        _: u8,
        _: &VerifiedDenial,
    ) -> Result<WildcardProof, DenialFailure> {
        Err(DenialFailure::Bogus("denial proofs are not available"))
    }
}

/// The proofs of stage 4: [`crate::dnssec::denial`] behind the trait.
///
/// The records reach it already authenticated, and an NSEC or NSEC3 RRset signed as a wildcard expansion was dropped
/// by the validator, so each record's Labels field is its owner's label count with a leading `*` not counted.
#[derive(Debug, Clone, Default)]
pub(crate) struct DenialProofsImpl {
    config: DenialConfig,
}

impl DenialProofsImpl {
    /// The proofs of stage 4 under `config`.
    pub(crate) const fn new(config: DenialConfig) -> Self {
        Self { config }
    }
}

/// The labels of an owner as an RRSIG over it that is not a wildcard expansion would count them (RFC 4034 3.1.3).
fn signed_labels(owner: &Name) -> u8 {
    let mut labels = owner.labels();
    let count = owner.labels().count();
    let star = labels.next().is_some_and(|l| l == b"*");
    u8::try_from(count - usize::from(star)).unwrap_or(u8::MAX)
}

fn records(proof: &VerifiedDenial) -> Vec<DenialRecord> {
    let nsec = proof.nsec.iter().map(|n| {
        DenialRecord::Nsec(NsecRecord {
            owner: n.owner.clone(),
            rdata: n.nsec.clone(),
            rrsig_labels: signed_labels(&n.owner),
        })
    });
    let nsec3 = proof.nsec3.iter().map(|n| {
        DenialRecord::Nsec3(Nsec3Record {
            owner: n.owner.clone(),
            rdata: n.nsec3.clone(),
            rrsig_labels: signed_labels(&n.owner),
        })
    });
    nsec.chain(nsec3).collect()
}

/// A result that is not a proof of what was asked: Insecure for an iteration count over the limit, otherwise Bogus.
fn refusal(denial: Denial) -> DenialFailure {
    match denial {
        Denial::IterationsTooHigh { .. } => {
            DenialFailure::Insecure(InsecureReason::Nsec3Iterations)
        }
        Denial::Invalid(why) => DenialFailure::Bogus(why.description()),
        _ => DenialFailure::Bogus("the proof is not of the kind asked for"),
    }
}

impl DenialProofs for DenialProofsImpl {
    fn prove_ds_absent(
        &self,
        name: &Name,
        proof: &VerifiedDenial,
    ) -> Result<DsAbsence, DenialFailure> {
        let denial = prove_no_ds(&proof.zone, name, &records(proof), &self.config);
        match denial {
            Denial::Proven(ProofKind::InsecureDelegation) => Ok(DsAbsence::InsecureDelegation),
            Denial::Proven(
                ProofKind::NoDelegation
                | ProofKind::NxDomain
                | ProofKind::NoDataEmptyNonTerminal
                | ProofKind::WildcardNoData,
            ) => Ok(DsAbsence::NoCut),
            Denial::OptOut(_) => Ok(DsAbsence::OptOut),
            other => Err(refusal(other)),
        }
    }

    fn prove_negative(
        &self,
        qname: &Name,
        qtype: Type,
        proof: &VerifiedDenial,
    ) -> Result<NegativeProof, DenialFailure> {
        let denial = prove_denial_for_response(
            &proof.zone,
            qname,
            qtype,
            proof.rcode_hint,
            &records(proof),
            &self.config,
        );
        let (kind, opt_out) = match denial {
            Denial::Proven(kind) => (kind, false),
            Denial::OptOut(kind) => (kind, true),
            other => return Err(refusal(other)),
        };
        let kind = match kind {
            ProofKind::NxDomain => NegativeKind::NxDomain,
            ProofKind::NoData
            | ProofKind::NoDataEmptyNonTerminal
            | ProofKind::WildcardNoData
            | ProofKind::CompactNxName => NegativeKind::NoData,
            // The DS asked for directly at a delegation without one, or at a name that is no delegation: the DS RRset
            // is proved absent, which is a no data answer to that question (RFC 4035 3.1.4.1, RFC 5155 8.6, RFC 6840
            // 4.4).
            ProofKind::InsecureDelegation | ProofKind::NoDelegation
                if qtype == crate::dnssec::records::types::DS =>
            {
                NegativeKind::NoData
            }
            _ => {
                return Err(DenialFailure::Bogus(
                    "the proof is not of the kind asked for",
                ));
            }
        };
        Ok(NegativeProof { kind, opt_out })
    }

    fn prove_wildcard_expansion(
        &self,
        owner: &Name,
        rrsig_labels: u8,
        proof: &VerifiedDenial,
    ) -> Result<WildcardProof, DenialFailure> {
        let denial = prove_wildcard_answer(
            &proof.zone,
            owner,
            rrsig_labels,
            &records(proof),
            &self.config,
        );
        match denial {
            Denial::Proven(ProofKind::WildcardAnswer) => Ok(WildcardProof { opt_out: false }),
            Denial::OptOut(_) => Ok(WildcardProof { opt_out: true }),
            other => Err(refusal(other)),
        }
    }
}
