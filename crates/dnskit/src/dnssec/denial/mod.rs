//! Authenticated denial of existence: the NSEC and NSEC3 proof logic of stage 4 of `docs/dnssec-design.md`.
//!
//! Everything here is a pure function of records the caller has already authenticated. The caller verifies the RRSIG
//! over each NSEC or NSEC3 RRset with [`crate::dnssec::verify_rrset`] against keys it trusts, then hands over the parsed
//! records, each with the Labels field of the RRSIG that verified it. Nothing here checks a signature, reads a clock or
//! touches a network, and the work is bounded whatever the records say: see [`DenialConfig`].
//!
//! # Entry points
//!
//! - [`select_denial_records`] picks the NSEC and NSEC3 records of a response that are worth verifying.
//! - [`prove_denial`] decides what a set of NSEC or NSEC3 records proves about a name and type: a name error, a no data
//!   answer, an empty non-terminal, a wildcard no data answer, or (for type DS) the absence of a delegation's DS.
//! - [`prove_wildcard_answer`] proves that a wildcard-expanded answer had no closer match.
//! - [`prove_no_ds`] is [`prove_denial`] for type DS, the check an insecure delegation rests on.
//!
//! The answer is a [`Denial`]: [`Denial::Proven`] is Secure, [`Denial::OptOut`] and [`Denial::IterationsTooHigh`] are
//! Insecure, and [`Denial::Invalid`] is Bogus, with an [`InvalidProof`] that says why. The proof is chosen from what the
//! records say, not from the response code, which no signature covers (RFC 9824 section 8). The one use of the code is
//! [`prove_denial_for_response`], for an NSEC3 name error under an Opt-Out span (RFC 5155 section 8.4).
//!
//! # What the records must be
//!
//! The caller passes only records whose signer is the zone the proof is for, and, per RFC 4035 section 5.4, the Labels
//! field of the RRSIG that verified each. A record whose Labels field is not the label count of its owner name (not
//! counting a leading `*`) is the product of wildcard expansion and proves nothing; it is ignored.
//!
//! # Choices that are not RFC text
//!
//! Each of these is a safeguard or a mapping of this crate, kept narrow so that it refuses only what no zone publishes.
//!
//! - A chain link is used only when its owner and next names are in the zone and either the owner sorts first or the
//!   next name is the apex (RFC 4034 section 4.1.1 gives the last NSEC the apex as its next name). An NSEC3 record is
//!   used only when its owner is one base32hex label below the zone, of the length of its next hashed owner name, which
//!   is the length of a SHA-1 hash. RFC 5155 section 3.1.6 allows any length from 1 to 255.
//! - The closest encloser of a name an NSEC proves absent is the longer of the ancestors it shares with the two ends of
//!   the gap that covers it (RFC 4592 section 3.3.1 defines the closest encloser; RFC 4035 does not say how a validator
//!   finds it). A name whose covering record's next name is below it is an empty non-terminal (RFC 4035 section
//!   3.1.3.2, RFC 9824 section 3.2).
//! - NSEC3 records that disagree on algorithm, iterations or salt are refused: RFC 5155 section 8.2 allows it.
//!   NSEC and NSEC3 records together are refused: no RFC says either way.
//! - Opt-Out: a proof whose record covering the next closer name has the Opt-Out flag is [`Denial::OptOut`], whatever
//!   it proves. RFC 5155 section 9.2 only forbids the AD bit there; calling it Insecure is this design's mapping. Opt-Out
//!   on the record covering the wildcard is not looked at, as in RFC 5155 section 8.4. A no data proof with a closest
//!   provable encloser and an Opt-Out cover but no wildcard record is the case of verified erratum 3441 (sections 7.2.3
//!   and 8.5: an empty non-terminal derived from an insecure delegation under an Opt-Out span); a name error is not,
//!   and section 8.4 has its validator verify the wildcard record. [`prove_denial_for_response`] tells the two apart by
//!   the response code, the one thing it takes from it, and refuses the name error with
//!   [`InvalidProof::NoWildcardDenial`] unless [`DenialConfig::name_error_needs_wildcard_proof`] is off. [`prove_denial`]
//!   is given no code and takes the erratum's reading. For type DS sections 8.6 and 8.9 need no wildcard record.
//! - Records that overlap (two chains over the same names) do not make the verdict depend on their order: NSEC and
//!   NSEC3 records are put in a fixed order before any is chosen, and of several NSEC3 records that cover a name the one
//!   with the Opt-Out flag is taken, the weaker claim. RFC 5155 section 8.2 says nothing of flags that differ. The fixed
//!   order does not prefer a current record to a stale one, which nothing in the records tells apart.
//! - NSEC3 iterations above [`DenialConfig::max_nsec3_iterations`] make a proof that holds [`Denial::IterationsTooHigh`],
//!   not a refusal: RFC 9276 section 3.2 allows an insecure answer, and section 4 asks that this limit also be the
//!   SERVFAIL limit, which it is not here (`docs/rfc-map.md`, "Departure from RFC 9276"). The proof is still checked within the hash budget, so that an unrelated record of the zone cannot
//!   stand for it (RFC 5155 section 8); a proof that does not hold stays Bogus. If one hash at the count costs more
//!   than the whole budget, nothing can be hashed, and the answer is `IterationsTooHigh` only for a name that is the
//!   zone's own apex, where no other zone can hold it. Below the apex a delegation could hide a Secure child, and a
//!   record that cannot be checked against the name must not stand for a denial of it, so the answer is Bogus
//!   ([`InvalidProof::UnaffordableBelowApex`], and for the absence of a DS [`InvalidProof::HashBudget`]).
//!   For a DS question only a proof of a delegation without a DS (a matching record with the NS bit, or an Opt-Out
//!   span) is `IterationsTooHigh`. A proof that the name is no delegation (`NoDelegation`, `NxDomain`,
//!   `NoDataEmptyNonTerminal`, `WildcardNoData`) is returned as it is, so that the signatures stripped from data below
//!   it leave it Bogus and not Insecure (RFC 6840 section 4.4, RFC 4035 section 5).
//!
//! # Not here
//!
//! The chain of trust, the signature checks, the cache, DNAME and CNAME chains, and aggressive use of cached proofs
//! (RFC 8198) belong to other stages. Of RFC 9824 only the validator side is here: a compact answer is an ordinary no
//! data proof whose record may carry [`ProofKind::CompactNxName`]; the optional response code restoration of its
//! section 5 is not done, and a query for NXNAME is refused ([`InvalidProof::UnsupportedType`]), as its section 3.5
//! asks of a resolver.

mod names;
mod nsec;
mod nsec3;
mod wildcard;

use core::fmt;

use crate::wire::{Name, Rcode, Rdata, Record, Type};

use crate::dnssec::error::ParseError;
use crate::dnssec::records::{Nsec, Nsec3, TypeBitmap, types};

pub use nsec::nsec_covers;
pub use nsec3::{SHA1, SHA1_LEN, base32hex_decode, base32hex_encode, nsec3_covers, nsec3_hash};

/// DNAME, RFC 6672.
const DNAME: Type = Type(39);
/// NXNAME, the pseudo-type that RFC 9824 section 2 puts in the bit map of an NSEC that denies a name.
const NXNAME: Type = Type(128);

/// What a proof may cost, and the limits of what it accepts.
///
/// Build one with [`DenialConfig::default`] and change the fields you want to; the type is `non_exhaustive`, so a field
/// added later does not break the code that does.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct DenialConfig {
    /// The most NSEC and NSEC3 records one proof reads: 16. More is [`InvalidProof::TooManyRecords`]. A proof needs at
    /// most a handful, and the caller verifies the signature of each it passes.
    pub max_records: usize,
    /// The most NSEC3 iterations accepted: 50, the design's limit. More is [`Denial::IterationsTooHigh`], answered
    /// before any name is hashed. RFC 9276 section 3.2 lets a validator treat any count above 0 as insecure, and
    /// section 4 asks that the point where it does so equal the point where it answers SERVFAIL. This field and
    /// [`DenialConfig::hash_budget`] cannot be set to make the two one count, because the budget fails at a count that
    /// depends on how many names a proof hashes. A caller who wants SERVFAIL from this limit on treats
    /// [`InsecureReason::Nsec3Iterations`](crate::dnssec::InsecureReason::Nsec3Iterations) as SERVFAIL (`docs/rfc-map.md`,
    /// "Departure from RFC 9276").
    pub max_nsec3_iterations: u16,
    /// The most SHA-1 invocations one proof may make: 16384. A name costs the iteration count plus one, so at the
    /// default limit the deepest name (127 labels) and its wildcard cost under 7000. Running out is
    /// [`InvalidProof::HashBudget`]. A name error hashes at least three names, so over [`DenialConfig::max_nsec3_iterations`]
    /// the answer is Insecure at most up to 5460 iterations and refused from 5461, earlier for a name further below its
    /// closest encloser (a wildcard answer hashes one name: up to 16383); RFC 9276 section 3.2 allows SERVFAIL for any
    /// count above 0, and RFC 5155 section 10.3 caps a count at 2500.
    /// The budget does not scale with the count on purpose: that would let the zone's signer set the work. Raise it with
    /// `max_nsec3_iterations` if a zone in that range must be validated.
    pub hash_budget: u32,
    /// Whether a name error (response code NXDOMAIN) under an Opt-Out span must still show an NSEC3 that covers or
    /// matches the wildcard at the closest encloser: `true` by default. RFC 5155 section 8.4 says a validator of a name
    /// error MUST verify it, and says nothing of Opt-Out; only the no data answer for an empty non-terminal below an
    /// insecure delegation may leave it out (verified erratum 3441, sections 7.2.3 and 8.5). Without it an NXDOMAIN that
    /// carries the closest encloser proof and the Opt-Out cover is refused ([`InvalidProof::NoWildcardDenial`]).
    ///
    /// What this buys is conformance with section 8.4 for an honest NXDOMAIN response that omits the record, which is
    /// Bogus and not Insecure. It stops no active attacker: the rule is chosen by the response code, which no signature
    /// covers (RFC 9824 section 8), so a resolver that rewrites NXDOMAIN to NOERROR gets the no data reading and
    /// Insecure. The outcome is never Secure either way.
    ///
    /// Set it to `false` to take such a response as the Insecure no data answer of the erratum whatever the response
    /// code, which no signature covers. It is never Secure either way. The setting is read only by
    /// [`prove_denial_for_response`] (which the validator uses) and only where the next closer name is under an Opt-Out
    /// span: without Opt-Out the wildcard record is always required.
    pub name_error_needs_wildcard_proof: bool,
}

impl Default for DenialConfig {
    fn default() -> Self {
        Self {
            max_records: 16,
            max_nsec3_iterations: 50,
            hash_budget: 16_384,
            name_error_needs_wildcard_proof: true,
        }
    }
}

/// An NSEC record the caller has authenticated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NsecRecord {
    /// The owner name.
    pub owner: Name,
    /// The parsed RDATA.
    pub rdata: Nsec,
    /// The Labels field of the RRSIG that verified the RRset this record is in.
    pub rrsig_labels: u8,
}

/// An NSEC3 record the caller has authenticated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Nsec3Record {
    /// The owner name: the base32hex hash as one label, then the zone name.
    pub owner: Name,
    /// The parsed RDATA.
    pub rdata: Nsec3,
    /// The Labels field of the RRSIG that verified the RRset this record is in.
    pub rrsig_labels: u8,
}

/// An authenticated NSEC or NSEC3 record.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum DenialRecord {
    /// An NSEC record.
    Nsec(NsecRecord),
    /// An NSEC3 record.
    Nsec3(Nsec3Record),
}

/// What a proof established. Each of these, when [`Denial::Proven`], is Secure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ProofKind {
    /// The name does not exist, and neither does a wildcard that could have answered for it (RFC 4035 section 3.1.3.2,
    /// RFC 5155 section 8.4).
    NxDomain,
    /// The name exists and has no record of the type (and no CNAME) (RFC 4035 section 3.1.3.1, RFC 5155 section 8.5).
    NoData,
    /// The name exists only because a name below it does, so it has no records at all. Any type is absent.
    NoDataEmptyNonTerminal,
    /// The name does not exist, but a wildcard covers it and the wildcard has no record of the type (RFC 4035 section
    /// 3.1.3.4, RFC 5155 section 8.7): the answer is no data.
    WildcardNoData,
    /// The name is one a wildcard expanded to, and no closer name exists (RFC 4035 section 3.1.3.3, RFC 5155 section
    /// 8.8).
    WildcardAnswer,
    /// A no data answer by compact denial of existence (RFC 9824): the record at the name carries the NXNAME bit, a
    /// signed statement that the name does not exist, in the shape of a no data answer.
    CompactNxName,
    /// No DS at a delegation: the name has an NS RRset and no DS, so the child zone is not secure (RFC 4035 section
    /// 5.2, RFC 6840 section 4.4).
    InsecureDelegation,
    /// No DS at a name that is not a delegation (RFC 6840 section 4.4): there is no cut here to be insecure.
    NoDelegation,
}

/// The result of a proof. A caller maps [`Denial::Proven`] to Secure, the next two to Insecure and
/// [`Denial::Invalid`] to Bogus.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Denial {
    /// The records prove it. The signatures were the caller's to verify.
    Proven(ProofKind),
    /// The proof holds, except that the NSEC3 record covering the next closer name has the Opt-Out flag set: the name
    /// may be an insecure delegation that the span does not list (RFC 5155 sections 6 and 9.2). Never Secure; Insecure
    /// at best. The kind is what the proof would be otherwise; for a missing DS it is
    /// [`ProofKind::InsecureDelegation`].
    OptOut(ProofKind),
    /// The NSEC3 records use more iterations than [`DenialConfig::max_nsec3_iterations`] allows. The records were
    /// checked, within the hash budget, and prove what was asked; RFC 9276 section 3.2 allows treating that as insecure
    /// if the signature over the NSEC3 record verified, and the caller verified it before passing the record. Records
    /// that prove nothing are [`Denial::Invalid`] whatever their count. When the budget cannot pay for one hash at the
    /// count, nothing is checked and this is the answer, except for a DS (below).
    IterationsTooHigh {
        /// The iteration count the records carry.
        iterations: u16,
        /// The limit it exceeded.
        limit: u16,
    },
    /// The records prove nothing, or are inconsistent: Bogus.
    Invalid(InvalidProof),
}

impl Denial {
    /// Whether this is [`Denial::Proven`].
    #[must_use]
    pub const fn is_proven(&self) -> bool {
        matches!(self, Self::Proven(_))
    }
}

/// Why a set of records is not a proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum InvalidProof {
    /// No NSEC or NSEC3 record was passed.
    NoRecords,
    /// More records than [`DenialConfig::max_records`].
    TooManyRecords,
    /// NSEC and NSEC3 records together. A zone has one kind of chain.
    MixedFamilies,
    /// The name is not at or below the zone.
    NameOutsideZone,
    /// A type that is never denied by name: a meta type or the NSEC, RRSIG and NXNAME types.
    UnsupportedType,
    /// Every record was unusable because its RRSIG Labels field is not its owner's label count (RFC 4035 section
    /// 5.4): it was wildcard-expanded, or the field was altered.
    RrsigLabels,
    /// No record is usable: each is outside the zone, or its owner or next name breaks the rules of a chain.
    NoUsableRecords,
    /// No record covers the name: the name may exist.
    NotCovered,
    /// The name is shown not to exist, but nothing denies the wildcard that would answer for it (RFC 4035 section 5.4,
    /// RFC 5155 section 8.4).
    NoWildcardDenial,
    /// A wildcard exists at the closest encloser, so the name error is false, and the wildcard has a record of the
    /// type.
    WildcardExists,
    /// The name is shown to exist where the proof needs it not to: a closer name than the wildcard expansion claims.
    NameExists,
    /// The record at the name has the type. A no data answer is false.
    TypePresent,
    /// The record at the name has a CNAME, so the answer should have been the CNAME (RFC 6840 section 4.3).
    CnamePresent,
    /// The NSEC or NSEC3 record is from the parent side of a zone cut (NS set, SOA clear) and is used for something
    /// below the cut (RFC 6840 section 4.1).
    AncestorDelegation,
    /// The NSEC or NSEC3 record is at a DNAME and is used to deny a name below it (RFC 6840 section 4.1).
    DnameAbove,
    /// A DS proof from the child's apex: the SOA bit is set, so the record is the child's, not the parent's (RFC 4035
    /// section 5.2).
    DsFromChild,
    /// The wildcard-expansion claim does not fit the name: the RRSIG Labels field is not smaller than the name's label
    /// count, or it is smaller than the zone's.
    NotAWildcardExpansion,
    /// More SHA-1 invocations than [`DenialConfig::hash_budget`] allows.
    HashBudget,
    /// The NSEC3 iteration count is more than the hash budget pays for even once, so nothing can be hashed, and the
    /// name is not the zone's apex: nothing rules out that a delegation between the apex and the name hands it to
    /// another zone, so a record of this zone proves nothing about it (RFC 5155 section 8).
    UnaffordableBelowApex,
    /// The NSEC3 records disagree on the hash algorithm, iterations or salt (RFC 5155 section 8.2 lets a validator
    /// treat that as bogus).
    MixedNsec3Parameters,
    /// Every NSEC3 record names a hash algorithm other than SHA-1, which a validator ignores (RFC 5155 section 8.1).
    UnknownHashAlgorithm,
    /// No name from the question up to the zone apex has an NSEC3 record of its own: there is no closest encloser (RFC
    /// 5155 section 8.3).
    NoClosestEncloser,
    /// A name has an NSEC3 record, but the name one label longer is not covered, so it is not the closest encloser
    /// (RFC 5155 section 8.3).
    NextCloserNotCovered,
}

impl InvalidProof {
    /// A short description of what is wrong, the text of [`fmt::Display`].
    #[must_use]
    pub const fn description(&self) -> &'static str {
        match self {
            Self::NoRecords => "no NSEC or NSEC3 record",
            Self::TooManyRecords => "more NSEC and NSEC3 records than a proof reads",
            Self::MixedFamilies => "NSEC and NSEC3 records together",
            Self::NameOutsideZone => "the name is not in the zone",
            Self::UnsupportedType => "a type that denial of existence does not cover",
            Self::RrsigLabels => "every record's RRSIG Labels field disagrees with its owner name",
            Self::NoUsableRecords => "no record is usable in this zone",
            Self::NotCovered => "no record covers the name",
            Self::NoWildcardDenial => "the wildcard at the closest encloser is not denied",
            Self::WildcardExists => "a wildcard exists at the closest encloser",
            Self::NameExists => "the name the proof needs absent exists",
            Self::TypePresent => "the record at the name has the type",
            Self::CnamePresent => "the record at the name has a CNAME",
            Self::AncestorDelegation => "a record from above a zone cut denies a name below it",
            Self::DnameAbove => "a record at a DNAME denies a name below it",
            Self::DsFromChild => "a DS proof from the child zone's apex",
            Self::NotAWildcardExpansion => {
                "the RRSIG Labels field does not show a wildcard expansion"
            }
            Self::HashBudget => "the NSEC3 hash budget ran out",
            Self::UnaffordableBelowApex => {
                "NSEC3 iterations too costly to check, for a name below the zone apex"
            }
            Self::MixedNsec3Parameters => "NSEC3 records with different parameters",
            Self::UnknownHashAlgorithm => "NSEC3 records with an unknown hash algorithm",
            Self::NoClosestEncloser => "no closest encloser is proved",
            Self::NextCloserNotCovered => "the name below the closest encloser is not covered",
        }
    }
}

impl fmt::Display for InvalidProof {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.description())
    }
}

impl std::error::Error for InvalidProof {}

/// What a proof is for, shared by the two families.
pub(crate) struct Context<'a> {
    pub(crate) zone: &'a Name,
    pub(crate) cfg: &'a DenialConfig,
    /// Whether the response is a name error (response code NXDOMAIN), so that RFC 5155 section 8.4 applies to an NSEC3
    /// proof: see [`DenialConfig::name_error_needs_wildcard_proof`].
    pub(crate) name_error: bool,
}

/// Whether the type says nothing about a name's data: the bits a validator ignores (RFC 4035 section 5.4) and NXNAME.
fn is_bookkeeping(t: Type) -> bool {
    t == types::RRSIG || t == types::NSEC || t == NXNAME
}

/// Whether `qtype` is a type a proof can speak about.
fn deniable(qtype: Type) -> bool {
    !(qtype.0 == 0 || qtype == Type::OPT || is_bookkeeping(qtype) || (249..=254).contains(&qtype.0))
}

/// Whether the bit map shows no record of `qtype`. For ANY, whether it shows no record at all.
fn type_absent(map: &TypeBitmap, qtype: Type) -> bool {
    if qtype == Type::ANY {
        map.types().into_iter().all(is_bookkeeping)
    } else {
        !map.contains(qtype)
    }
}

/// Decide what the records prove about `qname` and `qtype` in `zone`.
///
/// `records` are the NSEC or NSEC3 records of one response, verified, with the zone as signer. Which proof applies is
/// read from them, not from a response code: a record matching the name makes it a no data proof; one covering it,
/// with the closest encloser's wildcard, a name error or a wildcard no data proof. For type DS this is
/// [`prove_no_ds`]. For a wildcard-expanded positive answer use [`prove_wildcard_answer`] instead.
///
/// The work is bounded by `cfg` whatever the records hold.
#[must_use]
pub fn prove_denial(
    zone: &Name,
    qname: &Name,
    qtype: Type,
    records: &[DenialRecord],
    cfg: &DenialConfig,
) -> Denial {
    denial_for(zone, qname, qtype, records, cfg, false)
}

/// [`prove_denial`] for a response with the response code `rcode`.
///
/// The records still decide the proof; the response code, which no signature covers (RFC 9824 section 8), decides only
/// one thing, and only between a refusal and an Insecure answer, never what is Secure: for NXDOMAIN, an NSEC3 proof under an Opt-Out span must carry the record for the wildcard at the closest
/// encloser, as RFC 5155 section 8.4 says of a name error, unless
/// [`DenialConfig::name_error_needs_wildcard_proof`] is off. Any other code may leave it out, the case of verified
/// erratum 3441 (an empty non-terminal below an insecure delegation); the answer is then [`Denial::OptOut`], never
/// Proven. An active resolver can choose the code, so this stops it from nothing: it makes an honest NXDOMAIN that
/// omits the wildcard record refused, as section 8.4 says. For NSEC records and for every other proof this is
/// [`prove_denial`].
#[must_use]
pub fn prove_denial_for_response(
    zone: &Name,
    qname: &Name,
    qtype: Type,
    rcode: Rcode,
    records: &[DenialRecord],
    cfg: &DenialConfig,
) -> Denial {
    denial_for(
        zone,
        qname,
        qtype,
        records,
        cfg,
        rcode == Rcode::NXDOMAIN && cfg.name_error_needs_wildcard_proof,
    )
}

fn denial_for(
    zone: &Name,
    qname: &Name,
    qtype: Type,
    records: &[DenialRecord],
    cfg: &DenialConfig,
    name_error: bool,
) -> Denial {
    if !deniable(qtype) {
        return Denial::Invalid(InvalidProof::UnsupportedType);
    }
    if !names::is_at_or_below(qname, zone) {
        return Denial::Invalid(InvalidProof::NameOutsideZone);
    }
    let ctx = Context {
        zone,
        cfg,
        name_error,
    };
    match family(records, cfg) {
        Err(e) => Denial::Invalid(e),
        Ok(Family::Nsec(recs)) => nsec::denial(&ctx, &recs, qname, qtype),
        Ok(Family::Nsec3(recs)) => nsec3::denial(&ctx, &recs, qname, qtype),
    }
}

/// Decide whether the records prove that `name` has no DS record, and what that means for the delegation at it.
///
/// `name` is the name asked about, a child of `zone`, the parent. The answers are [`ProofKind::InsecureDelegation`]
/// (an NS RRset and no DS, RFC 6840 section 4.4), [`ProofKind::NoDelegation`] (the name has records but no NS), the
/// name-error kinds when the name does not exist, and [`Denial::OptOut`] when an NSEC3 Opt-Out span covers a name that
/// might be a delegation. A record with the SOA bit set is the child's own and is refused
/// ([`InvalidProof::DsFromChild`], RFC 4035 section 5.2).
#[must_use]
pub fn prove_no_ds(
    zone: &Name,
    name: &Name,
    records: &[DenialRecord],
    cfg: &DenialConfig,
) -> Denial {
    prove_denial(zone, name, types::DS, records, cfg)
}

/// Decide whether the records prove that a wildcard-expanded answer for `owner` had no closer match.
///
/// `rrsig_labels` is the Labels field of the RRSIG over the answer, which the caller has verified and found smaller
/// than the owner's label count ([`crate::dnssec::Verified::wildcard_expanded`]); the wildcard is then `*.` and the rightmost
/// that many labels. The records must show that the next closer name, one label longer than that, does not exist
/// (RFC 4035 section 5.3.4, RFC 5155 section 8.8). The answer is [`ProofKind::WildcardAnswer`] or an Opt-Out.
#[must_use]
pub fn prove_wildcard_answer(
    zone: &Name,
    owner: &Name,
    rrsig_labels: u8,
    records: &[DenialRecord],
    cfg: &DenialConfig,
) -> Denial {
    if !names::is_at_or_below(owner, zone) {
        return Denial::Invalid(InvalidProof::NameOutsideZone);
    }
    let ctx = Context {
        zone,
        cfg,
        name_error: false,
    };
    match family(records, cfg) {
        Err(e) => Denial::Invalid(e),
        Ok(Family::Nsec(recs)) => wildcard::nsec_answer(&ctx, &recs, owner, rrsig_labels),
        Ok(Family::Nsec3(recs)) => wildcard::nsec3_answer(&ctx, &recs, owner, rrsig_labels),
    }
}

/// The records of one family, checked in number.
enum Family<'a> {
    Nsec(Vec<&'a NsecRecord>),
    Nsec3(Vec<&'a Nsec3Record>),
}

fn family<'a>(records: &'a [DenialRecord], cfg: &DenialConfig) -> Result<Family<'a>, InvalidProof> {
    if records.is_empty() {
        return Err(InvalidProof::NoRecords);
    }
    if records.len() > cfg.max_records {
        return Err(InvalidProof::TooManyRecords);
    }
    let mut nsec = Vec::new();
    let mut nsec3 = Vec::new();
    for r in records {
        match r {
            DenialRecord::Nsec(n) => nsec.push(n),
            DenialRecord::Nsec3(n) => nsec3.push(n),
        }
    }
    match (nsec.is_empty(), nsec3.is_empty()) {
        (false, false) => Err(InvalidProof::MixedFamilies),
        (false, true) => Ok(Family::Nsec(nsec)),
        _ => Ok(Family::Nsec3(nsec3)),
    }
}

/// An NSEC or NSEC3 record found in a response, structurally fit to verify.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Selected {
    /// The position of the record in the slice given to [`select_denial_records`].
    pub index: usize,
    /// The owner name.
    pub owner: Name,
    /// The parsed RDATA.
    pub rdata: SelectedRdata,
}

/// The RDATA of a [`Selected`] record.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SelectedRdata {
    /// An NSEC record.
    Nsec(Nsec),
    /// An NSEC3 record.
    Nsec3(Nsec3),
}

impl Selected {
    /// The record as [`prove_denial`] takes it, once the caller has verified its RRset with an RRSIG whose Labels field
    /// is `rrsig_labels`.
    #[must_use]
    pub fn into_record(self, rrsig_labels: u8) -> DenialRecord {
        match self.rdata {
            SelectedRdata::Nsec(rdata) => DenialRecord::Nsec(NsecRecord {
                owner: self.owner,
                rdata,
                rrsig_labels,
            }),
            SelectedRdata::Nsec3(rdata) => DenialRecord::Nsec3(Nsec3Record {
                owner: self.owner,
                rdata,
                rrsig_labels,
            }),
        }
    }
}

/// Pick the NSEC and NSEC3 records of `section` (a whole authority section may be passed) that a proof for `zone`
/// can use, so the caller verifies those and no others.
///
/// A record is skipped when its RDATA does not parse or its owner is not in the zone. The rest are returned in order
/// with their positions. Verify the RRset each belongs to (owner and type) with [`crate::dnssec::verify_rrset`], then turn it
/// into a [`DenialRecord`] with [`Selected::into_record`].
///
/// # Errors
/// [`InvalidProof::MixedFamilies`] when both kinds are present, [`InvalidProof::TooManyRecords`] when there are more
/// than [`DenialConfig::max_records`], and [`InvalidProof::NoRecords`] when there are none.
pub fn select_denial_records(
    section: &[Record],
    zone: &Name,
    cfg: &DenialConfig,
) -> Result<Vec<Selected>, InvalidProof> {
    let mut out = Vec::new();
    for (index, r) in section.iter().enumerate() {
        let Rdata::Unknown { rtype, data } = &r.rdata else {
            continue;
        };
        if !names::is_at_or_below(&r.name, zone) {
            continue;
        }
        let parsed: Result<SelectedRdata, ParseError> = if *rtype == types::NSEC {
            Nsec::from_bytes(data).map(SelectedRdata::Nsec)
        } else if *rtype == types::NSEC3 && nsec3::is_nsec3_owner(&r.name, zone) {
            Nsec3::from_bytes(data).map(SelectedRdata::Nsec3)
        } else {
            continue;
        };
        if let Ok(rdata) = parsed {
            out.push(Selected {
                index,
                owner: r.name.clone(),
                rdata,
            });
        }
    }
    if out.is_empty() {
        return Err(InvalidProof::NoRecords);
    }
    if out.len() > cfg.max_records {
        return Err(InvalidProof::TooManyRecords);
    }
    let nsec3 = out
        .iter()
        .filter(|s| matches!(s.rdata, SelectedRdata::Nsec3(_)))
        .count();
    if nsec3 != 0 && nsec3 != out.len() {
        return Err(InvalidProof::MixedFamilies);
    }
    Ok(out)
}

/// The reason to give when records were set aside for their RRSIG Labels field and the proof then failed for want of
/// a record: the field is the likelier cause (RFC 4035 section 5.4).
fn explain_dropped(d: Denial, dropped_labels: bool) -> Denial {
    match d {
        Denial::Invalid(
            InvalidProof::NotCovered
            | InvalidProof::NoWildcardDenial
            | InvalidProof::NoUsableRecords,
        ) if dropped_labels => Denial::Invalid(InvalidProof::RrsigLabels),
        other => other,
    }
}

/// What the bit map of the record at the asked-for name says about `qtype` (RFC 4035 section 5.4, RFC 6840 sections 4.1,
/// 4.3 and 4.4, RFC 5155 sections 8.5 and 8.6). `at_apex` is whether the name is the zone's own apex.
fn name_verdict(map: &TypeBitmap, qtype: Type, at_apex: bool) -> Denial {
    if qtype == types::DS {
        // A DS lives on the parent side; the apex's own record is the child's (RFC 4035 section 5.2).
        if map.contains(Type::SOA) {
            return Denial::Invalid(InvalidProof::DsFromChild);
        }
    } else if map.contains(Type::NS) && !map.contains(Type::SOA) && !at_apex {
        return Denial::Invalid(InvalidProof::AncestorDelegation);
    }
    if map.contains(Type::CNAME) {
        return Denial::Invalid(InvalidProof::CnamePresent);
    }
    if !type_absent(map, qtype) {
        return Denial::Invalid(InvalidProof::TypePresent);
    }
    Denial::Proven(if qtype == types::DS {
        if map.contains(Type::NS) {
            ProofKind::InsecureDelegation
        } else {
            ProofKind::NoDelegation
        }
    } else if map.contains(NXNAME) {
        ProofKind::CompactNxName
    } else if map.types().into_iter().all(is_bookkeeping) {
        ProofKind::NoDataEmptyNonTerminal
    } else {
        ProofKind::NoData
    })
}

#[cfg(test)]
mod tests {
    use super::{DNAME, NXNAME, Type, deniable};

    /// IANA `dns-parameters-4`: 39 DNAME, 41 OPT, 46 RRSIG, 47 NSEC, 128 NXNAME, 249 TKEY, 250 TSIG, 251 IXFR,
    /// 252 AXFR, 253 MAILB, 254 MAILA. 0 is reserved; 255 is ANY, which a proof can speak about.
    #[test]
    fn iana_type_numbers_written_here_are_pinned() {
        assert_eq!((DNAME, NXNAME), (Type(39), Type(128)));
        let refused: Vec<u16> = (0..=u16::MAX).filter(|&t| !deniable(Type(t))).collect();
        assert_eq!(refused, [0, 41, 46, 47, 128, 249, 250, 251, 252, 253, 254]);
    }
}
