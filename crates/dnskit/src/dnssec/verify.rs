//! RRset signature verification (RFC 4035 5.3).

use crate::wire::{Name, Record};

use crate::dnssec::algorithm::{Algorithm, AlgorithmStatus};
use crate::dnssec::canonical::{CanonicalError, CanonicalRrset, canonical_rrset};
use crate::dnssec::crypto::{self, CryptoError};
use crate::dnssec::error::ParseError;
use crate::dnssec::policy::Policy;
use crate::dnssec::records::{Dnskey, Rrsig, types};
use crate::dnssec::time::ValidityError;

/// Why one RRSIG did not authenticate the RRset.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SignatureProblem {
    /// The RRSIG record's RDATA is malformed.
    Malformed(ParseError),
    /// The Labels field is more than the number of labels in the owner name (RFC 4035 5.3.1, 5.3.2).
    LabelsExceedOwner,
    /// The signer's name is not the owner name or one of its ancestors, so it is not the zone that holds the RRset
    /// (RFC 4035 5.3.1).
    SignerNotEnclosing,
    /// An algorithm that is never used, or that this crate does not implement; the number is the RRSIG's.
    UnsupportedAlgorithm(u8),
    /// An algorithm this crate implements and the [`Policy`] has off (the SHA-1 algorithms 5 and 7, RFC 9905 2).
    DisabledAlgorithm(u8),
    /// The time is before the inception.
    NotYetValid,
    /// The time is after the expiration.
    Expired,
    /// No DNSKEY has the signer's name, the RRSIG's algorithm and key tag, protocol 3 and the zone key flag
    /// (RFC 4035 5.3.1, RFC 4034 2.1).
    NoMatchingKey,
    /// Every matching key is invalid for its algorithm.
    BadKey,
    /// A matching RSA key is outside the size limits of the policy ([`crate::dnssec::Limits`]).
    KeyOutOfLimits,
    /// More DNSKEYs than [`crate::dnssec::Limits::max_keys_per_tag`] share the RRSIG's owner name, algorithm and key tag. None
    /// is tried.
    KeyTagCollision {
        /// How many keys matched.
        count: usize,
        /// The limit.
        max: usize,
    },
    /// [`crate::dnssec::Limits::max_verifications`] signature checks were already made in this call.
    VerificationBudget,
    /// The signature does not verify under any matching key.
    BadSignature,
}

impl From<ValidityError> for SignatureProblem {
    fn from(e: ValidityError) -> Self {
        match e {
            ValidityError::NotYetValid => Self::NotYetValid,
            ValidityError::Expired => Self::Expired,
        }
    }
}

/// One RRSIG that failed, by its position in the slice the caller passed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureFailure {
    /// The index of the RRSIG record in the `rrsigs` argument.
    pub rrsig_index: usize,
    /// What was wrong with it.
    pub problem: SignatureProblem,
}

/// Why an RRset was not authenticated.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum VerifyError {
    /// The RRset has no canonical form: it is empty, mixed, or holds RDATA that does not fit its type.
    Rrset(CanonicalError),
    /// More records than [`crate::dnssec::Limits::max_records`].
    TooManyRecords {
        /// How many there were.
        count: usize,
        /// The limit.
        max: usize,
    },
    /// More RRSIGs apply to the RRset than [`crate::dnssec::Limits::max_rrsigs`].
    TooManyRrsigs {
        /// How many there were.
        count: usize,
        /// The limit.
        max: usize,
    },
    /// More DNSKEY records than [`crate::dnssec::Limits::max_dnskeys`].
    TooManyDnskeys {
        /// How many there were.
        count: usize,
        /// The limit.
        max: usize,
    },
    /// No RRSIG in the slice has the RRset's owner name and class and covers its type.
    NoRrsig,
    /// Each RRSIG that had a claim on the RRset failed, each for the reason given. One valid signature would have
    /// been enough (RFC 6840 5.4).
    NoValidSignature(Vec<SignatureFailure>),
}

impl VerifyError {
    /// The reasons the RRSIGs failed, empty for the other variants.
    #[must_use]
    pub fn problems(&self) -> Vec<&SignatureProblem> {
        match self {
            Self::NoValidSignature(f) => f.iter().map(|f| &f.problem).collect(),
            _ => Vec::new(),
        }
    }
}

impl core::fmt::Display for VerifyError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Rrset(e) => write!(f, "the RRset has no canonical form: {e}"),
            Self::TooManyRecords { count, max } => {
                write!(f, "{count} records in the RRset, over the limit of {max}")
            }
            Self::TooManyRrsigs { count, max } => {
                write!(f, "{count} RRSIGs for the RRset, over the limit of {max}")
            }
            Self::TooManyDnskeys { count, max } => {
                write!(f, "{count} DNSKEY records, over the limit of {max}")
            }
            Self::NoRrsig => f.write_str("no RRSIG covers the RRset"),
            Self::NoValidSignature(v) => write!(f, "none of {} RRSIGs verifies: {:?}", v.len(), v),
        }
    }
}

impl std::error::Error for VerifyError {}

/// An RRset that a signature authenticated.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Verified {
    /// The index in the `rrsigs` argument of the RRSIG that verified.
    pub rrsig_index: usize,
    /// The index in the `dnskeys` argument of the DNSKEY that verified it.
    pub key_index: usize,
    /// The algorithm.
    pub algorithm: Algorithm,
    /// The key tag.
    pub key_tag: u16,
    /// The name of the zone that signed.
    pub signer: Name,
    /// Whether the RRset is the result of wildcard expansion: the RRSIG's Labels is less than the owner's label
    /// count (RFC 4035 5.3.4). A caller must then prove that no closer name exists. A wildcard owner name itself,
    /// `*.` and the labels the RRSIG counts, is not an expansion.
    pub wildcard_expanded: bool,
    /// The most seconds the authenticated data may be cached: the least of the TTLs the records and the RRSIG came
    /// with, the RRSIG's Original TTL, and the time left to the expiration (RFC 4035 5.3.3).
    pub ttl_cap: u32,
    /// The signature's expiration, as the RRSIG has it (modulo 2^32).
    pub expiration: u32,
    /// The signature's inception, as the RRSIG has it (modulo 2^32).
    pub inception: u32,
    /// How many signature checks were made, the successful one included, for a caller that budgets them
    /// ([`crate::dnssec::Limits::max_verifications`]).
    pub verifications: usize,
}

/// Whether `signer` is `owner` or one of its ancestors.
fn encloses(signer: &Name, owner: &Name) -> bool {
    let s: Vec<&[u8]> = signer.labels().collect();
    let o: Vec<&[u8]> = owner.labels().collect();
    o.len().checked_sub(s.len()).is_some_and(|skip| {
        o[skip..]
            .iter()
            .zip(&s)
            .all(|(a, b)| a.eq_ignore_ascii_case(b))
    })
}

/// Authenticate the RRset `rrset` with an RRSIG from `rrsigs` and a DNSKEY from `dnskeys` (RFC 4035 5.3), at Unix
/// time `now`.
///
/// `rrset` is all the records of one owner name, class and type. `rrsigs` are RRSIG records and `dnskeys` DNSKEY
/// records; those that do not apply are ignored, so the caller may pass a whole section. An RRSIG applies when its
/// owner name and class are the RRset's and it covers its type; every other check is a [`SignatureProblem`] when it
/// fails. One valid signature suffices, whatever the others do (RFC 6840 5.4, 5.11); the first RRSIG in the slice that
/// verifies is the one reported.
///
/// This checks the signature only. That the DNSKEY itself is trusted, through a DS or a trust anchor, is for the
/// caller (RFC 4035 5.3.1), and so is the proof of a wildcard expansion ([`Verified::wildcard_expanded`]).
///
/// # Errors
/// [`VerifyError::Rrset`] when the RRset is not one; [`VerifyError::NoRrsig`]; [`VerifyError::NoValidSignature`] with
/// the reason for each RRSIG that applied.
pub fn verify_rrset(
    rrset: &[Record],
    rrsigs: &[Record],
    dnskeys: &[Record],
    now: u64,
    policy: &Policy,
) -> Result<Verified, VerifyError> {
    let limits = &policy.limits;
    if rrset.len() > limits.max_records {
        return Err(VerifyError::TooManyRecords {
            count: rrset.len(),
            max: limits.max_records,
        });
    }
    let keys = dnskeys
        .iter()
        .filter(|k| k.rtype() == types::DNSKEY)
        .count();
    if keys > limits.max_dnskeys {
        return Err(VerifyError::TooManyDnskeys {
            count: keys,
            max: limits.max_dnskeys,
        });
    }
    let set = canonical_rrset(rrset).map_err(VerifyError::Rrset)?;
    let applicable = applicable_rrsigs(&set, rrsigs);
    if applicable.len() > limits.max_rrsigs {
        return Err(VerifyError::TooManyRrsigs {
            count: applicable.len(),
            max: limits.max_rrsigs,
        });
    }
    let ctx = Context {
        owner_labels: set.owner_name.labels().count(),
        set: &set,
        dnskeys,
        now,
        policy,
    };
    let min_ttl = rrset.iter().map(|r| r.ttl.get()).min().unwrap_or(0);

    let mut failures = Vec::new();
    let mut verifications = 0usize;
    for (rrsig_index, rec, parsed) in applicable {
        let sig = match parsed {
            Ok(sig) => sig,
            Err(e) => {
                failures.push(SignatureFailure {
                    rrsig_index,
                    problem: SignatureProblem::Malformed(e),
                });
                continue;
            }
        };
        match ctx.check(&sig, &mut verifications) {
            Ok((algorithm, key_index)) => {
                let labels = usize::from(sig.labels);
                let literal_wildcard =
                    set.owner_name.labels().next() == Some(b"*") && labels + 1 == ctx.owner_labels;
                return Ok(Verified {
                    rrsig_index,
                    key_index,
                    algorithm,
                    key_tag: sig.key_tag,
                    signer: sig.signer.clone(),
                    wildcard_expanded: labels < ctx.owner_labels && !literal_wildcard,
                    ttl_cap: min_ttl
                        .min(rec.ttl.get())
                        .min(sig.original_ttl)
                        .min(sig.seconds_left(now)),
                    expiration: sig.expiration,
                    inception: sig.inception,
                    verifications,
                });
            }
            Err(problem) => failures.push(SignatureFailure {
                rrsig_index,
                problem,
            }),
        }
    }
    if failures.is_empty() {
        Err(VerifyError::NoRrsig)
    } else {
        Err(VerifyError::NoValidSignature(failures))
    }
}

/// The RRSIG records that have a claim on `set`: RRSIG type, the owner name and class of the set, and covering its
/// type, or too malformed to tell, with the index and the parsed RDATA.
fn applicable_rrsigs<'a>(
    set: &CanonicalRrset,
    rrsigs: &'a [Record],
) -> Vec<(usize, &'a Record, Result<Rrsig, ParseError>)> {
    rrsigs
        .iter()
        .enumerate()
        .filter(|(_, r)| {
            r.rtype() == types::RRSIG && r.class == set.class && r.name == set.owner_name
        })
        .filter_map(|(i, r)| match Rrsig::from_rdata(&r.rdata) {
            Ok(sig) if sig.type_covered != set.rtype => None,
            parsed => Some((i, r, parsed)),
        })
        .collect()
}

/// What one RRSIG is checked against.
struct Context<'a> {
    set: &'a CanonicalRrset,
    owner_labels: usize,
    dnskeys: &'a [Record],
    now: u64,
    policy: &'a Policy,
}

impl Context<'_> {
    /// RFC 4035 5.3.1 to 5.3.3 for one RRSIG that covers the RRset. Returns the algorithm and the index of the
    /// DNSKEY that verified it.
    fn check(
        &self,
        sig: &Rrsig,
        verifications: &mut usize,
    ) -> Result<(Algorithm, usize), SignatureProblem> {
        if usize::from(sig.labels) > self.owner_labels {
            return Err(SignatureProblem::LabelsExceedOwner);
        }
        // The DS RRset of a zone is signed by its parent, never by the zone itself (RFC 4035 5.2).
        let own_ds = self.set.rtype == types::DS && sig.signer == self.set.owner_name;
        if own_ds || !encloses(&sig.signer, &self.set.owner_name) {
            return Err(SignatureProblem::SignerNotEnclosing);
        }
        let algorithm = match self.policy.algorithm_status(sig.algorithm) {
            AlgorithmStatus::Supported(a) => a,
            AlgorithmStatus::Disabled(_) => {
                return Err(SignatureProblem::DisabledAlgorithm(sig.algorithm));
            }
            AlgorithmStatus::Never | AlgorithmStatus::Unsupported => {
                return Err(SignatureProblem::UnsupportedAlgorithm(sig.algorithm));
            }
        };
        sig.check_validity(self.now, self.policy.clock_skew)?;
        let keys = self.matching_keys(sig);
        if keys.is_empty() {
            return Err(SignatureProblem::NoMatchingKey);
        }
        let max = self.policy.limits.max_keys_per_tag;
        if keys.len() > max {
            return Err(SignatureProblem::KeyTagCollision {
                count: keys.len(),
                max,
            });
        }
        let data = self
            .set
            .signed_data(sig)
            .map_err(|_| SignatureProblem::LabelsExceedOwner)?;
        let mut worst: Option<(u8, SignatureProblem)> = None;
        for (key_index, key) in &keys {
            if *verifications >= self.policy.limits.max_verifications {
                return Err(SignatureProblem::VerificationBudget);
            }
            *verifications += 1;
            let failure = match crypto::verify(
                algorithm,
                &key.public_key,
                &data,
                &sig.signature,
                &self.policy.limits,
            ) {
                Ok(()) => return Ok((algorithm, *key_index)),
                Err(CryptoError::BadKey) => (0, SignatureProblem::BadKey),
                Err(CryptoError::KeyLimit) => (1, SignatureProblem::KeyOutOfLimits),
                Err(CryptoError::BadSignature) => (2, SignatureProblem::BadSignature),
            };
            // Report the failure that got furthest: a key that was usable and did not verify says more than one that
            // was not usable.
            if worst.as_ref().is_none_or(|(rank, _)| failure.0 > *rank) {
                worst = Some(failure);
            }
        }
        Err(worst.map_or(SignatureProblem::NoMatchingKey, |(_, p)| p))
    }

    /// The DNSKEYs that RFC 4035 5.3.1 lets verify `sig`, with their index: the signer's name, the algorithm and key
    /// tag of the RRSIG, protocol 3 (RFC 4034 2.1.2) and the zone key flag (RFC 4034 2.1.1). A revoked key (RFC 5011
    /// 2.1) is not one of them, so it is neither tried nor counted toward the key tag limit.
    fn matching_keys(&self, sig: &Rrsig) -> Vec<(usize, Dnskey)> {
        self.dnskeys
            .iter()
            .enumerate()
            .filter(|(_, k)| {
                k.rtype() == types::DNSKEY && k.class == self.set.class && k.name == sig.signer
            })
            .filter_map(|(i, k)| Dnskey::from_rdata(&k.rdata).ok().map(|k| (i, k)))
            .filter(|(_, k)| {
                k.is_zone_key()
                    && !k.is_revoked()
                    && k.protocol == 3
                    && k.algorithm == sig.algorithm
                    && k.key_tag() == sig.key_tag
            })
            .collect()
    }
}
