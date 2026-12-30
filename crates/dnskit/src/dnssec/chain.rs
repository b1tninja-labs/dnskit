//! The chain of trust as pure functions and types: trust anchors, the status of a zone, the typed reasons for each
//! result, the per-validation budget, and the check that a DNSKEY RRset is authenticated by a DS set or an anchor
//! (RFC 4035 5, 5.2). Nothing here fetches anything; [`crate::dnssec::Validator`] does, and calls these.

use core::fmt;

use crate::client::stub::Failure;
use crate::wire::{Class, Name, Record, Type};

use crate::dnssec::algorithm::AlgorithmStatus;
use crate::dnssec::canonical::CanonicalError;
use crate::dnssec::keys::usable_ds;
use crate::dnssec::names;
use crate::dnssec::policy::Policy;
use crate::dnssec::records::{Dnskey, Ds, types};
use crate::dnssec::verify::{SignatureProblem, Verified, VerifyError, verify_rrset};

/// A trust anchor the caller supplies (RFC 4035 4.4, 5): the digest of a key signing key, or the key itself. Neither
/// is stored or rolled over here (RFC 5011 is out of scope).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum TrustAnchor {
    /// A DS record's data for the zone: the key is found in the zone's DNSKEY RRset and checked against the digest.
    Ds {
        /// The zone the anchor is for, the owner name of the DS.
        zone: Name,
        /// The DS data.
        ds: Ds,
    },
    /// A DNSKEY the zone's DNSKEY RRset must contain, and which must have signed that RRset.
    Dnskey {
        /// The zone the anchor is for.
        zone: Name,
        /// The key.
        key: Dnskey,
    },
}

impl TrustAnchor {
    /// The zone this anchor is for.
    #[must_use]
    pub const fn zone(&self) -> &Name {
        match self {
            Self::Ds { zone, .. } | Self::Dnskey { zone, .. } => zone,
        }
    }
}

/// The trust anchors a validator starts from. A name with no anchor at or above it is Insecure
/// ([`InsecureReason::NoTrustAnchor`], RFC 7672 2.1.1 as the design reads it).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrustAnchors {
    anchors: Vec<TrustAnchor>,
}

impl TrustAnchors {
    /// No anchors: everything is Insecure.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            anchors: Vec::new(),
        }
    }

    /// Add an anchor.
    pub fn push(&mut self, anchor: TrustAnchor) {
        if !self.anchors.contains(&anchor) {
            self.anchors.push(anchor);
        }
    }

    /// Add a DS anchor for `zone`.
    pub fn push_ds(&mut self, zone: Name, ds: Ds) {
        self.push(TrustAnchor::Ds { zone, ds });
    }

    /// Add a DNSKEY anchor for `zone`.
    pub fn push_dnskey(&mut self, zone: Name, key: Dnskey) {
        self.push(TrustAnchor::Dnskey { zone, key });
    }

    /// The anchors, in the order they were added.
    #[must_use]
    pub fn as_slice(&self) -> &[TrustAnchor] {
        &self.anchors
    }

    /// Whether there are none.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.anchors.is_empty()
    }

    /// The anchors for exactly `zone`.
    #[must_use]
    pub fn at(&self, zone: &Name) -> Vec<&TrustAnchor> {
        self.anchors.iter().filter(|a| a.zone() == zone).collect()
    }

    /// The anchored zone nearest to `name`: the longest anchor name that is `name` or an ancestor of it.
    #[must_use]
    pub fn deepest_at_or_above(&self, name: &Name) -> Option<Name> {
        self.anchors
            .iter()
            .map(TrustAnchor::zone)
            .filter(|z| names::at_or_below(name, z))
            .max_by_key(|z| names::label_count(z))
            .cloned()
    }

    /// The zones whose anchors this `policy` cannot use at all: each DS anchor has an algorithm or digest type that is
    /// unsupported (or a SHA-1 algorithm while [`Policy::allow_sha1_signatures`] is off), and each DNSKEY anchor an
    /// algorithm that is not supported (RFC 6840 5.2). Such a zone would be taken for unsigned and so Insecure, which
    /// for a trust anchor the operator chose fails open; [`crate::dnssec::Validator::new`] refuses them. A zone with one usable
    /// anchor among others is not listed, as when the root carries a key of a later algorithm in a rollover.
    #[must_use]
    pub fn unusable_zones(&self, policy: &Policy) -> Vec<Name> {
        let mut out: Vec<Name> = Vec::new();
        for zone in self.anchors.iter().map(TrustAnchor::zone) {
            if out.contains(zone) {
                continue;
            }
            let here = self.at(zone);
            let trust = KeyTrust::from_anchors(&here);
            let key_usable = trust.keys.iter().any(|k| {
                matches!(
                    policy.algorithm_status(k.algorithm),
                    AlgorithmStatus::Supported(_)
                )
            });
            if !key_usable && usable_ds(&trust.ds, policy).is_empty() {
                out.push(zone.clone());
            }
        }
        out
    }

    /// Whether some anchor is for a strict ancestor of `zone`.
    #[must_use]
    pub fn has_above(&self, zone: &Name) -> bool {
        self.anchors.iter().any(|a| names::below(zone, a.zone()))
    }
}

/// What a DNSKEY RRset is checked against: the DS records of the parent (or DS anchors), and DNSKEY anchors.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KeyTrust {
    /// DS data, authenticated by the caller (an authenticated parent RRset, or anchors).
    pub ds: Vec<Ds>,
    /// DNSKEYs the caller trusts directly.
    pub keys: Vec<Dnskey>,
}

impl KeyTrust {
    /// The DS and DNSKEY anchors among `anchors` (all of one zone).
    #[must_use]
    pub fn from_anchors(anchors: &[&TrustAnchor]) -> Self {
        let mut t = Self::default();
        for a in anchors {
            match a {
                TrustAnchor::Ds { ds, .. } => t.ds.push(ds.clone()),
                TrustAnchor::Dnskey { key, .. } => t.keys.push(key.clone()),
            }
        }
        t
    }

    /// Authenticated DS data from the parent.
    #[must_use]
    pub const fn from_ds(ds: Vec<Ds>) -> Self {
        Self {
            ds,
            keys: Vec::new(),
        }
    }
}

/// A limit of the design that a validation ran into (docs/dnssec-design.md, "Limits").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum LimitKind {
    /// More queries than `ValidatorConfig::max_queries`.
    Queries,
    /// More signature verifications than [`crate::dnssec::Limits::max_verifications`], summed over the validation.
    Verifications,
    /// More CNAME links than `ValidatorConfig::max_cname_links`.
    CnameLinks,
    /// An RRset, a signature set or a key set over its limit in [`crate::dnssec::Limits`].
    Rrset,
}

impl fmt::Display for LimitKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Queries => "queries",
            Self::Verifications => "signature verifications",
            Self::CnameLinks => "CNAME links",
            Self::Rrset => "records, signatures or keys in one set",
        })
    }
}

/// Why a zone or an answer is Insecure: valid, but not authenticated by a chain from an anchor (RFC 4035 4.3, 5.1).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum InsecureReason {
    /// No trust anchor at or above the name.
    NoTrustAnchor,
    /// The parent's DS RRset is authenticated and holds nothing this validator supports: an unsupported algorithm or
    /// digest type, or a SHA-1 algorithm while [`Policy::allow_sha1_signatures`] is off (RFC 6840 5.2, RFC 9905 2).
    NoSupportedDs,
    /// The parent proved there is no DS at the delegation (RFC 4035 5.2, RFC 6840 4.4).
    InsecureDelegation {
        /// The delegation's name.
        at: Name,
    },
    /// An Opt-Out NSEC3 span covers the name: the delegation may be unsigned and nothing proves it is not (RFC 5155 6,
    /// 9.2). Never Secure.
    OptOut {
        /// The name the span was found for.
        at: Name,
    },
    /// The zone's NSEC3 iteration count is above the local limit and its signature verified (RFC 9276 3.2).
    Nsec3Iterations,
}

impl fmt::Display for InsecureReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoTrustAnchor => f.write_str("no trust anchor at or above the name"),
            Self::NoSupportedDs => f.write_str("no DS with a supported algorithm and digest type"),
            Self::InsecureDelegation { at } => write!(f, "insecure delegation at {at}"),
            Self::OptOut { at } => write!(f, "an Opt-Out span covers {at}"),
            Self::Nsec3Iterations => f.write_str("NSEC3 iterations above the local limit"),
        }
    }
}

/// How a DNSKEY RRset failed to be authenticated.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyTrustFailure {
    /// A DS was authenticated but no DNSKEY in the set matches it (key tag, algorithm and digest), so the DS names a
    /// key the zone does not have (RFC 4035 5.2).
    NoKeyMatchesDs,
    /// A DNSKEY anchor is not in the zone's DNSKEY RRset, or is there without the zone key flag.
    AnchorKeyAbsent,
    /// Keys matched, and no RRSIG over the set verifies with one of them.
    SelfSignatureInvalid(VerifyError),
}

/// Why an answer or a zone is Bogus: something that must be true of a secure chain is false (RFC 4035 4.3).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum BogusReason {
    /// The zone's DNSKEY RRset (or its RRSIG) is not in the response although the zone is believed signed.
    DnskeyMissing {
        /// The zone.
        zone: Name,
    },
    /// The DNSKEY RRset is not authenticated by the DS or anchor.
    DnskeyUntrusted {
        /// The zone.
        zone: Name,
        /// Why.
        why: KeyTrustFailure,
    },
    /// A DS RRset that the parent's keys do not authenticate.
    DsInvalid {
        /// The delegation.
        zone: Name,
        /// Why.
        error: VerifyError,
    },
    /// The DS answer is from the child side of the cut: its SOA or signer is the delegation itself (RFC 4035 5.2,
    /// RFC 5155 8.9). A stub cannot ask the parent's servers.
    DsFromChildSide {
        /// The delegation.
        zone: Name,
    },
    /// A signed RRset whose signatures do not verify with the zone's keys.
    SignatureInvalid {
        /// The owner name.
        owner: Name,
        /// The type.
        rtype: Type,
        /// Why.
        error: VerifyError,
    },
    /// An RRset that is not signed, in a zone that is Secure, with no proof that the name is under an insecure
    /// delegation (RFC 4035 5).
    UnsignedInSecureZone {
        /// The deepest Secure zone found.
        zone: Name,
    },
    /// A signer that is not an ancestor of the name it signs, or a zone that cannot be identified.
    SignerNotEnclosing {
        /// The owner name.
        owner: Name,
    },
    /// The resolver answered with no DNSSEC records for a zone that is signed: they were stripped or never sent
    /// (RFC 4035 5, ninth paragraph).
    DnssecStripped {
        /// The name asked about.
        name: Name,
    },
    /// A wildcard expansion with no proof that no closer name exists (RFC 4035 5.3.4).
    WildcardWithoutProof,
    /// A denial of existence that does not prove what it must.
    DenialProof {
        /// The name the proof is for.
        name: Name,
        /// What was wrong.
        detail: &'static str,
    },
    /// A record set that cannot be put in canonical form, or an answer that is malformed.
    Malformed(CanonicalError),
    /// A CNAME chain that comes back on itself.
    CnameLoop,
    /// A synthesised CNAME that is not what its DNAME implies, or a DNAME that cannot be read (RFC 6672 5.3.1, 5.3.4.3).
    DnameMismatch {
        /// The name the CNAME is for.
        owner: Name,
    },
    /// A limit of the design was reached.
    Limit(LimitKind),
    /// This failure was seen shortly before and is remembered (RFC 9520 3.4); the reason is the original one.
    Remembered(Box<BogusReason>),
}

impl fmt::Display for BogusReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DnskeyMissing { zone } => write!(f, "no DNSKEY RRset for {zone}"),
            Self::DnskeyUntrusted { zone, why } => {
                write!(
                    f,
                    "the DNSKEY RRset of {zone} is not authenticated: {why:?}"
                )
            }
            Self::DsInvalid { zone, error } => write!(f, "the DS of {zone} is invalid: {error}"),
            Self::DsFromChildSide { zone } => {
                write!(f, "the DS answer for {zone} is from the child side")
            }
            Self::SignatureInvalid {
                owner,
                rtype,
                error,
            } => {
                write!(f, "{owner} type {} does not verify: {error}", rtype.0)
            }
            Self::UnsignedInSecureZone { zone } => {
                write!(f, "unsigned data under the secure zone {zone}")
            }
            Self::SignerNotEnclosing { owner } => {
                write!(f, "no zone that signs {owner} could be identified")
            }
            Self::DnssecStripped { name } => write!(f, "DNSSEC records missing for {name}"),
            Self::WildcardWithoutProof => f.write_str("a wildcard answer with no proof"),
            Self::DenialProof { name, detail } => write!(f, "denial for {name}: {detail}"),
            Self::Malformed(e) => write!(f, "malformed answer: {e}"),
            Self::CnameLoop => f.write_str("a CNAME loop"),
            Self::DnameMismatch { owner } => {
                write!(f, "the CNAME for {owner} is not what its DNAME implies")
            }
            Self::Limit(k) => write!(f, "limit reached: {k}"),
            Self::Remembered(r) => write!(f, "remembered failure: {r}"),
        }
    }
}

/// Why no verdict could be reached: the lookup of something the validation needs failed, which says nothing about
/// whether the data is good (RFC 4035 4.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum IndeterminateReason {
    /// A query for the answer, a key or a DS failed at the resolver.
    LookupFailed(Failure),
}

impl fmt::Display for IndeterminateReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LookupFailed(x) => write!(f, "lookup failed: {x:?}"),
        }
    }
}

/// A zone whose DNSKEY RRset is authenticated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecureZone {
    /// The zone's name.
    pub zone: Name,
    /// The DNSKEY records of the set, all of them, as the response had them.
    pub keys: Vec<Record>,
    /// The most seconds this may be cached: the least cap along the chain used (the DNSKEY set and its signature, the
    /// DS RRset and the parent's own cap), a design choice beyond RFC 4035 5.3.3.
    pub ttl_cap: u32,
}

/// The status of a zone (RFC 4035 4.3).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ZoneStatus {
    /// An unbroken chain from an anchor: the keys are authenticated.
    Secure(SecureZone),
    /// Valid, not authenticated.
    Insecure(InsecureReason),
    /// A required check failed.
    Bogus(BogusReason),
    /// No verdict: something could not be fetched.
    Indeterminate(IndeterminateReason),
}

impl ZoneStatus {
    /// Whether the keys are authenticated.
    #[must_use]
    pub const fn is_secure(&self) -> bool {
        matches!(self, Self::Secure(_))
    }
}

/// The counts of a validation that the design bounds across all its calls: queries and signature verifications
/// (docs/dnssec-design.md, "Limits").
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Budget {
    queries_left: usize,
    verifications_left: usize,
}

impl Budget {
    /// A budget of `queries` and `verifications`.
    #[must_use]
    pub const fn new(queries: usize, verifications: usize) -> Self {
        Self {
            queries_left: queries,
            verifications_left: verifications,
        }
    }

    /// Spend one query.
    ///
    /// # Errors
    /// [`LimitKind::Queries`] when none is left.
    pub const fn charge_query(&mut self) -> Result<(), LimitKind> {
        match self.queries_left.checked_sub(1) {
            Some(left) => {
                self.queries_left = left;
                Ok(())
            }
            None => Err(LimitKind::Queries),
        }
    }

    /// The queries not spent.
    #[must_use]
    pub const fn queries_left(&self) -> usize {
        self.queries_left
    }

    /// The signature verifications not spent.
    #[must_use]
    pub const fn verifications_left(&self) -> usize {
        self.verifications_left
    }

    /// Spend `n` verifications; the balance stops at zero.
    pub const fn charge_verifications(&mut self, n: usize) {
        self.verifications_left = self.verifications_left.saturating_sub(n);
    }

    /// `policy` with the verification limit lowered to what is left, for one call of [`verify_rrset`].
    fn policy_for_call(&self, policy: &Policy) -> Policy {
        let mut p = policy.clone();
        p.limits.max_verifications = p.limits.max_verifications.min(self.verifications_left);
        p
    }
}

/// Why [`verify_charged`] did not authenticate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ChargedFailure {
    /// The verification budget of the validation is spent.
    Budget,
    /// The RRset does not verify.
    Failed(VerifyError),
}

impl ChargedFailure {
    /// The reason, with `failed` naming what the RRset was when the signatures themselves are what failed.
    pub(crate) fn into_reason(
        self,
        failed: impl FnOnce(VerifyError) -> BogusReason,
    ) -> BogusReason {
        match self {
            Self::Budget => BogusReason::Limit(LimitKind::Verifications),
            Self::Failed(
                VerifyError::TooManyRecords { .. }
                | VerifyError::TooManyRrsigs { .. }
                | VerifyError::TooManyDnskeys { .. },
            ) => BogusReason::Limit(LimitKind::Rrset),
            Self::Failed(e) => failed(e),
        }
    }
}

/// [`verify_rrset`] under the budget of the whole validation: it spends what the call used, whether it succeeds or
/// not. A failed call is counted by the signature checks it reports (each key tried is one, so a call that tried
/// several keys on one RRSIG is counted as one, a slight undercount that the per-call limit bounds).
pub(crate) fn verify_charged(
    budget: &mut Budget,
    rrset: &[Record],
    rrsigs: &[Record],
    keys: &[Record],
    now: u64,
    policy: &Policy,
) -> Result<Verified, ChargedFailure> {
    if budget.verifications_left == 0 {
        return Err(ChargedFailure::Budget);
    }
    let call_policy = budget.policy_for_call(policy);
    match verify_rrset(rrset, rrsigs, keys, now, &call_policy) {
        Ok(v) => {
            budget.charge_verifications(v.verifications);
            Ok(v)
        }
        Err(e) => {
            let spent = e
                .problems()
                .iter()
                .filter(|p| {
                    matches!(
                        p,
                        SignatureProblem::BadSignature
                            | SignatureProblem::BadKey
                            | SignatureProblem::KeyOutOfLimits
                    )
                })
                .count();
            let ran_out = e
                .problems()
                .iter()
                .any(|p| matches!(p, SignatureProblem::VerificationBudget));
            budget.charge_verifications(spent);
            if ran_out {
                Err(ChargedFailure::Budget)
            } else {
                Err(ChargedFailure::Failed(e))
            }
        }
    }
}

/// Decide whether the DNSKEY RRset of `zone` found in `records` is authenticated by `trust` (RFC 4035 5.2, with
/// RFC 6840 5.2 for DS records nothing in the set can use).
///
/// `records` is a response's answer section: the DNSKEY records at `zone` and the RRSIGs over them are picked out;
/// other records are ignored. The set is authenticated when a DNSKEY that matches a usable DS (key tag, algorithm,
/// digest, zone key flag, protocol 3) or equals a DNSKEY anchor has signed it. The SEP bit is neither required nor
/// consulted (RFC 4034 2.1.1, RFC 6840 6.2), and one valid signature suffices whatever the others do (RFC 6840 5.11).
/// Several DS records, several signatures and colliding key tags are all tried, inside the limits of `policy`.
///
/// The result is [`ZoneStatus::Secure`] with every DNSKEY of the set, [`ZoneStatus::Insecure`] with
/// [`InsecureReason::NoSupportedDs`] when `trust` holds DS data and no key anchor and none of the DS can be used, or
/// [`ZoneStatus::Bogus`]. `now` is Unix time.
#[must_use]
pub fn validate_dnskey_set(
    zone: &Name,
    records: &[Record],
    trust: &KeyTrust,
    now: u64,
    policy: &Policy,
    budget: &mut Budget,
) -> ZoneStatus {
    let usable = usable_ds(&trust.ds, policy);
    if usable.is_empty() && trust.keys.is_empty() {
        return ZoneStatus::Insecure(if trust.ds.is_empty() {
            InsecureReason::NoTrustAnchor
        } else {
            InsecureReason::NoSupportedDs
        });
    }
    // A repeated record is one record: an RRset has no duplicates and canonical form drops them (RFC 4034 6.3,
    // RFC 2181 5). Counting and caching the repeats would trip the key limits of every later answer of the zone.
    let mut set: Vec<Record> = Vec::new();
    for r in records
        .iter()
        .filter(|r| r.rtype() == types::DNSKEY && r.class == Class::IN && r.name == *zone)
    {
        if !set.iter().any(|s| s.rdata == r.rdata) {
            set.push(r.clone());
        }
    }
    if set.is_empty() {
        return ZoneStatus::Bogus(BogusReason::DnskeyMissing { zone: zone.clone() });
    }
    let candidates: Vec<Record> = set
        .iter()
        .filter(|r| {
            Dnskey::from_rdata(&r.rdata).is_ok_and(|k| {
                (k.is_zone_key() && !k.is_revoked() && trust.keys.contains(&k))
                    || usable.iter().any(|d| d.matches(zone, &k))
            })
        })
        .cloned()
        .collect();
    if candidates.is_empty() {
        let why = if usable.is_empty() {
            KeyTrustFailure::AnchorKeyAbsent
        } else {
            KeyTrustFailure::NoKeyMatchesDs
        };
        return ZoneStatus::Bogus(BogusReason::DnskeyUntrusted {
            zone: zone.clone(),
            why,
        });
    }
    match verify_charged(budget, &set, records, &candidates, now, policy) {
        // A DNSKEY RRset is at the apex: a signature that claims a wildcard expansion there is not one.
        Ok(v) if v.wildcard_expanded => ZoneStatus::Bogus(BogusReason::WildcardWithoutProof),
        Ok(v) => ZoneStatus::Secure(SecureZone {
            zone: zone.clone(),
            keys: set,
            ttl_cap: v.ttl_cap,
        }),
        Err(f) => ZoneStatus::Bogus(f.into_reason(|error| BogusReason::DnskeyUntrusted {
            zone: zone.clone(),
            why: KeyTrustFailure::SelfSignatureInvalid(error),
        })),
    }
}

/// Combine the statuses reached through several anchors for one zone: "accept any success" (RFC 6840 5.10). Secure if
/// any is; otherwise Bogus if any is; otherwise Indeterminate if any is; otherwise Insecure.
#[must_use]
pub fn combine_any_success(statuses: Vec<ZoneStatus>) -> Option<ZoneStatus> {
    let rank = |s: &ZoneStatus| match s {
        ZoneStatus::Secure(_) => 3,
        ZoneStatus::Bogus(_) => 2,
        ZoneStatus::Indeterminate(_) => 1,
        ZoneStatus::Insecure(_) => 0,
    };
    statuses.into_iter().max_by_key(rank)
}
