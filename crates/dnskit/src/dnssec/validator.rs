//! The validator: a sans-I/O state machine that decides whether a recursive resolver's answer is Secure, Insecure or
//! Bogus, driving [`StubResolver::resolve_raw`] for every query it needs (docs/dnssec-design.md, "State machine").
//!
//! [`Validator`] holds the stub resolver, the trust anchors, the policy and the caches. [`Validation`] is one
//! question in progress and runs the loop of [`crate::client::stub::Resolution`]:
//!
//! 1. [`Validation::step`] with the time and a fresh unpredictable ID gives [`ValStep::Send`] or [`ValStep::Done`].
//! 2. For a send, write the message to that server over that transport and wait at most the stated time.
//! 3. Pass each message received from that server to [`Validation::receive`]; while it says the message is not the
//!    answer, keep waiting.
//! 4. Go to 1. Calling `step` again is how a timeout is reported.
//!
//! The library has no clock: `step` takes the monotonic `Duration` of the stub resolver, and
//! [`Validator::validate`] a Unix time that is taken to advance with it, for the validity of signatures.
//!
//! # How it decides
//!
//! The answer is fetched first, with DO and CD set so that a resolver's own verdict never hides the data. Each RRset
//! in it is then checked. A signed RRset is checked against the keys of the zone its RRSIG names, and that zone's keys
//! are authenticated by climbing: its DNSKEY RRset against a DS (or an anchor at the zone), that DS against the parent
//! zone's keys, and so on up to a trust anchor. An unsigned RRset walks down: from the nearest anchor, the DS of each
//! label is asked for until a delegation is proved to have none, which makes the answer Insecure; if none is proved,
//! the answer is Bogus (RFC 4035 5). What a validation asked for is kept for its own use; what it authenticated goes
//! into bounded caches capped by TTL (RFC 4035 5.3.3).
//!
//! Proofs that something does not exist are not here: they are the denial proofs of stage 4. Until those are wired in,
//! [`Validator::new`] uses none, and a response that needs one is Bogus.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use crate::client::stub::{Failure, RawError, RawResolution, RawStep, StubResolver, TcpUse};
use crate::client::{Error as ClientError, IgnoreReason, Response, Transport};
use crate::wire::{Class, Name, Rcode, Rdata, Record, Ttl, Type};

use crate::dnssec::cache::{FailureMemory, TtlCache};
use crate::dnssec::canonical::{CanonicalError, canonical_rdata};
use crate::dnssec::chain::{
    BogusReason, Budget, ChargedFailure, IndeterminateReason, InsecureReason, KeyTrust, LimitKind,
    SecureZone, TrustAnchors, ZoneStatus, combine_any_success, validate_dnskey_set, verify_charged,
};
use crate::dnssec::denial::DenialConfig;
use crate::dnssec::keys::usable_ds;
use crate::dnssec::names;
use crate::dnssec::policy::Policy;
use crate::dnssec::proofs::{
    DenialFailure, DenialProofs, DenialProofsImpl, DsAbsence, NegativeKind, VerifiedDenial,
    VerifiedNsec, VerifiedNsec3,
};
use crate::dnssec::records::{Ds, Nsec, Nsec3, Rrsig, types};

/// The type number of DNAME (RFC 6672), which has no constant in `dnskit`.
const DNAME: Type = Type(39);
/// The type number of NXNAME (RFC 9824 7.1): a pseudo-type that is never asked for.
const NXNAME: Type = Type(128);

/// What a validator is set to. The type is `non_exhaustive`: build one with [`ValidatorConfig::default`] and change
/// the fields you want.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ValidatorConfig {
    /// Which signature algorithms count, the clock skew allowed, and the limits on keys, signatures and RRsets.
    pub policy: Policy,
    /// The most queries one validation sends: 64 (docs/dnssec-design.md, "Limits").
    pub max_queries: usize,
    /// The most CNAME links one answer may have: 8.
    pub max_cname_links: usize,
    /// The longest anything validated is cached, whatever its TTLs and signatures allow: one day.
    pub max_cache_ttl: Duration,
    /// How many zones, and how many delegations, the caches hold: 256 of each.
    pub cache_capacity: usize,
    /// How long a first validation failure is remembered: 5 seconds (RFC 9520 3.2, which allows one second to five
    /// minutes). Repeated failures double it.
    pub failure_first: Duration,
    /// The longest a failure is remembered: 300 seconds, the most RFC 9520 3.2 allows.
    pub failure_max: Duration,
    /// How many failures are remembered: 256.
    pub failure_capacity: usize,
    /// What a proof of nonexistence may cost and what it accepts: see [`DenialConfig`].
    pub denial: DenialConfig,
}

impl Default for ValidatorConfig {
    fn default() -> Self {
        Self {
            policy: Policy::default(),
            max_queries: 64,
            max_cname_links: 8,
            max_cache_ttl: Duration::from_secs(86_400),
            cache_capacity: 256,
            failure_first: Duration::from_secs(5),
            failure_max: Duration::from_secs(300),
            failure_capacity: 256,
            denial: DenialConfig::default(),
        }
    }
}

/// Why a [`Validator`] cannot be built.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ValidatorError {
    /// The stub's policy is [`TcpUse::Never`]: a signed answer is often too big for UDP, and a truncated one cannot be
    /// checked.
    NoTcp,
    /// The stub's policy has no OPT record: DO travels in it.
    NoEdns,
    /// A zone's trust anchors are all ones the policy cannot use (an unsupported algorithm or digest type): the zone
    /// would be taken for unsigned and every name under it Insecure, which for an anchor the operator chose fails
    /// open. [`crate::dnssec::TrustAnchors::unusable_zones`] names the zones.
    UnusableAnchor,
}

impl fmt::Display for ValidatorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NoTcp => "a validator needs TCP for truncated replies",
            Self::NoEdns => "a validator needs an OPT record to carry DO",
            Self::UnusableAnchor => {
                "a trust anchor uses an algorithm or digest this validator cannot"
            }
        })
    }
}

impl std::error::Error for ValidatorError {}

/// Whether an answer is authenticated.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Security {
    /// An unbroken chain from a trust anchor covers every record: `authentic_data` for DANE (RFC 7672).
    Secure,
    /// Valid, and not authenticated; the reason says why that is no fault of the answer.
    Insecure(InsecureReason),
}

/// What the answer is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum AnswerKind {
    /// The records asked for (after any CNAME links) were found.
    Positive,
    /// The name exists and has no records of the type.
    NoData,
    /// The name does not exist.
    NxDomain,
    /// A DNAME applies and substituting its target would make a name over 255 octets (RFC 6672 2.2): YXDOMAIN. The
    /// records are the DNAME that proves it.
    YxDomain,
}

/// A validated answer.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Validated {
    /// The question's name.
    pub qname: Name,
    /// The question's type.
    pub qtype: Type,
    /// The name the chain of CNAME links ended at: `qname` when there are none.
    pub final_name: Name,
    /// What the answer is. For a Secure answer it is proved. For an Insecure negative answer that no proof decides (an
    /// unsigned zone, a zone with no usable DS, NSEC3 iterations over the limit) `NoData` or `NxDomain` follows the
    /// response code, which nothing authenticates: the records of a zone over the limit are checked and prove one of the
    /// two, and the other can be reported. Do not act on the difference in an Insecure answer.
    pub kind: AnswerKind,
    /// Whether it is authenticated: the weakest link of the chain.
    pub security: Security,
    /// The answer's records in order, each CNAME link (and DNAME) and then the RRset asked for, without RRSIGs and
    /// without repeats: records that differ only in TTL or in the case of a name the signature ignores are one. A
    /// negative answer has none of the type asked for, but after a CNAME or DNAME link it holds the links that led to
    /// the name: a TLSA name that is a CNAME to a name with no TLSA record is `NoData` with the CNAME in `records`. Test
    /// [`Self::kind`], never whether this is empty. No record's TTL is above [`Self::ttl_cap`] (RFC 4035 5.3.3), whatever
    /// the response said.
    pub records: Vec<Record>,
    /// The response the chain ended in, as the resolver sent it. **Nothing in it is authenticated.** It is the raw
    /// message of the resolver: its authority and additional sections, its AD bit, its response code and the addresses
    /// parsed from it may all be forged or may not be what `records` says. Read the answer from [`Self::records`],
    /// [`Self::kind`] and [`Self::security`], never from this field; it is kept for diagnostics.
    pub response: Response,
    /// The most seconds the result may be kept: the least of the TTLs and signature lifetimes it rests on. For an
    /// Insecure answer that includes the proof that makes it Insecure (the signed DS answer or its absence, each with
    /// its own TTL and signature lifetime), as well as the records' own TTLs, which an unsigned zone or the resolver
    /// chooses; with no anchor above the name there is no proof, and only the TTLs bound it. For a negative answer that includes the lesser of the SOA's MINIMUM field and the SOA's TTL, Secure or not (RFC 2308
    /// 3 and 5, RFC 9077 3). It counts from the moment the validation ended: the time the validation itself took has
    /// been taken off, so an answer that took 30 s to validate is not kept for what its signature had at the start.
    pub ttl_cap: u32,
    /// How many queries it took, the answer's included.
    pub queries: usize,
}

/// Why there is no answer. Neither is an answer: a Bogus result carries no records, and an Indeterminate one is
/// a failure to get the data to judge (RFC 4035 4.3).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ValidationError {
    /// Something that must be true of a secure chain is false. Treat it as a temporary error, never as "no such name"
    /// (docs/dnssec-design.md, "Results").
    Bogus(BogusReason),
    /// A lookup the validation needed failed.
    Indeterminate(IndeterminateReason),
}

impl fmt::Display for ValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bogus(r) => write!(f, "bogus: {r}"),
            Self::Indeterminate(r) => write!(f, "indeterminate: {r}"),
        }
    }
}

impl std::error::Error for ValidationError {}

/// What to do next in a [`Validation`]: [`crate::client::stub::RawStep`] with the verdict in place of the answer.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(
    clippy::large_enum_variant,
    reason = "Done is the last value of a validation, returned once"
)]
pub enum ValStep {
    /// Send `message` to server number `server` over `transport` and wait at most `timeout`.
    Send {
        /// The server's number.
        server: usize,
        /// UDP or TCP.
        transport: Transport,
        /// The query, unframed.
        message: Vec<u8>,
        /// How long to wait.
        timeout: Duration,
    },
    /// The validation is over.
    Done(Result<Validated, ValidationError>),
}

/// A DS query's result, kept because climbing and walking down both ask it.
#[derive(Debug, Clone)]
enum DsOutcome {
    /// An authenticated DS RRset.
    Has { ds: Vec<Ds>, ttl: u32 },
    /// The delegation is Insecure, or the parent that would say so is.
    Insecure { reason: InsecureReason, ttl: u32 },
    /// Not a delegation.
    NoCut { ttl: u32 },
}

impl DsOutcome {
    const fn ttl(&self) -> u32 {
        match self {
            Self::Has { ttl, .. } | Self::Insecure { ttl, .. } | Self::NoCut { ttl } => *ttl,
        }
    }

    /// The same outcome with at most `left` seconds to live: what a cached one has left, not what it began with.
    fn capped(self, left: u32) -> Self {
        match self {
            Self::Has { ds, ttl } => Self::Has {
                ds,
                ttl: ttl.min(left),
            },
            Self::Insecure { reason, ttl } => Self::Insecure {
                reason,
                ttl: ttl.min(left),
            },
            Self::NoCut { ttl } => Self::NoCut { ttl: ttl.min(left) },
        }
    }
}

/// The trust anchors, the stub resolver and the caches that validations share.
pub struct Validator {
    stub: StubResolver,
    anchors: TrustAnchors,
    config: ValidatorConfig,
    proofs: Box<dyn DenialProofs>,
    zones: TtlCache<ZoneStatus>,
    delegations: TtlCache<DsOutcome>,
    failures: FailureMemory<(Name, u16)>,
}

impl fmt::Debug for Validator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Validator")
            .field("anchors", &self.anchors.as_slice().len())
            .field("config", &self.config)
            .field("zones_cached", &self.zones.len())
            .field("delegations_cached", &self.delegations.len())
            .field("failures_remembered", &self.failures.len())
            .finish_non_exhaustive()
    }
}

impl Validator {
    /// A validator over `stub` with `anchors`. With no anchors every name is Insecure.
    ///
    /// # Errors
    /// [`ValidatorError`]: the stub's policy is one a validator cannot use, or a zone's trust anchors are all unusable
    /// under `config.policy`.
    pub fn new(
        stub: StubResolver,
        anchors: TrustAnchors,
        config: ValidatorConfig,
    ) -> Result<Self, ValidatorError> {
        if stub.policy().tcp == TcpUse::Never {
            return Err(ValidatorError::NoTcp);
        }
        if stub.policy().edns_payload.is_none() {
            return Err(ValidatorError::NoEdns);
        }
        if !anchors.unusable_zones(&config.policy).is_empty() {
            return Err(ValidatorError::UnusableAnchor);
        }
        let proofs = Box::new(DenialProofsImpl::new(config.denial.clone()));
        Ok(Self {
            zones: TtlCache::new(config.cache_capacity),
            delegations: TtlCache::new(config.cache_capacity),
            failures: FailureMemory::new(
                config.failure_first,
                config.failure_max,
                config.failure_capacity,
            ),
            stub,
            anchors,
            config,
            proofs,
        })
    }

    /// Use `proofs` for every denial of existence.
    #[must_use]
    #[allow(dead_code, reason = "stage 4 wires its proofs in here")]
    pub(crate) fn with_proofs(mut self, proofs: Box<dyn DenialProofs>) -> Self {
        self.proofs = proofs;
        self
    }

    /// The stub resolver, for a caller that changes its policy or reads its failure cache.
    pub const fn stub_mut(&mut self) -> &mut StubResolver {
        &mut self.stub
    }

    /// The trust anchors.
    #[must_use]
    pub const fn anchors(&self) -> &TrustAnchors {
        &self.anchors
    }

    /// The configuration.
    #[must_use]
    pub const fn config(&self) -> &ValidatorConfig {
        &self.config
    }

    /// Forget every cached zone and delegation and every remembered failure.
    pub fn forget(&mut self) {
        self.zones.clear();
        self.delegations.clear();
        self.failures.clear();
        self.stub.forget_failures();
    }

    /// How many zones and delegations are cached, and how many failures are remembered.
    #[must_use]
    pub fn cache_sizes(&self) -> (usize, usize, usize) {
        (
            self.zones.len(),
            self.delegations.len(),
            self.failures.len(),
        )
    }

    /// Start on a question in class IN. `now` is the stub's monotonic time and `unix` is Unix time at that moment,
    /// which advances with `now` for the validity of signatures.
    ///
    /// `now` must never go back and must advance with real time: the caches and the memory of failures expire by it. An
    /// entry stored at a later `now` than the present one is treated as expired, but a caller that passes the same `now`
    /// every time (zero, say) gets entries that are never old by it. What rests on signatures also goes when `unix`
    /// passes the signature, so a jump of the wall clock cannot keep a key past its signature.
    ///
    /// A question that failed validation recently is not asked again: the result is the remembered failure
    /// (RFC 9520 3.4).
    ///
    /// # Errors
    /// [`RawError`]: the question cannot be asked, or the name is one the stub answers by itself. NXNAME
    /// (RFC 9824 3.5) is refused as an invalid type.
    pub fn validate(
        &mut self,
        name: Name,
        qtype: Type,
        now: Duration,
        unix: u64,
    ) -> Result<Validation, RawError> {
        if qtype == NXNAME {
            return Err(RawError::Query(ClientError::InvalidQtype(qtype)));
        }
        let first = self.stub.resolve_raw(name.clone(), qtype, now)?;
        let key = (name.clone(), qtype.0);
        let remembered = self.failures.recall(&key, now).cloned();
        let mut budget = Budget::new(
            self.config.max_queries,
            self.config.policy.limits.max_verifications,
        );
        // The first query is charged here. A budget with none cannot run anything, which `fetch` reports on the next.
        let _ = budget.charge_query();
        Ok(Validation {
            qname: name,
            qtype,
            started: now,
            now,
            unix_start: unix,
            budget,
            fetched: BTreeMap::new(),
            failed: BTreeMap::new(),
            active: remembered.is_none().then_some(Active { key, res: first }),
            zone_memo: BTreeMap::new(),
            ds_memo: BTreeMap::new(),
            set_memo: BTreeMap::new(),
            done: remembered
                .map(|r| Err(ValidationError::Bogus(BogusReason::Remembered(Box::new(r))))),
        })
    }
}

/// A query in flight and what it asked.
#[derive(Debug, Clone)]
struct Active {
    key: (Name, u16),
    res: RawResolution,
}

/// What stops the computation: it needs a response, or it has its verdict and that is not an answer.
enum Stop {
    Need(Name, Type),
    Fail(ValidationError),
}

impl From<BogusReason> for Stop {
    fn from(r: BogusReason) -> Self {
        Self::Fail(ValidationError::Bogus(r))
    }
}

type Step<T> = Result<T, Stop>;

/// A checked RRset: how secure it is and how long that holds.
#[derive(Debug, Clone)]
struct SetOutcome {
    security: Security,
    ttl: u32,
}

/// One question in progress.
#[derive(Debug, Clone)]
pub struct Validation {
    qname: Name,
    qtype: Type,
    started: Duration,
    now: Duration,
    unix_start: u64,
    budget: Budget,
    fetched: BTreeMap<(Name, u16), Arc<Response>>,
    failed: BTreeMap<(Name, u16), Failure>,
    active: Option<Active>,
    /// The status of each zone looked at, and the seconds it may be kept.
    zone_memo: BTreeMap<Name, (ZoneStatus, u32)>,
    ds_memo: BTreeMap<Name, DsOutcome>,
    /// The verdict on each RRset already checked, by owner, type and the response it came from (the address of the
    /// `Arc`, which the entry keeps alive, so the address is never another response's). `advance` runs the whole
    /// walk again after every response, so without this each link of a CNAME chain would be verified, and charged,
    /// once for every link after it.
    set_memo: BTreeMap<(Name, u16, usize), (Arc<Response>, SetOutcome)>,
    done: Option<Result<Validated, ValidationError>>,
}

/// The records of `owner` and `rtype` in class IN.
fn rrset_of(records: &[Record], owner: &Name, rtype: Type) -> Vec<Record> {
    records
        .iter()
        .filter(|r| r.rtype() == rtype && r.class == Class::IN && r.name == *owner)
        .cloned()
        .collect()
}

/// Drop every repeat of a record, keeping the first. Equal is what it is to the signature check: owner (case aside),
/// class, type and canonical RDATA, never the TTL (RFC 2181 5, RFC 4034 6.3). RDATA with no canonical form, which
/// only an unsigned RRset can bring this far, is compared as it is.
fn remove_repeats(records: &mut Vec<Record>) {
    let mut seen = BTreeSet::new();
    records.retain(|r| {
        let rdata = canonical_rdata(&r.rdata).map_err(|_| format!("{:?}", r.rdata));
        seen.insert((
            r.name.as_wire().to_ascii_lowercase(),
            r.class.0,
            r.rtype().0,
            rdata,
        ))
    });
}

/// The RRSIGs over `owner`'s `rtype`, parsed.
fn rrsigs_over(records: &[Record], owner: &Name, rtype: Type) -> Vec<Rrsig> {
    records
        .iter()
        .filter(|r| r.rtype() == types::RRSIG && r.class == Class::IN && r.name == *owner)
        .filter_map(|r| Rrsig::from_rdata(&r.rdata).ok())
        .filter(|s| s.type_covered == rtype)
        .collect()
}

/// The distinct owner names of the records of `rtype`.
fn owners_of(records: &[Record], rtype: Type) -> Vec<Name> {
    let mut owners: Vec<Name> = Vec::new();
    for r in records.iter().filter(|r| r.rtype() == rtype) {
        if !owners.contains(&r.name) {
            owners.push(r.name.clone());
        }
    }
    owners
}

/// The name that decides which zones may vouch for an RRset of `rtype` at `owner`: the owner, except that a DS lives
/// in the parent of the zone it describes, so it is the parent that counts (RFC 4035 5.2).
fn scope_of(owner: &Name, rtype: Type) -> Name {
    if rtype == types::DS {
        names::parent(owner).unwrap_or_else(|| owner.clone())
    } else {
        owner.clone()
    }
}

/// Whether `zone` is a strict ancestor of the deepest trust anchor at or above `scope`. Such a zone is outside what
/// the anchor vouches for: it has no anchor of its own, so a signature or proof from it would count as Insecure, and
/// the data it claims to cover would be accepted without authentication, though `scope` lies under an anchored zone
/// where only that zone or one below it can speak for the name (RFC 4035 4.3, 5.3.1).
fn above_anchor(anchors: &TrustAnchors, scope: &Name, zone: &Name) -> bool {
    anchors
        .deepest_at_or_above(scope)
        .is_some_and(|anchor| names::below(&anchor, zone))
}

/// The zone that issued the negative proof in `authority`: the owner of its SOA, or else the signer of an NSEC or
/// NSEC3 RRSIG.
fn proof_zone(authority: &[Record]) -> Option<Name> {
    authority
        .iter()
        .find(|r| r.rtype() == Type::SOA && r.class == Class::IN)
        .map(|r| r.name.clone())
        .or_else(|| {
            authority
                .iter()
                .filter(|r| r.rtype() == types::RRSIG)
                .filter_map(|r| Rrsig::from_rdata(&r.rdata).ok())
                .find(|s| s.type_covered == types::NSEC || s.type_covered == types::NSEC3)
                .map(|s| s.signer)
        })
}

/// The time a negative response may be cached: the SOA's TTL or its MINIMUM if less (RFC 2308 5).
fn negative_ttl(authority: &[Record]) -> u32 {
    authority
        .iter()
        .find_map(|r| match &r.rdata {
            Rdata::Soa(soa) if r.class == Class::IN => Some(r.ttl.get().min(soa.minimum)),
            _ => None,
        })
        .unwrap_or(0)
}

/// The weaker of two securities: Insecure beats Secure, and the first Insecure reason is kept.
fn weaker(a: Security, b: Security) -> Security {
    match a {
        Security::Secure => b,
        insecure @ Security::Insecure(_) => insecure,
    }
}

/// What a walk down a chain of links has gathered so far.
struct Walk {
    seen: Vec<Name>,
    security: Security,
    ttl: u32,
    records: Vec<Record>,
}

impl Walk {
    fn new(start: &Name) -> Self {
        Self {
            seen: vec![start.clone()],
            security: Security::Secure,
            ttl: u32::MAX,
            records: Vec::new(),
        }
    }
}

/// Where a DNAME sent the question.
enum Redirect {
    /// To this name.
    To(Name),
    /// Nowhere: the substitution is too long, and the response holds the DNAME.
    TooLong(Arc<Response>),
}

/// The target of a DNAME record: its RDATA is one name, uncompressed (RFC 6672 2.1).
fn dname_target(record: &Record) -> Option<Name> {
    let Rdata::Unknown { rtype, data } = &record.rdata else {
        return None;
    };
    if *rtype != DNAME {
        return None;
    }
    let (target, end) = Name::decode(data, 0, data.len()).ok()?;
    (end == data.len() && target.as_wire().len() == data.len()).then_some(target)
}

/// `name` with its suffix `owner` replaced by `target` (RFC 6672 2.2), or `None` when the result is over 255 octets.
/// `name` must be below `owner`.
pub(crate) fn dname_substitute(name: &Name, owner: &Name, target: &Name) -> Option<Name> {
    let keep = names::label_count(name).saturating_sub(names::label_count(owner));
    let labels: Vec<&[u8]> = name.labels().take(keep).chain(target.labels()).collect();
    Name::from_labels(labels).ok()
}

impl Validation {
    /// The question's name.
    #[must_use]
    pub const fn qname(&self) -> &Name {
        &self.qname
    }

    /// The question's type.
    #[must_use]
    pub const fn qtype(&self) -> Type {
        self.qtype
    }

    /// What to do now. `id` is used only for a send and must be unpredictable (RFC 5452 9.2). A send still in flight
    /// is given up.
    pub fn step(&mut self, v: &mut Validator, now: Duration, id: u16) -> ValStep {
        self.now = now;
        loop {
            if let Some(done) = &self.done {
                return ValStep::Done(done.clone());
            }
            if let Some(active) = &mut self.active {
                match active.res.step(&mut v.stub, now, id) {
                    RawStep::Send {
                        server,
                        transport,
                        message,
                        timeout,
                    } => {
                        return ValStep::Send {
                            server,
                            transport,
                            message,
                            timeout,
                        };
                    }
                    RawStep::Done(Ok(answer)) => {
                        let key = active.key.clone();
                        self.fetched.insert(key, Arc::new(answer.response));
                    }
                    RawStep::Done(Err(failure)) => {
                        let key = active.key.clone();
                        self.failed.insert(key, failure);
                    }
                }
                self.active = None;
                continue;
            }
            match self.advance(v) {
                Ok(validated) => self.finish(v, Ok(validated)),
                Err(Stop::Fail(e)) => self.finish(v, Err(e)),
                Err(Stop::Need(name, rtype)) => {
                    let key = (name.clone(), rtype.0);
                    match v.stub.resolve_raw(name, rtype, now) {
                        Ok(res) => self.active = Some(Active { key, res }),
                        Err(_) => {
                            self.failed.insert(key, Failure::NoAnswer { rcode: None });
                        }
                    }
                }
            }
        }
    }

    /// Judge a message received from the server of the send in flight, as
    /// [`crate::client::stub::RawResolution::receive`] does.
    pub fn receive(
        &mut self,
        v: &mut Validator,
        now: Duration,
        bytes: &[u8],
    ) -> Option<IgnoreReason> {
        self.now = now;
        match &mut self.active {
            Some(active) => active.res.receive(&mut v.stub, now, bytes),
            None => Some(IgnoreReason::NoMatch),
        }
    }

    /// Record the verdict, and for the memory of failures the failure or success of the question.
    fn finish(&mut self, v: &mut Validator, result: Result<Validated, ValidationError>) {
        let key = (self.qname.clone(), self.qtype.0);
        match &result {
            Ok(_) => v.failures.forget(&key),
            Err(ValidationError::Bogus(reason)) => {
                v.failures
                    .remember(key, reason.clone(), self.started, self.now);
            }
            Err(ValidationError::Indeterminate(_)) => {}
        }
        self.done = Some(result);
    }

    /// Unix time now.
    fn unix(&self) -> u64 {
        self.unix_start
            .saturating_add(self.now.saturating_sub(self.started).as_secs())
    }

    /// The response to `rtype` at `name`, or [`Stop::Need`] it.
    fn fetch(&mut self, name: &Name, rtype: Type) -> Step<Arc<Response>> {
        let key = (name.clone(), rtype.0);
        if let Some(r) = self.fetched.get(&key) {
            return Ok(Arc::clone(r));
        }
        if let Some(f) = self.failed.get(&key) {
            return Err(Stop::Fail(ValidationError::Indeterminate(
                IndeterminateReason::LookupFailed(*f),
            )));
        }
        self.budget
            .charge_query()
            .map_err(|k| Stop::from(BogusReason::Limit(k)))?;
        Err(Stop::Need(name.clone(), rtype))
    }

    /// A response already fetched that has records of `rtype` at `owner` in its answer section.
    fn find(&self, owner: &Name, rtype: Type) -> Option<Arc<Response>> {
        self.fetched
            .values()
            .find(|r| {
                r.message
                    .answers
                    .iter()
                    .any(|a| a.rtype() == rtype && a.class == Class::IN && a.name == *owner)
            })
            .cloned()
    }

    /// The whole computation again from what is known: the answer, or what it needs next.
    fn advance(&mut self, v: &mut Validator) -> Step<Validated> {
        if self.qtype == Type::ANY {
            self.any(v)
        } else {
            self.chain(v)
        }
    }

    /// `ttl` less the time this validation has taken. Every cap behind a result (a TTL as received, the seconds a
    /// signature has left) was measured while the validation ran, none before it began, so the time since it began
    /// is at least what has passed since any of them was measured: the caller, who has the answer now, must not keep
    /// it for what a cap said when it was measured. A cap with no limit (`u32::MAX`) is zero, as before.
    fn aged(&self, ttl: u32) -> u32 {
        if ttl == u32::MAX {
            return 0;
        }
        let taken = self.now.saturating_sub(self.started);
        let secs = taken.as_secs() + u64::from(taken.subsec_nanos() > 0);
        ttl.saturating_sub(u32::try_from(secs).unwrap_or(u32::MAX))
    }

    fn validated(
        &self,
        final_name: Name,
        kind: AnswerKind,
        security: Security,
        mut records: Vec<Record>,
        response: &Response,
        ttl: u32,
    ) -> Validated {
        let ttl_cap = self.aged(ttl);
        // A resolver that repeats a record has not added one: the signature was checked over one copy.
        remove_repeats(&mut records);
        // A TTL in the response is not covered by the signature: no record may outlive what the signatures allow
        // (RFC 4035 5.3.3). A cap of zero, as for a TTL of all ones with nothing to bound it, clamps them too.
        for r in &mut records {
            r.ttl = Ttl::from_wire(r.ttl.get().min(ttl_cap));
        }
        Validated {
            qname: self.qname.clone(),
            qtype: self.qtype,
            final_name,
            kind,
            security,
            records,
            response: response.clone(),
            ttl_cap,
            queries: self.fetched.len() + self.failed.len(),
        }
    }

    /// A response already fetched with a DNAME that redirects `name`, and the DNAME's owner. Only a proper subdomain
    /// of the owner is redirected, never the owner itself (RFC 6672 2.3). When more than one owner is above `name`
    /// the highest is taken, as matching down the tree reaches it first (RFC 6672 3.2, step 3C).
    fn find_dname(&self, name: &Name) -> Option<(Arc<Response>, Name)> {
        let mut best: Option<(Arc<Response>, Name)> = None;
        for resp in self.fetched.values() {
            for r in &resp.message.answers {
                if r.rtype() == DNAME && r.class == Class::IN && names::below(name, &r.name) {
                    let higher = best
                        .as_ref()
                        .is_none_or(|(_, o)| names::label_count(&r.name) < names::label_count(o));
                    if higher {
                        best = Some((Arc::clone(resp), r.name.clone()));
                    }
                }
            }
        }
        best
    }

    /// Apply the DNAME that redirects `current`, if one is in what was fetched: validate its RRset like any other, and
    /// check that the CNAME the server synthesised, if any, is exactly what the DNAME implies, since that CNAME is
    /// never signed (RFC 6672 5.3.1, RFC 4035 4.8). The DNAME and the CNAME are added to `walk`.
    fn redirect(
        &mut self,
        v: &mut Validator,
        walk: &mut Walk,
        current: &Name,
    ) -> Step<Option<Redirect>> {
        let Some((resp, owner)) = self.find_dname(current) else {
            return Ok(None);
        };
        let mut set = rrset_of(&resp.message.answers, &owner, DNAME);
        // Repeats whose TTLs differ are all taken as the lowest (RFC 2181 5.2), whichever came first.
        let ttl = set.iter().map(|r| r.ttl.get()).min().map(Ttl::from_wire);
        remove_repeats(&mut set);
        if let (Some(ttl), Some(first)) = (ttl, set.first_mut()) {
            first.ttl = ttl;
        }
        let [dname] = set.as_slice() else {
            return Err(BogusReason::Malformed(CanonicalError::Mixed).into());
        };
        let Some(target) = dname_target(dname) else {
            return Err(BogusReason::DnameMismatch {
                owner: owner.clone(),
            }
            .into());
        };
        let checked = self.validate_set(v, &resp, &owner, DNAME)?;
        walk.security = weaker(walk.security.clone(), checked.security);
        walk.ttl = walk.ttl.min(checked.ttl);
        walk.records.extend(set.iter().cloned());
        let Some(next) = dname_substitute(current, &owner, &target) else {
            return Ok(Some(Redirect::TooLong(resp)));
        };
        let synthesised = rrset_of(&resp.message.answers, current, Type::CNAME);
        // Every copy must be the one the DNAME implies. The TTL is the DNAME's, or lower in a cache, or zero from older
        // servers (RFC 6672 3.1).
        let acceptable = synthesised.iter().all(|one| {
            matches!(&one.rdata, Rdata::Cname(t) if *t == next) && one.ttl.get() <= dname.ttl.get()
        });
        if !acceptable {
            return Err(BogusReason::DnameMismatch {
                owner: current.clone(),
            }
            .into());
        }
        walk.records.push(Record {
            name: current.clone(),
            class: Class::IN,
            ttl: dname.ttl,
            rdata: Rdata::Cname(next.clone()),
        });
        if walk.seen.contains(&next) {
            return Err(BogusReason::CnameLoop.into());
        }
        if walk.seen.len() > v.config.max_cname_links {
            return Err(BogusReason::Limit(LimitKind::CnameLinks).into());
        }
        walk.seen.push(next.clone());
        Ok(Some(Redirect::To(next)))
    }

    /// The question, through its CNAME and DNAME links, each link checked in its own zone.
    fn chain(&mut self, v: &mut Validator) -> Step<Validated> {
        let qtype = self.qtype;
        let mut current = self.qname.clone();
        let mut walk = Walk::new(&current);
        loop {
            match self.redirect(v, &mut walk, &current)? {
                Some(Redirect::To(next)) => {
                    // A question for the CNAME of a name under a DNAME is answered by the CNAME the server made from
                    // the DNAME: it is the first alias, and its security is the DNAME's, not the target's. Going on
                    // to the target would answer with whatever lies there, which is what DANE asks the CNAME
                    // question to be spared (RFC 7672 2.1.3 and 2.2.2: a DNAME alias is handled as a CNAME).
                    if qtype == Type::CNAME {
                        if let Some((resp, _)) = self.find_dname(&current) {
                            return Ok(self.validated(
                                current,
                                AnswerKind::Positive,
                                walk.security,
                                walk.records,
                                &resp,
                                walk.ttl,
                            ));
                        }
                    }
                    current = next;
                    continue;
                }
                Some(Redirect::TooLong(resp)) => return Ok(self.too_long(current, walk, &resp)),
                None => {}
            }
            if let Some(resp) = self.find(&current, qtype) {
                let set = self.validate_set(v, &resp, &current, qtype)?;
                walk.security = weaker(walk.security, set.security);
                walk.ttl = walk.ttl.min(set.ttl);
                walk.records
                    .extend(rrset_of(&resp.message.answers, &current, qtype));
                return Ok(self.validated(
                    current,
                    AnswerKind::Positive,
                    walk.security,
                    walk.records,
                    &resp,
                    walk.ttl,
                ));
            }
            if qtype != Type::CNAME {
                if let Some(resp) = self.find(&current, Type::CNAME) {
                    let set = self.validate_set(v, &resp, &current, Type::CNAME)?;
                    walk.security = weaker(walk.security, set.security);
                    walk.ttl = walk.ttl.min(set.ttl);
                    let mut links = rrset_of(&resp.message.answers, &current, Type::CNAME);
                    remove_repeats(&mut links);
                    let target = match links.as_slice() {
                        [one] => match &one.rdata {
                            Rdata::Cname(t) => t.clone(),
                            _ => return Err(BogusReason::CnameLoop.into()),
                        },
                        _ => {
                            return Err(BogusReason::Malformed(CanonicalError::Mixed).into());
                        }
                    };
                    walk.records.extend(links);
                    if walk.seen.contains(&target) {
                        return Err(BogusReason::CnameLoop.into());
                    }
                    if walk.seen.len() > v.config.max_cname_links {
                        return Err(BogusReason::Limit(LimitKind::CnameLinks).into());
                    }
                    walk.seen.push(target.clone());
                    current = target;
                    continue;
                }
            }
            let resp = self.fetch(&current, qtype)?;
            if self.find_dname(&current).is_some() {
                continue;
            }
            return self.negative(v, &current, &resp, walk.security, walk.ttl, walk.records);
        }
    }

    /// The answer when a DNAME's substitution would make a name over 255 octets: YXDOMAIN, proved by the DNAME, which
    /// is already in the walk (RFC 6672 2.2).
    fn too_long(&self, current: Name, walk: Walk, resp: &Response) -> Validated {
        self.validated(
            current,
            AnswerKind::YxDomain,
            walk.security,
            walk.records,
            resp,
            walk.ttl,
        )
    }

    /// ANY: every RRset at the name must validate (RFC 6840 4.2), and a DNAME above the name redirects the question
    /// to its target as it does any other (RFC 6672 2.3: the owner of a DNAME is not redirected, so an ANY at the
    /// owner is answered from the owner).
    fn any(&mut self, v: &mut Validator) -> Step<Validated> {
        let mut name = self.qname.clone();
        let mut walk = Walk::new(&name);
        loop {
            match self.redirect(v, &mut walk, &name)? {
                Some(Redirect::To(next)) => {
                    name = next;
                    continue;
                }
                Some(Redirect::TooLong(resp)) => return Ok(self.too_long(name, walk, &resp)),
                None => {}
            }
            let resp = self.fetch(&name, Type::ANY)?;
            if self.find_dname(&name).is_some() {
                continue;
            }
            let mut kinds: Vec<Type> = Vec::new();
            for r in &resp.message.answers {
                if r.name == name
                    && r.class == Class::IN
                    && r.rtype() != types::RRSIG
                    && !kinds.contains(&r.rtype())
                {
                    kinds.push(r.rtype());
                }
            }
            if kinds.is_empty() {
                return self.negative(v, &name, &resp, walk.security, walk.ttl, walk.records);
            }
            for t in kinds {
                let set = self.validate_set(v, &resp, &name, t)?;
                walk.security = weaker(walk.security, set.security);
                walk.ttl = walk.ttl.min(set.ttl);
                walk.records
                    .extend(rrset_of(&resp.message.answers, &name, t));
            }
            return Ok(self.validated(
                name,
                AnswerKind::Positive,
                walk.security,
                walk.records,
                &resp,
                walk.ttl,
            ));
        }
    }

    /// The RRset `rtype` at `owner` in the answer section of `resp`, checked once per validation: a verdict already
    /// reached is returned again and its signature checks are not charged again. Only a verdict is kept, not a
    /// request for a response or a failure, which end or continue the walk and are met again as they were.
    fn validate_set(
        &mut self,
        v: &mut Validator,
        resp: &Arc<Response>,
        owner: &Name,
        rtype: Type,
    ) -> Step<SetOutcome> {
        let key = (owner.clone(), rtype.0, Arc::as_ptr(resp) as usize);
        if let Some((_, outcome)) = self.set_memo.get(&key) {
            return Ok(outcome.clone());
        }
        let outcome = self.check_set(v, resp, owner, rtype)?;
        self.set_memo
            .insert(key, (Arc::clone(resp), outcome.clone()));
        Ok(outcome)
    }

    /// Whether an RRset of `rtype` in an answer to this question is held by the parent of its owner: a DS is, and so
    /// is a CNAME answering a DS question, since the name is then where the DS would be, on the parent side of a cut,
    /// and a CNAME cannot sit beside the NS of a cut (RFC 4035 5.2, RFC 2181 10.1). Judged in the child's scope an
    /// unsigned CNAME would be Insecure under a delegation with no DS, which turned a Secure no data answer into an
    /// Insecure one with the CNAME's content.
    fn held_by_parent(&self, rtype: Type) -> bool {
        rtype == types::DS || (rtype == Type::CNAME && self.qtype == types::DS)
    }

    /// The type that decides the scope of `rtype`: see [`Self::held_by_parent`].
    fn scope_type(&self, rtype: Type) -> Type {
        if self.held_by_parent(rtype) {
            types::DS
        } else {
            rtype
        }
    }

    /// The distinct signers of the RRSIGs over `rtype` at `owner` that could speak for it, and whether there was an
    /// RRSIG at all. A signer must enclose the owner (strictly, for what the parent holds: RFC 4035 5.2) and lie at or
    /// below the deepest anchor above it. No more than `max_rrsigs` are kept: each costs a lookup of its zone.
    fn enclosing_signers(
        &self,
        v: &Validator,
        answers: &[Record],
        owner: &Name,
        rtype: Type,
    ) -> (Vec<Name>, bool) {
        let mut signers: Vec<Name> = Vec::new();
        let mut signed = false;
        let held_by_parent = self.held_by_parent(rtype);
        let scope = scope_of(owner, self.scope_type(rtype));
        for sig in rrsigs_over(answers, owner, rtype) {
            signed = true;
            let encloses = if held_by_parent {
                names::below(owner, &sig.signer)
            } else {
                names::at_or_below(owner, &sig.signer)
            };
            if encloses
                && signers.len() < v.config.policy.limits.max_rrsigs
                && !above_anchor(&v.anchors, &scope, &sig.signer)
                && !signers.contains(&sig.signer)
            {
                signers.push(sig.signer);
            }
        }
        (signers, signed)
    }

    /// The RRset `rtype` at `owner` in the answer section of `resp`, checked.
    fn check_set(
        &mut self,
        v: &mut Validator,
        resp: &Response,
        owner: &Name,
        rtype: Type,
    ) -> Step<SetOutcome> {
        let answers = &resp.message.answers;
        let set = rrset_of(answers, owner, rtype);
        let min_ttl = set.iter().map(|r| r.ttl.get()).min().unwrap_or(0);
        let (signers, signed) = self.enclosing_signers(v, answers, owner, rtype);
        if signers.is_empty() {
            if signed {
                return Err(BogusReason::SignerNotEnclosing {
                    owner: owner.clone(),
                }
                .into());
            }
            let (reason, proof_ttl) = self.walk_down(v, owner, self.scope_type(rtype))?;
            return Ok(SetOutcome {
                security: Security::Insecure(reason),
                ttl: min_ttl.min(proof_ttl),
            });
        }
        let now = self.unix();
        let mut bad: Option<BogusReason> = None;
        let mut insecure: Option<(InsecureReason, u32)> = None;
        let mut failed: Option<ValidationError> = None;
        for signer in signers {
            // A signer whose zone cannot be established is one failure among the signers, not the verdict: another
            // may still verify (RFC 4035 5.3.3, any valid RRSIG is enough). Only a request for a response goes up.
            let status = match self.zone_status(v, &signer) {
                Ok(status) => status,
                Err(Stop::Fail(e)) => {
                    failed.get_or_insert(e);
                    continue;
                }
                Err(need) => return Err(need),
            };
            match status {
                ZoneStatus::Secure(zone) => {
                    match verify_charged(
                        &mut self.budget,
                        &set,
                        answers,
                        &zone.keys,
                        now,
                        &v.config.policy,
                    ) {
                        Ok(verified) => {
                            let mut ttl = min_ttl.min(verified.ttl_cap).min(zone.ttl_cap);
                            let mut security = Security::Secure;
                            if verified.wildcard_expanded {
                                let labels = answers
                                    .get(verified.rrsig_index)
                                    .and_then(|r| Rrsig::from_rdata(&r.rdata).ok())
                                    .map_or(0, |s| s.labels);
                                let (insecure, proof_ttl) =
                                    self.wildcard_proof(v, resp, owner, labels, &zone)?;
                                ttl = ttl.min(proof_ttl);
                                if let Some(reason) = insecure {
                                    security = Security::Insecure(reason);
                                }
                            }
                            return Ok(SetOutcome { security, ttl });
                        }
                        Err(f) => {
                            bad.get_or_insert(f.into_reason(|error| {
                                BogusReason::SignatureInvalid {
                                    owner: owner.clone(),
                                    rtype,
                                    error,
                                }
                            }));
                        }
                    }
                }
                ZoneStatus::Insecure(r) => {
                    insecure.get_or_insert((r, self.zone_left(&signer)));
                }
                ZoneStatus::Bogus(b) => {
                    bad.get_or_insert(b);
                }
                ZoneStatus::Indeterminate(i) => {
                    failed.get_or_insert(ValidationError::Indeterminate(i));
                }
            }
        }
        if let Some(b) = bad {
            return Err(b.into());
        }
        if let Some(e) = failed {
            return Err(Stop::Fail(e));
        }
        // Each signer above ended in a return, `bad` or `insecure`, and `signers` was not empty, so one of them is set.
        // Were that to change, nothing is known about the data and Insecure would be a guess: it is Bogus.
        let Some((reason, proof_ttl)) = insecure else {
            debug_assert!(false, "a signer that is neither Secure, Insecure nor Bogus");
            return Err(BogusReason::SignerNotEnclosing {
                owner: owner.clone(),
            }
            .into());
        };
        Ok(SetOutcome {
            security: Security::Insecure(reason),
            ttl: min_ttl.min(proof_ttl),
        })
    }

    /// The proof that a wildcard expansion at `owner` hid no closer name: why the answer is Insecure when the proof is
    /// an Opt-Out span or the zone is Insecure for a reason of its own, and the most seconds it may be cached.
    fn wildcard_proof(
        &mut self,
        v: &Validator,
        resp: &Response,
        owner: &Name,
        labels: u8,
        zone: &SecureZone,
    ) -> Step<(Option<InsecureReason>, u32)> {
        let denial = self
            .denial(v, &resp.message.authority, zone, resp.rcode)
            .map_err(|r| match r {
                BogusReason::DenialProof { .. } => BogusReason::WildcardWithoutProof,
                other => other,
            })?;
        match v.proofs.prove_wildcard_expansion(owner, labels, &denial) {
            Ok(p) => Ok((
                p.opt_out
                    .then(|| InsecureReason::OptOut { at: owner.clone() }),
                denial.ttl_cap,
            )),
            Err(DenialFailure::Bogus(_)) => Err(BogusReason::WildcardWithoutProof.into()),
            Err(DenialFailure::Insecure(reason)) => Ok((Some(reason), denial.ttl_cap)),
        }
    }

    /// The verified part of the Authority section of a negative response, from `zone`'s keys.
    fn denial(
        &mut self,
        v: &Validator,
        authority: &[Record],
        zone: &SecureZone,
        rcode: Rcode,
    ) -> Result<VerifiedDenial, BogusReason> {
        let now = self.unix();
        let policy = &v.config.policy;
        let mut ttl = zone.ttl_cap;
        for owner in owners_of(authority, Type::SOA) {
            let set = rrset_of(authority, &owner, Type::SOA);
            match verify_charged(&mut self.budget, &set, authority, &zone.keys, now, policy) {
                Ok(ver) => ttl = ttl.min(ver.ttl_cap),
                Err(f) => {
                    return Err(f.into_reason(|error| BogusReason::SignatureInvalid {
                        owner: owner.clone(),
                        rtype: Type::SOA,
                        error,
                    }));
                }
            }
        }
        let mut nsec = Vec::new();
        let mut nsec3 = Vec::new();
        for (rtype, three) in [(types::NSEC, false), (types::NSEC3, true)] {
            for owner in owners_of(authority, rtype) {
                let set = rrset_of(authority, &owner, rtype);
                match verify_charged(&mut self.budget, &set, authority, &zone.keys, now, policy) {
                    // The owner names of NSEC and NSEC3 records are never wildcard-expanded (RFC 4035 5.4).
                    Ok(ver) if !ver.wildcard_expanded => {
                        ttl = ttl.min(ver.ttl_cap);
                        for r in &set {
                            if three {
                                if let Ok(n) = Nsec3::from_rdata(&r.rdata) {
                                    nsec3.push(VerifiedNsec3 {
                                        owner: owner.clone(),
                                        nsec3: n,
                                    });
                                }
                            } else if let Ok(n) = Nsec::from_rdata(&r.rdata) {
                                nsec.push(VerifiedNsec {
                                    owner: owner.clone(),
                                    nsec: n,
                                });
                            }
                        }
                    }
                    Err(ChargedFailure::Budget) => {
                        return Err(BogusReason::Limit(LimitKind::Verifications));
                    }
                    // An RRset that does not verify proves nothing and is left out (RFC 4035 5.4), and so is one
                    // that claims a wildcard expansion.
                    Ok(_) | Err(ChargedFailure::Failed(_)) => {}
                }
            }
        }
        if nsec.is_empty() && nsec3.is_empty() {
            return Err(BogusReason::DenialProof {
                name: zone.zone.clone(),
                detail: "no NSEC or NSEC3 record verifies",
            });
        }
        Ok(VerifiedDenial {
            zone: zone.zone.clone(),
            rcode_hint: rcode,
            nsec,
            nsec3,
            ttl_cap: ttl,
        })
    }

    /// A response with no data for `current`: NXDOMAIN or NODATA, proved, or Insecure when the zone is.
    fn negative(
        &mut self,
        v: &mut Validator,
        current: &Name,
        resp: &Arc<Response>,
        security: Security,
        ttl: u32,
        records: Vec<Record>,
    ) -> Step<Validated> {
        let authority = &resp.message.authority;
        let hint = if resp.rcode == Rcode::NXDOMAIN {
            AnswerKind::NxDomain
        } else {
            AnswerKind::NoData
        };
        let signed = authority.iter().any(|r| r.rtype() == types::RRSIG);
        let Some(zone) = proof_zone(authority).filter(|_| signed) else {
            let (reason, proof_ttl) = self.walk_down(v, current, self.qtype)?;
            let ttl = ttl.min(negative_ttl(authority)).min(proof_ttl);
            return Ok(self.validated(
                current.clone(),
                hint,
                weaker(security, Security::Insecure(reason)),
                records,
                resp,
                ttl,
            ));
        };
        // A DS belongs to the parent: a proof of no DS from the zone whose apex the name is speaks for the child side
        // of the cut, whatever its bit map says (RFC 4035 5.2), as for the DS lookups of the chain (`ds_absent`).
        if self.qtype == types::DS && zone == *current {
            return Err(BogusReason::DsFromChildSide { zone }.into());
        }
        if !names::at_or_below(current, &zone)
            || above_anchor(&v.anchors, &scope_of(current, self.qtype), &zone)
        {
            return Err(BogusReason::SignerNotEnclosing {
                owner: current.clone(),
            }
            .into());
        }
        match self.zone_status(v, &zone)? {
            ZoneStatus::Secure(sz) => {
                let denial = self.denial(v, authority, &sz, resp.rcode)?;
                // The lesser of the SOA's MINIMUM and its TTL bounds the negative answer as it does an Insecure one
                // (RFC 2308 3, 5; RFC 9077 3), and so do the proof's own signature lifetimes.
                let ttl = ttl.min(denial.ttl_cap).min(negative_ttl(authority));
                let (kind, extra) = match v.proofs.prove_negative(current, self.qtype, &denial) {
                    Ok(p) => (
                        match p.kind {
                            NegativeKind::NoData => AnswerKind::NoData,
                            NegativeKind::NxDomain => AnswerKind::NxDomain,
                        },
                        if p.opt_out {
                            Security::Insecure(InsecureReason::OptOut {
                                at: current.clone(),
                            })
                        } else {
                            Security::Secure
                        },
                    ),
                    Err(DenialFailure::Bogus(detail)) => {
                        return Err(BogusReason::DenialProof {
                            name: current.clone(),
                            detail,
                        }
                        .into());
                    }
                    Err(DenialFailure::Insecure(r)) => (hint, Security::Insecure(r)),
                };
                Ok(self.validated(
                    current.clone(),
                    kind,
                    weaker(security, extra),
                    records,
                    resp,
                    ttl,
                ))
            }
            ZoneStatus::Insecure(r) => Ok(self.validated(
                current.clone(),
                hint,
                weaker(security, Security::Insecure(r)),
                records,
                resp,
                // Nothing in the response was verified: the proof that the zone is Insecure bounds it too.
                ttl.min(negative_ttl(authority)).min(self.zone_left(&zone)),
            )),
            ZoneStatus::Bogus(b) => Err(b.into()),
            ZoneStatus::Indeterminate(i) => Err(Stop::Fail(ValidationError::Indeterminate(i))),
        }
    }

    /// The seconds the status of `zone`, once looked at by [`Self::zone_status`], may be kept: what the proof behind an
    /// Insecure one allows (RFC 4035 5.3.3), as a DS or an NSEC proof has its own TTL and signature lifetime.
    fn zone_left(&self, zone: &Name) -> u32 {
        self.zone_memo.get(zone).map_or(u32::MAX, |e| e.1)
    }

    /// The status of `zone`'s keys.
    fn zone_status(&mut self, v: &mut Validator, zone: &Name) -> Step<ZoneStatus> {
        if let Some((s, _)) = self.zone_memo.get(zone) {
            return Ok(s.clone());
        }
        let unix = self.unix();
        if let Some((cached, left)) = v.zones.get(zone, self.now, unix) {
            let mut status = cached.clone();
            if let ZoneStatus::Secure(z) = &mut status {
                // What is left of its life, not what it began with: a zone below this one takes its own cap from it.
                z.ttl_cap = z.ttl_cap.min(left);
            }
            self.zone_memo.insert(zone.clone(), (status.clone(), left));
            return Ok(status);
        }
        let (status, ttl) = self.compute_zone(v, zone)?;
        self.zone_memo.insert(zone.clone(), (status.clone(), ttl));
        if matches!(status, ZoneStatus::Secure(_) | ZoneStatus::Insecure(_)) {
            v.zones.insert(
                zone.clone(),
                status.clone(),
                ttl,
                self.now,
                unix,
                v.config.max_cache_ttl,
            );
        }
        Ok(status)
    }

    /// The status of `zone` and how long to keep it: through an anchor at the zone, a chain from an anchor above it, or
    /// both (RFC 6840 5.10, accept any success).
    fn compute_zone(&mut self, v: &mut Validator, zone: &Name) -> Step<(ZoneStatus, u32)> {
        let own = KeyTrust::from_anchors(&v.anchors.at(zone));
        let anchored = !(own.ds.is_empty() && own.keys.is_empty());
        let above = v.anchors.has_above(zone);
        if !anchored && !above {
            return Ok((
                ZoneStatus::Insecure(InsecureReason::NoTrustAnchor),
                u32::MAX,
            ));
        }
        let mut results: Vec<(ZoneStatus, u32)> = Vec::new();
        if anchored {
            let resp = self.fetch(zone, types::DNSKEY)?;
            let status = validate_dnskey_set(
                zone,
                &resp.message.answers,
                &own,
                self.unix(),
                &v.config.policy,
                &mut self.budget,
            );
            if status.is_secure() {
                return Ok(Self::with_ttl(status));
            }
            // An anchor is the operator's, with no TTL of its own.
            results.push((status, u32::MAX));
        }
        if !anchored || above {
            results.push(self.climb(v, zone)?);
        }
        let best = combine_any_success(results.iter().map(|r| r.0.clone()).collect());
        Ok(match best {
            Some(status) => {
                let ttl = results
                    .iter()
                    .find(|r| r.0 == status)
                    .map_or(u32::MAX, |r| r.1);
                (status, ttl)
            }
            None => (
                ZoneStatus::Insecure(InsecureReason::NoTrustAnchor),
                u32::MAX,
            ),
        })
    }

    /// A status with the time to keep it: the zone's own cap when it is Secure, the cache's ceiling otherwise.
    fn with_ttl(status: ZoneStatus) -> (ZoneStatus, u32) {
        let ttl = match &status {
            ZoneStatus::Secure(z) => z.ttl_cap,
            _ => u32::MAX,
        };
        (status, ttl)
    }

    /// The zone's keys authenticated through the DS at its parent, and how long to keep that: an Insecure result lasts
    /// as long as the DS RRset or the proof of its absence does (RFC 4035 5.3.3).
    fn climb(&mut self, v: &mut Validator, zone: &Name) -> Step<(ZoneStatus, u32)> {
        match self.ds_outcome(v, zone)? {
            DsOutcome::Has { ds, ttl } => {
                if usable_ds(&ds, &v.config.policy).is_empty() {
                    return Ok((ZoneStatus::Insecure(InsecureReason::NoSupportedDs), ttl));
                }
                let resp = self.fetch(zone, types::DNSKEY)?;
                let mut status = validate_dnskey_set(
                    zone,
                    &resp.message.answers,
                    &KeyTrust::from_ds(ds),
                    self.unix(),
                    &v.config.policy,
                    &mut self.budget,
                );
                if let ZoneStatus::Secure(z) = &mut status {
                    z.ttl_cap = z.ttl_cap.min(ttl);
                }
                Ok(Self::with_ttl(status))
            }
            DsOutcome::Insecure { reason, ttl } => Ok((ZoneStatus::Insecure(reason), ttl)),
            DsOutcome::NoCut { .. } => Ok((
                ZoneStatus::Bogus(BogusReason::DenialProof {
                    name: zone.clone(),
                    detail: "the signer of the data is not a delegation",
                }),
                0,
            )),
        }
    }

    /// What the parent says about a DS at `name`: the authenticated DS RRset, or the proof that there is none.
    fn ds_outcome(&mut self, v: &mut Validator, name: &Name) -> Step<DsOutcome> {
        if let Some(o) = self.ds_memo.get(name) {
            return Ok(o.clone());
        }
        let unix = self.unix();
        if let Some((o, left)) = v.delegations.get(name, self.now, unix) {
            // What is left of its life, not what it began with: a zone built from it must not outlive the DS's
            // signature (RFC 4035 5.3.3).
            let o = o.clone().capped(left);
            self.ds_memo.insert(name.clone(), o.clone());
            return Ok(o);
        }
        let outcome = self.classify_ds(v, name)?;
        self.ds_memo.insert(name.clone(), outcome.clone());
        v.delegations.insert(
            name.clone(),
            outcome.clone(),
            outcome.ttl(),
            self.now,
            unix,
            v.config.max_cache_ttl,
        );
        Ok(outcome)
    }

    fn classify_ds(&mut self, v: &mut Validator, name: &Name) -> Step<DsOutcome> {
        if name.is_root() {
            return Ok(DsOutcome::Insecure {
                reason: InsecureReason::NoTrustAnchor,
                ttl: 0,
            });
        }
        let resp = self.fetch(name, types::DS)?;
        let msg = &resp.message;
        let set = rrset_of(&msg.answers, name, types::DS);
        if set.is_empty() {
            return self.ds_absent(v, name, &resp);
        }
        // Every signer that could be the parent is tried, as `check_set` does: one RRSIG naming another enclosing name,
        // put in front of the genuine one, must not decide the outcome (RFC 4035 5.3.3, any valid RRSIG is enough).
        let mut parents: Vec<Name> = Vec::new();
        for s in rrsigs_over(&msg.answers, name, types::DS) {
            if names::below(name, &s.signer)
                && parents.len() < v.config.policy.limits.max_rrsigs
                && !above_anchor(&v.anchors, &scope_of(name, types::DS), &s.signer)
                && !parents.contains(&s.signer)
            {
                parents.push(s.signer);
            }
        }
        if parents.is_empty() {
            return Err(BogusReason::DnssecStripped { name: name.clone() }.into());
        }
        let mut bad: Option<BogusReason> = None;
        let mut insecure: Option<DsOutcome> = None;
        let mut failed: Option<ValidationError> = None;
        for parent in parents {
            // As in `check_set`: a signer whose zone cannot be established is one failure, not the verdict.
            let status = match self.zone_status(v, &parent) {
                Ok(status) => status,
                Err(Stop::Fail(e)) => {
                    failed.get_or_insert(e);
                    continue;
                }
                Err(need) => return Err(need),
            };
            match status {
                ZoneStatus::Secure(zone) => {
                    let now = self.unix();
                    let ver = match verify_charged(
                        &mut self.budget,
                        &set,
                        &msg.answers,
                        &zone.keys,
                        now,
                        &v.config.policy,
                    ) {
                        Ok(ver) => ver,
                        Err(f) => {
                            bad.get_or_insert(f.into_reason(|error| BogusReason::DsInvalid {
                                zone: name.clone(),
                                error,
                            }));
                            continue;
                        }
                    };
                    if ver.wildcard_expanded {
                        return Err(BogusReason::WildcardWithoutProof.into());
                    }
                    // Identical records are one (RFC 4034 6.3); a set of more distinct ones than the limit is hostile.
                    let mut ds: Vec<Ds> = Vec::new();
                    for d in set.iter().filter_map(|r| Ds::from_rdata(&r.rdata).ok()) {
                        if !ds.contains(&d) {
                            ds.push(d);
                        }
                    }
                    if ds.len() > v.config.policy.limits.max_ds {
                        return Err(BogusReason::Limit(LimitKind::Rrset).into());
                    }
                    return Ok(DsOutcome::Has {
                        ds,
                        ttl: ver.ttl_cap.min(zone.ttl_cap),
                    });
                }
                ZoneStatus::Insecure(reason) => {
                    insecure.get_or_insert(DsOutcome::Insecure {
                        reason,
                        ttl: self.zone_left(&parent),
                    });
                }
                ZoneStatus::Bogus(b) => {
                    bad.get_or_insert(b);
                }
                ZoneStatus::Indeterminate(i) => {
                    failed.get_or_insert(ValidationError::Indeterminate(i));
                }
            }
        }
        if let Some(b) = bad {
            return Err(b.into());
        }
        if let Some(e) = failed {
            return Err(Stop::Fail(e));
        }
        // Not reached with no signer left: `parents` was not empty and each ended in one of the arms above.
        insecure.ok_or_else(|| BogusReason::DnssecStripped { name: name.clone() }.into())
    }

    /// A DS response with no DS in it: what the proof says about a delegation at `name`.
    fn ds_absent(
        &mut self,
        v: &mut Validator,
        name: &Name,
        resp: &Arc<Response>,
    ) -> Step<DsOutcome> {
        let authority = &resp.message.authority;
        let signed = authority.iter().any(|r| r.rtype() == types::RRSIG);
        let Some(parent) = proof_zone(authority).filter(|_| signed) else {
            return Err(BogusReason::DnssecStripped { name: name.clone() }.into());
        };
        if parent == *name {
            return Err(BogusReason::DsFromChildSide { zone: name.clone() }.into());
        }
        if !names::below(name, &parent)
            || above_anchor(&v.anchors, &scope_of(name, types::DS), &parent)
        {
            return Err(BogusReason::SignerNotEnclosing {
                owner: name.clone(),
            }
            .into());
        }
        match self.zone_status(v, &parent)? {
            ZoneStatus::Secure(zone) => {
                let denial = self.denial(v, authority, &zone, resp.rcode)?;
                let ttl = denial.ttl_cap;
                match v.proofs.prove_ds_absent(name, &denial) {
                    Ok(DsAbsence::InsecureDelegation) => Ok(DsOutcome::Insecure {
                        reason: InsecureReason::InsecureDelegation { at: name.clone() },
                        ttl,
                    }),
                    Ok(DsAbsence::OptOut) => Ok(DsOutcome::Insecure {
                        reason: InsecureReason::OptOut { at: name.clone() },
                        ttl,
                    }),
                    Ok(DsAbsence::NoCut) => Ok(DsOutcome::NoCut { ttl }),
                    Err(DenialFailure::Insecure(reason)) => Ok(DsOutcome::Insecure { reason, ttl }),
                    Err(DenialFailure::Bogus(detail)) => Err(BogusReason::DenialProof {
                        name: name.clone(),
                        detail,
                    }
                    .into()),
                }
            }
            ZoneStatus::Insecure(reason) => Ok(DsOutcome::Insecure {
                reason,
                ttl: self.zone_left(&parent),
            }),
            ZoneStatus::Bogus(b) => Err(b.into()),
            ZoneStatus::Indeterminate(i) => Err(Stop::Fail(ValidationError::Indeterminate(i))),
        }
    }

    /// An RRset with no signature at `owner`: from the nearest anchor down, ask for the DS of each label until one is
    /// proved absent at a delegation. That makes the data Insecure; reaching `owner` without finding one is Bogus
    /// (RFC 4035 5). With the reason comes the most seconds the proof of it may be kept: the least of what the DS
    /// answers on the way down allow, which is `u32::MAX` when there is no proof (no anchor above the name).
    fn walk_down(
        &mut self,
        v: &mut Validator,
        owner: &Name,
        rtype: Type,
    ) -> Step<(InsecureReason, u32)> {
        let Some(anchor) = v.anchors.deepest_at_or_above(owner) else {
            return Ok((InsecureReason::NoTrustAnchor, u32::MAX));
        };
        match self.zone_status(v, &anchor)? {
            ZoneStatus::Secure(_) => {}
            ZoneStatus::Insecure(r) => return Ok((r, self.zone_left(&anchor))),
            ZoneStatus::Bogus(b) => return Err(b.into()),
            ZoneStatus::Indeterminate(i) => {
                return Err(Stop::Fail(ValidationError::Indeterminate(i)));
            }
        }
        let mut zone = anchor;
        let mut left = u32::MAX;
        let mut steps = names::descending(&zone, owner);
        // The DS of a name is held by its parent: asking for it at the name itself would be asking the child.
        if rtype == types::DS {
            steps.pop();
        }
        for name in steps {
            let outcome = self.ds_outcome(v, &name)?;
            left = left.min(outcome.ttl());
            match outcome {
                DsOutcome::Has { .. } => match self.zone_status(v, &name)? {
                    ZoneStatus::Secure(_) => zone = name,
                    ZoneStatus::Insecure(r) => return Ok((r, left.min(self.zone_left(&name)))),
                    ZoneStatus::Bogus(b) => return Err(b.into()),
                    ZoneStatus::Indeterminate(i) => {
                        return Err(Stop::Fail(ValidationError::Indeterminate(i)));
                    }
                },
                DsOutcome::Insecure { reason, .. } => return Ok((reason, left)),
                DsOutcome::NoCut { .. } => {}
            }
        }
        Err(BogusReason::UnsignedInSecureZone { zone }.into())
    }
}

#[cfg(test)]
mod tests {
    use super::{DNAME, NXNAME, Type};

    /// IANA `dns-parameters-4`.
    #[test]
    fn iana_type_numbers_written_here_are_pinned() {
        assert_eq!((DNAME, NXNAME), (Type(39), Type(128)));
    }
}
