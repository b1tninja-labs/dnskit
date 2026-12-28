//! Static zones: the model, load-time validation and the pure lookup (rows `zone.model`, `zone.validate`,
//! `zone.ttl.rrset`, `zone.ent`, `zone.wildcard`, `zone.lookup`, `zone.lab-domain`, `zone.ns-mx`,
//! `zone.delegation`).
//!
//! A [`Zone`] is built once with a [`ZoneBuilder`] and is immutable afterwards. Owner names are held in an ordered map
//! keyed on the ASCII case-folded wire form (RFC 4343) beside the name in the case it was loaded with, so a lookup
//! compares folded bytes and allocates nothing. A [`ZoneSet`] picks the loaded zone whose origin is the nearest
//! ancestor of the query name (RFC 1034 4.3.2 step 2) and [`ZoneSet::lookup`] is a pure function from
//! `(zones, QNAME, QTYPE, QCLASS)` to a [`Lookup`].
//!
//! Scope: class IN only, one SOA at the apex, delegation and wildcard synthesis only on request. Without
//! [`ZoneBuilder::enable_wildcards`] a `*` label is an ordinary label and earns a [`ZoneWarningKind::WildcardLabel`]
//! (owner decision D10, row `zone.wildcard`, RFC 4592). Master-file text is parsed by [`text`] (a subset, owner decision
//! D13); text turns either switch on through [`text::parse_with`].
//!
//! # Delegation
//!
//! Without [`ZoneBuilder::enable_delegation`] an NS `RRset` below the apex is refused. With it (owner decision D21) such
//! a set is a **zone cut** (RFC 1034 4.2.1, RFC 2181 6): the names at and below the cut belong to the child zone, and
//! [`ZoneSet::lookup`] refers to its name servers ([`Lookup::Referral`]) instead of answering them. The exception is DS
//! at the cut itself, which is the parent's (RFC 4035 3.1.4.1).
//!
//! What a delegating zone may hold, anything else being refused at load:
//!
//! | Where | Types | |
//! |---|---|---|
//! | at a cut | NS | the delegation |
//! | at a cut | DS (type 43, as opaque RDATA) | authoritative in the parent (RFC 4035 2.6) |
//! | at or below a cut | A, AAAA | glue: sent only in a referral, never as an answer (RFC 1034 4.2.1) |
//!
//! DS anywhere else is refused (RFC 4035 2.4: never at an apex, and it belongs to a delegation), as are NS below a cut
//! (the child's own delegation) and, with wildcards on, NS at a wildcard owner (left undefined by RFC 4592 4.2). The
//! strictness is RFC 1035 5.2: what lies outside the authoritative nodes should be glue, and a mistake suppresses the load.
//!
//! [`Zone::node`] and [`Zone::nodes`] show everything that was loaded, glue included; [`Zone::delegation_for`] says
//! whether a name is the zone's own.
//!
//! # Lab names
//!
//! Lab names live under the reserved `.test` TLD (RFC 2606 2; RFC 6761 6.2). That is a convention enforced as a
//! warning only: [`ZoneWarningKind::OriginOutsideTestTld`], silenced by [`ZoneBuilder::allow_non_test_origin`], which
//! takes the reason so it is recorded in the code that configures the zone.

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;

pub mod text;

use crate::wire::{
    Class, EncodeOptions, MAX_NAME_LEN, Message, Name, Rdata, Record, Soa, Ttl, Type, check_opaque,
    is_structured, names_arity,
};

/// Writes the ASCII case-folded wire form of `name` into `buf` and returns it. Folding the length octets is harmless:
/// they are at most 63, below `A`.
pub(crate) fn fold<'a>(name: &Name, buf: &'a mut [u8; MAX_NAME_LEN]) -> &'a [u8] {
    let wire = name.as_wire();
    match buf.get_mut(..wire.len()) {
        Some(dst) => {
            dst.copy_from_slice(wire);
            dst.make_ascii_lowercase();
            dst
        }
        None => &[],
    }
}

/// The most octets an `RRset` may occupy in a message: 65535, the largest TCP message, less 2048 for the header, the
/// largest question (259), a largest-case SOA in the authority section, an OPT record and slack. A larger `RRset` is
/// refused at load with [`ZoneErrorKind::RrsetTooLarge`].
pub const MAX_RRSET_WIRE_LEN: usize = 65535 - 2048;

/// The most nodes a zone may hold, owners and the empty non-terminals above them together. A text file under the
/// load limit can name far more through deep owners, and each node costs memory in the zone.
pub const MAX_NODES: usize = 131_072;

/// DS (RFC 4034 5). The codec has no structure for it: it is opaque RDATA.
const DS: Type = Type(43);

/// The most labels a name has, the root included (255 octets of one-octet labels and the root octet).
const MAX_LABELS: usize = 128;

/// Offsets in a folded wire name at which a label (or the root octet) starts.
fn label_starts(wire: &[u8]) -> impl Iterator<Item = usize> + '_ {
    let mut pos = Some(0usize);
    core::iter::from_fn(move || {
        let p = pos?;
        let len = *wire.get(p)?;
        pos = if len == 0 {
            None
        } else {
            Some(p + 1 + usize::from(len))
        };
        Some(p)
    })
}

/// [`label_starts`] as a slice, so the suffixes can be walked from the shortest up.
fn starts_of<'a>(wire: &[u8], buf: &'a mut [usize; MAX_LABELS]) -> &'a [usize] {
    let mut len = 0;
    for (slot, start) in buf.iter_mut().zip(label_starts(wire)) {
        *slot = start;
        len += 1;
    }
    buf.get(..len).unwrap_or_default()
}

/// Whether the folded name `wire` is `suffix` or lies below it, compared on label boundaries.
fn is_at_or_below(wire: &[u8], suffix: &[u8]) -> bool {
    label_starts(wire).any(|p| wire.get(p..) == Some(suffix))
}

/// Whether `name` is the TLD `test` or lies below it (RFC 2606 2).
#[must_use]
pub fn under_test_tld(name: &Name) -> bool {
    name.labels()
        .last()
        .is_some_and(|l| l.eq_ignore_ascii_case(b"test"))
}

/// One `RRset`: records of one type at one owner, all with one TTL (RFC 2181 5.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RrSet {
    rtype: Type,
    ttl: Ttl,
    rdata: Vec<Rdata>,
}

impl RrSet {
    /// The record type.
    #[must_use]
    pub const fn rtype(&self) -> Type {
        self.rtype
    }

    /// The one TTL every record of the set carries.
    #[must_use]
    pub const fn ttl(&self) -> Ttl {
        self.ttl
    }

    /// The RDATA of each record, in load order.
    #[must_use]
    pub fn rdata(&self) -> &[Rdata] {
        &self.rdata
    }
}

/// A name that exists in the zone: it owns records, or it is an empty non-terminal (RFC 4592 2.2.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Node {
    name: Name,
    sets: BTreeMap<Type, RrSet>,
}

impl Node {
    /// The owner name in the case it was loaded with. For an empty non-terminal, which no record names, the case is
    /// that of one of the owners below it, unspecified which, and no lookup depends on it.
    #[must_use]
    pub const fn name(&self) -> &Name {
        &self.name
    }

    /// The `RRset` of `rtype`, if any.
    #[must_use]
    pub fn rrset(&self, rtype: Type) -> Option<&RrSet> {
        self.sets.get(&rtype)
    }

    /// All `RRsets` in ascending type order. Empty for an empty non-terminal.
    pub fn rrsets(&self) -> impl Iterator<Item = &RrSet> {
        self.sets.values()
    }
}

/// An immutable, validated zone.
#[derive(Debug, Clone)]
pub struct Zone {
    origin: Name,
    soa: Soa,
    soa_ttl: Ttl,
    nodes: BTreeMap<Vec<u8>, Node>,
    warnings: Vec<ZoneWarning>,
    wildcards: bool,
    delegation: bool,
}

impl Zone {
    /// Start building a zone with the given origin.
    #[must_use]
    pub fn builder(origin: Name) -> ZoneBuilder {
        ZoneBuilder::new(origin)
    }

    /// The origin, in the case it was given.
    #[must_use]
    pub const fn origin(&self) -> &Name {
        &self.origin
    }

    /// The SOA RDATA and its TTL.
    #[must_use]
    pub const fn soa(&self) -> (&Soa, Ttl) {
        (&self.soa, self.soa_ttl)
    }

    /// The TTL for the SOA record of a negative answer: the smaller of the SOA's own TTL and its MINIMUM field
    /// (RFC 2308 3, 5).
    #[must_use]
    pub fn negative_ttl(&self) -> Ttl {
        Ttl::from_wire(self.soa_ttl.get().min(self.soa.minimum))
    }

    /// The node for `name`, if the name exists in this zone (it owns data or has a name beneath it).
    #[must_use]
    pub fn node(&self, name: &Name) -> Option<&Node> {
        let mut buf = [0u8; MAX_NAME_LEN];
        self.nodes.get(fold(name, &mut buf))
    }

    /// Every existing name, in folded wire order.
    pub fn nodes(&self) -> impl Iterator<Item = &Node> {
        self.nodes.values()
    }

    /// Whether wildcard synthesis was switched on with [`ZoneBuilder::enable_wildcards`].
    #[must_use]
    pub const fn wildcards_enabled(&self) -> bool {
        self.wildcards
    }

    /// Whether delegation was switched on with [`ZoneBuilder::enable_delegation`].
    #[must_use]
    pub const fn delegation_enabled(&self) -> bool {
        self.delegation
    }

    /// The zone cut that `name` is at or below: the node that holds the delegating NS `RRset`. When it is `Some`, this
    /// zone is not authoritative for `name` (but for DS at the cut itself, RFC 4035 3.1.4.1). `None` when delegation is
    /// off, when `name` is the zone's own, and when it is outside the zone.
    #[must_use]
    pub fn delegation_for(&self, name: &Name) -> Option<&Node> {
        let mut buf = [0u8; MAX_NAME_LEN];
        self.cut_above(fold(name, &mut buf))
    }

    /// [`Zone::delegation_for`] on a folded name.
    fn cut_above(&self, folded: &[u8]) -> Option<&Node> {
        if !self.delegation {
            return None;
        }
        let mut obuf = [0u8; MAX_NAME_LEN];
        let origin = fold(&self.origin, &mut obuf);
        let mut sbuf = [0usize; MAX_LABELS];
        let starts = starts_of(folded, &mut sbuf);
        let apex = starts
            .iter()
            .position(|&p| folded.get(p..) == Some(origin))?;
        // From just below the apex towards `name`, so the first cut met is the one that counts. Every ancestor of a
        // loaded name has a node, so the walk ends at the first that has none.
        for &p in starts.get(..apex)?.iter().rev() {
            let node = self.nodes.get(folded.get(p..)?)?;
            if node.sets.contains_key(&Type::NS) {
                return Some(node);
            }
        }
        None
    }

    /// The closest encloser of `name` (RFC 4592 3.3.1): the existing node with the most labels in common with `name`,
    /// counted from the root, which is `name` itself when it exists. `None` when `name` is outside this zone. It may
    /// be an empty non-terminal or a wildcard owner itself.
    #[must_use]
    pub fn closest_encloser(&self, name: &Name) -> Option<&Node> {
        let mut buf = [0u8; MAX_NAME_LEN];
        let folded = fold(name, &mut buf);
        label_starts(folded).find_map(|p| self.nodes.get(folded.get(p..)?))
    }

    /// The source of synthesis for a `name` that does not exist (RFC 4592 3.3.1): the node `*.<closest encloser>`,
    /// if it exists, possibly as an empty non-terminal (RFC 4592 4.9). There is no search for another wildcard. `None`
    /// when wildcards are off, when `name` exists, when the closest encloser has no `*` child, or when `name` is below a
    /// zone cut and so is not this zone's to synthesise.
    #[must_use]
    pub fn source_of_synthesis(&self, name: &Name) -> Option<&Node> {
        if !self.wildcards || self.node(name).is_some() || self.delegation_for(name).is_some() {
            return None;
        }
        let encloser = self.closest_encloser(name)?;
        let mut buf = [0u8; MAX_NAME_LEN];
        let mut key = vec![1, b'*'];
        key.extend_from_slice(fold(&encloser.name, &mut buf));
        self.nodes.get(&key)
    }

    /// Findings that do not stop the load.
    #[must_use]
    pub fn warnings(&self) -> &[ZoneWarning] {
        &self.warnings
    }
}

/// Why a zone failed to load. It always names the owner and the type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZoneError {
    /// The owner name involved.
    pub owner: Name,
    /// The record type involved.
    pub rtype: Type,
    /// What is wrong.
    pub kind: ZoneErrorKind,
}

/// What is wrong with a zone (`zone.validate`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ZoneErrorKind {
    /// The apex has no SOA.
    MissingSoa,
    /// The apex has more than one SOA.
    MultipleSoa,
    /// An SOA record below the apex.
    SoaNotAtApex,
    /// A CNAME beside another record at the same name (RFC 2181 10.1).
    CnameWithOtherData,
    /// More than one CNAME at one name (RFC 2181 10.1).
    MultipleCname,
    /// The owner is not at or below the origin.
    OutOfZone,
    /// An NS `RRset` below the apex of a zone built without [`ZoneBuilder::enable_delegation`].
    DelegationNotSupported,
    /// A type other than NS, DS, A and AAAA at a zone cut (RFC 2181 6.1; RFC 4035 2.6).
    DataAtDelegation,
    /// A type other than A and AAAA below a zone cut, where only glue belongs (RFC 1034 4.2.1; RFC 1035 5.2). A cut
    /// below a cut is one: it is the child zone's delegation.
    DataBelowDelegation,
    /// A DS `RRset` that is not at a zone cut of a delegating zone (RFC 4035 2.4).
    DsNotAtDelegation,
    /// An NS `RRset` at a wildcard owner of a zone with wildcards and delegation (undefined, RFC 4592 4.2).
    WildcardDelegation,
    /// The referral for a zone cut, its NS `RRset` with the addresses of the name servers at or below the cut, exceeds
    /// [`MAX_RRSET_WIRE_LEN`]. RFC 9471 3.1 has such a reply truncated, and over TCP there is no retry.
    ReferralTooLarge,
    /// A TTL above 2147483647 (RFC 2181 8).
    TtlOutOfRange(u32),
    /// Two records of one `RRset` carry different TTLs (RFC 2181 5.2).
    TtlMismatch {
        /// The TTL the `RRset` already had.
        existing: u32,
        /// The conflicting TTL.
        found: u32,
    },
    /// Two equal records.
    DuplicateRecord,
    /// A type that cannot be stored: MD, MF, DNAME, OPT, a meta type or query-only type, or an opaque RDATA for a
    /// type the codec structures.
    InvalidType,
    /// RDATA that cannot be written in wire form, and why: a TXT with no character-string or one over 255 octets, or
    /// [`Rdata::Names`] that does not fit its type.
    BadRdata(&'static str),
    /// An `RRset` whose records cannot be sent together in one TCP message: its encoding exceeds
    /// [`MAX_RRSET_WIRE_LEN`]. Such an answer could only be sent truncated, and truncation over TCP has no retry path.
    RrsetTooLarge,
    /// The zone holds more than [`MAX_NODES`] names, counting the empty non-terminals above its owners.
    TooManyNodes,
}

impl ZoneError {
    const fn new(owner: Name, rtype: Type, kind: ZoneErrorKind) -> Self {
        Self { owner, rtype, kind }
    }
}

impl fmt::Display for ZoneErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingSoa => f.write_str("there is no SOA record at the zone origin"),
            Self::MultipleSoa => {
                f.write_str("there is more than one SOA record at the zone origin")
            }
            Self::SoaNotAtApex => f.write_str("an SOA record is only allowed at the zone origin"),
            Self::CnameWithOtherData => {
                f.write_str("a CNAME cannot share its name with other records")
            }
            Self::MultipleCname => f.write_str("a name cannot have more than one CNAME"),
            Self::OutOfZone => f.write_str("the name is not in the zone"),
            Self::DelegationNotSupported => {
                f.write_str("NS records below the zone origin (a delegation) are not supported")
            }
            Self::DataAtDelegation => {
                f.write_str("a delegation point can only hold NS, DS and address records")
            }
            Self::DataBelowDelegation => {
                f.write_str("only address records (glue) can be below a delegation point")
            }
            Self::DsNotAtDelegation => {
                f.write_str("a DS record is only allowed at a delegation point")
            }
            Self::WildcardDelegation => f.write_str("a wildcard name cannot be a delegation point"),
            Self::ReferralTooLarge => {
                f.write_str("the referral with its glue does not fit in one TCP message")
            }
            Self::TtlOutOfRange(ttl) => write!(f, "the TTL {ttl} is above {}", Ttl::MAX),
            Self::TtlMismatch { existing, found } => write!(
                f,
                "the records of one set have different TTLs, {existing} and {found}"
            ),
            Self::DuplicateRecord => f.write_str("the record is there twice"),
            Self::InvalidType => f.write_str("a record of this type cannot be stored in a zone"),
            Self::BadRdata(why) => write!(f, "bad RDATA: {why}"),
            Self::RrsetTooLarge => f.write_str("the record set does not fit in one TCP message"),
            Self::TooManyNodes => write!(f, "the zone has more than {MAX_NODES} names"),
        }
    }
}

impl fmt::Display for ZoneError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let t = self
            .rtype
            .mnemonic()
            .map_or_else(|| format!("TYPE{}", self.rtype.0), str::to_owned);
        write!(f, "{} {t}: {}", self.owner, self.kind)
    }
}

impl std::error::Error for ZoneError {}

/// A finding that does not stop the load.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZoneWarning {
    /// The owner name concerned.
    pub owner: Name,
    /// What was found.
    pub kind: ZoneWarningKind,
}

/// The warnings a load can raise.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ZoneWarningKind {
    /// A label with an octet outside letters, digits, `-` and `_`. Legal (RFC 2181 11), so only a warning.
    UnusualLabel,
    /// A `*` label that is an ordinary label: any `*` when [`ZoneBuilder::enable_wildcards`] was not called
    /// (decision D10), and a `*` that is not the leftmost label (RFC 4592 2.1.1) even when it was.
    WildcardLabel,
    /// The origin is not under `.test` and [`ZoneBuilder::allow_non_test_origin`] was not called (`zone.lab-domain`).
    OriginOutsideTestTld,
    /// The origin has no NS records, which every zone must have (RFC 2181 6.1).
    MissingApexNs,
    /// An NS, MX or SRV target inside the zone owns a CNAME, possibly by wildcard synthesis (RFC 2181 10.3, RFC 2782).
    TargetIsAlias {
        /// The type of the record that names the target: NS, MX or SRV.
        rtype: Type,
        /// The target.
        target: Name,
    },
    /// An NS, MX or SRV target inside the zone has neither A nor AAAA records, or does not exist (the same sections).
    TargetHasNoAddress {
        /// The type of the record that names the target: NS, MX or SRV.
        rtype: Type,
        /// The target.
        target: Name,
    },
}

/// Builds a [`Zone`]. Records are validated together in [`ZoneBuilder::build`].
#[derive(Debug, Clone)]
pub struct ZoneBuilder {
    origin: Name,
    records: Vec<(Name, u32, Rdata)>,
    non_test_reason: Option<String>,
    wildcards: bool,
    delegation: bool,
}

impl ZoneBuilder {
    /// A builder for the zone at `origin`.
    #[must_use]
    pub const fn new(origin: Name) -> Self {
        Self {
            origin,
            records: Vec::new(),
            non_test_reason: None,
            wildcards: false,
            delegation: false,
        }
    }

    /// Opt in to delegation (owner decision D21): an NS `RRset` below the apex is a zone cut, and address records at or
    /// below it are glue. See [the module documentation](crate::zone#delegation) for what else may be there. Without
    /// this call such an NS `RRset` is refused and DS is an opaque type like any other.
    #[must_use]
    pub const fn enable_delegation(mut self) -> Self {
        self.delegation = true;
        self
    }

    /// Opt in to wildcard synthesis (RFC 4592; owner decision D10). A name whose leftmost label is `*` becomes a
    /// source of synthesis for names under its parent that do not exist. Without this call a `*` label is an
    /// ordinary label and earns [`ZoneWarningKind::WildcardLabel`]. A wildcard owner may hold no SOA and no NS
    /// (both are refused below the apex), and a CNAME there may hold no other data.
    #[must_use]
    pub const fn enable_wildcards(mut self) -> Self {
        self.wildcards = true;
        self
    }

    /// Add a record of class IN. The TTL is a plain number so that an out-of-range value is reported by `build`
    /// with the owner and type attached.
    #[must_use]
    pub fn add(mut self, owner: Name, ttl: u32, rdata: Rdata) -> Self {
        self.records.push((owner, ttl, rdata));
        self
    }

    /// How many records have been added.
    pub(crate) fn len(&self) -> usize {
        self.records.len()
    }

    /// Declare that this zone is deliberately outside `.test`, with the reason (kept in the builder only so the
    /// call site has to state it). Silences [`ZoneWarningKind::OriginOutsideTestTld`].
    #[must_use]
    pub fn allow_non_test_origin(mut self, reason: &str) -> Self {
        self.non_test_reason = Some(reason.to_owned());
        self
    }

    /// Validate and freeze the zone.
    ///
    /// # Errors
    /// The first [`ZoneError`] found, in record order, then the whole-zone checks (apex SOA, CNAME conflicts).
    pub fn build(self) -> Result<Zone, ZoneError> {
        self.build_located().map_err(|(e, _)| e)
    }

    /// [`ZoneBuilder::build`], and with a refusal the position (in the order of [`ZoneBuilder::add`]) of the record
    /// it was found at: the record that failed its own checks, or for a whole-zone finding the first record of the
    /// owner and type it names. `None` when no record is to blame (no SOA).
    pub(crate) fn build_located(self) -> Result<Zone, (ZoneError, Option<usize>)> {
        let Self {
            origin,
            records,
            non_test_reason,
            wildcards,
            delegation,
        } = self;
        let mut obuf = [0u8; MAX_NAME_LEN];
        let origin_key = fold(&origin, &mut obuf).to_vec();
        let mut nodes: BTreeMap<Vec<u8>, Node> = BTreeMap::new();
        let mut owner_warnings: Vec<ZoneWarning> = Vec::new();
        // Per (folded owner, type): coarse key of each record's RDATA to the positions in the `RRset` that share it.
        // Each set also keeps the position of its first record, to place a whole-zone finding.
        let mut seen: BTreeMap<(Vec<u8>, u16), (usize, RdataIndex)> = BTreeMap::new();
        for (at, (owner, ttl, rdata)) in records.into_iter().enumerate() {
            let rtype = rdata.rtype();
            let err = |kind| (ZoneError::new(owner.clone(), rtype, kind), Some(at));
            let ttl = Ttl::new(ttl).map_err(|_| err(ZoneErrorKind::TtlOutOfRange(ttl)))?;
            check_rdata(&rdata).map_err(err)?;
            let mut kbuf = [0u8; MAX_NAME_LEN];
            let key = fold(&owner, &mut kbuf).to_vec();
            if let Some(kind) = misplaced(&key, &origin_key, rtype, delegation, wildcards) {
                return Err(err(kind));
            }
            if !nodes.contains_key(&key) {
                if nodes.len() >= MAX_NODES {
                    return Err(err(ZoneErrorKind::TooManyNodes));
                }
                owner_warnings.extend(owner_warnings_of(&owner, wildcards));
            }
            let (_, index) = seen
                .entry((key.clone(), rtype.0))
                .or_insert_with(|| (at, BTreeMap::new()));
            let node = nodes.entry(key).or_insert_with(|| Node {
                name: owner.clone(),
                sets: BTreeMap::new(),
            });
            match node.sets.entry(rtype) {
                Entry::Vacant(v) => {
                    index.entry(bucket(&rdata)).or_default().push(0);
                    v.insert(RrSet {
                        rtype,
                        ttl,
                        rdata: vec![rdata],
                    });
                }
                Entry::Occupied(mut o) => {
                    let set = o.get_mut();
                    if rtype == Type::SOA {
                        return Err(err(ZoneErrorKind::MultipleSoa));
                    }
                    // Duplicates are found through an ordered index on a coarse key; only records that share the
                    // key are compared, so the check is O(n log n) rather than O(n^2) over the `RRset`.
                    if !register(index, &set.rdata, &rdata) {
                        return Err(err(ZoneErrorKind::DuplicateRecord));
                    }
                    if set.ttl != ttl {
                        return Err(err(ZoneErrorKind::TtlMismatch {
                            existing: set.ttl.get(),
                            found: ttl.get(),
                        }));
                    }
                    if rtype == Type::CNAME {
                        return Err(err(ZoneErrorKind::MultipleCname));
                    }
                    set.rdata.push(rdata);
                }
            }
        }
        let Some((soa, soa_ttl)) = apex_soa(&nodes, &origin_key) else {
            return Err((
                ZoneError {
                    owner: origin,
                    rtype: Type::SOA,
                    kind: ZoneErrorKind::MissingSoa,
                },
                None,
            ));
        };
        let locate = |e: ZoneError| {
            let first = seen
                .get(&(fold_key(&e.owner), e.rtype.0))
                .map(|&(first, _)| first);
            (e, first)
        };
        for node in nodes.values() {
            check_node(node).map_err(locate)?;
        }
        add_empty_non_terminals(&origin, &mut nodes).map_err(locate)?;
        let warnings = collect_warnings(&origin, owner_warnings, non_test_reason.is_some());
        let zone = Zone {
            origin,
            soa,
            soa_ttl,
            nodes,
            warnings,
            wildcards,
            delegation,
        };
        if delegation {
            check_delegations(&zone).map_err(locate)?;
        }
        Ok(warn_about_targets(zone))
    }
}

/// Why a record of `rtype` cannot be at the folded owner `key` of a zone whose folded origin is `origin_key`.
fn misplaced(
    key: &[u8],
    origin_key: &[u8],
    rtype: Type,
    delegation: bool,
    wildcards: bool,
) -> Option<ZoneErrorKind> {
    let apex = key == origin_key;
    if !is_at_or_below(key, origin_key) {
        Some(ZoneErrorKind::OutOfZone)
    } else if rtype == Type::SOA && !apex {
        Some(ZoneErrorKind::SoaNotAtApex)
    } else if rtype == Type::NS && !apex && !delegation {
        Some(ZoneErrorKind::DelegationNotSupported)
    } else if rtype == Type::NS && !apex && wildcards && key.starts_with(b"\x01*") {
        Some(ZoneErrorKind::WildcardDelegation)
    } else {
        None
    }
}

/// What a delegating zone holds at and below its cuts, and where its DS records are (see the module documentation).
fn check_delegations(zone: &Zone) -> Result<(), ZoneError> {
    for (key, node) in &zone.nodes {
        let refuse = |rtype, kind| Err(ZoneError::new(node.name.clone(), rtype, kind));
        let cut = zone.cut_above(key);
        let at_cut = cut.is_some_and(|c| c.name == node.name);
        for &rtype in node.sets.keys() {
            let address = matches!(rtype, Type::A | Type::AAAA);
            match cut {
                Some(_) if at_cut && (address || rtype == Type::NS || rtype == DS) => {}
                Some(_) if at_cut => return refuse(rtype, ZoneErrorKind::DataAtDelegation),
                Some(_) if !address => return refuse(rtype, ZoneErrorKind::DataBelowDelegation),
                None if rtype == DS => return refuse(rtype, ZoneErrorKind::DsNotAtDelegation),
                Some(_) | None => {}
            }
        }
        if at_cut && !referral_fits(zone, node) {
            return refuse(Type::NS, ZoneErrorKind::ReferralTooLarge);
        }
    }
    Ok(())
}

/// The name servers an NS `RRset` names, each once.
fn name_servers(set: &RrSet) -> BTreeSet<&Name> {
    set.rdata
        .iter()
        .filter_map(|rd| match rd {
            Rdata::Ns(target) => Some(target),
            _ => None,
        })
        .collect()
}

/// Whether the NS `RRset` of `cut` and the glue that must go with it (RFC 9471 3.1) fit one message.
fn referral_fits(zone: &Zone, cut: &Node) -> bool {
    let Some(ns) = cut.sets.get(&Type::NS) else {
        return true;
    };
    let records = |owner: &Name, set: &RrSet| -> Vec<Record> {
        set.rdata
            .iter()
            .map(|rd| Record {
                name: owner.clone(),
                class: Class::IN,
                ttl: set.ttl,
                rdata: rd.clone(),
            })
            .collect()
    };
    let mut cbuf = [0u8; MAX_NAME_LEN];
    let cut_key = fold(&cut.name, &mut cbuf);
    let mut glue = Vec::new();
    for target in name_servers(ns) {
        let mut tbuf = [0u8; MAX_NAME_LEN];
        if !is_at_or_below(fold(target, &mut tbuf), cut_key) {
            continue;
        }
        if let Some(node) = zone.node(target) {
            for t in [Type::A, Type::AAAA] {
                if let Some(set) = node.sets.get(&t) {
                    glue.extend(records(target, set));
                }
            }
        }
    }
    fits_in_a_message(&Message {
        authority: records(&cut.name, ns),
        additional: glue,
        ..Message::default()
    })
}

/// The coarse key of each record's RDATA in one `RRset`, to the positions in the set that share it.
type RdataIndex = BTreeMap<String, Vec<usize>>;

/// The SOA record at the apex and its TTL, if there is one.
fn apex_soa(nodes: &BTreeMap<Vec<u8>, Node>, origin_key: &[u8]) -> Option<(Soa, Ttl)> {
    let set = nodes.get(origin_key)?.sets.get(&Type::SOA)?;
    match set.rdata.first() {
        Some(Rdata::Soa(soa)) => Some((soa.clone(), set.ttl)),
        _ => None,
    }
}

/// A coarse ordering key for duplicate detection: the case-folded debug form of the RDATA. Equal records always share
/// a key (names compare case-insensitively); records that share a key are then compared exactly.
fn bucket(rdata: &Rdata) -> String {
    format!("{rdata:?}").to_ascii_lowercase()
}

/// Record that `rdata` will be appended to `existing`; false when an equal record is already there.
fn register(index: &mut RdataIndex, existing: &[Rdata], rdata: &Rdata) -> bool {
    let slot = index.entry(bucket(rdata)).or_default();
    if slot.iter().any(|&i| existing.get(i) == Some(rdata)) {
        return false;
    }
    slot.push(existing.len());
    true
}

/// The whole-zone checks of one name: a CNAME stands alone (RFC 2181 10.1) and every `RRset` fits one message.
fn check_node(node: &Node) -> Result<(), ZoneError> {
    if node.sets.contains_key(&Type::CNAME) && node.sets.len() > 1 {
        return Err(ZoneError {
            owner: node.name.clone(),
            rtype: Type::CNAME,
            kind: ZoneErrorKind::CnameWithOtherData,
        });
    }
    match node
        .sets
        .values()
        .find(|set| !fits_one_message(&node.name, set))
    {
        Some(set) => Err(ZoneError {
            owner: node.name.clone(),
            rtype: set.rtype,
            kind: ZoneErrorKind::RrsetTooLarge,
        }),
        None => Ok(()),
    }
}

/// Whether the whole `RRset` encodes within [`MAX_RRSET_WIRE_LEN`].
///
/// Without compression first: that is an upper bound, so a set that fits that way fits, and compression, which costs
/// time quadratic in the labels of a deep name, is tried only for a set that does not.
fn fits_one_message(owner: &Name, set: &RrSet) -> bool {
    let msg = Message {
        answers: set
            .rdata
            .iter()
            .map(|rd| Record {
                name: owner.clone(),
                class: Class::IN,
                ttl: set.ttl,
                rdata: rd.clone(),
            })
            .collect(),
        ..Message::default()
    };
    fits_in_a_message(&msg)
}

/// Whether `msg` encodes within [`MAX_RRSET_WIRE_LEN`].
fn fits_in_a_message(msg: &Message) -> bool {
    [false, true].into_iter().any(|compress| {
        let opts = EncodeOptions {
            compress,
            max_size: Some(MAX_RRSET_WIRE_LEN),
        };
        msg.encode(&opts).is_ok_and(|e| e.complete)
    })
}

/// Types a zone cannot hold: reserved 0 and 65535; MD (3) and MF (4), which a name server MUST NOT load (RFC 1123
/// 6.1.3.6); DNAME (39), because this server does not substitute it and data below it must not exist (RFC 6672 2.4,
/// 3.2); OPT (41, found only inside a message); and 128 to 255, which RFC 6895 3.1 sets aside for query and meta
/// types and RFC 3597 2 does not count as unknown types.
pub(crate) const fn refused_type(rtype: Type) -> bool {
    matches!(rtype.0, 0 | 3 | 4 | 39 | 41 | 128..=255 | 65535)
}

/// Whether a record may be stored in a zone.
fn storable(rdata: &Rdata) -> bool {
    if refused_type(rdata.rtype()) {
        return false;
    }
    match rdata {
        // An opaque payload for a type the codec structures would bypass the checks on that type, and one holding a
        // compression pointer or a bad layout could never be sent.
        Rdata::Unknown { rtype, data } => {
            !is_structured(*rtype) && check_opaque(*rtype, data).is_ok()
        }
        _ => true,
    }
}

/// Refuse a record that cannot be stored, or whose RDATA has no wire form.
fn check_rdata(rdata: &Rdata) -> Result<(), ZoneErrorKind> {
    if !storable(rdata) {
        return Err(ZoneErrorKind::InvalidType);
    }
    unwritable(rdata).map_or(Ok(()), |what| Err(ZoneErrorKind::BadRdata(what)))
}

/// Why the RDATA of a storable record has no wire form, if it has none.
fn unwritable(rdata: &Rdata) -> Option<&'static str> {
    match rdata {
        Rdata::Txt(strings) if strings.is_empty() => Some("TXT record with no character-strings"),
        Rdata::Txt(strings) if strings.iter().any(|s| s.len() > 255) => {
            Some("character-string longer than 255 octets")
        }
        Rdata::Names { rtype, names } => match names_arity(*rtype) {
            None => Some("not a type whose RDATA is names"),
            Some(n) if n != names.len() => Some("wrong number of names for the type"),
            Some(_) => None,
        },
        _ => None,
    }
}

/// Every ancestor of a loaded name, up to but excluding the origin, exists (RFC 4592 2.2.2).
///
/// Walks up from each owner and stops at the first ancestor already present: it was added with every ancestor above
/// it, or is an owner whose own turn comes. Fails, naming the owner being walked, when the zone would pass
/// [`MAX_NODES`].
fn add_empty_non_terminals(
    origin: &Name,
    nodes: &mut BTreeMap<Vec<u8>, Node>,
) -> Result<(), ZoneError> {
    let depth = origin.labels().count();
    let mut added: BTreeMap<Vec<u8>, Node> = BTreeMap::new();
    for node in nodes.values() {
        let owner = &node.name;
        let wire = owner.as_wire();
        let above = owner.labels().count().saturating_sub(depth + 1);
        let mut offset = 0usize;
        for _ in 0..above {
            // The ancestor is the wire form past the first label of the one before.
            let Some(&len) = wire.get(offset) else {
                break;
            };
            offset += 1 + usize::from(len);
            let Ok((ancestor, _)) = Name::decode(wire, offset, wire.len()) else {
                break;
            };
            let key = fold_key(&ancestor);
            if nodes.contains_key(&key) || added.contains_key(&key) {
                break;
            }
            if nodes.len() + added.len() >= MAX_NODES {
                return Err(ZoneError {
                    owner: owner.clone(),
                    rtype: node.sets.keys().next().copied().unwrap_or(Type::SOA),
                    kind: ZoneErrorKind::TooManyNodes,
                });
            }
            added.insert(
                key,
                Node {
                    name: ancestor,
                    sets: BTreeMap::new(),
                },
            );
        }
    }
    nodes.append(&mut added);
    Ok(())
}

fn fold_key(name: &Name) -> Vec<u8> {
    let mut buf = [0u8; MAX_NAME_LEN];
    fold(name, &mut buf).to_vec()
}

fn collect_warnings(
    origin: &Name,
    owner_warnings: Vec<ZoneWarning>,
    non_test_allowed: bool,
) -> Vec<ZoneWarning> {
    let mut out = Vec::new();
    if !non_test_allowed && !under_test_tld(origin) {
        out.push(ZoneWarning {
            owner: origin.clone(),
            kind: ZoneWarningKind::OriginOutsideTestTld,
        });
    }
    out.extend(owner_warnings);
    out
}

/// The label warnings of one owner, wildcard before unusual.
fn owner_warnings_of(owner: &Name, wildcards: bool) -> Vec<ZoneWarning> {
    let mut out = Vec::new();
    let mut wildcard = false;
    let mut unusual = false;
    for (i, label) in owner.labels().enumerate() {
        if label == b"*" {
            // With synthesis on, a leftmost `*` is a real wildcard owner and earns no warning.
            wildcard |= !(wildcards && i == 0);
        } else if !label
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_')
        {
            unusual = true;
        }
    }
    if wildcard {
        out.push(ZoneWarning {
            owner: owner.clone(),
            kind: ZoneWarningKind::WildcardLabel,
        });
    }
    if unusual {
        out.push(ZoneWarning {
            owner: owner.clone(),
            kind: ZoneWarningKind::UnusualLabel,
        });
    }
    out
}

/// The warnings of row `zone.ns-mx`, which need the finished zone: an apex NS (RFC 2181 6.1), and NS, MX and SRV
/// targets that are not aliases and have an address (RFC 2181 10.3, RFC 2782). A zone is judged alone, so a target
/// outside it is silent, and so is the root, which in a null MX (RFC 7505 3) or an SRV names no host.
fn warn_about_targets(mut zone: Zone) -> Zone {
    let mut out = Vec::new();
    if zone
        .node(&zone.origin)
        .is_none_or(|apex| apex.rrset(Type::NS).is_none())
    {
        out.push(ZoneWarning {
            owner: zone.origin.clone(),
            kind: ZoneWarningKind::MissingApexNs,
        });
    }
    let mut obuf = [0u8; MAX_NAME_LEN];
    let origin_key = fold(&zone.origin, &mut obuf);
    let root = Name::root();
    for node in zone.nodes.values() {
        for set in node.sets.values() {
            let mut done: BTreeSet<&Name> = BTreeSet::new();
            for rd in &set.rdata {
                let (Rdata::Ns(target)
                | Rdata::Mx {
                    exchange: target, ..
                }
                | Rdata::Srv { target, .. }) = rd
                else {
                    continue;
                };
                let mut tbuf = [0u8; MAX_NAME_LEN];
                if *target == root
                    || !is_at_or_below(fold(target, &mut tbuf), origin_key)
                    || !done.insert(target)
                {
                    continue;
                }
                // Below a cut the zone holds glue at most. It owes it for a delegation's own name servers (RFC 1035
                // 5.2); for any other target the child zone knows and this one does not.
                if zone
                    .delegation_for(target)
                    .is_some_and(|cut| set.rtype != Type::NS || cut.name != node.name)
                {
                    continue;
                }
                let found = zone
                    .node(target)
                    .or_else(|| zone.source_of_synthesis(target));
                let has = |t| found.is_some_and(|n| n.rrset(t).is_some());
                let rtype = set.rtype;
                let target = target.clone();
                let kind = if has(Type::CNAME) {
                    ZoneWarningKind::TargetIsAlias { rtype, target }
                } else if has(Type::A) || has(Type::AAAA) {
                    continue;
                } else {
                    ZoneWarningKind::TargetHasNoAddress { rtype, target }
                };
                out.push(ZoneWarning {
                    owner: node.name.clone(),
                    kind,
                });
            }
        }
    }
    zone.warnings.extend(out);
    zone
}

/// The loaded zones, keyed on the folded origin.
#[derive(Debug, Clone, Default)]
pub struct ZoneSet {
    /// Shared, so a clone of the set does not copy any zone.
    zones: BTreeMap<Vec<u8>, Arc<Zone>>,
}

/// Two zones with one origin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DuplicateOrigin(pub Name);

impl fmt::Display for DuplicateOrigin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "zone {} is loaded twice", self.0)
    }
}

impl std::error::Error for DuplicateOrigin {}

/// The result of [`ZoneSet::lookup`] (`zone.lookup`). It borrows from the set and allocates nothing.
#[derive(Debug, Clone, Copy)]
pub enum Lookup<'a> {
    /// No loaded zone of this class holds the name.
    OutOfZone,
    /// The name is at or below a zone cut of `zone`, which is not authoritative for it (RFC 1034 4.3.2 step 3b). DS at
    /// the cut itself is not referred: it is [`Lookup::Answer`] or [`Lookup::NoData`].
    Referral {
        /// The delegating zone.
        zone: &'a Zone,
        /// The cut: its name, its NS `RRset` and, if the child is signed, its DS `RRset`. The addresses of the name
        /// servers, glue or not, are under [`Zone::node`].
        cut: &'a Node,
    },
    /// The name does not exist in `zone`.
    NxDomain(&'a Zone),
    /// The name exists (possibly as an empty non-terminal) but has no `RRset` of the type and no CNAME.
    NoData(&'a Zone),
    /// The `RRset` of the asked type.
    Answer {
        /// The zone that holds it.
        zone: &'a Zone,
        /// The `RRset`.
        rrset: &'a RrSet,
    },
    /// The name holds a CNAME and the asked type is not CNAME: the caller adds it and continues at its target.
    Cname {
        /// The zone that holds it.
        zone: &'a Zone,
        /// The CNAME `RRset`.
        rrset: &'a RrSet,
    },
}

impl ZoneSet {
    /// An empty set.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Add a zone.
    ///
    /// # Errors
    /// [`DuplicateOrigin`] when a zone with the same origin (case-insensitively) is already loaded.
    pub fn insert(&mut self, zone: Zone) -> Result<(), DuplicateOrigin> {
        let mut buf = [0u8; MAX_NAME_LEN];
        let key = fold(zone.origin(), &mut buf).to_vec();
        match self.zones.entry(key) {
            Entry::Occupied(_) => Err(DuplicateOrigin(zone.origin)),
            Entry::Vacant(v) => {
                v.insert(Arc::new(zone));
                Ok(())
            }
        }
    }

    /// Put `zone` in the set, in place of the zone with the same origin (case-insensitively) if there is one, and give
    /// that one back. The other zones are left as they are.
    ///
    /// To change a set while other threads answer from it, clone the [`crate::server::Responder`] that holds it (the
    /// zones are shared, not copied), change the clone, and swap it in.
    pub fn replace(&mut self, zone: Zone) -> Option<Arc<Zone>> {
        let mut buf = [0u8; MAX_NAME_LEN];
        let key = fold(zone.origin(), &mut buf).to_vec();
        self.zones.insert(key, Arc::new(zone))
    }

    /// Take out the zone whose origin is `origin` (case-insensitively). A name below an origin removes nothing.
    pub fn remove(&mut self, origin: &Name) -> Option<Arc<Zone>> {
        let mut buf = [0u8; MAX_NAME_LEN];
        self.zones.remove(fold(origin, &mut buf))
    }

    /// Number of zones.
    #[must_use]
    pub fn len(&self) -> usize {
        self.zones.len()
    }

    /// Whether no zone is loaded.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.zones.is_empty()
    }

    /// The loaded zones, in folded origin order.
    pub fn zones(&self) -> impl Iterator<Item = &Zone> {
        self.zones.values().map(|zone| &**zone)
    }

    /// The zone that answers for `name`: the one whose origin is the nearest ancestor of `name` (or the name itself),
    /// except that a zone with delegation enabled keeps every name it has not delegated. A zone loaded below such a
    /// zone is consulted only when its origin is at or below one of that zone's cuts; otherwise it is passed over.
    ///
    /// The cut may be above the origin, as when a grandparent and a grandchild are loaded and the zone between them is
    /// not: the grandchild then answers, or its name servers would be referred back here for ever.
    #[must_use]
    pub fn find_zone(&self, name: &Name) -> Option<&Zone> {
        let mut buf = [0u8; MAX_NAME_LEN];
        self.find_folded(fold(name, &mut buf))
    }

    /// [`ZoneSet::find_zone`] on a folded name.
    fn find_folded(&self, folded: &[u8]) -> Option<&Zone> {
        let mut sbuf = [0usize; MAX_LABELS];
        let mut best: Option<&Zone> = None;
        // From the root down, each zone judged by the one that would answer without it.
        for &p in starts_of(folded, &mut sbuf).iter().rev() {
            let origin = folded.get(p..)?;
            let Some(zone) = self.zones.get(origin) else {
                continue;
            };
            if best.is_some_and(|above| above.delegation && above.cut_above(origin).is_none()) {
                continue;
            }
            best = Some(&**zone);
        }
        best
    }

    /// The zone that answers DS for the folded `name`, the origin of `child`. DS is on the parent's side of the cut
    /// (RFC 4035 3.1.4.1), so a delegating zone above answers it; otherwise, as before delegation, the child does.
    fn ds_zone<'a>(&'a self, folded: &[u8], child: &'a Zone) -> &'a Zone {
        let mut obuf = [0u8; MAX_NAME_LEN];
        if folded != fold(&child.origin, &mut obuf) {
            return child;
        }
        folded
            .first()
            .filter(|&&len| len != 0)
            .and_then(|&len| folded.get(1 + usize::from(len)..))
            .and_then(|above| self.find_folded(above))
            .filter(|above| above.delegation)
            .unwrap_or(child)
    }

    /// RFC 1034 4.3.2 steps 2 and 3 for one name: no recursion, no CNAME following. Wildcards synthesise only in a
    /// zone built with [`ZoneBuilder::enable_wildcards`]; the result then borrows the source of synthesis and the caller
    /// writes QNAME as the owner of the records.
    ///
    /// Only class IN is loaded, so any other `qclass` is [`Lookup::OutOfZone`]. `qtype` is matched literally: the
    /// meta types ANY and the transfer types match nothing here, and the responder handles them before it gets here.
    #[must_use]
    pub fn lookup(&self, qname: &Name, qtype: Type, qclass: Class) -> Lookup<'_> {
        if qclass != Class::IN {
            return Lookup::OutOfZone;
        }
        let mut buf = [0u8; MAX_NAME_LEN];
        let folded = fold(qname, &mut buf);
        let Some(mut zone) = self.find_folded(folded) else {
            return Lookup::OutOfZone;
        };
        if qtype == DS {
            zone = self.ds_zone(folded, zone);
        }
        // RFC 1034 4.3.2 step 3b: a match that would leave the authoritative data is a referral.
        if let Some(cut) = zone
            .cut_above(folded)
            .filter(|cut| !(qtype == DS && cut.name == *qname))
        {
            return Lookup::Referral { zone, cut };
        }
        // RFC 1034 4.3.2 step 3c, RFC 4592 3.3: a name that does not exist is answered from its source of synthesis
        // when wildcards are on. The caller owns the owner name, which is always QNAME.
        let Some(node) = zone.node(qname).or_else(|| zone.source_of_synthesis(qname)) else {
            return Lookup::NxDomain(zone);
        };
        if let Some(rrset) = node.sets.get(&qtype) {
            return Lookup::Answer { zone, rrset };
        }
        match node.sets.get(&Type::CNAME) {
            Some(rrset) => Lookup::Cname { zone, rrset },
            None => Lookup::NoData(zone),
        }
    }
}
