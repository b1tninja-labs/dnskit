//! NSEC proofs (RFC 4035 sections 3.1.3 and 5.4, RFC 6840 section 4, RFC 9824).

use core::cmp::Ordering;

use dnskit::wire::{Name, Type};

use super::{
    Context, DNAME, Denial, InvalidProof, NXNAME, NsecRecord, ProofKind, explain_dropped,
    is_bookkeeping, names, type_absent,
};
use crate::canonical::canonical_name_cmp;
use crate::records::types;

/// Whether an NSEC with `owner` and next name `next` covers `name`: whether `name` falls strictly between them in
/// canonical order (RFC 4034 section 6.1), where the last NSEC of a zone, whose next name is the apex, covers
/// everything after its owner (RFC 4034 section 4.1.1). A name equal to the owner or the next name is matched, not
/// covered.
///
/// This is the pure comparison. The proofs also refuse a record whose next name is not the zone apex when it does not
/// sort after its owner.
#[must_use]
pub fn nsec_covers(owner: &Name, next: &Name, name: &Name) -> bool {
    if canonical_name_cmp(owner, next) == Ordering::Less {
        canonical_name_cmp(owner, name) == Ordering::Less
            && canonical_name_cmp(name, next) == Ordering::Less
    } else {
        canonical_name_cmp(name, owner) == Ordering::Greater
            || canonical_name_cmp(name, next) == Ordering::Less
    }
}

/// Whether the record is from the parent side of a zone cut: NS set, SOA clear, below the zone (RFC 6840 section 4.1).
fn is_ancestor_delegation(zone: &Name, r: &NsecRecord) -> bool {
    let t = &r.rdata.types;
    t.contains(Type::NS) && !t.contains(Type::SOA) && r.owner != *zone
}

/// The records that can take part in a proof in `zone`, and whether any was set aside for its Labels field.
fn usable<'a>(ctx: &Context<'_>, recs: &[&'a NsecRecord]) -> (Vec<&'a NsecRecord>, bool) {
    let mut out = Vec::new();
    let mut dropped_labels = false;
    for &r in recs {
        let in_zone = names::is_at_or_below(&r.owner, ctx.zone)
            && names::is_at_or_below(&r.rdata.next, ctx.zone);
        // A chain runs upward through the zone and ends at the apex (RFC 4034 section 4.1.1).
        let ordered = canonical_name_cmp(&r.owner, &r.rdata.next) == Ordering::Less
            || r.rdata.next == *ctx.zone;
        if !(in_zone && ordered) {
            continue;
        }
        if usize::from(r.rrsig_labels) != names::labels_without_wildcard(&r.owner) {
            dropped_labels = true;
            continue;
        }
        out.push(r);
    }
    (out, dropped_labels)
}

struct Chain<'a> {
    zone: &'a Name,
    recs: Vec<&'a NsecRecord>,
}

impl<'a> Chain<'a> {
    fn matching(&self, name: &Name) -> Option<&'a NsecRecord> {
        self.recs.iter().copied().find(|r| r.owner == *name)
    }

    /// A record covering `name` that may be used to deny it: not from above a zone cut or a DNAME when `name` is below
    /// it (RFC 6840 section 4.1).
    fn covering(&self, name: &Name) -> Result<&'a NsecRecord, InvalidProof> {
        let mut refused = None;
        for r in self.recs.iter().copied() {
            if !nsec_covers(&r.owner, &r.rdata.next, name) {
                continue;
            }
            if names::is_proper_subdomain(name, &r.owner) {
                if is_ancestor_delegation(self.zone, r) {
                    refused.get_or_insert(InvalidProof::AncestorDelegation);
                    continue;
                }
                if r.rdata.types.contains(DNAME) {
                    refused.get_or_insert(InvalidProof::DnameAbove);
                    continue;
                }
            }
            return Ok(r);
        }
        Err(refused.unwrap_or(InvalidProof::NotCovered))
    }

    /// The record at the name itself: a no data answer, or the delegation check for DS.
    fn no_data(&self, m: &NsecRecord, qtype: Type) -> Denial {
        let t = &m.rdata.types;
        if qtype == types::DS {
            if t.contains(Type::SOA) {
                return Denial::Invalid(InvalidProof::DsFromChild);
            }
        } else if is_ancestor_delegation(self.zone, m) {
            return Denial::Invalid(InvalidProof::AncestorDelegation);
        }
        if t.contains(Type::CNAME) {
            return Denial::Invalid(InvalidProof::CnamePresent);
        }
        if !type_absent(t, qtype) {
            return Denial::Invalid(InvalidProof::TypePresent);
        }
        if qtype == types::DS {
            return Denial::Proven(if t.contains(Type::NS) {
                ProofKind::InsecureDelegation
            } else {
                ProofKind::NoDelegation
            });
        }
        Denial::Proven(if t.contains(NXNAME) {
            ProofKind::CompactNxName
        } else if t.types().into_iter().all(is_bookkeeping) {
            ProofKind::NoDataEmptyNonTerminal
        } else {
            ProofKind::NoData
        })
    }

    fn prove(&self, qname: &Name, qtype: Type) -> Denial {
        if let Some(m) = self.matching(qname) {
            return self.no_data(m, qtype);
        }
        let c = match self.covering(qname) {
            Ok(c) => c,
            Err(e) => return Denial::Invalid(e),
        };
        // The next name is below the name, so the name exists only as an empty non-terminal (RFC 4035 section
        // 3.1.3.2).
        if names::is_proper_subdomain(&c.rdata.next, qname) {
            return Denial::Proven(ProofKind::NoDataEmptyNonTerminal);
        }
        // The closest encloser is the longer of the ancestors the name shares with the two ends of the gap.
        let shared = names::common_suffix_len(qname, &c.owner)
            .max(names::common_suffix_len(qname, &c.rdata.next));
        let closest_encloser = names::rightmost(qname, shared);
        let Some(wildcard) = names::wildcard_below(&closest_encloser) else {
            return Denial::Invalid(InvalidProof::NoWildcardDenial);
        };
        if let Some(w) = self.matching(&wildcard) {
            let t = &w.rdata.types;
            if t.contains(Type::CNAME) {
                return Denial::Invalid(InvalidProof::CnamePresent);
            }
            if !type_absent(t, qtype) {
                return Denial::Invalid(InvalidProof::WildcardExists);
            }
            return Denial::Proven(ProofKind::WildcardNoData);
        }
        match self.covering(&wildcard) {
            Ok(_) => Denial::Proven(ProofKind::NxDomain),
            Err(InvalidProof::NotCovered) => Denial::Invalid(InvalidProof::NoWildcardDenial),
            Err(e) => Denial::Invalid(e),
        }
    }

    /// The next closer name of a wildcard expansion does not exist.
    fn next_closer_absent(&self, next_closer: &Name) -> Denial {
        if self.matching(next_closer).is_some() {
            return Denial::Invalid(InvalidProof::NameExists);
        }
        match self.covering(next_closer) {
            Ok(c) if names::is_proper_subdomain(&c.rdata.next, next_closer) => {
                Denial::Invalid(InvalidProof::NameExists)
            }
            Ok(_) => Denial::Proven(ProofKind::WildcardAnswer),
            Err(e) => Denial::Invalid(e),
        }
    }
}

/// The proof for a name and type from NSEC records.
pub(super) fn denial(ctx: &Context<'_>, recs: &[&NsecRecord], qname: &Name, qtype: Type) -> Denial {
    let (recs, dropped) = usable(ctx, recs);
    if recs.is_empty() {
        return explain_dropped(Denial::Invalid(InvalidProof::NoUsableRecords), dropped);
    }
    let chain = Chain {
        zone: ctx.zone,
        recs,
    };
    explain_dropped(chain.prove(qname, qtype), dropped)
}

/// The proof that a wildcard expansion had no closer name, from NSEC records.
pub(super) fn answer(ctx: &Context<'_>, recs: &[&NsecRecord], next_closer: &Name) -> Denial {
    let (recs, dropped) = usable(ctx, recs);
    if recs.is_empty() {
        return explain_dropped(Denial::Invalid(InvalidProof::NoUsableRecords), dropped);
    }
    let chain = Chain {
        zone: ctx.zone,
        recs,
    };
    explain_dropped(chain.next_closer_absent(next_closer), dropped)
}
