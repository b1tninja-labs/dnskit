//! NSEC3: the hash of a name, the base32hex form of a hash, and the ring of hashed owner names (RFC 5155 sections 1.3,
//! 3 and 5, with verified erratum 3544).

use crate::wire::{Name, Type};
use cryptokit::sha1;

use super::{
    Context, DNAME, Denial, InvalidProof, Nsec3Record, ProofKind, explain_dropped, name_verdict,
    names, type_absent,
};
use crate::dnssec::records::types;

/// The only hash algorithm RFC 5155 defines: SHA-1 (section 11).
pub const SHA1: u8 = 1;
/// The length of a SHA-1 hash in octets.
pub const SHA1_LEN: usize = 20;

/// The NSEC3 hash of `name`, `IH(salt, name, iterations)` of RFC 5155 section 5: SHA-1 of the name's canonical wire
/// form (fully expanded, uppercase ASCII folded to lowercase, a wildcard left as `*`) and the salt, then `iterations`
/// more rounds of SHA-1 over the previous hash and the salt.
///
/// Returns `None` for a hash algorithm other than 1 (RFC 5155 section 8.1: a validator ignores those). The cost is
/// `iterations + 1` SHA-1 invocations, up to 65536; the proof functions bound it with
/// [`crate::dnssec::denial::DenialConfig`], this one does not.
#[must_use]
pub fn nsec3_hash(
    name: &Name,
    hash_algorithm: u8,
    iterations: u16,
    salt: &[u8],
) -> Option<[u8; SHA1_LEN]> {
    if hash_algorithm != SHA1 {
        return None;
    }
    // The label length octets are at most 63, so folding the whole wire form folds only letters.
    let mut buf = name.as_wire().to_ascii_lowercase();
    buf.extend_from_slice(salt);
    let mut digest = sha1::sha1(&buf);
    for _ in 0..iterations {
        buf.clear();
        buf.extend_from_slice(&digest);
        buf.extend_from_slice(salt);
        digest = sha1::sha1(&buf);
    }
    Some(digest)
}

const ALPHABET: &[u8; 32] = b"0123456789abcdefghijklmnopqrstuv";

/// Encode `bytes` in base32hex (RFC 4648 section 7), lowercase and without padding: the form of the first label of an
/// NSEC3 owner name. RFC 5155 says "base32" where it means this alphabet (verified erratum 3544); the hash order is the
/// order of these strings only for this alphabet.
#[must_use]
pub fn base32hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity((bytes.len() * 8).div_ceil(5));
    let (mut acc, mut bits) = (0u32, 0u32);
    for &b in bytes {
        acc = (acc << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(ALPHABET[((acc >> bits) & 31) as usize]));
        }
    }
    if bits > 0 {
        out.push(char::from(ALPHABET[((acc << (5 - bits)) & 31) as usize]));
    }
    out
}

/// Decode base32hex without padding, in either case. `None` for a character outside the alphabet, for padding, and for a
/// length that no whole number of octets encodes (the bits left over must be zero).
#[must_use]
pub fn base32hex_decode(text: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() * 5 / 8);
    let (mut acc, mut bits) = (0u32, 0u32);
    for &c in text {
        let v = match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'v' => c - b'a' + 10,
            b'A'..=b'V' => c - b'A' + 10,
            _ => return None,
        };
        acc = (acc << 5) | u32::from(v);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((acc >> bits) & 0xff).ok()?);
        }
    }
    (bits < 5 && acc & ((1 << bits) - 1) == 0).then_some(out)
}

/// Whether an NSEC3 record with hashed owner name `owner` and next hashed owner name `next` covers `hash`: whether
/// `hash` falls strictly between them in hash order, the numeric order with the first octet most significant
/// (RFC 5155 section 1.3). The last record of the ring has the first one's hash as `next`, which sorts before it, and
/// covers everything after `owner` and before `next`; a ring of one record covers every hash but its own. A hash equal
/// to `owner` is matched, not covered, and one equal to `next` is the next record's.
///
/// The three must be the same length for the answer to mean anything; unequal lengths cover nothing.
#[must_use]
pub fn nsec3_covers(owner: &[u8], next: &[u8], hash: &[u8]) -> bool {
    if owner.len() != next.len() || owner.len() != hash.len() {
        return false;
    }
    if owner < next {
        owner < hash && hash < next
    } else {
        hash > owner || hash < next
    }
}

/// Whether `owner` is one label below `zone`, the place an NSEC3 record sits (RFC 5155 section 3).
pub(super) fn is_nsec3_owner(owner: &Name, zone: &Name) -> bool {
    names::label_count(owner) == names::label_count(zone) + 1 && names::is_at_or_below(owner, zone)
}

/// The hash in the first label of an NSEC3 owner name, when the owner is one label below `zone` and the label is
/// base32hex of the right length for SHA-1.
fn owner_hash(owner: &Name, zone: &Name) -> Option<[u8; SHA1_LEN]> {
    if !is_nsec3_owner(owner, zone) {
        return None;
    }
    let label = owner.labels().next()?;
    base32hex_decode(label)?.try_into().ok()
}

/// A usable NSEC3 record with its two hashes decoded.
struct Link<'a> {
    rec: &'a Nsec3Record,
    owner: [u8; SHA1_LEN],
    next: [u8; SHA1_LEN],
}

/// The NSEC3 records of one proof, the parameters they share, and what is left of the hash budget.
struct Ring<'a> {
    zone: &'a Name,
    links: Vec<Link<'a>>,
    iterations: u16,
    salt: &'a [u8],
    budget: u32,
    hashed: Vec<(Vec<u8>, [u8; SHA1_LEN])>,
    /// The limit the iteration count is over, when it is: the proof is still checked, and what it proves is Insecure.
    over_limit: Option<u16>,
    /// The response is a name error that must show the wildcard record even under Opt-Out.
    name_error: bool,
}

/// What the closest encloser proof of RFC 5155 section 8.3 found.
struct Closest {
    /// The closest (provable) encloser.
    name: Name,
    /// Whether the record covering the next closer name has the Opt-Out flag.
    opt_out: bool,
}

impl<'a> Ring<'a> {
    /// Choose the records that can take part (RFC 5155 sections 8.1 and 8.2), and check the parameters they share
    /// against the limits before anything is hashed (RFC 9276 section 3.2).
    fn new(ctx: &Context<'a>, recs: &[&'a Nsec3Record]) -> Result<Self, Denial> {
        let mut links = Vec::new();
        let (mut dropped_labels, mut unknown_algorithm) = (false, false);
        for &r in recs {
            let d = &r.rdata;
            if d.hash_algorithm != SHA1 {
                unknown_algorithm = true;
                continue;
            }
            // A flags value other than 0 and 1 is ignored (RFC 5155 section 8.2).
            if d.flags > 1 {
                continue;
            }
            let Some(owner) = owner_hash(&r.owner, ctx.zone) else {
                continue;
            };
            let Ok(next) = <[u8; SHA1_LEN]>::try_from(d.next_hashed.as_slice()) else {
                continue;
            };
            if usize::from(r.rrsig_labels) != names::label_count(&r.owner) {
                dropped_labels = true;
                continue;
            }
            links.push(Link {
                rec: r,
                owner,
                next,
            });
        }
        // The verdict must not depend on the order the records came in: the first record to match or cover is chosen
        // from a fixed order (hashes, then flags and type bits) and not from the response.
        links.sort_by_cached_key(|l| {
            (
                l.owner,
                l.next,
                l.rec.rdata.flags,
                l.rec
                    .rdata
                    .types
                    .types()
                    .iter()
                    .map(|t| t.0)
                    .collect::<Vec<_>>(),
            )
        });
        let Some(first) = links.first() else {
            return Err(explain_dropped(
                Denial::Invalid(if unknown_algorithm && !dropped_labels {
                    InvalidProof::UnknownHashAlgorithm
                } else {
                    InvalidProof::NoUsableRecords
                }),
                dropped_labels,
            ));
        };
        let (iterations, salt) = (first.rec.rdata.iterations, first.rec.rdata.salt.as_slice());
        if links
            .iter()
            .any(|l| l.rec.rdata.iterations != iterations || l.rec.rdata.salt != salt)
        {
            return Err(Denial::Invalid(InvalidProof::MixedNsec3Parameters));
        }
        // RFC 9276 section 3.2 allows an insecure answer, once the signature has verified, for iterations above any
        // local limit. It does not say that any signed NSEC3 record of the zone stands for a proof, so a count over the
        // limit is still checked, within the hash budget, and only a proof that holds is Insecure: otherwise a
        // resolver could take the DS of a secure delegation away and send an unrelated record of a zone with a high
        // count to make it Insecure (RFC 5155 section 8, RFC 9276 section 4). When not even one name can be hashed
        // within the budget there is nothing to check with, and the answer is Insecure at once.
        let over_limit =
            (iterations > ctx.cfg.max_nsec3_iterations).then_some(ctx.cfg.max_nsec3_iterations);
        if over_limit.is_some() && u32::from(iterations) + 1 > ctx.cfg.hash_budget {
            return Err(Denial::IterationsTooHigh {
                iterations,
                limit: ctx.cfg.max_nsec3_iterations,
            });
        }
        Ok(Self {
            zone: ctx.zone,
            links,
            iterations,
            salt,
            budget: ctx.cfg.hash_budget,
            hashed: Vec::new(),
            over_limit,
            name_error: ctx.name_error,
        })
    }

    /// `denial`, or Insecure for the iteration count when the proof holds and the count is over the limit. A proof
    /// that does not hold stays what it is: Bogus.
    ///
    /// For a DS question (`ds_question`) a proof that the name is no delegation (`NoDelegation`, `NxDomain`,
    /// `NoDataEmptyNonTerminal`, `WildcardNoData`) stays what it is, because it is not an insecure answer at all: it says
    /// there is no cut at the name, so data without signatures there is Bogus (RFC 4035 section 5, RFC 6840 section 4.4).
    /// Only a proof of a delegation without a DS (`InsecureDelegation`, or an Opt-Out span) is Insecure for the count, as
    /// RFC 9276 section 3.2 allows.
    fn judge(&self, denial: Denial, ds_question: bool) -> Denial {
        match (self.over_limit, denial) {
            (
                Some(_),
                denial @ Denial::Proven(
                    ProofKind::NoDelegation
                    | ProofKind::NxDomain
                    | ProofKind::NoDataEmptyNonTerminal
                    | ProofKind::WildcardNoData,
                ),
            ) if ds_question => denial,
            (Some(limit), Denial::Proven(_) | Denial::OptOut(_)) => Denial::IterationsTooHigh {
                iterations: self.iterations,
                limit,
            },
            (_, other) => other,
        }
    }

    /// The hash of `name` under the records' parameters, paid for out of the budget once per name.
    fn hash(&mut self, name: &Name) -> Result<[u8; SHA1_LEN], InvalidProof> {
        let key = name.as_wire().to_ascii_lowercase();
        if let Some((_, h)) = self.hashed.iter().find(|(k, _)| *k == key) {
            return Ok(*h);
        }
        let cost = u32::from(self.iterations) + 1;
        self.budget = self
            .budget
            .checked_sub(cost)
            .ok_or(InvalidProof::HashBudget)?;
        let h =
            nsec3_hash(name, SHA1, self.iterations, self.salt).ok_or(InvalidProof::HashBudget)?;
        self.hashed.push((key, h));
        Ok(h)
    }

    fn matching(&self, hash: &[u8; SHA1_LEN]) -> Option<&Link<'a>> {
        self.links.iter().find(|l| l.owner == *hash)
    }

    /// The record covering `hash`. When several do (overlapping chains) the one with the Opt-Out flag is taken, the
    /// weaker claim, so that the verdict is the same whichever came first (RFC 5155 section 6, 9.2: Opt-Out is never
    /// Secure).
    fn covering(&self, hash: &[u8; SHA1_LEN]) -> Option<&Link<'a>> {
        self.covering_position(hash).map(|i| &self.links[i])
    }

    fn covering_position(&self, hash: &[u8; SHA1_LEN]) -> Option<usize> {
        let mut covers = self
            .links
            .iter()
            .enumerate()
            .filter(|(_, l)| nsec3_covers(&l.owner, &l.next, hash));
        let first = covers.next()?;
        if first.1.rec.rdata.opt_out() {
            return Some(first.0);
        }
        Some(
            covers
                .find(|(_, l)| l.rec.rdata.opt_out())
                .map_or(first.0, |(i, _)| i),
        )
    }

    /// The closest encloser proof of RFC 5155 section 8.3 for a name with no record of its own: walk up from the name
    /// to the first ancestor that has a record, which counts only if the name one label longer is covered.
    fn closest_encloser(&mut self, qname: &Name) -> Result<Closest, InvalidProof> {
        let zone_labels = names::label_count(self.zone);
        let mut sname = qname.clone();
        // The record covering the previous, longer name: the flag of section 8.3.
        let mut covered_below: Option<usize> = None;
        let found = loop {
            let h = self.hash(&sname)?;
            let matched = self.links.iter().position(|l| l.owner == h);
            let cover = self.covering_position(&h);
            if let Some(m) = matched {
                break covered_below
                    .map(|c| (m, c))
                    .ok_or(InvalidProof::NextCloserNotCovered)?;
            }
            if names::label_count(&sname) <= zone_labels {
                return Err(InvalidProof::NoClosestEncloser);
            }
            covered_below = cover;
            sname = names::parent(&sname).ok_or(InvalidProof::NoClosestEncloser)?;
        };
        let (m, c) = found;
        let matched = &self.links[m];
        // The record must be the zone's own, not a parent-side one an attacker reuses (RFC 5155 section 8.3).
        let t = &matched.rec.rdata.types;
        if t.contains(DNAME) {
            return Err(InvalidProof::DnameAbove);
        }
        if t.contains(Type::NS) && !t.contains(Type::SOA) {
            return Err(InvalidProof::AncestorDelegation);
        }
        Ok(Closest {
            name: sname,
            opt_out: self.links[c].rec.rdata.opt_out(),
        })
    }

    fn prove(&mut self, qname: &Name, qtype: Type) -> Result<Denial, InvalidProof> {
        let h = self.hash(qname)?;
        if let Some(m) = self.matching(&h) {
            return Ok(name_verdict(
                &m.rec.rdata.types,
                qtype,
                *qname == *self.zone,
            ));
        }
        let Closest {
            name: ce_name,
            opt_out,
        } = self.closest_encloser(qname)?;
        // RFC 5155 section 8.6: a DS that no record matches is proved absent by an Opt-Out span over the next closer
        // name, which may hold an insecure delegation.
        if qtype == types::DS && opt_out {
            return Ok(Denial::OptOut(ProofKind::InsecureDelegation));
        }
        let Some(wildcard) = names::wildcard_below(&ce_name) else {
            return Ok(Denial::Invalid(InvalidProof::NoWildcardDenial));
        };
        let hw = self.hash(&wildcard)?;
        let wrap = |kind: ProofKind| {
            if opt_out {
                Denial::OptOut(kind)
            } else {
                Denial::Proven(kind)
            }
        };
        if let Some(w) = self.matching(&hw) {
            let t = &w.rec.rdata.types;
            return Ok(if t.contains(Type::CNAME) {
                Denial::Invalid(InvalidProof::CnamePresent)
            } else if !type_absent(t, qtype) {
                Denial::Invalid(InvalidProof::WildcardExists)
            } else {
                wrap(ProofKind::WildcardNoData)
            });
        }
        if self.covering(&hw).is_some() {
            return Ok(wrap(ProofKind::NxDomain));
        }
        // Erratum 3441 of RFC 5155 (7.2.3, 8.5): the no data answer for an empty non-terminal below an insecure
        // delegation carries the closest provable encloser proof, with no wildcard record, and the Opt-Out flag on the
        // cover. A name error is not that case: section 8.4 has its validator verify the wildcard record.
        Ok(if opt_out && !self.name_error {
            Denial::OptOut(ProofKind::NoData)
        } else {
            Denial::Invalid(InvalidProof::NoWildcardDenial)
        })
    }

    /// RFC 5155 section 8.8: the next closer name of a wildcard expansion is covered.
    fn answer(&mut self, next_closer: &Name) -> Result<Denial, InvalidProof> {
        let h = self.hash(next_closer)?;
        if self.matching(&h).is_some() {
            return Ok(Denial::Invalid(InvalidProof::NameExists));
        }
        Ok(match self.covering(&h) {
            Some(c) if c.rec.rdata.opt_out() => Denial::OptOut(ProofKind::WildcardAnswer),
            Some(_) => Denial::Proven(ProofKind::WildcardAnswer),
            None => Denial::Invalid(InvalidProof::NotCovered),
        })
    }
}

/// The proof for a name and type from NSEC3 records.
pub(super) fn denial(
    ctx: &Context<'_>,
    recs: &[&Nsec3Record],
    qname: &Name,
    qtype: Type,
) -> Denial {
    match Ring::new(ctx, recs) {
        // The absence of a DS decides whether a secure child stays secure: when it cannot be checked it is refused
        // (RFC 9276 section 3.2 allows SERVFAIL), not taken as Insecure.
        Err(Denial::IterationsTooHigh { .. }) if qtype == types::DS => {
            Denial::Invalid(InvalidProof::HashBudget)
        }
        // Nothing can be hashed, so the records cannot be tied to the name. At the apex that is all right: no other
        // zone holds it, and the signature has verified (RFC 9276 3.2). Below it a delegation could be hiding a Secure
        // child, and any signed NSEC3 record of the zone would stand for the denial (RFC 5155 8).
        Err(Denial::IterationsTooHigh { .. }) if qname != ctx.zone => {
            Denial::Invalid(InvalidProof::UnaffordableBelowApex)
        }
        Err(d) => d,
        Ok(mut ring) => {
            let proof = ring.prove(qname, qtype).unwrap_or_else(Denial::Invalid);
            ring.judge(proof, qtype == types::DS)
        }
    }
}

/// The proof that a wildcard expansion had no closer name, from NSEC3 records.
pub(super) fn answer(ctx: &Context<'_>, recs: &[&Nsec3Record], next_closer: &Name) -> Denial {
    match Ring::new(ctx, recs) {
        // A wildcard expansion is below the apex by construction: see `denial`.
        Err(Denial::IterationsTooHigh { .. }) => {
            Denial::Invalid(InvalidProof::UnaffordableBelowApex)
        }
        Err(d) => d,
        Ok(mut ring) => {
            let proof = ring.answer(next_closer).unwrap_or_else(Denial::Invalid);
            ring.judge(proof, false)
        }
    }
}
