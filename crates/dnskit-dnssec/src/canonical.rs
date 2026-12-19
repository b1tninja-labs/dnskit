//! The canonical form of names, records and RRsets, and the data an RRSIG signs (RFC 4034 6, RFC 4035 5.3.2, with
//! RFC 6840 5.1 and RFC 3597 7).
//!
//! The canonical form of a record is its wire form with every name written out in full, the owner name in lowercase,
//! the names inside the RDATA of the types RFC 3597 7 lists in lowercase too, and the TTL set to the original TTL of
//! the covering RRSIG. The types whose RDATA names are lowercased are: NS, MD, MF, CNAME, SOA, MB, MG, MR, PTR, MINFO,
//! MX, RP, AFSDB, RT, SIG, PX, NXT, NAPTR, KX, SRV, DNAME and A6 (HINFO appears in RFC 4034 6.2 and RFC 3597 7 but holds
//! no name, RFC 6840 5.1), and RRSIG (RFC 6840 5.1: its signer's name is lowercased). The next name of an NSEC is **not**
//! lowercased (RFC 6840 5.1, which corrects RFC 4034 6.2). RFC 4034 6.2 is also corrected by verified erratum 1062, which
//! points at RFC 3597 7: no other type gets its names lowercased. Types this crate has no layout for are taken as opaque.

use core::cmp::Ordering;
use core::fmt;

use dnskit::wire::{Class, Name, Rdata, Record, Type};

use crate::records::Rrsig;

/// RFC 4034 6.1 canonical order of two names.
///
/// Labels are compared from the rightmost (the most significant), each as an unsigned octet string with `A` to `Z`
/// folded to lowercase, and a label that is a prefix of another sorts first; a name that runs out of labels sorts
/// first. This is the only place the crate orders names. `dnskit::wire::Name::canonical_cmp` is being added to
/// `dnskit` and is to replace the body of this function, a one-line change.
#[must_use]
pub fn canonical_name_cmp(a: &Name, b: &Name) -> Ordering {
    // Vectors compare element by element and a prefix sorts first, which is the order of RFC 4034 6.1 at both levels.
    fn key(n: &Name) -> Vec<Vec<u8>> {
        let mut labels: Vec<Vec<u8>> = n.labels().map(<[u8]>::to_ascii_lowercase).collect();
        labels.reverse();
        labels
    }
    key(a).cmp(&key(b))
}

/// Why a record or an RRset has no canonical form.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum CanonicalError {
    /// No records.
    Empty,
    /// The records do not share one owner name, class and type.
    Mixed,
    /// The RRSIG's Type Covered is not the type of the records.
    TypeCovered,
    /// The RRSIG's Labels field is more than the number of labels in the owner name (RFC 4035 5.3.2).
    LabelsExceedOwner,
    /// An OPT record, a pseudo-record that is not data of a zone.
    PseudoRecord,
    /// RDATA of this type that does not have the layout its type defines.
    MalformedRdata(Type),
    /// Canonical RDATA over 65535 octets.
    RdataTooLong,
}

impl fmt::Display for CanonicalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("an RRset with no records"),
            Self::Mixed => f.write_str("records that do not share an owner name, class and type"),
            Self::TypeCovered => f.write_str("the RRSIG covers another type"),
            Self::LabelsExceedOwner => {
                f.write_str("the RRSIG's Labels field exceeds the owner name's labels")
            }
            Self::PseudoRecord => f.write_str("an OPT record has no canonical form"),
            Self::MalformedRdata(t) => write!(f, "RDATA of type {} with the wrong layout", t.0),
            Self::RdataTooLong => f.write_str("canonical RDATA over 65535 octets"),
        }
    }
}

impl std::error::Error for CanonicalError {}

/// One field of the RDATA of a type that holds names.
#[derive(Clone, Copy)]
enum Field {
    Octets(usize),
    Name,
    CharString,
    /// An A6 address suffix and prefix name (RFC 2874 3.1.1), told by the prefix length octet.
    A6,
    Rest,
}

/// The layout of the types whose RDATA names are lowercased (RFC 3597 7, RFC 6840 5.1), by type number. SRV is here
/// for opaque input; `dnskit` reads it into a variant of its own.
fn layout(rtype: Type) -> Option<&'static [Field]> {
    use Field::{A6, CharString, Name, Octets, Rest};
    Some(match rtype.0 {
        // NS, MD, MF, CNAME, MB, MG, MR, PTR, DNAME
        2..=5 | 7..=9 | 12 | 39 => &[Name],
        // SOA
        6 => &[Name, Name, Octets(20)],
        // MINFO, RP
        14 | 17 => &[Name, Name],
        // MX, AFSDB, RT, KX
        15 | 18 | 21 | 36 => &[Octets(2), Name],
        // SIG, RRSIG: the 18 octets before the signer's name, the name, the signature.
        24 | 46 => &[Octets(18), Name, Rest],
        // PX
        26 => &[Octets(2), Name, Name],
        // NXT
        30 => &[Name, Rest],
        // SRV
        33 => &[Octets(6), Name],
        // NAPTR
        35 => &[Octets(4), CharString, CharString, CharString, Name],
        // A6
        38 => &[A6],
        _ => return None,
    })
}

/// The length of the name written out at the start of `buf`, if there is one.
fn name_len(buf: &[u8]) -> Option<usize> {
    let mut pos = 0;
    loop {
        let len = usize::from(*buf.get(pos)?);
        pos += 1;
        if len == 0 {
            return Some(pos);
        }
        if len > 63 {
            return None;
        }
        pos += len;
    }
}

/// Lowercase the names inside `rdata`, which is in wire form, of type `rtype`.
fn lowercase_names(rtype: Type, rdata: &mut [u8]) -> Result<(), CanonicalError> {
    let Some(fields) = layout(rtype) else {
        return Ok(());
    };
    let bad = CanonicalError::MalformedRdata(rtype);
    let mut pos = 0;
    for &field in fields {
        match field {
            Field::Octets(n) => pos += n,
            Field::CharString => pos += 1 + usize::from(*rdata.get(pos).ok_or(bad.clone())?),
            Field::Name => {
                let n = name_len(rdata.get(pos..).ok_or(bad.clone())?).ok_or(bad.clone())?;
                rdata[pos..pos + n].make_ascii_lowercase();
                pos += n;
            }
            Field::A6 => {
                let prefix = usize::from(*rdata.get(pos).ok_or(bad.clone())?);
                if prefix > 128 {
                    return Err(bad);
                }
                pos += 1 + (128 - prefix).div_ceil(8);
                if prefix > 0 {
                    let n = name_len(rdata.get(pos..).ok_or(bad.clone())?).ok_or(bad.clone())?;
                    rdata[pos..pos + n].make_ascii_lowercase();
                    pos += n;
                }
            }
            Field::Rest => pos = rdata.len(),
        }
        if pos > rdata.len() {
            return Err(bad);
        }
    }
    if pos == rdata.len() { Ok(()) } else { Err(bad) }
}

/// The RDATA of a variant `dnskit` has a structure for, in wire form with every name written out and as it came.
fn wire_rdata(rdata: &Rdata) -> Result<Vec<u8>, CanonicalError> {
    let mut out = Vec::new();
    match rdata {
        Rdata::A(a) => out.extend_from_slice(&a.octets()),
        Rdata::Aaaa(a) => out.extend_from_slice(&a.octets()),
        Rdata::Ns(n) | Rdata::Cname(n) | Rdata::Ptr(n) => out.extend_from_slice(n.as_wire()),
        Rdata::Mx {
            preference,
            exchange,
        } => {
            out.extend_from_slice(&preference.to_be_bytes());
            out.extend_from_slice(exchange.as_wire());
        }
        Rdata::Soa(s) => {
            out.extend_from_slice(s.mname.as_wire());
            out.extend_from_slice(s.rname.as_wire());
            for v in [s.serial, s.refresh, s.retry, s.expire, s.minimum] {
                out.extend_from_slice(&v.to_be_bytes());
            }
        }
        Rdata::Txt(strings) => {
            for s in strings {
                let len =
                    u8::try_from(s.len()).map_err(|_| CanonicalError::MalformedRdata(Type::TXT))?;
                out.push(len);
                out.extend_from_slice(s);
            }
        }
        Rdata::Srv {
            priority,
            weight,
            port,
            target,
        } => {
            for v in [priority, weight, port] {
                out.extend_from_slice(&v.to_be_bytes());
            }
            out.extend_from_slice(target.as_wire());
        }
        Rdata::Tlsa {
            usage,
            selector,
            matching,
            data,
        } => {
            out.extend_from_slice(&[*usage, *selector, *matching]);
            out.extend_from_slice(data);
        }
        Rdata::Names { names, .. } => {
            for n in names {
                out.extend_from_slice(n.as_wire());
            }
        }
        Rdata::Opt(_) => return Err(CanonicalError::PseudoRecord),
        Rdata::Unknown { data, .. } => out.extend_from_slice(data),
    }
    Ok(out)
}

/// The canonical RDATA of a record (RFC 4034 6.2): names written out and, for the types listed in the module
/// documentation, lowercase.
///
/// # Errors
/// [`CanonicalError::PseudoRecord`] for OPT; [`CanonicalError::MalformedRdata`] for opaque RDATA of a type with a
/// layout that does not follow it; [`CanonicalError::RdataTooLong`].
pub fn canonical_rdata(rdata: &Rdata) -> Result<Vec<u8>, CanonicalError> {
    let mut out = wire_rdata(rdata)?;
    lowercase_names(rdata.rtype(), &mut out)?;
    if out.len() > usize::from(u16::MAX) {
        return Err(CanonicalError::RdataTooLong);
    }
    Ok(out)
}

/// The owner name an RRSIG with `labels` signed, for an RRset seen at `owner` (RFC 4035 5.3.2): the owner itself when
/// the label counts are equal, `*.` and the rightmost `labels` labels when the RRSIG has fewer (wildcard expansion).
/// Lowercase, in wire form.
///
/// # Errors
/// [`CanonicalError::LabelsExceedOwner`] when `labels` is more than the owner's label count.
pub fn signing_owner(owner: &Name, labels: u8) -> Result<Vec<u8>, CanonicalError> {
    let count = owner.labels().count();
    let labels = usize::from(labels);
    if labels > count {
        return Err(CanonicalError::LabelsExceedOwner);
    }
    let wire = owner.as_wire();
    let mut out = Vec::with_capacity(wire.len() + 2);
    let mut start = 0;
    if labels < count {
        out.extend_from_slice(&[1, b'*']);
        for _ in 0..count - labels {
            start += 1 + usize::from(wire[start]);
        }
    }
    out.extend_from_slice(&wire[start..]);
    out.make_ascii_lowercase();
    Ok(out)
}

/// An RRset in canonical form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalRrset {
    /// The owner name as the records have it, lowercase, in wire form.
    pub owner: Vec<u8>,
    /// The owner name as the records have it, case kept.
    pub owner_name: Name,
    /// The type.
    pub rtype: Type,
    /// The class.
    pub class: Class,
    /// The canonical RDATA of each record, sorted as unsigned octet strings with the absence of an octet sorting
    /// before a zero octet, and with duplicates removed (RFC 4034 6.3).
    pub rdata: Vec<Vec<u8>>,
}

/// Put `records` in canonical order: all must share an owner name (case aside), class and type.
///
/// RFC 4034 6.3 calls a duplicate record a protocol error that an implementation may repair by dropping all but one;
/// this function does, and so a record that differs from another only in the case of a name it holds counts as the
/// same.
///
/// # Errors
/// [`CanonicalError::Empty`], [`CanonicalError::Mixed`], and those of [`canonical_rdata`].
pub fn canonical_rrset(records: &[Record]) -> Result<CanonicalRrset, CanonicalError> {
    let first = records.first().ok_or(CanonicalError::Empty)?;
    let (rtype, class) = (first.rtype(), first.class);
    let mut rdata = Vec::with_capacity(records.len());
    for r in records {
        if r.name != first.name || r.class != class || r.rtype() != rtype {
            return Err(CanonicalError::Mixed);
        }
        rdata.push(canonical_rdata(&r.rdata)?);
    }
    rdata.sort();
    rdata.dedup();
    Ok(CanonicalRrset {
        owner: first.name.as_wire().to_ascii_lowercase(),
        owner_name: first.name.clone(),
        rtype,
        class,
        rdata,
    })
}

/// The data an RRSIG signs for `records`: [`CanonicalRrset::signed_data`] on [`canonical_rrset`].
///
/// # Errors
/// Those of [`canonical_rrset`] and [`CanonicalRrset::signed_data`].
pub fn signed_data(rrsig: &Rrsig, records: &[Record]) -> Result<Vec<u8>, CanonicalError> {
    canonical_rrset(records)?.signed_data(rrsig)
}

impl CanonicalRrset {
    /// The data an RRSIG signs for this RRset (RFC 4034 3.1.8.1, RFC 4035 5.3.2): the RRSIG RDATA without the
    /// signature, its signer's name lowercase, then each record as owner, type, class, original TTL, RDATA length and
    /// canonical RDATA, in canonical order. The owner is the one the RRSIG signed, which for a wildcard expansion is
    /// not the one the records have ([`signing_owner`]); the TTL is the RRSIG's Original TTL, not the one the records
    /// carry.
    ///
    /// # Errors
    /// [`CanonicalError::TypeCovered`] when the RRSIG covers another type than the records have,
    /// [`CanonicalError::LabelsExceedOwner`], and [`CanonicalError::RdataTooLong`].
    pub fn signed_data(&self, rrsig: &Rrsig) -> Result<Vec<u8>, CanonicalError> {
        if rrsig.type_covered != self.rtype {
            return Err(CanonicalError::TypeCovered);
        }
        let owner = signing_owner(&self.owner_name, rrsig.labels)?;
        let mut out = Vec::new();
        out.extend_from_slice(&rrsig.type_covered.0.to_be_bytes());
        out.push(rrsig.algorithm);
        out.push(rrsig.labels);
        out.extend_from_slice(&rrsig.original_ttl.to_be_bytes());
        out.extend_from_slice(&rrsig.expiration.to_be_bytes());
        out.extend_from_slice(&rrsig.inception.to_be_bytes());
        out.extend_from_slice(&rrsig.key_tag.to_be_bytes());
        out.extend_from_slice(&rrsig.signer.as_wire().to_ascii_lowercase());
        for rdata in &self.rdata {
            let len = u16::try_from(rdata.len()).map_err(|_| CanonicalError::RdataTooLong)?;
            out.extend_from_slice(&owner);
            out.extend_from_slice(&self.rtype.0.to_be_bytes());
            out.extend_from_slice(&self.class.0.to_be_bytes());
            out.extend_from_slice(&rrsig.original_ttl.to_be_bytes());
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(rdata);
        }
        Ok(out)
    }
}
