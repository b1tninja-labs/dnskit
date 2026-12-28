//! Negative answers: the restricted form of the NSEC record that RFC 6762 6.1 has a querier parse.

use super::Provenance;
use super::engine::{Bounded, sourced};
use crate::wire::{Name, Rdata, Record, Ttl, Type};

/// The longest bitmap of the one block read.
const BITMAP: usize = 32;
/// NSEC (RFC 4034 4).
const NSEC: Type = Type(47);

/// What a responder's NSEC record says a name does not have (RFC 6762 6.1). Like every result it is a hint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Negative {
    name: Name,
    /// Block 0 of the type bitmap, the zero octets not sent filled in.
    types: [u8; BITMAP],
    ttl: Ttl,
    provenance: Provenance,
}

sourced!(Negative);

impl Negative {
    /// Read `record` as the restricted form: one block, number 0, of 1 to 32 octets. `None` for any other record,
    /// an NSEC record of another shape included. The next domain name is skipped, whatever it says.
    pub(super) fn read(record: &Record, provenance: Provenance) -> Option<Self> {
        let Rdata::Unknown { rtype, data } = &record.rdata else {
            return None;
        };
        if *rtype != NSEC {
            return None;
        }
        let [0, len, bitmap @ ..] = after_name(data)? else {
            return None;
        };
        if usize::from(*len) != bitmap.len() || bitmap.is_empty() {
            return None;
        }
        let mut types = [0; BITMAP];
        types.get_mut(..bitmap.len())?.copy_from_slice(bitmap);
        Some(Self {
            name: record.name.clone(),
            types,
            ttl: record.ttl,
            provenance,
        })
    }

    /// Keep this in `list`, once for each name, bitmap and interface; a TTL of zero withdraws it (RFC 6762 10.1).
    pub(super) fn keep(self, list: &mut Bounded<Self>) {
        let withdrawn = self.ttl.get() == 0;
        list.update(self, withdrawn, |a, b| {
            a.provenance.interface == b.provenance.interface
                && a.types == b.types
                && a.name == b.name
        });
    }

    /// The name the record is about.
    #[must_use]
    pub fn name(&self) -> &Name {
        &self.name
    }

    /// How long the answer is meant to hold, from when it arrived. The lookup does not expire it.
    #[must_use]
    pub fn ttl(&self) -> Ttl {
        self.ttl
    }

    /// Where it came from.
    #[must_use]
    pub fn provenance(&self) -> Provenance {
        self.provenance
    }

    /// Whether the record says [`Negative::name`] has no record of type `qtype`. A type above 255 is absent too: the
    /// sender of this form must not have any (RFC 6762 6.1).
    ///
    /// False where the record says nothing: for 0, OPT, NSEC itself and the query types 249 to 255, and for every
    /// type when the name has a CNAME, since the answer may then be at its target.
    #[must_use]
    pub fn denies(&self, qtype: Type) -> bool {
        !matches!(qtype.0, 0 | 41 | 47 | 249..=255) && !self.has(Type::CNAME) && !self.has(qtype)
    }

    fn has(&self, t: Type) -> bool {
        let octet = self.types.get(usize::from(t.0 / 8));
        octet.is_some_and(|octet| octet & (0x80 >> (t.0 % 8)) != 0)
    }
}

/// What follows the name at the start of `data`, which ends in the root label or in a compression pointer.
fn after_name(mut data: &[u8]) -> Option<&[u8]> {
    loop {
        let (&len, rest) = data.split_first()?;
        match len {
            0 => return Some(rest),
            1..=63 => data = rest.get(usize::from(len)..)?,
            0xc0.. => return rest.get(1..),
            _ => return None,
        }
    }
}
