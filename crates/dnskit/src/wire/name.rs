use core::cmp::Ordering;
use core::fmt;
use core::hash::{Hash, Hasher};
use std::collections::BTreeMap;

use super::{Error, HEADER_LEN};

/// Longest label in octets (RFC 1035 2.3.4).
pub const MAX_LABEL_LEN: usize = 63;
/// Longest name in wire form, length octets and terminating zero included (RFC 1035 2.3.4).
pub const MAX_NAME_LEN: usize = 255;
/// Hard cap on pointer hops while expanding one name. Pointers must already strictly decrease; this is a second guard.
const MAX_HOPS: usize = 127;

/// A domain name held in uncompressed wire form (length-prefixed labels and the terminating zero).
///
/// Label bytes are arbitrary (RFC 2181 11). Equality, ordering and hashing fold ASCII `A` to `Z` onto `a` to `z` and
/// nothing else (RFC 4343); the original case is preserved and available through [`Name::as_wire`] and
/// [`Name::exact_eq`]. The ordering is a plain folded lexicographic order over the wire form, usable as a map key, and
/// is not the DNSSEC canonical order: see [`Name::canonical_cmp`].
#[derive(Clone)]
pub struct Name {
    wire: Vec<u8>,
}

impl Name {
    /// The root name.
    #[must_use]
    pub fn root() -> Self {
        Self { wire: vec![0] }
    }

    /// Build from labels, outermost-last (`["www", "example", "test"]`).
    ///
    /// # Errors
    /// [`Error::EmptyLabel`], [`Error::LabelTooLong`] or [`Error::NameTooLong`].
    pub fn from_labels<I, L>(labels: I) -> Result<Self, Error>
    where
        I: IntoIterator<Item = L>,
        L: AsRef<[u8]>,
    {
        let mut wire = Vec::new();
        for l in labels {
            let l = l.as_ref();
            if l.is_empty() {
                return Err(Error::EmptyLabel);
            }
            let len = u8::try_from(l.len())
                .ok()
                .filter(|&n| usize::from(n) <= MAX_LABEL_LEN)
                .ok_or(Error::LabelTooLong)?;
            if wire.len() + l.len() + 2 > MAX_NAME_LEN {
                return Err(Error::NameTooLong);
            }
            wire.push(len);
            wire.extend_from_slice(l);
        }
        wire.push(0);
        Ok(Self { wire })
    }

    /// Parse a dotted string such as `www.example.test.` (no escapes: a backslash is an ordinary byte). `"."` and `""`
    /// are the root.
    ///
    /// # Errors
    /// As [`Name::from_labels`].
    pub fn from_dotted(s: &str) -> Result<Self, Error> {
        let s = s.strip_suffix('.').unwrap_or(s);
        if s.is_empty() {
            return Ok(Self::root());
        }
        Self::from_labels(s.split('.').map(str::as_bytes))
    }

    /// Parse the presentation form of RFC 1035 5.1: labels separated by dots, `\\X` for the octet `X` (a dot or a
    /// backslash inside a label) and `\\DDD` for the octet with that decimal value. A final dot is optional; `"."` and
    /// `""` are the root. This reads back what [`Name`]'s `Display` writes.
    ///
    /// # Errors
    /// [`PresentationError::BadEscape`], or the limits of [`Name::from_labels`].
    pub fn from_presentation(s: &str) -> Result<Self, PresentationError> {
        if s == "." || s.is_empty() {
            return Ok(Self::root());
        }
        let mut labels: Vec<Vec<u8>> = Vec::new();
        let mut label = Vec::new();
        let mut bytes = s.bytes().peekable();
        while let Some(b) = bytes.next() {
            match b {
                b'.' => {
                    labels.push(std::mem::take(&mut label));
                }
                b'\\' => {
                    let first = bytes.next().ok_or(PresentationError::BadEscape)?;
                    if !first.is_ascii_digit() {
                        label.push(first);
                        continue;
                    }
                    let mut value = u32::from(first - b'0');
                    for _ in 0..2 {
                        let d = bytes
                            .next()
                            .filter(u8::is_ascii_digit)
                            .ok_or(PresentationError::BadEscape)?;
                        value = value * 10 + u32::from(d - b'0');
                    }
                    label.push(u8::try_from(value).map_err(|_| PresentationError::BadEscape)?);
                }
                _ => label.push(b),
            }
        }
        // Nothing after the last dot is the root label; anything else is the last label.
        if !label.is_empty() {
            labels.push(label);
        }
        Ok(Self::from_labels(labels)?)
    }

    /// The uncompressed wire form, original case.
    #[must_use]
    pub fn as_wire(&self) -> &[u8] {
        &self.wire
    }

    /// Length of the wire form.
    #[must_use]
    pub fn wire_len(&self) -> usize {
        self.wire.len()
    }

    /// Whether this is the root name.
    #[must_use]
    pub fn is_root(&self) -> bool {
        self.wire.len() == 1
    }

    /// Iterate the labels, leftmost first, without length octets.
    pub fn labels(&self) -> impl Iterator<Item = &[u8]> {
        let mut rest = self.wire.as_slice();
        core::iter::from_fn(move || {
            let (&len, tail) = rest.split_first()?;
            if len == 0 {
                return None;
            }
            let (label, tail) = tail.split_at_checked(usize::from(len))?;
            rest = tail;
            Some(label)
        })
    }

    /// Compare in canonical DNS name order (RFC 4034 6.1), the order DNSSEC signs and NSEC chains in.
    ///
    /// Labels are compared from the root outwards, each as an unsigned octet string with ASCII `A` to `Z` read as `a`
    /// to `z`, and a label that is a prefix of another sorts first. `example` sorts before `a.example`, which sorts
    /// before `z.example`, which sorts before `\001.z.example`. This is not the [`Ord`] of [`Name`], which compares the
    /// wire form from its first octet; the two agree on equality, case folding included.
    #[must_use]
    pub fn canonical_cmp(&self, other: &Self) -> Ordering {
        let mine: Vec<&[u8]> = self.labels().collect();
        let theirs: Vec<&[u8]> = other.labels().collect();
        let fold = |label: &&[u8]| {
            label
                .iter()
                .map(u8::to_ascii_lowercase)
                .collect::<Vec<u8>>()
        };
        mine.iter()
            .rev()
            .map(fold)
            .cmp(theirs.iter().rev().map(fold))
    }

    /// Byte-exact comparison, case included.
    #[must_use]
    pub fn exact_eq(&self, other: &Self) -> bool {
        self.wire == other.wire
    }

    /// Decode the name starting at `start`, following compression pointers into `msg`.
    ///
    /// Octets of the first (uncompressed) segment must lie before `limit` (the end of the enclosing RDATA window, or
    /// `msg.len()`). Returns the name and the offset just past its first segment (past the first pointer, if any).
    ///
    /// A pointer must target an offset below its own position and at or past octet 12 (`dns.name.compress-read`). After
    /// a pointer, reading may not reach the pointer's own octets, so the positions of successive pointers strictly
    /// decrease and no loop can form; a hop cap backs this up.
    ///
    /// # Errors
    /// The `Pointer*`, `*LabelType`, [`Error::NameTooLong`] and [`Error::Truncated`] variants.
    pub fn decode(msg: &[u8], start: usize, limit: usize) -> Result<(Self, usize), Error> {
        let mut bound = limit.min(msg.len());
        let mut pos = start;
        let mut end = None;
        let mut hops = 0usize;
        let mut wire: Vec<u8> = Vec::new();
        let past_bound = |hops: usize| {
            if hops == 0 {
                Error::Truncated
            } else {
                Error::PointerLoop
            }
        };
        loop {
            if pos >= bound {
                return Err(past_bound(hops));
            }
            let b = *msg.get(pos).ok_or(Error::Truncated)?;
            match b >> 6 {
                0 => {
                    let len = usize::from(b);
                    if len == 0 {
                        wire.push(0);
                        let after = pos + 1;
                        return Ok((Self { wire }, end.unwrap_or(after)));
                    }
                    let lab_end = pos + 1 + len;
                    if lab_end > bound {
                        return Err(past_bound(hops));
                    }
                    // Label plus the terminating zero must still fit in 255.
                    if wire.len() + 1 + len + 1 > MAX_NAME_LEN {
                        return Err(Error::NameTooLong);
                    }
                    wire.extend_from_slice(msg.get(pos..lab_end).ok_or(Error::Truncated)?);
                    pos = lab_end;
                }
                3 => {
                    if pos + 2 > bound {
                        return Err(past_bound(hops));
                    }
                    let lo = *msg.get(pos + 1).ok_or(Error::Truncated)?;
                    let target = (usize::from(b & 0x3f) << 8) | usize::from(lo);
                    end.get_or_insert(pos + 2);
                    if target >= msg.len() {
                        return Err(Error::PointerOutOfBounds);
                    }
                    match target.cmp(&pos) {
                        Ordering::Equal => return Err(Error::PointerSelf),
                        Ordering::Greater => return Err(Error::PointerForward),
                        Ordering::Less => {}
                    }
                    if target < HEADER_LEN {
                        return Err(Error::PointerIntoHeader);
                    }
                    hops += 1;
                    if hops > MAX_HOPS {
                        return Err(Error::TooManyPointers);
                    }
                    bound = pos;
                    pos = target;
                }
                1 => return Err(Error::ExtendedLabelType),
                _ => return Err(Error::ReservedLabelType),
            }
        }
    }

    fn folded(&self) -> impl Iterator<Item = u8> + '_ {
        self.wire.iter().map(u8::to_ascii_lowercase)
    }

    /// Append to `out`, compressing against `comp` when given.
    pub(super) fn write(&self, out: &mut Vec<u8>, mut comp: Option<&mut Compressor>) {
        let mut i = 0;
        while let Some(&l) = self.wire.get(i) {
            if l == 0 {
                break;
            }
            let Some(suffix) = self.wire.get(i..) else {
                break;
            };
            if let Some(c) = comp.as_deref_mut() {
                let key: Vec<u8> = suffix.iter().map(u8::to_ascii_lowercase).collect();
                if let Some(&off) = c.map.get(&key) {
                    out.extend_from_slice(&(0xC000 | off).to_be_bytes());
                    return;
                }
                if out.len() < 0x4000 {
                    if let Ok(off) = u16::try_from(out.len()).map(|o| o & 0x3fff) {
                        c.map.insert(key, off);
                    }
                }
            }
            let Some(chunk) = self.wire.get(i..=i + usize::from(l)) else {
                break;
            };
            out.extend_from_slice(chunk);
            i += usize::from(l) + 1;
        }
        out.push(0);
    }
}

/// Compression state for one message: an ordered map from case-folded name suffix to the offset of its first
/// occurrence (an ordered map, never a randomly seeded hash).
#[derive(Default)]
pub(super) struct Compressor {
    map: BTreeMap<Vec<u8>, u16>,
}

/// Why [`Name::from_presentation`] refused a string.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum PresentationError {
    /// A backslash with nothing after it, or digits that are not three making at most 255.
    BadEscape,
    /// The labels do not make a name.
    Name(Error),
}

impl fmt::Display for PresentationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadEscape => f.write_str("bad escape in a domain name"),
            Self::Name(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for PresentationError {}

impl From<Error> for PresentationError {
    fn from(e: Error) -> Self {
        Self::Name(e)
    }
}

impl PartialEq for Name {
    fn eq(&self, other: &Self) -> bool {
        self.wire.eq_ignore_ascii_case(&other.wire)
    }
}
impl Eq for Name {}

impl PartialOrd for Name {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for Name {
    fn cmp(&self, other: &Self) -> Ordering {
        self.folded().cmp(other.folded())
    }
}
impl Hash for Name {
    fn hash<H: Hasher>(&self, state: &mut H) {
        for b in self.folded() {
            state.write_u8(b);
        }
    }
}

impl fmt::Debug for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Name({self})")
    }
}

impl fmt::Display for Name {
    /// Dotted form that reads back as the same name in a master file (RFC 1035 5.1, RFC 4343 2.1).
    ///
    /// `.`, `\`, `;`, `(`, `)` and `"` inside a label are quoted with a backslash (`\X`), as is a `$` that opens the
    /// name (a master file would take it for a control entry); an octet outside `!` to `~` is written `\DDD`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_root() {
            return f.write_str(".");
        }
        for (i, label) in self.labels().enumerate() {
            for (j, &b) in label.iter().enumerate() {
                match b {
                    b'.' | b'\\' | b';' | b'(' | b')' | b'"' => write!(f, "\\{}", char::from(b))?,
                    b'$' if i == 0 && j == 0 => f.write_str("\\$")?,
                    0x21..=0x7e => write!(f, "{}", char::from(b))?,
                    _ => write!(f, "\\{b:03}")?,
                }
            }
            f.write_str(".")?;
        }
        Ok(())
    }
}
