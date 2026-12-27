//! The key and value pairs of a DNS-SD TXT record (RFC 6763 6.3 to 6.5; ROADMAP `sd.txt`).
//!
//! The input is the strings of an [`Rdata::Txt`](crate::wire::Rdata::Txt). A caller with no TXT record at all passes an
//! empty slice, which reads the same as an empty record (RFC 6763 6.1).

use std::collections::BTreeSet;

/// What a TXT record says about one key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxtValue<'a> {
    /// No string has the key.
    Absent,
    /// The key is there with no `=`: a boolean attribute.
    NoValue,
    /// The octets after the first `=`, which may be none.
    Value(&'a [u8]),
}

/// The attributes of one TXT record, borrowed from its strings.
#[derive(Debug, Clone, Copy)]
pub struct TxtAttributes<'a> {
    strings: &'a [Vec<u8>],
}

impl<'a> TxtAttributes<'a> {
    /// Read `strings` as attributes. Nothing is parsed until asked for.
    #[must_use]
    pub const fn new(strings: &'a [Vec<u8>]) -> Self {
        Self { strings }
    }

    /// What the record says about `key`, ASCII case ignored.
    #[must_use]
    pub fn get(&self, key: &str) -> TxtValue<'a> {
        match self
            .pairs()
            .find(|(k, _)| k.eq_ignore_ascii_case(key.as_bytes()))
        {
            None => TxtValue::Absent,
            Some((_, None)) => TxtValue::NoValue,
            Some((_, Some(value))) => TxtValue::Value(value),
        }
    }

    /// Each key once, in record order, spelled as first seen, with its value or `None` when it has no `=`.
    pub fn iter(&self) -> impl Iterator<Item = (&'a [u8], Option<&'a [u8]>)> + use<'a> {
        let mut seen = BTreeSet::new();
        self.pairs()
            .filter(move |(k, _)| seen.insert(k.to_ascii_lowercase()))
    }

    /// Every string that has a key, split at its first `=`. A string that is empty or starts with `=` has none.
    fn pairs(&self) -> impl Iterator<Item = (&'a [u8], Option<&'a [u8]>)> + use<'a> {
        self.strings.iter().filter_map(|s| {
            let mut parts = s.splitn(2, |&b| b == b'=');
            let key = parts.next().filter(|k| !k.is_empty())?;
            Some((key, parts.next()))
        })
    }
}
