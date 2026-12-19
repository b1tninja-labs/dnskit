//! Names a stub does not treat as ordinary DNS names (row `client.special-use`).

use crate::wire::Name;

/// A special-use name a resolver handles itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SpecialUse {
    /// `onion.` and below: resolved through Tor or answered NXDOMAIN (RFC 7686 2).
    Onion,
    /// `local.` and below, and the reverse names of link-local addresses: asked over multicast DNS (RFC 6762 3, 4).
    Local,
    /// `localhost.` and below: always the loopback address (RFC 6761 6.3).
    Localhost,
    /// `invalid.` and below: never exists (RFC 6761 6.4).
    Invalid,
}

impl SpecialUse {
    /// The special use of `name`, by its last labels with ASCII case folded.
    #[must_use]
    pub fn of(name: &Name) -> Option<Self> {
        let labels: Vec<&[u8]> = name.labels().collect();
        let last = labels.last()?;
        if link_local_reverse(&labels) {
            return Some(Self::Local);
        }
        [
            (b"onion".as_slice(), Self::Onion),
            (b"local", Self::Local),
            (b"localhost", Self::Localhost),
            (b"invalid", Self::Invalid),
        ]
        .into_iter()
        .find(|(label, _)| last.eq_ignore_ascii_case(label))
        .map(|(_, special)| special)
    }
}

/// Under `254.169.in-addr.arpa` or `8`, `9`, `a` or `b.e.f.ip6.arpa` (RFC 6762 4).
fn link_local_reverse(labels: &[&[u8]]) -> bool {
    let mut from_root = labels.iter().rev().map(|l| l.to_ascii_lowercase());
    if from_root.next().as_deref() != Some(b"arpa") {
        return false;
    }
    let family = from_root.next();
    let first = from_root.next();
    let second = from_root.next();
    match family.as_deref() {
        Some(b"in-addr") => first.as_deref() == Some(b"169") && second.as_deref() == Some(b"254"),
        Some(b"ip6") => {
            first.as_deref() == Some(b"f")
                && second.as_deref() == Some(b"e")
                && matches!(from_root.next().as_deref(), Some(b"8" | b"9" | b"a" | b"b"))
        }
        _ => false,
    }
}
