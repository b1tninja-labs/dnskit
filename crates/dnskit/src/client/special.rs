//! Names a stub does not treat as ordinary DNS names (row `client.special-use`).

use crate::wire::Name;

/// A special-use name a resolver handles itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpecialUse {
    /// `onion.` and below: resolved through Tor or answered NXDOMAIN (RFC 7686 2).
    Onion,
    /// `local.` and below: link-local, asked over multicast DNS (RFC 6762 3).
    Local,
    /// `localhost.` and below: always the loopback address (RFC 6761 6.3).
    Localhost,
    /// `invalid.` and below: never exists (RFC 6761 6.4).
    Invalid,
}

impl SpecialUse {
    /// The special use of `name`, by its last label with ASCII case folded.
    #[must_use]
    pub fn of(name: &Name) -> Option<Self> {
        let last = name.labels().last()?;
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
