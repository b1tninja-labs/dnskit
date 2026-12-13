//! The stub-client codec: build a query, remember it, accept only the response that answers it, and read the result.
//!
//! Everything here is sans-I/O. The caller owns the sockets, the clock, and the randomness: it picks the ID (and the
//! source port, RFC 5452 9.2), sends the bytes from [`Query::encode`], and hands every datagram or TCP message it
//! receives to [`Pending::check`] or [`PendingSet::accept`] together with a key naming where it came from.
//!
//! * [`Query`] builds the query (row `client.query`).
//! * [`Pending`] and [`PendingSet`] match a response to an outstanding query (row `client.match`).
//! * [`Response`] parses an accepted response and reads addresses out of it (row `client.parse`).
//! * [`stub`] is the policy on top: which server, when to retry, TCP, CNAME chains, failures (row `client.stub`).

mod matcher;
mod parse;
mod query;
mod special;
pub mod stub;

use core::fmt;

use crate::wire::{self, Type};

pub use matcher::{IgnoreReason, Outcome, Pending, PendingSet, SetFull, Transport};
pub use parse::{
    ChainStatus, DEFAULT_TTL_CAP, MAX_CNAME_CHAIN, MAX_RESPONSE_LEN, Negative, ResolvedAddress,
    Response,
};
pub use query::{MIN_EDNS_PAYLOAD, Query};
pub use special::SpecialUse;

/// What the client codec refuses, as data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// The wire codec refused the name or the bytes.
    Wire(wire::Error),
    /// A QTYPE that cannot be asked: OPT (41), TSIG (250) and 0 are not question types.
    InvalidQtype(Type),
    /// An EDNS payload size under 512 (RFC 6891 6.2.5 treats such values as 512).
    EdnsPayloadTooSmall(u16),
    /// A message larger than 65535 octets.
    TooLarge(usize),
    /// The message is a query: QR is clear.
    NotAResponse,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Wire(e) => write!(f, "wire: {e}"),
            Self::InvalidQtype(t) => write!(f, "type {} cannot be queried", t.0),
            Self::EdnsPayloadTooSmall(n) => write!(f, "EDNS payload size {n} is under 512"),
            Self::TooLarge(n) => write!(f, "message of {n} octets is over 65535"),
            Self::NotAResponse => write!(f, "message is a query, not a response"),
        }
    }
}

impl std::error::Error for Error {}

impl From<wire::Error> for Error {
    fn from(e: wire::Error) -> Self {
        Self::Wire(e)
    }
}
