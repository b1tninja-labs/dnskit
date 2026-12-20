//! DNS over TLS (RFC 7858) and DNS over HTTPS (RFC 8484) for [`dnskit::client::stub`], on `tlskit`.
//!
//! [`DotClient`] and [`DohClient`] trust a server the same way, the Strict profile of RFC 8310 5 with a pinned key:
//! the connection is encrypted and the server authenticated, or nothing is sent. Neither opens a UDP socket or speaks
//! DNS in the clear. Each keeps one connection for as long as the server does, and pads queries (RFC 8467 4.1). Every
//! socket call is bounded by the stub's timeout and deadline.
//!
//! What neither does: check a certificate chain, a server name or revocation. A server that changes its key needs a
//! new pin, so give the backup pin too when the operator publishes one.

mod age;
mod client;
mod doh;
mod dot;
mod pin;
mod session;

pub use client::{Error, ExchangeError, Reply};
pub use doh::{DOH_PATH, DOH_PORT, DohClient};
pub use dot::{DotClient, PORT};
pub use pin::{Pin, Refusal};
