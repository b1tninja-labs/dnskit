//! dnskit: a sans-I/O DNS wire codec, a static-zone authoritative responder and a stub client ([`client`], with the
//! resolver policy in [`client::stub`]).
//!
//! With the `mdns` feature (off by default), the `mdns` module asks multicast DNS and DNS-SD questions on the local
//! link.
//!
//! With the `dnssec` feature (off by default), the `dnssec` module validates DNSSEC: records, signatures, the chain of
//! trust and denial of existence. It is the only feature that brings a dependency (`cryptokit`); it adds a module and
//! changes nothing about how the rest of the crate decodes or answers.
//!
//! See `PLAN.md` and `ROADMAP.md` in the repository root for scope, rows and the hostile-input stance.

//!
//! # Example
//!
//! ```
//! use dnskit::client::Query;
//! use dnskit::server::{Config, Reply, RequestContext, Responder};
//! use dnskit::wire::{Message, Name, Rdata, Type};
//! use dnskit::zone::{text, ZoneSet};
//!
//! // A lab zone under the reserved `.test` TLD, written as master-file text.
//! let zone_text = r"$ORIGIN lab.test.
//! $TTL 300
//! @ IN SOA ns hostmaster ( 1 7200 900 1209600 300 )
//! @ IN NS ns
//! ns A 192.0.2.53
//! boot A 192.0.2.10
//! ";
//! let zone = text::parse(zone_text.as_bytes()).expect("a valid zone");
//! let mut zones = ZoneSet::new();
//! zones.insert(zone).expect("one zone");
//! let responder = Responder::new(zones, Config::default());
//!
//! // The client side builds the question; the caller owns the ID (there is no randomness in the library).
//! let query = Query::new(0x2a, Name::from_dotted("boot.lab.test").unwrap(), Type::A)
//!     .unwrap()
//!     .recursion_desired(true);
//! let request = query.encode().unwrap();
//!
//! // The responder is a pure function from bytes to bytes; the caller owns the sockets.
//! let Reply::Send(reply) = responder.handle(&request, &RequestContext::udp()) else {
//!     panic!("a unicast query is answered");
//! };
//! let message = Message::decode(&reply).unwrap();
//! assert!(message.header.aa);
//! assert!(matches!(message.answers[0].rdata, Rdata::A(a) if a.to_string() == "192.0.2.10"));
//! ```

pub mod client;
#[cfg(feature = "mdns")]
pub mod dnssd_txt;
#[cfg(feature = "dnssec")]
pub mod dnssec;
#[cfg(feature = "llmnr")]
pub mod llmnr;
#[cfg(feature = "mdns")]
pub mod mdns;
pub mod server;
pub mod stream;
pub mod wire;
pub mod zone;

// The helpers in `tests/dnssec_common` are compiled into the unit tests too, and name the crate as `dnskit`.
#[cfg(all(test, feature = "dnssec"))]
extern crate self as dnskit;

/// The name of this crate, as Cargo knows it.
#[must_use]
pub const fn name() -> &'static str {
    env!("CARGO_PKG_NAME")
}

#[cfg(test)]
mod tests {
    #[test]
    fn name_is_the_package_name() {
        assert_eq!(super::name(), "dnskit");
    }
}
