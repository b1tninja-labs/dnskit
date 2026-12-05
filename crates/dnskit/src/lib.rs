//! dnskit: a sans-I/O DNS wire codec, a static-zone authoritative responder and a stub-client codec.
//!
//! See `PLAN.md` and `ROADMAP.md` in the repository root for scope, rows and the hostile-input stance.

pub mod client;
pub mod server;
pub mod stream;
pub mod wire;
pub mod zone;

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
