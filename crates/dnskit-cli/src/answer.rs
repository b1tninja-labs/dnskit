//! EXTENSION POINT: `dnskit answer --zone FILE`.
//!
//! Not implemented. The zone model and the responder live in the library (`dnskit::zone`, `dnskit::server`) and are
//! being built separately. When they land, this module should: parse `--zone FILE` (size-capped read, as in
//! `input.rs`), build the zone, take a query the way `decode` does (hex, `@file` or `-`), run it through the responder
//! and print the answer as hex and in the `render` format. Keep it read-only: no sockets, no writes.

use crate::CliError;

/// Always an error until the zone and the responder exist.
pub fn run(_args: &[String]) -> Result<String, CliError> {
    Err(CliError::Usage(
        "`answer --zone FILE` is not implemented yet".into(),
    ))
}
