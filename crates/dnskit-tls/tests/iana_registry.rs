//! The port numbers held to a snapshot of the IANA "Service Name and Transport Protocol Port Number Registry"
//! (`https://www.iana.org/assignments/service-names-port-numbers`, updated 2026-11-30, read 2026-12-25 with the
//! `primarysource` `iana_*` tools): `domain-s` is TCP 853 and `https` is TCP 443.

use dnskit_tls::{DOH_PORT, PORT};

#[test]
fn ports_match_the_registry_snapshot() {
    assert_eq!(PORT, 853, "domain-s");
    assert_eq!(DOH_PORT, 443, "https");
}
