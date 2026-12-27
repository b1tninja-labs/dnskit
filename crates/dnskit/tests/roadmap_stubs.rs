//! One ignored stub per `[open]` ROADMAP.md row whose Test column names this file; the reason names the row id.
//! When a row is built its test goes in the owning module's tests, the stub function leaves this file and the
//! row's Test cell points at the new test (ROADMAP.md "Status").

// src.iana: built, see crates/dnskit/tests/iana_registry.rs

#[test]
#[ignore = "src.uefi-dns: not built"]
fn src_uefi_dns() {}

#[test]
#[ignore = "src.capture: not built"]
fn src_capture() {}

// dns.header: built; see ROADMAP.md for the test file.
// dns.header.codes: built; see ROADMAP.md for the test file.
// dns.name.labels: built; see ROADMAP.md for the test file.
// dns.name.limits: built; see ROADMAP.md for the test file.
// dns.name.compress-read: built; see ROADMAP.md for the test file.
// dns.name.compress-write: built; see ROADMAP.md for the test file.
// dns.name.case: built; see ROADMAP.md for the test file.
// dns.question: built; see ROADMAP.md for the test file.
// dns.rr: built; see ROADMAP.md for the test file.
// dns.ttl: built; see ROADMAP.md for the test file.
// dns.rdata.known: built; see ROADMAP.md for the test file.
// dns.rdata.compress-rules: built; see ROADMAP.md for the test file.
// dns.rdata.unknown: built; see ROADMAP.md for the test file.
// dns.stream.frame: implemented in crates/dnskit/tests/stream.rs (dns_stream_frame_*).

// dns.stream.reassemble: implemented in crates/dnskit/tests/stream.rs (dns_stream_reassemble_*).

// edns.opt.parse: built; see ROADMAP.md for the test file.
// edns.opt.single: built; see ROADMAP.md for the test file.
// edns.version: built; see ROADMAP.md for the test file.
// edns.payload: built; see ROADMAP.md for the test file.
// edns.options.ignored: built; see ROADMAP.md for the test file.
// edns.absent: built; see ROADMAP.md for the test file.
// edns.formerr: built; see ROADMAP.md for the test file.
// edns.do: built; see ROADMAP.md for the test file.
// size.udp.limit: built; see ROADMAP.md for the test file.
// size.tc: built; see ROADMAP.md for the test file.
// size.minimal: built; see ROADMAP.md for the test file.
// zone.model: built; see ROADMAP.md for the test file.
// zone.validate: built; see ROADMAP.md for the test file.
// zone.ttl.rrset: built; see ROADMAP.md for the test file.
// zone.ent: built; see ROADMAP.md for the test file.
// zone.wildcard: built; see ROADMAP.md for the test file.
// zone.lookup: built; see ROADMAP.md for the test file.
// resp.flags: built; see ROADMAP.md for the test file.
// resp.question.echo: built; see ROADMAP.md for the test file.
// resp.positive: built; see ROADMAP.md for the test file.
// resp.cname: built; see ROADMAP.md for the test file.
// resp.nxdomain: built; see ROADMAP.md for the test file.
// resp.nodata: built; see ROADMAP.md for the test file.
// resp.refused: built; see ROADMAP.md for the test file.
// resp.opcodes: built; see ROADMAP.md for the test file.
// resp.qtypes: built; see ROADMAP.md for the test file.
// resp.qdcount: built; see ROADMAP.md for the test file.
// resp.formerr: built; see ROADMAP.md for the test file.
// resp.any: built; see ROADMAP.md for the test file.
// resp.additional: built; see ROADMAP.md for the test file.
// resp.soa.ttl: built; see ROADMAP.md for the test file.
// resp.uefi.a-aaaa: built; see ROADMAP.md for the test file.

// resp.rcode-select: built; see ROADMAP.md for the test file.
// conf.rfc8906: built; see ROADMAP.md for the test file.
// zone.lab-domain: built; see ROADMAP.md for the test file.
// hostile.truncate: built; see ROADMAP.md for the test file.
// hostile.alloc: built; see ROADMAP.md for the test file.
// hostile.loops: built; see ROADMAP.md for the test file.
// hostile.noio: implemented in crates/dnskit/tests/lint.rs (hostile_noio).

// hostile.reflect: built; see ROADMAP.md for the test file.
// hostile.amplify: built; see ROADMAP.md for the test file.
// hostile.stream: implemented in crates/dnskit/tests/stream.rs (hostile_stream_*).

// client.query: built; see ROADMAP.md for the test file.
// client.match: built; see ROADMAP.md for the test file.
// client.parse: built; see ROADMAP.md for the test file.
// sim.udp: built; see ROADMAP.md for the test file.
// sim.tcp: built; see ROADMAP.md for the test file.
// zone.text: built; see ROADMAP.md for the test file.
// hostile.fuzz: built; see ROADMAP.md for the test file.
#[test]
#[ignore = "int.pxeserve: not built"]
fn int_pxeserve() {}

#[test]
#[ignore = "int.dhcp-option6: not built"]
fn int_dhcp_option6() {}

#[test]
#[ignore = "int.uefi.capture: not built"]
fn int_uefi_capture() {}

#[test]
#[ignore = "int.limits: not built"]
fn int_limits() {}

// resp.special-use: built, see crates/dnskit/tests/server_special.rs

// dns.rdata.decompress: built, see crates/dnskit/tests/rdata_decompress.rs

// zone.ns-mx: built, see crates/dnskit/tests/zone_targets.rs

// dns.rdata.mail: built, see crates/dnskit/tests/rdata_mail.rs

#[test]
#[ignore = "mdns.classbit: not built"]
fn mdns_classbit() {}

#[test]
#[ignore = "mdns.oneshot: not built"]
fn mdns_oneshot() {}

#[test]
#[ignore = "mdns.source: not built"]
fn mdns_source() {}

#[test]
#[ignore = "mdns.receive: not built"]
fn mdns_receive() {}

#[test]
#[ignore = "mdns.rdata: not built"]
fn mdns_rdata() {}

#[test]
#[ignore = "sd.browse: not built"]
fn sd_browse() {}

#[test]
#[ignore = "sd.resolve: not built"]
fn sd_resolve() {}

#[test]
#[ignore = "sd.txt: not built"]
fn sd_txt() {}

#[test]
#[ignore = "sd.types: not built"]
fn sd_types() {}

#[test]
#[ignore = "link.explicit: not built"]
fn link_explicit() {}

#[test]
#[ignore = "link.result: not built"]
fn link_result() {}

#[test]
#[ignore = "link.hostile: not built"]
fn link_hostile() {}

#[test]
#[ignore = "mdns.continuous: not built"]
fn mdns_continuous() {}

#[test]
#[ignore = "mdns.known-answer: not built"]
fn mdns_known_answer() {}

#[test]
#[ignore = "mdns.cache: not built"]
fn mdns_cache() {}

#[test]
#[ignore = "llmnr.query: not built"]
fn llmnr_query() {}

#[test]
#[ignore = "llmnr.accept: not built"]
fn llmnr_accept() {}
