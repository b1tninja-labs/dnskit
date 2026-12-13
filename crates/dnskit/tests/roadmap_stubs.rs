//! One ignored stub per `[open]` ROADMAP.md row whose Test column names this file. A stub is deleted
//! (and the row's pointer updated) when the row is built; the reason names the row id.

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

#[test]
#[ignore = "resp.special-use: not built"]
fn resp_special_use() {}

#[test]
#[ignore = "dns.rdata.decompress: not built"]
fn dns_rdata_decompress() {}

#[test]
#[ignore = "zone.ns-mx: not built"]
fn zone_ns_mx() {}

#[test]
#[ignore = "dns.rdata.mail: not built"]
fn dns_rdata_mail() {}

#[test]
#[ignore = "client.negative: not built"]
fn client_negative() {}

#[test]
#[ignore = "client.special-use: not built"]
fn client_special_use() {}

#[test]
#[ignore = "client.name-text: not built"]
fn client_name_text() {}
