//! One ignored stub per `[open]` ROADMAP.md row whose Test column names this file. A stub is deleted
//! (and the row's pointer updated) when the row is built; the reason names the row id.

#[test]
#[ignore = "src.iana: not built"]
fn src_iana() {}

#[test]
#[ignore = "src.uefi-dns: not built"]
fn src_uefi_dns() {}

#[test]
#[ignore = "src.capture: not built"]
fn src_capture() {}

#[test]
#[ignore = "dns.header: not built"]
fn dns_header() {}

#[test]
#[ignore = "dns.header.codes: not built"]
fn dns_header_codes() {}

#[test]
#[ignore = "dns.name.labels: not built"]
fn dns_name_labels() {}

#[test]
#[ignore = "dns.name.limits: not built"]
fn dns_name_limits() {}

#[test]
#[ignore = "dns.name.compress-read: not built"]
fn dns_name_compress_read() {}

#[test]
#[ignore = "dns.name.compress-write: not built"]
fn dns_name_compress_write() {}

#[test]
#[ignore = "dns.name.case: not built"]
fn dns_name_case() {}

#[test]
#[ignore = "dns.question: not built"]
fn dns_question() {}

#[test]
#[ignore = "dns.rr: not built"]
fn dns_rr() {}

#[test]
#[ignore = "dns.ttl: not built"]
fn dns_ttl() {}

#[test]
#[ignore = "dns.rdata.known: not built"]
fn dns_rdata_known() {}

#[test]
#[ignore = "dns.rdata.compress-rules: not built"]
fn dns_rdata_compress_rules() {}

#[test]
#[ignore = "dns.rdata.unknown: not built"]
fn dns_rdata_unknown() {}

// dns.stream.frame: implemented in crates/dnskit/tests/stream.rs (dns_stream_frame_*).

// dns.stream.reassemble: implemented in crates/dnskit/tests/stream.rs (dns_stream_reassemble_*).

#[test]
#[ignore = "edns.opt.parse: not built"]
fn edns_opt_parse() {}

#[test]
#[ignore = "edns.opt.single: not built"]
fn edns_opt_single() {}

#[test]
#[ignore = "edns.version: not built"]
fn edns_version() {}

#[test]
#[ignore = "edns.payload: not built"]
fn edns_payload() {}

#[test]
#[ignore = "edns.options.ignored: not built"]
fn edns_options_ignored() {}

#[test]
#[ignore = "edns.absent: not built"]
fn edns_absent() {}

#[test]
#[ignore = "edns.formerr: not built"]
fn edns_formerr() {}

#[test]
#[ignore = "edns.do: not built"]
fn edns_do() {}

#[test]
#[ignore = "size.udp.limit: not built"]
fn size_udp_limit() {}

#[test]
#[ignore = "size.tc: not built"]
fn size_tc() {}

#[test]
#[ignore = "size.minimal: not built"]
fn size_minimal() {}

#[test]
#[ignore = "zone.model: not built"]
fn zone_model() {}

#[test]
#[ignore = "zone.validate: not built"]
fn zone_validate() {}

#[test]
#[ignore = "zone.ttl.rrset: not built"]
fn zone_ttl_rrset() {}

#[test]
#[ignore = "zone.ent: not built"]
fn zone_ent() {}

#[test]
#[ignore = "zone.wildcard: not built"]
fn zone_wildcard() {}

#[test]
#[ignore = "zone.lookup: not built"]
fn zone_lookup() {}

#[test]
#[ignore = "resp.flags: not built"]
fn resp_flags() {}

#[test]
#[ignore = "resp.question.echo: not built"]
fn resp_question_echo() {}

#[test]
#[ignore = "resp.positive: not built"]
fn resp_positive() {}

#[test]
#[ignore = "resp.cname: not built"]
fn resp_cname() {}

#[test]
#[ignore = "resp.nxdomain: not built"]
fn resp_nxdomain() {}

#[test]
#[ignore = "resp.nodata: not built"]
fn resp_nodata() {}

#[test]
#[ignore = "resp.refused: not built"]
fn resp_refused() {}

#[test]
#[ignore = "resp.opcodes: not built"]
fn resp_opcodes() {}

#[test]
#[ignore = "resp.qtypes: not built"]
fn resp_qtypes() {}

#[test]
#[ignore = "resp.qdcount: not built"]
fn resp_qdcount() {}

#[test]
#[ignore = "resp.formerr: not built"]
fn resp_formerr() {}

#[test]
#[ignore = "resp.any: not built"]
fn resp_any() {}

#[test]
#[ignore = "resp.additional: not built"]
fn resp_additional() {}

#[test]
#[ignore = "resp.soa.ttl: not built"]
fn resp_soa_ttl() {}

#[test]
#[ignore = "resp.uefi.a-aaaa: not built"]
fn resp_uefi_a_aaaa() {}

#[test]
#[ignore = "resp.rcode-select: not built"]
fn resp_rcode_select() {}

#[test]
#[ignore = "conf.rfc8906: not built"]
fn conf_rfc8906() {}

#[test]
#[ignore = "zone.lab-domain: not built"]
fn zone_lab_domain() {}

#[test]
#[ignore = "hostile.truncate: not built"]
fn hostile_truncate() {}

#[test]
#[ignore = "hostile.alloc: not built"]
fn hostile_alloc() {}

#[test]
#[ignore = "hostile.loops: not built"]
fn hostile_loops() {}

// hostile.noio: implemented in crates/dnskit/tests/lint.rs (hostile_noio).

#[test]
#[ignore = "hostile.reflect: not built"]
fn hostile_reflect() {}

#[test]
#[ignore = "hostile.amplify: not built"]
fn hostile_amplify() {}

// hostile.stream: implemented in crates/dnskit/tests/stream.rs (hostile_stream_*).

#[test]
#[ignore = "client.query: not built"]
fn client_query() {}

#[test]
#[ignore = "client.match: not built"]
fn client_match() {}

#[test]
#[ignore = "client.parse: not built"]
fn client_parse() {}

#[test]
#[ignore = "sim.udp: not built"]
fn sim_udp() {}

#[test]
#[ignore = "sim.tcp: not built"]
fn sim_tcp() {}

#[test]
#[ignore = "zone.text: not built"]
fn zone_text() {}

#[test]
#[ignore = "hostile.fuzz: not built"]
fn hostile_fuzz() {}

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
