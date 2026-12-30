# Captured DNS responses

Real signed responses from public zones, captured on 2026-12-19 between 14:39 and 14:55 UTC. Each `*.hex` file is one
lowercase hex string: the whole DNS response message, header to last record, as a recursive resolver sent it.

Signatures expire, so every test pins the validation time to the capture date and never reads a clock:
`1797691800`, which is 2026-12-19T14:50:00Z. The soonest expiry among these files is 2026-12-20T15:40Z (the A RRsets of
`cloudflare.com` and `ietf.org`).

How they were captured: outbound UDP and TCP on port 53 were blocked, so each query went over DNS over HTTPS (RFC 8484,
POST) to `1.1.1.1`. The bytes are the resolver's message, but the header ID is 0 (a DoH convention), no response is
truncated, and the answers are a recursive resolver's (RA set, mostly AD set). A test that replays one over the stub
resolver patches the ID to the query's. The queries had DO set; the `dnssecfailed_*` ones also had CD, because the
resolver answers SERVFAIL to a zone it finds bogus.

| File | Question | What it shows |
|---|---|---|
| `root_dnskey` | `. DNSKEY` | ZSK 8763, KSKs 20326 and 38696, algorithm 8; signed by 38696 |
| `com_ds` | `com. DS` | tag 19718, algorithm 13, digest type 2; signed by the root ZSK |
| `com_dnskey` | `com. DNSKEY` | ZSK 65344, KSK 19718, algorithm 13; signed by 19718 |
| `examplecom_ds`, `examplecom_dnskey` | `example.com. DS`, `DNSKEY` | DS 2371 signed by the com ZSK; KSK 2371 and three ZSKs, algorithm 13 |
| `org_ds`, `org_dnskey` | `org. DS`, `DNSKEY` | algorithm 8, KSK 725 |
| `cloudflare_a`, `cloudflare_dnskey` | `cloudflare.com. A`, `DNSKEY` | algorithm 13, signed by ZSK 34505, keys signed by KSK 2371 |
| `ietf_a` | `ietf.org. A` | signed by 34505 under `ietf.org` (its DNSKEY set was not captured) |
| `iana_a`, `nic_cz_a` | `iana.org. A`, `nic.cz. A` | algorithm 13 answers (their DNSKEY sets were not captured) |
| `verisign_a`, `verisign_dnskey` | `verisign.com. A`, `DNSKEY` | algorithm 8 (RSASHA256) with a 1024-bit ZSK |
| `isc_a`, `isc_dnskey` | `isc.org. A`, `DNSKEY` | algorithm 13 |
| `debian_a`, `debian_dnskey` | `debian.org. A`, `DNSKEY` | two ZSKs (2461, 2538), one KSK 29764 |
| `dnsviz_dnskey` | `dnsviz.net. DNSKEY` | ZSK 51767, KSK 24265, algorithm 13 |
| `dnsviz_www_cname` | `www.dnsviz.net. A` | a CNAME and its target in one message, both signed |
| `dnsviz_wildcard_cname` | `x7q9zz-nonexistent.dnsviz.net. A` | a wildcard-expanded CNAME (RRSIG Labels 2, owner 3 labels), its target, and the NSEC that denies a closer name |
| `dnssecfailed_a_cd`, `dnssecfailed_dnskey_cd`, `dnssecfailed_ds` | `dnssec-failed.org.` A, DNSKEY, DS | the DS names tag 42069, which no DNSKEY has (32784 and 50719): a broken chain |
| `isc_nodata_nsec`, `isc_nxdomain_nsec` | `isc.org. HINFO`, `x7q9zz-nonexistent.isc.org. A` | NODATA and NXDOMAIN by NSEC, with the SOA and the signed NSEC records in Authority (algorithm 13) |
| `debian_nodata_nsec3`, `debian_nxdomain_nsec3`, `debian_nsec3param` | `debian.org.` HINFO, a nonexistent name, NSEC3PARAM | NSEC3 with iterations 0, empty salt, no Opt-Out (algorithm 13) |
| `root_nxdomain_nsec` | `x7q9zz-nonexistent. A` | NXDOMAIN at the root by NSEC (algorithm 8) |
| `com_nxdomain_nsec3_optout` | `x7q9zz-nonexistent.com. A` | NXDOMAIN with three Opt-Out NSEC3 records |
| `google_ds_insecure` | `google.com. DS` | NODATA with an Opt-Out NSEC3 proof signed by the com ZSK: no DS, an insecure delegation |
| `ao_ds_insecure` | `ao. DS` | NODATA under the root with NSEC `ao. -> aol.` of `NS RRSIG NSEC`: an insecure delegation |

Not captured, so not tested against real data: algorithms 14 and 15 (every signed zone surveyed used 8 or 13), a
wildcard proof by NSEC3, and any response with TC set. The DS of `cloudflare.com`, `ietf.org`, `verisign.com`,
`isc.org`, `debian.org` and `dnsviz.net` was not captured either, so a test that checks their answers anchors the zone's
own key (a DNSKEY trust anchor) rather than climbing to the root.

The root key digests of `src/anchors.rs` were taken from IANA's `root-anchors.xml` on the same date, and
`tests/dnssec_anchors.rs` checks them against `root_dnskey`.
