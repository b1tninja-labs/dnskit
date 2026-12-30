# Captured denial responses

The files `denial_*.hex` are real signed DNS responses used by `tests/dnssec_denial_real.rs`. Each is one line of lowercase
hex: the whole response message as the resolver returned it. They were captured on 2026-12-19 between 14:39 and 14:55
UTC with `dnspython`, DO set, EDNS payload 1232, and are public data.

## How they were captured

Outbound UDP and TCP port 53 were blocked from the capture machine, so each query went to `https://1.1.1.1/dns-query`
as DNS over HTTPS (RFC 8484, POST). The bytes are the resolver's genuine response with these differences from an
authoritative one: the header ID is 0 (the DoH convention), the resolver's RA bit is set and its AD bit is set where it
validated, and nothing was truncated. The AD bit and the response code are never read by the denial code, which reads
the records.

## Validation time

Signatures expire. The tests verify every signature at **2026-12-19T14:50:00Z** (`CAPTURE_TIME`, Unix 1797691800), in
the validity interval of all of them, and never at the clock's time. The signature the tests use that ends soonest is the
RRSIG of an NSEC3 record of `com` at 2026-12-23T00:21Z.

## Files

| File | Query | Proof |
|---|---|---|
| `denial_isc_nxdomain_nsec` | `x7q9zz-nonexistent.isc.org. A` | NSEC `www2.isc.org -> zimbra.isc.org` covers the name; the apex NSEC `isc.org -> _acme-challenge.isc.org` covers `*.isc.org`. ECDSAP256SHA256 (13) |
| `denial_isc_nodata_nsec` | `isc.org. HINFO` | the apex NSEC, whose bit map has no HINFO |
| `denial_isc_dnskey` | `isc.org. DNSKEY` | ZSK 27566 signs the NSEC and SOA RRsets |
| `denial_debian_nxdomain_nsec3` | `x7q9zz-nonexistent.debian.org. A` | three NSEC3 records, hash 1, 0 iterations, empty salt, Opt-Out clear |
| `denial_debian_nodata_nsec3` | `debian.org. HINFO` | the apex NSEC3 |
| `denial_debian_dnskey`, `denial_debian_nsec3param` | | ZSKs 2461 and 2538; the zone's NSEC3 parameters, 1 0 0 - |
| `denial_com_nxdomain_nsec3_optout` | `x7q9zz-nonexistent.com. A` | three NSEC3 records with the Opt-Out flag set; no AD from the resolver |
| `denial_google_ds_insecure` | `google.com. DS` | two Opt-Out NSEC3 records under `com`; a delegation with no DS |
| `denial_com_dnskey` | `com. DNSKEY` | ZSK 65344 signs the NSEC3 and SOA RRsets (13) |
| `denial_ao_ds_insecure` | `ao. DS` | the root's NSEC `ao. -> aol.` with NS, RRSIG and NSEC set and no DS or SOA. RSASHA256 (8) |
| `denial_root_nxdomain_nsec` | `x7q9zz-nonexistent. A` | the root's NSECs `wtf. -> xbox.` and `. -> aaa.` |
| `denial_root_dnskey` | `. DNSKEY` | ZSK 8763 signs the NSEC and SOA RRsets (8) |
| `denial_dnsviz_wildcard_cname` | `x7q9zz-nonexistent.dnsviz.net. A` | `*.dnsviz.net CNAME dnsviz.net` expanded: the RRSIG's Labels is 2 for a 3-label owner; the NSEC `www.dnsviz.net -> dnsviz.net` proves that no closer name exists |
| `denial_dnsviz_dnskey` | `dnsviz.net. DNSKEY` | ZSK 51767 signs the CNAME and NSEC RRsets |

The DNSKEY files are used as given: whether those keys chain to a trust anchor is stage 3's question, not this
module's, and the tests do not ask it.

## What was not captured

No NSEC3 with non-zero iterations or a salt exists among the public zones surveyed (RFC 9276 has been followed), and
no NSEC3 wildcard proof. Those are tested with the RFC 5155 appendix A zone and RFC 7129 section 5.5, built from the
RFC text in `tests/dnssec_denial_nsec3.rs`.
