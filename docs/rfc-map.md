# Where every RFC claim in this repository comes from

Every row was read through the `primarysource` `rfc_*` tools (`rfc_info`, `rfc_outline`, `rfc_read`, `rfc_grep`,
`rfc_errata`) on 2026-12-05. No number, section or status here is from memory. Specifications outside the RFC series are
in [sources.md](sources.md). "Read" in the last column names the sections whose text was read; "status only" means
`rfc_info` was read (status, obsoletes and updates graph, abstract, errata count) and the body was not. "Errata" counts
are as the tool reported them; the verified ones that touch a row are listed in "Errata that matter".

## The spine

| Document | Title | Status | Published | Errata (at reading) | Used for |
|---|---|---|---|---|---|
| RFC 1034 (STD 13) | Domain names - concepts and facilities | Internet Standard, current; updated by RFC 1101, 1183, 1348, 1876, 1982, 2181, 2308, 2535, 4033, 4034, 4035, 4343, 4592, 5936, 8020, 8482, 8767, 9471 | 1987-11 | 10 verified | the server algorithm (4.3.2) for `zone.lookup`, `resp.cname`, `resp.additional`; 4.3.2 and 4.3.3 (wildcards) read; 3.6.2 for `resp.any` at a CNAME |
| RFC 1035 (STD 13) | Domain names - implementation and specification | Internet Standard, current; obsoletes RFC 882, 883, 973; updated by RFC 1101, 1183, 1348, 1876, 1982, 1995, 1996, 2065, 2136, 2137, 2181, 2308, 2535, 2673, 2845, 3425, 3658, 4033, 4034, 4035, 4343, 5936, 5966, 6604, 7766, 8482, 8490, 8767, 9619 | 1987-11 | 12 verified | header, question, RR, compression, UDP and TCP transport, size limits, RDATA layouts: 2.3.4, 3.2.2, 3.3.13, 3.3.14, 3.4.1, 4.1.1 to 4.1.4, 4.2, 4.2.1, 4.2.2 read |
| RFC 2181 | Clarifications to the DNS Specification | Proposed Standard, current; updates RFC 1034, 1035, 1123; updated by RFC 2535, 4033, 4034, 4035, 4343, 5452, 8767 | 1997-07 | 0 verified (1 on file) | UDP source address (4.1), TTLs of an RRset (5.2), TC bit (9), CNAME exclusivity (10.1), name syntax (11), TTL range (8) |
| RFC 2308 | Negative Caching of DNS Queries | Proposed Standard, current; updates RFC 1034, 1035; updated by RFC 4033, 4034, 4035, 6604, 8020, 8499, 9499, 9520 | 1998-03 | 3 verified, all editorial | what a name error and a no-data response look like (2.1, 2.1.1, 2.2); the tool shows the body unnumbered (anchors by printed heading); SOA in a negative answer carries the smaller of its TTL and MINIMUM, and MINIMUM's old meanings are deprecated (headings 3, 4, 5; verified by grep); `$TTL` is defined here |
| RFC 4343 | DNS Case Insensitivity Clarification | Proposed Standard, current; updates RFC 1034, 1035, 2181; updated by RFC 5890 | 2006-01 | 1 verified, editorial | ASCII case folding for lookup (3), case preserved on output (4) |
| RFC 4592 | The Role of Wildcards in the DNS | Proposed Standard, current; updates RFC 1034, RFC 2672 | 2006-07 | 0 verified (2 on file) | existence rules and empty non-terminals (2.2, 2.2.1, 2.2.2), asterisks in queries and RDATA (2.3), synthesis (3), special types (4) |
| RFC 3596 (STD 88) | DNS Extensions to Support IP Version 6 | Internet Standard (published as Draft Standard), current; obsoletes RFC 1886, 3152 | 2003-10 | none | AAAA is type 28, 128-bit network order (2.1, 2.2) |
| RFC 3597 | Handling of Unknown DNS RR Types | Proposed Standard, current; updated by RFC 4033, 4034, 4035, 5395, 6195, 6895 | 2003-09 | 1 verified, technical (section 7, DNSSEC canonical form) | opaque RDATA, no compression outside RFC 1035 types, no additional processing for unknown types (3, 4, 6, 8) |
| RFC 6891 (STD 75) | Extension Mechanisms for DNS (EDNS(0)) | Internet Standard, current; obsoletes RFC 2671, 2673 | 2013-04 | 1 verified, editorial | OPT record, flags, version, payload size, behaviour, transport (5, 6.1.1 to 6.1.4, 6.2.1 to 6.2.6, 7) |
| RFC 7766 | DNS Transport over TCP - Implementation Requirements | Proposed Standard, current; obsoletes RFC 5966; updates RFC 1035, 1123; updated by RFC 8490, 9103 | 2016-03 | none | TCP required of authoritative servers, same-transport reply, connection handling, length field, pipelining (5, 6.2.1 to 6.2.4, 7, 8) |
| RFC 8482 | Minimal-Sized Responses to QTYPE=ANY | Proposed Standard, current; updates RFC 1034, 1035 | 2019-01 | none | ANY handling (4, 4.1, 4.2, 4.4, 7); the behaviour is optional (7) |
| RFC 9619 | In the DNS, QDCOUNT Is (Usually) One | Proposed Standard, current; updates RFC 1035 | 2024-07 | 1 verified, technical (a parameter name in section 1) | QDCOUNT above one is FORMERR (4) |
| RFC 9715 | IP Fragmentation Avoidance in DNS over UDP | **Informational**, current | 2025-01 | none | UDP payload recommendations: R1 to R7 and Appendix A (1232, 1400 figures) |
| RFC 9267 | Common Implementation Anti-Patterns Related to DNS RR Processing | **Informational** (independent stream), current | 2022-07 | none | how blind compression-pointer following is exploited (2); the rule "strictly earlier" is dnskit's design, not an RFC requirement |
| RFC 2132 | DHCP Options and BOOTP Vendor Extensions | Draft Standard, current | 1997-03 | 2 verified | option 6, the DNS server list (3.8), for `int.dhcp-option6`; the same document as in `pxekit/docs/rfc-map.md` |
| RFC 5452 | Measures for Making DNS More Resilient against Forged Answers | Proposed Standard, current; updates RFC 2181 | 2009-01 | none | matching a response to its query by address, port, ID and question (4.2, 9.1, 9.2; read by a research subagent) for `client.match` |
| RFC 8020 | NXDOMAIN: There Really Is Nothing Underneath | Proposed Standard, current; updates RFC 1034, 2308 | 2016-11 | 0 verified (1 on file) | status and abstract only; names under an NXDOMAIN name are also NXDOMAIN |
| RFC 7686 | The ".onion" Special-Use Domain Name | Proposed Standard, current | 2015-10 | 0 verified (1 on file) | authoritative servers answer NXDOMAIN (2) for `resp.onion` |
| RFC 6672 | DNAME Redirection in the DNS | Proposed Standard, current; obsoletes RFC 2672; updates RFC 3363 | 2012-06 | 2 verified (none on 2.4) | no data below a DNAME (2.4), why `zone.types.refused` refuses it |
| RFC 6840 | DNSSEC Clarifications | Proposed Standard, current; updates RFC 4033, 4034, 4035, 5155; updated by RFC 8749 | 2013-02 | 3 verified (none on 5.7) | AD in a query (5.7) for `client.ad-do` |
| RFC 9520 | Negative Caching of DNS Resolution Failures | Proposed Standard, current | 2023-12 | 1 verified (none on 3) | at most three sends, failures cached 1 s to 5 min (3) for `client.stub`; it speaks of "resolvers", and applying it to a stub with no response cache is our reading |
| RFC 6762 | Multicast DNS | Proposed Standard, current | 2013-02 | 0 verified (2 on file) | `.local` and the link-local reverse names belong to multicast DNS (3, 4) for `client.special-use` |
| RFC 1183 | New DNS RR Definitions | Experimental, current | 1990-10 | 0 verified (1 on file) | RDATA layouts of RP, AFSDB and RT (1, 2.2, 3.3) for `dns.rdata.decompress`; read 2026-12-13 |
| RFC 2163 | Using the Internet DNS to Distribute MIXER Conformant Global Address Mapping (MCGAM) | Proposed Standard, current; updated by RFC 3597 | 1998-01 | none | PX layout (4) for `dns.rdata.decompress`; read 2026-12-13 |
| RFC 2535 | Domain Name System Security Extensions | Proposed Standard, **obsoleted** by RFC 4033, 4034, 4035 | 1999-03 | 1 verified (none on 4.1, 5.2) | SIG and NXT layouts (4.1, 5.2) for `dns.rdata.decompress`, the two types RFC 3597 4 names; read 2026-12-13 |
| RFC 2782 | A DNS RR for specifying the location of services (DNS SRV) | Proposed Standard, current; updated by RFC 6335, 8553 | 2000-02 | 1 verified, editorial | SRV fields, the "." target, no compression, for `dns.rdata.mail`; read 2026-12-13; "Target" (additional section) for `resp.additional` |
| RFC 3403 | Dynamic Delegation Discovery System (DDDS) Part Three: The DNS Database | Proposed Standard, current | 2002-10 | 0 verified (1 on file) | NAPTR layout (4.1) for `dns.rdata.decompress`; read 2026-12-13 |
| RFC 6698 | The DNS-Based Authentication of Named Entities (DANE) TLS Protocol: TLSA | Proposed Standard, current; updated by RFC 7218, 7671, 8749 | 2012-08 | 0 verified (1 rejected) | TLSA wire and presentation forms (2.1, 2.2) for `dns.rdata.mail`; read 2026-12-13 |
| RFC 9499 (BCP 219) | DNS Terminology | Best Current Practice, current; obsoletes RFC 8499; updates RFC 2308 | 2024-03 | 0 verified (1 on file) | status only; the vocabulary |

## DNSSEC records and signatures (`dnskit::dnssec`)

Read through the `rfc_*` tools and the `iana_*` tools on 2026-12-19; no number, section or wording here is from memory.
"Applied" means the verified erratum changes the code or a test.

| Document | Status | Errata (at reading) | Used for |
|---|---|---|---|
| RFC 4034 | Proposed Standard, current; updated by RFC 4470, 6014, 6840, 6944, 9077, 9824, 9905 | 4 verified: 193 (algorithm 1 key tag, applied), 1062 (canonical form type list, applied through RFC 3597 7), 3045 (the Updates line), 4552 (key tag carry, applied); 1 held (2681, Appendix B, same carry fix as 4552); 1 rejected (2824, 3.1.3, editorial) | RDATA of DNSKEY (2), RRSIG (3), NSEC (4), DS (5); canonical order and form (6); algorithm and digest numbers (appendix A); key tag (appendix B) |
| RFC 4035 | Proposed Standard, current; updated by RFC 4470, 6014, 6840, 8198, 9077, 9520, 9824 | 2 verified, neither on 5.3 (3044, the Updates line, and 5226 on 3.1.4.1); 1 held on 5.3.1 (8037, MUST to SHOULD try every matching DNSKEY; not read against the code: unchecked); 1 rejected (7972, 4.2) | checking an RRSIG (5.3.1 to 5.3.4); the example zone of appendix A and the answers of B.1, B.6 and C.1, C.6 as test vectors |
| RFC 3597 | Proposed Standard, current; updated by RFC 4033, 4034, 4035, 5395, 6195, 6895 | 1 verified on section 7 (1062, above) | which types lowercase the names in their RDATA (7) |
| RFC 6840 | Proposed Standard, current; updates RFC 4033, 4034, 4035, 5155; updated by RFC 8749 | 3 verified, all on IANA considerations; 1 rejected on 5.11; 1 held on 4.2 | the NSEC and RRSIG case rule (5.1), unknown DS digests (5.2), any valid RRSIG suffices (5.4), key tag for algorithm 1 (5.5), mandatory algorithm rules (5.11) |
| RFC 5155 | Proposed Standard, current; updated by RFC 6840, 6944, 9077, 9157, 9276, 9905 | 3 verified (3441 on 7.2.3 and 8.5, 3544 on 3.3 naming base32hex, 4622 on 7.2.8), 1 reported (4993), 1 rejected (3479, the example is valid base32hex); 3441 and 3544 change the proof logic and the hash text and are applied in `denial` (the NSEC3 proofs, hashing and Opt-Out) | NSEC3 and NSEC3PARAM RDATA (3.2, 4.2) |
| RFC 4509 | Proposed Standard, current | 0 verified (1 held, 2752) | DS digest type 2 and its example (2); ignore SHA-1 digests beside SHA-256 (3) |
| RFC 3110 | Proposed Standard, current; updated by RFC 6944 | 2 verified: 2811 (signature padded to the modulus length, applied: cryptokit requires it), 4502 (editorial) | RSA key format and the 4096-bit limit (2) |
| RFC 5702 | Proposed Standard, current; updated by RFC 6944 | 1 verified, 7090 on section 8.2 (not used) | RSA/SHA-2 key sizes (2), signatures (3), the examples (6) |
| RFC 6605 | Proposed Standard, current | none | ECDSA key and signature formats (4), the examples (6) |
| RFC 8080 | Proposed Standard, current | 1 verified, 4935 on section 6 (applied: the Ed25519 example is `MX 15 2 3600` with another signature) | EdDSA keys and signatures (3, 4), the examples (6) |
| RFC 9905 | Proposed Standard, current; updates RFC 4034, 5155 | none | SHA-1 signature algorithms: still validated, treated as unsupported by default (2) |
| RFC 1982 | Proposed Standard, current | none | serial number comparison (3.2) for RRSIG times |
| RFC 4033 | Proposed Standard, current; obsoletes RFC 2535 and others; updated by RFC 6014, 6840 | 1 verified, 3043 (the Updates line, drops RFC 3007); not applied | only as the source of the "indeterminate" meaning that RFC 7672 2.1.1 names (5, "no trust anchor that would indicate that a specific portion of the tree is secure"); no other section read |
| RFC 7672 | Proposed Standard, current | 1 verified, 5395 on 2.1.1 (the "indeterminate" status in the sense of RFC 4033, not RFC 4035, is classified "insecure"): applied, a name with no trust anchor at or above it is `Insecure(NoTrustAnchor)` (`chain.rs` `InsecureReason::NoTrustAnchor`, `validator.rs`, `validator_tests.rs`, `docs/dnssec-design.md` Results); 1 held, 6283 on 3.2.2 (not used) | DANE for SMTP: 2.1.1 (Secure, Insecure, Bogus and Indeterminate and what an application does with each), 2.1.3 (a DNAME alias is handled as the CNAME it synthesises; the first insecure CNAME makes the rest insecure), 2.2.2 (the security of the first alias is what DANE needs; `tests/dnssec_signed_dname_cname.rs`) |
| RFC 4035 (5.3.1, 5.3.3) | as above | 2 verified elsewhere, none on 5.3.1 or 5.3.3 | read 2026-12-20: the signer must be the zone that contains the RRset (5.3.1; the validator accepts any enclosing Secure zone, a known limit in `docs/dnssec-design.md`), and every record's TTL in an authenticated RRset is at most the least of the received TTLs, the Original TTL and the signature's time left (5.3.3; applied to `Validated::records`) |
| RFC 9077 | Proposed Standard, current; updates RFC 4034, 4035, 5155, 8198 | none | an NSEC or NSEC3 TTL is the lesser of the SOA MINIMUM and the SOA TTL (3.1 to 3.3) for `Validated::ttl_cap`; 3.4 (replaces RFC 8198 5.4) read; the cap on aggressive use is not built |
| RFC 2308 | Proposed Standard, current; see the spine | 3 verified, all editorial (461, 4489, 8188); 4 held, editorial | the negative TTL is the lesser of the SOA TTL and MINIMUM (3, 5) for `ttl_cap`, with RFC 9077 3; the spine row has the rest |
| RFC 9520 | Proposed Standard, current; updates RFC 2308, 4035, 4697 | 1 verified, 7838 on 7.2 (a reference DOI, editorial) | validation failures are cached (3.4, which strengthens RFC 4035 4.7 to MUST), for at least 1 second and at most 5 minutes (3.2) for `cache.rs` and the `failure_first` and `failure_max` limits; 3.1, 3.3 not used |
| RFC 8198 | Proposed Standard, current; updates RFC 4035; updated by RFC 9077 | none | status only; aggressive use of the validated cache is not built (`denial/mod.rs`) |
| RFC 5011 | Internet Standard (published as Proposed Standard), current | none | the REVOKE flag is bit 8 (3, read) and a revoked key must not be used as a trust anchor (2.1, read); `Dnskey::is_revoked` marks it so a revoked key is never used; rollover (the add hold-down) is not built |
| RFC 9718 | Informational, current; obsoletes RFC 7958 | none | the format of IANA's `root-anchors.xml`: KeyDigest elements and their validity range (2.1, 2.2 read) for the built-in anchors in `anchors.rs` |
| RFC 9904 | Proposed Standard, current; **obsoletes RFC 8624**; updates RFC 9157 | none | moves algorithm requirements to the IANA registries (abstract), so the registry rows below are the authority; Table 2 (3) gives the initial values, and the registry now says MUST NOT to validate with algorithm 12 where Table 2 says MAY, so Table 2 is not copied |
| RFC 8624 | Proposed Standard, **obsoleted** by RFC 9904; obsoletes RFC 6944; updated by RFC 9157 | 0 verified; 2 rejected (6227, 8144) | not used; listed so it is not cited, see "Obsolete: do not cite" |
| RFC 2230, RFC 2874, RFC 6672 | KX is Informational, A6 is Historic, DNAME is Proposed Standard | none | the RDATA layouts of KX (3.1), A6 (3.1.1) and DNAME (2.1) for the canonical-form walker |
| IANA `dns-sec-alg-numbers` | file updated 2026-12-03 | | algorithms 1, 3, 6 and 12 MUST NOT be used to validate; 5 and 7 are RECOMMENDED for validation there, while RFC 9905 2 says to treat them as unsupported: the policy switch |
| IANA `ds-rr-types` | file updated 2026-01-13 | | digest types 1 (SHA-1), 2 (SHA-256), 4 (SHA-384) |

## Denial of existence (`dnskit::dnssec::denial`)

Read through the `rfc_*` tools on 2026-12-19; no number, section or wording here is from memory. "Applied" means the
verified erratum changes the code or a test.

| Document | Status | Errata (at reading) | Used for |
|---|---|---|---|
| RFC 4034 | as above | none on 4.1.1 | the last NSEC's next name is the apex (4.1.1), the type bit map (4.1.2), canonical order (6.1) |
| RFC 4035 | as above | none on 3.1.3, 5.2, 5.3.4, 5.4 | which NSEC records a response carries (3.1.3), referrals and the parent-side DS proof (5.2), the wildcard expansion (5.3.4), the denial rules and the ignored NSEC and RRSIG bits (5.4); appendix A (zone) and B (responses) as test vectors |
| RFC 6840 | as above | none on 4.1 to 4.4 | ancestor-delegation and DNAME records deny nothing below them (4.1), ANY (4.2), the CNAME bit (4.3), the delegation proof needs NS (4.4) |
| RFC 5155 | as above | 3441 (applied: the no data answer for an empty non-terminal under an Opt-Out span carries the closest provable encloser proof, read in full for 7.2.3; the text it gives for 8.5 is cut off by the tool and stays unread), 3544 (applied: base32hex), 4622 (server side only), 4993 reported (a stray A record in appendix A, not relied on) | the hash (5), Opt-Out (6, 9.2), the validator rules (8.1 to 8.9), appendix A (zone) and B (responses) as test vectors |
| RFC 9276 (BCP 236) | Best Current Practice, current; updates RFC 5155 | 1 verified (7104, 2.2, typo); 1 rejected (8090, 7.2, a dead link) | validators may treat iterations above 0 as insecure and must verify the signature first (3.2); one threshold for insecure and SERVFAIL (4), which dnskit does not meet: see "Departure from RFC 9276" below |
| RFC 9824 | Proposed Standard, current; updates RFC 4034, 4035 | none | compact denial: a matching NSEC or NSEC3 whose bit map may hold NXNAME (2, 3, 4, 7.1), the answer is no data and the response code is not authenticated (8) |
| RFC 7129 | Informational, current | 9261 (applied: the next hashed owner name in 5.6 is `117GERCP...`, used corrected) | the NSEC3 examples of 5.5 and 5.6 and the hashes of appendix C |
| RFC 4592 | Proposed Standard, current | none on 3.3.1 | closest encloser and source of synthesis |
| RFC 4648 | Proposed Standard, current | not read for errata | base32hex alphabet (7) and its vectors (10) |

## Departure from RFC 9276: where Insecure turns into SERVFAIL

Read on 2026-12-25 through `rfc_read`, `rfc_info` and `rfc_errata`: sections 3 and 4. Neither erratum on file (7104,
verified, on 2.2; 8090, rejected, on 7.2) touches them.

**What the RFC asks.** Section 3.2 lets a validator answer insecure, or SERVFAIL, for NSEC3 iterations above 0, and
requires the NSEC3 signature to be verified before an insecure answer. Section 4 says validators SHOULD set the count
above which a zone is treated as insecure to the same count at which they begin returning SERVFAIL, because the range
between the two is open to an attacker in the middle as if the zone were unsigned. Section 3.2 also says a validator
answering insecure or SERVFAIL for such a parameter, after validating it, SHOULD send Extended DNS Error 27.

**What dnskit does** (`dnskit::dnssec`, default `DenialConfig`). Two separate limits decide, so the two points
differ:

- `max_nsec3_iterations` (50): above it a proof that holds is `Insecure(Nsec3Iterations)`. A direct DS question is the
  exception: a proof that the name is no delegation stays Secure.
- `hash_budget` (16384 SHA-1 invocations per proof): a proof that costs more is Bogus. Each name hashed costs the count
  plus one, so the count at which this happens depends on the proof. A name error hashes the name, each ancestor down to
  the closest encloser, and the wildcard: three names for a name one label below the apex (Bogus from 5461 iterations),
  five for three labels below (from 3276), and 127 for 125 labels below `ex` (from 129). From 16384 one hash is over the
  budget, and every denial below the apex is Bogus, as is the proof for a wildcard answer and for an absent DS. The
  apex's own no data answer stays `Insecure(Nsec3Iterations)`.

So a count of 51 or more can be Insecure where section 4 would have the validator either still authenticate or already
fail. Extended DNS Error 27 is not sent: the validator returns a verdict, not a DNS response, and `dnskit` only names
the option code.

**Settings.** No pair of values gives one count below which every proof is Secure and above which every proof is Bogus:
the budget is per proof and proofs hash different numbers of names. `max_nsec3_iterations = u16::MAX` does remove the
Insecure range, since no count is then over the limit: an honest proof is Secure while the budget pays for it and Bogus
once it does not. The point of failure still varies with the proof, and the validator then hashes at any count up to the
budget instead of answering early.

**For a caller.** Treating `Security::Insecure(InsecureReason::Nsec3Iterations)` as SERVFAIL moves the point of failure
down to `max_nsec3_iterations`, and the caller can attach Extended DNS Error 27 there. It is not quite the same as a
threshold inside the validator: the DS answers that stay Secure (above) are not caught, and an answer through a CNAME
chain reports the first Insecure reason only, so an earlier link that is Insecure for another reason hides this one.

## Link-local names and service discovery (`PLAN.md`; all built)

Read through the `rfc_*` tools on 2026-12-27; no number, section or wording here is from memory. Errata are as the tool
reported them that day.

| Document | Status | Errata (at reading) | Used for |
|---|---|---|---|
| RFC 6762, Multicast DNS | Proposed Standard, current | 0 verified; 1 held (4977, 6.1, the NSEC next name under compression); 1 rejected (4529, appendix G) | read: 3 (¶1 to ¶7), 5, 6.1 (¶1 to ¶14), 6 ¶11 (by search: responses come from port 5353, others are ignored), 6.7, 7.1, 7.2, 10, 11, 16, 17, 18 |
| RFC 6763, DNS-Based Service Discovery | Proposed Standard, current; updated by RFC 8553 | 0 verified; 1 held (6312, 7.1, editorial) | read: 4, 5, 6, 9, 12 |
| RFC 4795, LLMNR | **Informational**, current | 6 verified, all editorial (846 to 850 wording; 851, 4.2, a stray blank line, whose text carries the MUST and SHOULD of D18) | read: 2 (all of 2.1 to 2.9), 3, 4, 5, 7, errata |
| RFC 8553 (BCP 222), DNS Attrleaf Changes | Best Current Practice, current; updates RFC 2782, 6763 and others | none | status, and 2.1: it lists RFC 6763 among documents using a TXT RRset under underscored names, which are to be registered; no row changes |

Since then the M7 rows are built as the `mdns` feature and the M9 rows as the `llmnr` feature (`ROADMAP.md`).

The M8 rows were built after a second reading on 2026-12-27: RFC 6762 2, 5.2, 5.4, 6, 7, 8.3, 10, 11, 15, 17 and 18,
RFC 2181 8, and the errata of both (none on those sections that changes a rule). Points the rows do not say:

- A querier that gets an answer with the cache-flush bit SHOULD stop its series and wait for 80 percent of the TTL (5.2).
- A cache-flush bit ends records heard more than a second before whoever sent them (10.2): no rule keeps it to their
  sender. It MUST NOT be set on shared records (10.2), and the DNS-SD PTR records are given as shared (8.3), so the
  cache does not obey it on them.
- A TTL with the top bit set is read as zero, and a receiver may cap any TTL (RFC 2181 8).
- Known answers are said by 7.1 to apply generally to shared records only; a unique record with half its life left is
  listed too.
- Not built, and not in the rows: duplicate question suppression (7.3, SHOULD), passive observation of failures (10.5,
  SHOULD), reconfirmation of a record on a failure (10.4; its MUST is for a cache that takes such a hint).

What did not hold as first drafted, from `lankit`'s plan:

- A unicast reply needs more than an on-link source: a querier MUST only accept unicast responses that answer a
  recently sent query that asked for them (RFC 6762 6, read with 5.4 and 5.5 when `mdns.source` was built, with the
  whole of 6 and 18 and RFC 2782 for the SRV order).
- The class top bit is the cache-flush bit only in resource records of **responses** sent to port 5353, by multicast or as a
  unicast reply to a QU question: not in known answers or legacy unicast replies, and not in OPT or other pseudo-records
  (10.2).
- "Never from source port 5353" is the rule for one-shot queries (5.1). A continuous querier MUST send from 5353 (5.2).
- "Discard replies not from on-link" is not a test of the source address alone: a reply sent to the mDNS group is deemed
  local whatever its source (11).

## Delegation and referrals (rows `zone.delegation*`, `resp.referral`; read 2026-12-27)

| Document | Sections read | What it decides here |
|---|---|---|
| RFC 1034 | 4.2.1, 4.3.2 (errata on 4.3.2: only 4740) | what a cut and glue are; glue is used only in a referral; step 3b is the referral |
| RFC 1035 | 5.2 | a zone with errors is not loaded; what lies outside the authoritative nodes should be glue |
| RFC 2181 | 6, 6.1, 6.2 (one rejected erratum on 6) | NS at a cut belongs to the child, so AA is clear; other data there is to be ignored (dnskit refuses it) |
| RFC 4034 | 5 | DS is type 43 and appears on the parent's side only |
| RFC 4035 | 2.4, 2.6, 3 (paragraph 5), 3.1.4, 3.1.4.1 | DS never at an apex; DS at a cut is the parent's; a server with only the child answers no data. DS in referrals is for security-aware servers, which dnskit is not |
| RFC 4592 | 4.2, 4.6 | NS at a wildcard owner is undefined (refused with both switches on) |
| RFC 9471 | 1, 2, 3 (no errata) | in-domain glue is all sent or TC is set; sibling glue may be dropped |
| RFC 9499 (BCP 219) | 4 ("Referrals"), 7 (zone cut, glue, in-domain, sibling) | the vocabulary; AA is set on a CNAME followed by a referral |
| RFC 5936 | 3.5 | occluded names arise from update, which is not built; data below a cut is refused at load instead |

## Documents checked for status and **not built** (see `PLAN.md`)

| Document | Title | Status | Why listed |
|---|---|---|---|
| RFC 4035 | Protocol Modifications for DNSSEC | Proposed Standard, current; obsoletes RFC 2535 and others; updated by RFC 4470, 6014, 6840, 8198, 9077, 9520, 9824 | The server and stub do not validate: DO is parsed only (the validator is `dnskit::dnssec`, behind the `dnssec` feature, see the section above). RFC 9715 Appendix A quotes it for the 1220-octet minimum |
| RFC 5936 | DNS Zone Transfer Protocol (AXFR) | Proposed Standard, current; updates RFC 1034, 1035; updated by RFC 9103 | AXFR is REFUSED |
| RFC 1996 | DNS NOTIFY | Proposed Standard, current; updates RFC 1035 | NOTIFY opcode is NOTIMP |
| RFC 2136 | DNS UPDATE | Proposed Standard, current; updates RFC 1035; updated by RFC 3007, 4033 to 4035 | UPDATE opcode is NOTIMP |
| RFC 7858 | DNS over TLS | Proposed Standard, current; updated by RFC 8310 | client only, pinned key, in the unpublished `dnskit-tls` |
| RFC 8484 | DNS Queries over HTTPS | Proposed Standard, current | client only, pinned key, `POST` over HTTP/1.1, in the unpublished `dnskit-tls`; 5.1 (read 2026-12-20, no errata on it): a client MUST account for `Age` in the TTL, as `Reply::age`, `Reply::reduce_ttls` and the `validate` example's `keep at most` do |
| RFC 8490 | DNS Stateful Operations | Proposed Standard, current; updates RFC 1035, 7766 | not built; defines a new opcode |
| RFC 7873 | DNS Cookies | Proposed Standard, current; updated by RFC 9018 | not built (decision D4); its section 5.2 was read to see what a server owes a cookie-bearing client |
| RFC 9018 | Interoperable DNS Server Cookies | Proposed Standard, current; updates RFC 7873 | not built |
| RFC 8767 | Serving Stale Data | Proposed Standard, current; updates RFC 1034, 1035, 2181 | no caching; its abstract matters for the TTL high-bit question (D9) |
| RFC 8906 | A Common Operational Problem in DNS Servers: Failure to Communicate | Best Current Practice (BCP 231), current; 1 verified erratum (not read) | **read in part** (outline, 3.2.1, 7): the response-code selection and the test battery (`resp.rcode-select`, `conf.rfc8906`); the 8.1 and 8.2 test bodies read by a research subagent, 8.1.3.1 and 8.1.3.2 re-read 2026-12-13. It has no BCP 14 keywords; it is operational guidance |
| RFC 9210 (BCP 235) | DNS Transport over TCP - Operational Requirements | Best Current Practice, current; updates RFC 1123, 1536 | normative sentences read by a research subagent: servers serve UDP and TCP, per-source limits and idle timeouts allowed (`int.limits`) |
| RFC 6895 (BCP 42) | DNS IANA Considerations | Best Current Practice, current; obsoletes RFC 6195; updates RFC 1183, 2845, 2930, 3597 | 2, 2.2, 2.3, 3.1 read by a research subagent (header bits Z/AD/CD, opcodes, RCODE 16, meta-TYPEs); these are 2013 values and `src.iana` still checks them against the registry |
| RFC 2606 (BCP 32) | Reserved Top Level DNS Names | Best Current Practice, current; updated by RFC 6761 | `.test`, `.example`, `.invalid`, `.localhost` (2); `zone.lab-domain` |
| RFC 6761 | Special-Use Domain Names | Proposed Standard, current; updates RFC 1918, 2606 | 6.2 `test.`: authoritative servers answer negatively by default unless configured otherwise; 6.3, 6.4: they SHOULD answer `localhost.` with loopback and `invalid.` with NXDOMAIN for `resp.special-use` |
| RFC 8914 | Extended DNS Errors | Proposed Standard, current | status only; not built |
| RFC 10029 | DNS Multiple QTYPEs | Proposed Standard (2026-07) | an EDNS option; does **not** change QDCOUNT or RFC 9619; not built |
| RFC 10001 (BCP 91) | DNS Transport in Mixed IPv4/IPv6 Environments | Best Current Practice (2026-08), obsoletes RFC 3901 | status only |
| RFC 1123 (STD 3) | Requirements for Internet Hosts | Internet Standard, current; updated by RFC 2181, 7766 and others | 6.1.3.3 (retransmission, backoff, a 5 second default) and 6.1.3.6 (MD and MF must not be loaded; its one verified erratum on that section is editorial) read, the rest status only; RFC 7766 5 updates its 6.1.3.2 |

## Obsolete: do not cite

| Document | Status | Replaced by |
|---|---|---|
| RFC 2671 (EDNS0) | obsolete | RFC 6891 (per its `obsoletes` list) |
| RFC 2673 (binary labels) | obsolete | RFC 6891 obsoletes it and deprecates binary labels |
| RFC 5966 (DNS over TCP) | obsolete | RFC 7766 |
| RFC 8499 (DNS terminology) | obsolete | RFC 9499 |
| RFC 1886, RFC 3152 (IPv6 DNS) | obsolete | RFC 3596 |
| RFC 882, 883, 973 | obsolete | RFC 1034, 1035 |
| RFC 2535 (DNSSEC) | obsolete | RFC 4035 and siblings |
| RFC 8624 (DNSSEC algorithm requirements) | obsolete | RFC 9904 (per its `obsoletes` list) and the IANA registries |

## Errata that matter

| Document | Erratum | Section | Effect on this repository |
|---|---|---|---|
| RFC 1035 | 2130, verified, technical | 3.2.1 | 3.2.1 says the TTL is a signed 32-bit integer, 4.1.3 says unsigned, and 2.3.4 says "positive values of signed 32 bit number"; the erratum chooses unsigned. `dns.ttl` carries unsigned on the wire and caps the loader (decision D9) |
| RFC 1035 | 562, verified, technical | 6.4.2 | the IQUERY example has the wrong header; irrelevant to a server that answers IQUERY with NOTIMP |
| RFC 1035 | 6601, verified, technical | 7.1 | the absolute-time wording applies to caches, not zones; no row (no caching) |
| RFC 1035 | 563, 5728, 6264, 6463, 6464, 6465, 6466, 7424, 7587, verified, editorial | various | spelling and grammar; `4.1.4` "occurance" and 4.1.1 "copied the corresponding reply" are among them |
| RFC 1034 | 4740, verified, technical | 4.3.2 | step 6 says "additional section of the query"; it is the response (`resp.additional`) |
| RFC 1034 | 564, verified, technical | 3.3 | spelling inside a mail-mapping sentence; no effect |
| RFC 3597 | 1063, verified, technical | 7 | a list of types in the DNSSEC canonical-form note omits RRSIG and NSEC compared with RFC 4034; no row (no DNSSEC) |
| RFC 9619 | 8426, verified, technical | 1 | the parameter name is QDCOUNT, not "QDCODE"; no behaviour change |
| RFC 2308 | 461, 4489, 8188, verified, editorial | 7.2, 1 | wording only |
| RFC 4343 | 2647, verified, editorial | 2.1 | wording only |
| RFC 6891 | 3604, verified, editorial | 9.1 | IANA registry name; no behaviour change |

## Not in the RFC series

The IANA registries are not RFCs. The protocol numbers the code takes from them are pinned to literal values and compared
with the registries by `tests/iana_registry.rs` in `crates/dnskit` (`src.iana`), by `tests/dnssec_iana_registry.rs`,
`tests/dnssec_iana_canonical_types.rs` and the `iana_*` unit tests of `dnskit::dnssec`, and by the `iana_*` unit test and
`tests/iana_registry.rs` of `crates/dnskit-tls`. The pins run everywhere. The comparisons with the XML files are skipped,
and pass, where a file is absent (`iana_root_anchors` is ignored instead); `dnskit-tls` and `tests/dnssec_iana_canonical_types.rs` read no file and hold a dated snapshot.
The release workflow fetches and compares only `dns-parameters.xml`, for the published `dnskit`. The built-in root anchors
are compared with `root-anchors.xml` only by that ignored test, run by hand where the file is supplied. UEFI 2.11 is on disk but not served by a tool; see [sources.md](sources.md). DNS cookie and
zone-transfer behaviours are listed above for status only, as are DoT and DoH for the library and the responder.

## Not read

`rfc_search` was not used to look for DNS extensions beyond the documents above, for example the later documents that
assign the AD and CD header bits, name-error handling for empty non-terminals beyond RFC 4592 2.2.2, or documents that
update RFC 9619; none was found by the documents read, and none is claimed absent.
