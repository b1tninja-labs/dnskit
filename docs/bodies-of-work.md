# Bodies of work to use, and what primarysource lacks

Written 2026-12-05. Answers two questions: does dnskit need any primarysource catalog beyond the RFC corpus, and which
standards and bodies of work should the implementation lean on. Status is as read through `rfc_info`; "read" means the
sections are listed in `docs/rfc-map.md`.

## Catalogs

| Catalog | Needed? | Why |
|---|---|---|
| `rfc_*` (RFC Editor corpus, 414 current DNS-subject documents) | **Yes, sufficient for every wire and behaviour row** | Serves status, successors, errata and section text. `rfc_browse(subject='dns')` has subtopics `edns`, `special-use-domain-names`, `dns-update`, `dnssec`, `dns-privacy` |
| `itu_*`, `nist_*`, `usb_*`, `bluetooth_*`, `iso_*`, `gm_*`, `sae_*`, `fido`, `w3c`, `openspecs` | No | None holds DNS. `openspecs` (Microsoft protocol documents) might hold Windows DNS client behaviour, but the client that matters is UEFI firmware, not Windows; not searched |
| MCP resources of primarysource | None | `ListMcpResourcesTool` returned nothing for the server |
| **IANA DNS parameter registries** | **Not a gap: on disk** | `D:\reference\iana\dns-parameters.xml` (fetched 2026-12-05, registry updated 2026-12-03, provenance in `manifest.json`) holds RR TYPEs, CLASSes, OPCODEs, RCODEs, EDNS0 option codes, header and EDNS flags, label types, extended DNS error codes and more. No MCP tool serves it; it is read with a script. The same folder holds `dns-svcb.xml`, `dns-sec-alg-numbers.xml`, `dhcpv6-parameters.xml` and `bootp-dhcp-parameters.xml`. Row `src.iana`. I first reported this as a gap because I had not looked in `D:\reference` |
| **UEFI 2.11 chapter 29 (EFI DNS4/DNS6)** | Gap, **first pass done** | On disk in `D:\reference`, no tool serves it. A research subagent read 29.4, 29.5 and 24.7.8.2: A (DNS4) or AAAA (DNS6) lookups, UDP or TCP selectable, EDNS, TC handling, server failover and default retries not stated. Notes in the shared notes folder (`dnskit-uefi-dns-notes.md`); row `src.uefi-dns` stays open for a second read and a capture |
| Packet captures (Hyper-V firmware) | Gap, needed | Owner's host. Rows `src.capture`, `int.uefi.capture` |

## Standards worth building on, in the order they pay off

1. **RFC 1034/1035 (STD 13) plus its update chain** (rfc-map spine). Core.
2. **RFC 8906 (BCP 231), "Failure to Communicate"** (found this pass, previously listed as not read). Its sections 3 and 8
   are a ready-made **conformance battery** for an authoritative server (zone existence, unknown types, header bits, unknown
   opcodes, TCP, minimal EDNS, EDNS version negotiation, unknown options and flags, truncation, DO=1), and section 7 fixes
   the response-code choices. Sections 3.2.1 and 7 were read; the 8.x test bodies were not. New rows `resp.rcode-select`
   and `conf.rfc8906`.
3. **RFC 6891 (STD 75)** EDNS(0), **RFC 7766** TCP, **RFC 9210 (BCP 235)** TCP operational requirements (status only; it
   updates RFC 1123 and 1536 and aligns with RFC 7766), **RFC 9715** UDP size, **RFC 9619** QDCOUNT, **RFC 8482** ANY.
4. **RFC 9267** (parser anti-patterns, Informational): the source of the `hostile.loops` corpus.
5. **RFC 2606 (BCP 32) and RFC 6761**: lab zones go under `.test`. RFC 6761 6.2 says authoritative servers SHOULD answer
   negatively for test names by default unless configured to answer positively, and operators using test names SHOULD
   make their authoritative servers authoritative for them: exactly this server's configuration. New row `zone.lab-domain`.
   RFC 8375 (`home.arpa.`, current) is the alternative for home-network use; not needed.
6. **RFC 3597** unknown types, **RFC 4343** case, **RFC 3596** AAAA, **RFC 2308** negative answers, **RFC 4592** wildcards
   and empty non-terminals, **RFC 2181** clarifications.

## Candidates found but not adopted

| Document | Status | Decision |
|---|---|---|
| RFC 8914 Extended DNS Errors | Proposed Standard | Could explain REFUSED and NOTIMP to a debugging human; an EDNS option, so addable later without a wire change. Not built; not read |
| RFC 8427 (DNS messages in JSON, Informational) and RFC 8618 (C-DNS, Proposed Standard) | status only | Candidate **fixture formats** for `src.capture`. Hex fixtures stay the default because they are what the parsers eat; decide when captures exist |
| RFC 10029 DNS Multiple QTYPEs (2026-07, Proposed Standard) | normative sentences read | An **EDNS option** (query and response forms), not a QDCOUNT change; RFC 9619's QDCOUNT rule is unchanged. A server that does not implement it ignores the option (RFC 6891) and never sends the response form. Not built. (An earlier version of this document said it interacted with QDCOUNT; that was wrong) |
| RFC 10001 (BCP 91, obsoletes RFC 3901) | status only | Mixed IPv4/IPv6 operation of authoritative servers and stubs. Relevant if the lab serves both families; not read |
| RFC 9199 large authoritative operators, RFC 9520 negative caching of failures, RFC 9859 generalized notifications, RFC 9567 error reporting | listed in the DNS subject browse | Not relevant to a static lab zone |
| RFC 8553, 8552 underscored names | listed | Matter only if SRV or attribute names are served; `dns.name.limits` already accepts `_` |
| RFC 9460 SVCB/HTTPS RRs | listed | Not built; unknown types are carried opaquely (RFC 3597), which is enough if a firmware ever asks for HTTPS RR |

## In the workspace: `D:\code\namespy`

The owner's own project (github.com/b1tninja/namespy, default branch `master`, 181 commits at reading): a pure-Python DNS
stack with a wire codec, an iterative resolver, a stub, a loopback demo server and its own `docs/rfc-map.md`. Read only
by listing and sampling; its tests were not read. What it offers dnskit:

- **A differential oracle without any download** (decision D14 resolved cheaply): its stub and server can be run against
  dnskit's responder and codec in test, and its decoder can parse dnskit's output. It is an implementation, not a
  specification, so a disagreement is a lead to check against the RFC, never a verdict.
- **A cross-check on constants**: `namespy/enums.py` (494 lines) says it follows the IANA registries with references per
  assignment and records the BADVERS/BADSIG renumbering and a registry/RFC 7873 mismatch for BADCOOKIE. Check dnskit's
  constants against `D:\reference\iana`, not against this file.
- **Behaviour it already worked out** that is also dnskit's: EDNS in `edns.py`, zones in `zone.py` (787 lines), an
  authoritative-and-forwarding server in `server.py` (2394 lines), `mqtype.py` (RFC 10029), cookies, DoH.
- **Where "the root zone" comes from, since you asked**: namespy does **not** download the root zone. It ships root hints
  inside the package (`namespy/named.root`, header dated 2019-01-07) and `refresh_root_hints()` fetches
  `https://www.internic.net/domain/named.root`; DNSSEC trust anchors come from
  `https://data.iana.org/root-anchors/root-anchors.xml`. For dnskit a root zone matters only as a large realistic corpus
  for the zone loader and codec; **I did not download it or any other file**. Fetching it would be an outbound request
  to a third party and needs your go-ahead.

## Outside the workspace

Other open-source DNS servers and test suites and DNS-OARC tooling would be consulted by an implementer, but nothing in
this workspace serves them and I read none; D14 is the place to decide.
