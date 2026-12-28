# dnskit sources: the specification spine

Written 2026-12-05 (M0). **In primarysource** means a tool of the `primarysource` MCP server serves it, with a ref (the
RFC series: `rfc_*`). **In D:\reference** means the file is on disk but no MCP tool serves it. **Not read** means the
source is named because a row will need it, and nobody has read it. **Not found** means searched and absent. Nothing here
quotes a specification at length, and no row in `ROADMAP.md` takes an RR type number, RCODE, opcode, option code, flag
bit or section number from memory.

## How the catalog was reached

- primarysource tool group used: `rfc_*` (info, outline, read, grep, errata). Each RFC's status and successors were read
  with `rfc_info`; `docs/rfc-map.md` records them. No web fetch or web search was used for this project: every claim
  about the RFCs comes from the corpus, every claim about UEFI comes from the raw-read notes another session wrote.
- `rfc_read` of RFC 6891 section 6.2 with `view='normative'` returned only the MUST and SHOULD sentences; sections 5, 6.1
  and 7 were read as plain text. RFC 6891 section 6.2.3's explanatory paragraphs (what the CLASS field of an OPT record
  means) were therefore read only through the table in 6.1.2, which is enough for the rows; the paragraph itself should be
  read before `edns.payload` closes.
- `rfc_read` of RFC 2308 returns the body as one unnumbered block; its anchors cite the printed headings (2.1, 2.1.1,
  2.2), which the text shows.
- primarysource also exposes `itu_*`, `nist_*`, `usb_*`, `bluetooth_*`, `iso_*`, `gm_*`, `sae_*`, `fido`, `w3c` and
  `openspecs`. None of them is where DNS lives and none was searched.
- `pxekit/docs/research/uefi-network-boot-notes.md` is the second-hand source for what UEFI 2.11 says about HTTP Boot. It is
  another session's paraphrase of a raw read; the DNS-specific text on disk (below) was not re-read for this pass.

## RFCs

All are **in primarysource**, with status, successors and errata in `docs/rfc-map.md`. The facts that change what a reader
of the brief would assume:

| Source | Used for | State |
|---|---|---|
| RFC 1034, RFC 1035 (STD 13) | the protocol | In primarysource, current, and **updated by about thirty later documents**. Sections 2.3.4, 3.2.2, 3.3.13, 3.3.14, 3.4.1, 4.1.1 to 4.1.4, 4.2, 4.2.1, 4.2.2 of 1035 and 4.3.2 of 1034 were read. Verified erratum 2130 on the TTL type; verified erratum 4740 on 1034 4.3.2 |
| RFC 6891 | EDNS(0) | In primarysource, **Internet Standard (STD 75)**, obsoletes RFC 2671 and 2673. RFC 2671 and 2673 are obsolete: do not cite |
| RFC 9471 | referrals and glue (rows `zone.delegation*`, `resp.referral`) | In primarysource, Proposed Standard, current, updates RFC 1034; sections read 2026-12-27 with those of RFC 2181, 4035 and 9499 listed in `docs/rfc-map.md` |
| RFC 7766 | TCP | In primarysource; obsoletes RFC 5966; makes TCP a required part of a full implementation and of an authoritative server |
| RFC 9619 | QDCOUNT | In primarysource; a 2024 update of RFC 1035 that a reader of RFC 1035 alone will miss |
| RFC 9715, RFC 9267 | UDP size and parser anti-patterns | In primarysource, **Informational**: recommendations and a catalogue of failures, not requirements. The "pointer strictly earlier" rule is dnskit's design, justified by RFC 1035 4.1.4 ("prior occurance") and by the failures in RFC 9267 2 |
| RFC 8482 | ANY | In primarysource; **optional** behaviour (its section 7), so `resp.any` is policy, not conformance |
| RFC 2132 3.8 | DHCP option 6 | In primarysource; the same document `pxekit` cites; needed only for `int.dhcp-option6` |
| RFC 6762, RFC 6763, RFC 4795, RFC 8553 | mDNS, DNS-SD and LLMNR querying (rows `mdns.*`, `sd.*`, `link.*`, built in `src/mdns/`; `llmnr.*`, built in `src/llmnr.rs`) | In primarysource, read 2026-12-27; sections and errata in `docs/rfc-map.md`. RFC 4795 is **Informational**. The obligations were first drafted in `lankit` at `77df7dd` and re-read here |

## UEFI specification 2.11 (in D:\reference, not in primarysource)

| Source | Used for | State |
|---|---|---|
| UEFI 2.11 chapter 24, `24_Network_Protocols_SNP_PXE_BIS.html`: 24.7 HTTP Boot (24.7.3.1 device path, 24.7.5 to 24.7.8 offer selection, 24.7.8.2 DNS query) | why DNS is in scope: the name-based boot URI, the name server from DHCP, the choice among several addresses | **Second-hand**: read through `pxekit/docs/research/uefi-network-boot-notes.md` sections 3, 5 and 8, which paraphrase a raw read of 2026-12-05. 24.7.8.2 was later read for `src.uefi-dns` (next row) |
| UEFI 2.11 chapter 29, `29_Network_Protocols_ARP_and_DHCP.html`: the EFI DNS4 and DNS6 protocols | what the firmware's DNS client can send (QTYPEs, retry, transport, server selection) | **First pass read 2026-12-05 by a research subagent (29.4, 29.5, 24.7.8.2); notes in the shared notes folder, `dnskit-uefi-dns-notes.md`. Second read done 2026-12-12 (`ROADMAP.md` row `src.uefi-dns`); not yet confirmed by a capture.** Superseded text follows, kept for the record: it was on disk and unread. A search for the protocol names found 86 matches in this file (and 1 in chapter 24, 2 in chapter 2, 18 in the index). `pxekit`'s notes read 29.2, 29.3 and 29.6 only. `src.uefi-dns` is the row that reads it |

## Registries and captures (not in any corpus)

| Source | Used for | State |
|---|---|---|
| IANA DNS parameters: resource record TYPEs, CLASSes, OPCODEs, RCODEs, EDNS0 option codes, DNS header flags | every number a row leaves out: the BADVERS value, the opcodes that NOTIFY and UPDATE use, header bits that later specifications assigned inside the old Z field | **In D:\reference, read 2026-12-05.** `D:\reference\iana\dns-parameters.xml`, fetched 2026-12-05 by another session (`D:\reference\iana\manifest.json`: sha256 `e426c183...2efee3`, registry updated 2026-12-03). Re-fetched 2026-12-13 with `primarysource iana import dns-parameters`: sha256 `56c80d7a...f8b6e6`, updated 2026-12-07, which adds RR types 265 and 266 and nothing else dnskit reads; the tests compare values, not the date. Not served by an MCP tool; parsed with a throwaway script outside the repo. An earlier version of this file said this was not found; that was wrong, the store existed and I had not looked. `src.iana`. RFC 6895 was read by a research subagent |
| Packet capture of a Hyper-V Generation 2 guest's DNS queries during HTTP Boot with a name-based URI | `src.capture`, `int.uefi.capture`; `resp.uefi.a-aaaa` is built from the UEFI text and not checked against a capture | **Not found.** Blocked on the owner's host (owner decisions D6, D7) |

## Not found

- Any text, in what has been read, stating which QTYPEs, transport, EDNS use or retry timing the UEFI firmware DNS client
  uses. The UEFI notes say only that a name needs a DNS exchange and that several addresses may come back.
- A statement in RFC 9619 of a server's reply to a standard query with QDCOUNT of zero (it forbids middleboxes from
  treating it as malformed). Owner decision D11.
- A rule in any RFC read that a compression pointer must point strictly backwards. RFC 1035 says "a prior occurance of the
  same name"; RFC 9267 describes the failure. The rule in `dns.name.compress-read` is the project's.
