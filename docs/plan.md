# Portfolio position

This file has the shape `projecthub shells generate` gives generated projects, written by hand because `dnskit` is **not
yet registered** in `D:\code\PORTFOLIO.md` (the scaffold came from the projecthub Rust workspace template; this pass
edits nothing outside this repository). When it is registered, regenerate this file from the portfolio plan and discard
this one. Two documents govern this project and they govern different things: the obligation table in
[../ROADMAP.md](../ROADMAP.md) governs protocol work, meaning which rows exist and what evidence closes one, and this file
governs sequencing, meaning which wave this project sits in, what has to exist before it can ship behaviour, and what must
not be started while it is unfinished. `PORTFOLIO.md` at the workspace root is the authority on both.

## Position

**Tier: not assigned. Wave: not assigned.** The practical position is that of a small support library for `pxekit`: it
exists so `pxeserve` can answer name lookups for name-based UEFI HTTP Boot URIs, which `pxekit` v1 avoids by using IP
literals. `pxekit` is the intended first consumer, and only if the owner takes decision D8 in `ROADMAP.md`; other
projects already link the library (see "Consumed by").

## Depends on

- **No other project in the workspace, for the library.** It is standalone and sans-I/O, and without features takes no
  dependency beyond `std` (an addition needs its reason in the commit message, `AGENTS.md`). The `dnssec` feature takes
  the first-party `cryptokit` (D22). The unpublished `dnskit-tls` crate
  depends on the `tlskit` crates.
- **The IANA DNS registries** (`src.iana`, first-read from `D:\reference\iana\dns-parameters.xml`) for rows that need an RCODE, opcode or flag value outside the RFC 1035
  tables (`edns.version`, `resp.opcodes`, `dns.header.codes`). Wire-codec rows that only use RFC 1035, 2181, 3596, 3597 and
  6891 values do not wait.
- **UEFI chapter 29 DNS text** (`src.uefi-dns`): read twice; the row stays open until a capture confirms the on-wire
  behaviour. `resp.uefi.a-aaaa` is built from the text.
- **A Hyper-V DNS capture** (`src.capture`, owner decisions D6 and D7). It blocks `src.uefi-dns` and `int.uefi.capture`.

## Consumed by

- **pxekit** (`D:\code\pxekit`), through `pxeserve`, which owns the sockets, the rate limits and the log. `pxekit`'s own
  `PLAN.md` lists "No DNS" as a deliberate non-goal; this project does not change that file. Whether to change it is
  decision D8.
- **lanward** (`D:\code\lanward`) and **smtpkit** (`D:\code\smtpkit`) depend on the library by path.
- **lankit** (`D:\code\lankit`, a plan) is to consume the mDNS, DNS-SD and LLMNR querying planned here on 2026-12-27
  (M7 to M9); it keeps NetBIOS, WS-Discovery, the storage service types and its command line.

## Sequencing rules

- At most two projects in the portfolio carry real effort at once; check `PORTFOLIO.md` before starting code here.
- Do not start M5 (`int.*`) before `pxekit` has its own M3 HTTP Boot rows `[ok]`: a DNS responder with no boot server
  asking for names is a shell.
- The M1 to M4 rows (codec, EDNS, responder, client) are built. What is still `[open]` in `ROADMAP.md` is in M0, M5
  and, added 2026-12-27, M7 to M9 (link-local names and service discovery), which do not depend on M5.
- `zone.wildcard` and `zone.text` are built (see D10 and D13 in `ROADMAP.md`). The cookie work stays unbuilt unless
  owner decision D4 says so.
- No row is closed on a source marked "not read" in `docs/sources.md`; read it first.

Protocol facts come from `docs/rfc-map.md` and the RFC Editor record, never from memory. This file positions the work; it
is not a source for anything a row cites.
