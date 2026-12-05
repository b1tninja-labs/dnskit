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
literals. `pxekit` is the first and only consumer, and only if the owner takes decision D8 in `ROADMAP.md`.

## Depends on

- **No other project in the workspace.** The library is standalone and sans-I/O, and takes no dependency beyond `std` in
  v1 (an addition would need its reason in the commit message, `AGENTS.md`).
- **The IANA DNS registries** (`src.iana`, first-read from `D:\reference\iana\dns-parameters.xml`) for rows that need an RCODE, opcode or flag value outside the RFC 1035
  tables (`edns.version`, `resp.opcodes`, `dns.header.codes`). Wire-codec rows that only use RFC 1035, 2181, 3596, 3597 and
  6891 values do not wait.
- **UEFI chapter 29 DNS text re-read by a second reader** (`src.uefi-dns`, first pass done) before `resp.uefi.a-aaaa`
  closes.
- **A Hyper-V DNS capture** (`src.capture`, owner decisions D6 and D7). It blocks `int.uefi.capture` and nothing earlier.

## Consumed by

- **pxekit** (`D:\code\pxekit`), through `pxeserve`, which owns the sockets, the rate limits and the log. `pxekit`'s own
  `PLAN.md` lists "No DNS" as a deliberate non-goal; this project does not change that file. Whether to change it is
  decision D8.

## Sequencing rules

- At most two projects in the portfolio carry real effort at once; check `PORTFOLIO.md` before starting code here.
- Do not start M5 (`int.*`) before `pxekit` has its own M3 HTTP Boot rows `[ok]`: a DNS responder with no boot server
  asking for names is a shell.
- Start with M1 (the wire codec and the hostile baseline). The responder rows (M3) are worth nothing on a codec that has
  not survived `hostile.loops`.
- Rows `zone.wildcard`, `zone.text` and the cookie work stay unbuilt unless their owner decision (D10, D13, D4) says so.
- No row is closed on a source marked "not read" in `docs/sources.md`; read it first.

Protocol facts come from `docs/rfc-map.md` and the RFC Editor record, never from memory. This file positions the work; it
is not a source for anything a row cites.
