# namespy, assessed from dnskit's side

Written 2026-12-12 as an outside assessment: it changes no code, plan or roadmap row. It reads `D:\code\namespy` at
`345d8e6` (181 commits, clean tree) and dnskit 0.1.1 at `c742be0`. Sections 1 to 4 are findings; section 5 is opinion,
for the owner to take or leave.

How each statement is grounded:

- **Run**: observed in this pass with in-memory probes (section 3). No socket was opened and no server was queried.
- **Read**: from the named source file or document.
- **Claimed**: namespy's own README or docs say so; not exercised here.

RFC statements in sections 3 and 4 were checked through the `rfc_*` tools. RFC numbers that only label a namespy feature
are as namespy cites them.

## Summary

- namespy is far larger than dnskit: iterative and stub resolution, caching, DNSSEC validation, DoT and DoH, SVCB. None
  of it is linkable from Rust; its value is as a worked design and as a second decoder.
- As a **wire decoder oracle** it is useful. As a **responder or zone-loader oracle** it is not, today: on several
  inputs dnskit follows the RFC text and namespy does not (section 3.1). `docs/bodies-of-work.md` and `ROADMAP.md` D14
  recommend the oracle without that limit.
- The mail kits will need a resolver that neither project offers in Rust. dnskit is the natural owner of a **forwarding
  stub**, not of a recursive resolver.

## The earlier notes, rechecked

`docs/bodies-of-work.md`, "In the workspace", and `ROADMAP.md` D14:

| Statement | Now |
|---|---|
| Default branch `master`, 181 commits; pure Python | Holds |
| `enums.py` 494 lines, `zone.py` 787, `server.py` 2394 | Holds |
| Root hints are `named.root`, header dated 2019-01-07; `refresh_root_hints()` fetches Internic | Holds (date read; the fetch is claimed) |
| "Its stub and server can be run against dnskit's responder and codec in test" | Holds with a catch: `DnsServer` accepts only a `RecursiveResolver` instance. A subclass that overrides `resolve`, plus a fake transport, drives it in memory (run) |
| "Its decoder can parse dnskit's output" | Holds (run: every dnskit reply in section 3, compressed ones included) |
| "Use namespy as a test-time oracle" | Holds for decoding only; see section 3 |
| "Python 3.12" | It requires 3.12 or newer; these probes ran on 3.14.3 |
| What it offers: codec, zones, server, MQTYPE, cookies, DoH | Incomplete: iterative resolution, DNSSEC validation, SVCB, DoT, caching and mDNS are not mentioned |

No file in dnskit's code or CI refers to namespy, so D14 is still a recommendation and nothing depends on it.

## 1. What namespy does that dnskit does not

dnskit's `PLAN.md` leaves most of these out on purpose. This is an inventory, not a list of gaps.

| Area | In namespy | dnskit's position | Basis |
|---|---|---|---|
| Iterative resolution from root hints, glue and bailiwick policy, QNAME minimisation (RFC 9156, opt-in) | `resolver.py`; `resolve_steps` is a generator of step events | Not built (no recursion) | Read, claimed |
| Caching: positive, negative, resolution failure, serve-stale (RFC 8767), NXDOMAIN cut; SQLite backing | `cache/` | Not built | Read, claimed |
| Stub forwarding over UDP, TCP, DoT and DoH, with connection reuse | `stub.py`, `doh.py` | Query builder and response matcher only | Read, claimed |
| DNSSEC validation (RFC 4035), NSEC and NSEC3, trust anchors and their maintenance; needs the `cryptography` extra | `dnssec.py`, `validate.py`, `nsec.py`, `anchors.py`, `maintenance.py` | Not built; `PLAN.md` lists it | Read, claimed |
| Encrypted transports on the server side (DoT), opportunistic DoT to authorities (RFC 9539) | `server.py`, `opportunistic.py` | Not built | Claimed |
| SVCB and HTTPS codecs and presentation form (RFC 9460) | `svcb.py` | Opaque RDATA | Read, claimed |
| More typed RDATA (SRV, CAA, TLSA, the DNSSEC types) | `rdata.py` | Opaque RDATA | Read |
| Zones with delegation and referrals, `$INCLUDE`, synthesis always on | `zone.py` | Delegation and `$INCLUDE` refused; wildcards opt-in | Run, read |
| EDNS options put to use: NSID, Extended DNS Errors, padding, MQTYPE | `edns.py`, `mqtype.py` | Options carried, not interpreted | Read, claimed |
| mDNS responder, querier and cache | `mdns*.py` | Not built | Read. namespy's README says mDNS is "not spoken anywhere"; the tree has the modules and their tests, so the README looks stale |
| IDNA conversion, special-use names, blocklist and hosts helpers, query log, a dig-style CLI | `idna.py`, `special.py`, `apps/` | Not built (`dnskit-cli` is read-only and offline) | Read, claimed |
| DNS over QUIC | Declined by the owner | Not built | Read |

What dnskit does that namespy does not, seen in passing: compresses names when it writes messages (namespy's
`DnsPacket` output is uncompressed, so it cannot check dnskit's compressor byte for byte); caps UDP replies and
amplification; cuts truncated replies at RRset boundaries; validates a zone at load; and does no I/O.

## 2. What to reuse, and what to leave behind

### Ideas

- **The resolver as a sans-I/O state machine.** `resolve_steps` (`resolver.py`) yields "send this", "need that
  address", "done" and the caller performs the I/O. That is the shape a Rust stub would want, and it is the most useful
  thing namespy has to offer dnskit.
- **Outcomes kept apart.** A negative answer is a statement with a TTL from the SOA; a failure is the absence of one,
  cached for seconds to minutes (`cache/__init__.py`, citing RFC 9520). A stub API that returns one "no records" value
  for both would be wrong for mail (section 4).
- **Upstream list policy** (`stub.py`): REFUSED moves to the next server, SERVFAIL is taken as the answer, truncation
  is retried over TCP and the truncated reply is never cached. These are its choices, not all of them protocol rules.
- **Status per roadmap row, with a named test per tick** (`docs/roadmap.md`): dnskit already does this.

### Test vectors and hostile input

There is no binary corpus to copy. The hostile cases are Python literals inside tests, and `tests/test_fuzz_wire.py`
uses `hypothesis`, a third-party dependency dnskit would not take.

- Its properties are largely covered: "what is accepted re-encodes to something accepted" is the `wire` mode of
  `examples/fuzz_stdin.rs`, and truncation, pointer and count cases are in `wire_hostile.rs` and `fuzz_corpus.rs`.
- One idea worth a look: build structurally valid messages from random parts, then corrupt one octet
  (`test_one_corrupt_octet_never_brings_down_the_parser`). dnskit mutates fixed fixtures, so a seeded generator would
  reach more shapes. Not measured.
- Where namespy's tests use RFC examples (SVCB, DNSSEC), take the vectors from the RFC when the feature is built, not
  from namespy.

### Differential oracle

Good for: does a message decode or not, and to what, for the RFC 1035 types; does dnskit's compressed output decode.

Not good for, until section 3.1 is fixed there: responder semantics, zone loading, truncation and size behaviour.

Run it test-only, out of tree, with `python -B` (no `__pycache__` written into namespy). It should not enter
`cargo test`: dnskit's four required commands need no Python.

### Deliberately not carried over

- The permissive zone loader, and clamping a bad TTL instead of refusing it.
- Answering anything that fails to parse with FORMERR, responses included.
- A UDP reply as large as the client asks for, with no server cap.
- Truncating record by record. RFC 2181 section 9 permits a partial RRset when TC is set, so this is not an error;
  dnskit's whole-RRset cut is the tidier choice.
- The asyncio-bound public surface, the SQLite cache and the `cryptography` dependency.

## 3. Same input, different behaviour

Method: a scratch Rust binary called `Responder::handle` (default `Config`) and `Message::decode`; a Python script fed
the same octets to namespy's `DnsServer.datagram_received` with a fake transport, to `Zone.from_master_file` and to
`DnsPacket.parse`. A stand-in resolver recorded when namespy would have recursed. The harness is not committed.

The responder zone, plus small variants for wildcards and loops:

```
$ORIGIN lab.test.
$TTL 3600
@ IN SOA ns hostmaster 1 7200 900 1209600 60
@ IN NS ns
ns IN A 192.0.2.53
boot IN A 192.0.2.10
a.ent IN A 192.0.2.11
dangling IN CNAME nothing.lab.test.
ok IN CNAME boot
```

### 3.1 namespy departs from the RFC text

All run. These are leads for namespy's owner; nothing was changed there.

| Input | dnskit | namespy | Text |
|---|---|---|---|
| `ent.lab.test A` (empty non-terminal) | NOERROR, no data | NXDOMAIN | An empty non-terminal exists (RFC 4592 section 3.3.1). RFC 8020 section 2 lets a resolver then treat the whole subtree, `a.ent` included, as absent |
| `* TXT`, `a.b A`; ask `x.b TXT` | NXDOMAIN | synthesises from `*` | RFC 4592 section 3.3.1: the closest encloser may be an empty non-terminal; the source of synthesis is `*.<closest encloser>` |
| Same zone; ask `b TXT` | NOERROR, no data | synthesises from `*` for a name that exists | Same |
| `*.c CNAME host`, `c A`; ask `x.c A` | CNAME and the target's A | CNAME only | RFC 4592 section 3.3.3: copy the CNAME, change QNAME, go back to step 1 |
| `dangling A` (CNAME to a missing name) | NXDOMAIN with the CNAME and SOA | NOERROR, no SOA | RFC 6604 section 3: RCODE comes from the final query cycle |
| Any negative answer (SOA TTL 3600, MINIMUM 60) | SOA TTL 60 | SOA TTL 3600 | RFC 2308 sections 3 and 5: the smaller of the two |
| Zone text: `$TTL 100`, a record with TTL 999, then one with none | second record gets 100 | gets 999 | RFC 2308 section 4: an omitted TTL takes the `$TTL` value |

The first three rows have one apparent cause (read): `_Walk.has_node` in `zone.py` looks up owner names only, never
their ancestors.

### 3.2 Different, by policy or leniency

| Input | dnskit | namespy |
|---|---|---|
| Name outside the zone, or class CH | REFUSED | goes to recursion; SERVFAIL when that yields nothing |
| AXFR (fed to namespy as a datagram) | REFUSED | authoritative NOERROR, no data |
| QTYPE OPT | NOTIMP | NOERROR, no data |
| ANY | one HINFO | every record at the node |
| Positive answer | answer only | answer plus the zone SOA in authority |
| Owner name in a mixed-case query | echoed as asked | written as the zone stores it |
| 2 octets of junk; a truncated message with QR set | dropped | FORMERR sent back (ID 0 header) |
| Query with a non-root OPT owner name | FORMERR | answered normally |
| QNAME that is a pointer into the header | FORMERR | accepted as a name, then recursion |
| 10 TXT of 200 octets, EDNS 4096 or 65535 | minimal reply with TC (1232 cap) | 2385 octets, TC clear |
| Same, no EDNS; 60 A records, no EDNS | minimal reply with TC | partial RRset (2 of 10, 16 of 60) with TC |
| QDCOUNT 2 | FORMERR, question not echoed | FORMERR, both questions echoed |

The header-pointer row is a dnskit design decision (`PLAN.md`), not something RFC 1035 section 4.1.4 states outright.
namespy is a loopback test fixture by its own rules, which lowers the weight of the reflection and size rows.

Both agree (run) on: QDCOUNT 0, unknown opcode, EDNS version 1, two OPT records, an option that overruns its OPT, a
trailing octet (FORMERR; the echoed question differs), a well-formed response sent as a query, and a CNAME loop.

### 3.3 Zone loading

namespy loads each of these; dnskit refuses with a line number or a typed error (run): a CNAME beside other data, a TTL
above 2147483647 (namespy clamps it), no SOA, an owner outside the zone, two TTLs in one RRset, a duplicate record, and
a delegation (refused by dnskit's design; the rest are its `zone.validate` row). `\.` and `\DDD` owner names and TXT
escapes load in both; their wire octets were not compared.

### 3.4 Decoding

Both reject: wrong-length A, empty TXT, trailing octets in MX or CNAME RDATA, label type `01`, a 6-octet A in class CH.
Both accept a null MX and an OPT in the answer section. Differences:

- A TTL of `0xFFFFFFFF`: dnskit's codec keeps the raw value (its client caps it at 604800, following RFC 8767); namespy
  clamps it to 2147483647 at parse. RFC 2181 section 8 says treat it as zero and RFC 8767 revises that, so a test must
  not expect equality here. `PORTFOLIO.md` already records namespy's `clamp_ttl` as an open owner item.
- A pointer into the header: rejected by dnskit, accepted by namespy.
- An OPT whose option overruns its RDATA: rejected by dnskit at decode; namespy accepts the record and checks options
  later (its server then answers FORMERR, as dnskit does).

## 4. What the mail kits will need, and who should own it

### The need (read)

`smtpkit/PLAN.md` and `mxkit/PLAN.md` name dnskit for MX lookup and for SPF, DKIM and DMARC, "later". Receiving and
storing mail needs none of it.

| Consumer | Asks for | What the resolver must let it see |
|---|---|---|
| Sending mail (RFC 5321 section 5.1) | MX, then A and AAAA; CNAMEs followed | NXDOMAIN (report an error), temporary failure (queue and retry), empty MX list (implicit MX) each distinct |
| Null MX (RFC 7505 section 3) | the same MX query | preference 0 with exchange `.` |
| SPF (RFC 7208 sections 3.3, 4.6.4) | TXT, A, AAAA, MX, PTR | the separate strings of one TXT record; empty answers and NXDOMAIN, counted as "void lookups"; temporary failure |
| DKIM (RFC 6376 section 3.6.2) | TXT at `selector._domainkey.domain` | strings, to be concatenated; whether several records exist |
| DMARC (RFC 9989 section 4.10) | TXT, a tree walk of at most eight queries | the same |
| Later: MTA-STS (RFC 8461); DANE for SMTP (RFC 7672) | TXT; TLSA | DANE also needs DNSSEC status from a validating resolver it trusts (section 2.1.1) |

### What dnskit has today (read)

Typed MX and TXT RDATA, a query builder, a response matcher with a "retry over TCP" outcome, TCP framing. Missing:
record access that follows the CNAME chain for types other than A and AAAA (`client::Response.addresses` is addresses
only), a retry and failover driver, a negative and positive cache, and server configuration. SRV and TLSA are opaque.

Two constraints shape any design:

- dnskit draws no randomness, and RFC 5452 section 9.2 requires unpredictable query IDs and source ports of resolvers.
  The application must supply them. How it does so under "no third-party dependency, no `unsafe`" is an open question
  that was not investigated.
- `PLAN.md` says dnskit is not a resolver, and D3 says a forwarder needs its own plan.

### A recorded decision to check

`PORTFOLIO.md` section 9 records, for namespy and dnssd-srp (2026-11-13): "namespy owns every DNS codec". In context
that is about the Python projects, and dnskit is not registered in `PORTFOLIO.md`. Read literally it covers dnskit too.

## 5. Options for the owner

Recommendations, not findings.

### Who owns resolution

| Option | For | Against |
|---|---|---|
| **A. A sans-I/O forwarding stub as a second crate in the dnskit workspace** (recommended) | One Rust DNS codec and one place for retry, matching and caching; core crate stays as `PLAN.md` describes | Needs the owner to reopen D3; the socket driver still has to live somewhere |
| B. A separate project on top of dnskit | dnskit's scope untouched | One more repository for a small amount of code |
| C. Each mail kit drives dnskit's client itself | No new plan | SMTP sending, SPF, DKIM and DMARC each repeat retry, TCP fallback and error mapping |
| D. Forward to namespy running locally | Exists now | A Python process beside a Rust server; DNS over loopback still needs the client logic of C |

With A, the line would be: the stub forwards to a recursive resolver the operator names (no recursion, no iteration);
it reports data, NXDOMAIN, NODATA and temporary failure as different things and keeps TXT strings separate; MX
ordering, implicit and null MX belong to `smtpkit`; SPF's lookup limits and DKIM's concatenation belong to those crates.
DNSSEC validation stays out, and DANE waits for a trusted validating resolver on the path.

Full recursion in Rust is not recommended: nothing listed here needs it.

### Smaller items

1. Narrow D14 to "namespy as a decoder oracle", or keep the responder comparison and fix section 3.1 in namespy first.
2. Send section 3.1 to namespy as its own task. The `has_node` fault is the one to take first.
3. Update `docs/bodies-of-work.md` with the fuller inventory in section 1.
4. Say whether "namespy owns every DNS codec" binds Rust, and register dnskit in `PORTFOLIO.md` if it does not.
5. Leave DNSSEC, DoT, DoH and SVCB out of dnskit until a consumer asks. For SMTP the first likely one is DANE.

## Not verified

- namespy's test suite was not run, and its resolver, DNSSEC, DoT, DoH, mDNS and cache behaviour was not exercised.
- Large modules (`resolver.py`, `dnssec.py`, `validate.py`, `rdata.py`, `svcb.py`) were outlined or sampled, not read.
- Client-side matching (accepting or ignoring a response) and TCP stream behaviour were not compared.
- The comparisons are hand-picked cases, not a fuzzed differential run.
- No packet capture or third DNS implementation was used.
