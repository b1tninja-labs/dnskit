# dnskit plan

Written 2026-12-05. `dnskit` is a minimal, sans-I/O DNS toolkit in Rust: a wire codec for DNS messages with name
compression, a client-side query builder and response parser, and a **static-zone authoritative responder** that turns
the bytes of one query into the bytes of one answer, under UDP and TCP semantics, without owning a socket. It exists so
that a lab network-boot server (`D:\code\pxekit`, the `pxeserve` binary) can serve name-based UEFI HTTP Boot URIs.
`pxekit` v1 deliberately has no DNS and uses IP literals (its `PLAN.md`, "What is deliberately not built"); this project
is what would let that change, and nothing in `pxekit` changes until the owner decides it (decision D8).
`ROADMAP.md` holds the rows, `docs/sources.md` the sources, `docs/rfc-map.md` the RFC spine with status checked through
the `rfc_*` tools, `docs/plan.md` the portfolio position.

This began as a planning document. **Status (2026-12-13):** the codec, responder, client, stub resolver, zone text loader,
CLI and DNS over TLS crate exist and `ROADMAP.md` records which rows are `[ok]` and which are still `[open]`;
`publish = false` was removed from `dnskit` and `dnskit-cli` and 0.1.0 is published (see `docs/pxekit-adoption.md`, and
`CHANGELOG.md` for 0.1.1 and the unreleased changes).

**Scope added 2026-12-27 (owner):** mDNS, DNS-SD and LLMNR move from the sibling project `lankit` (read at its commit
`77df7dd`) into dnskit. The `mdns` and `llmnr` features are built, except continuous mDNS querying (M8). See "Link-local names and service discovery".

## Why a lab needs DNS at all

What UEFI 2.11 says about where DNS enters HTTP Boot (from `pxekit/docs/research/uefi-network-boot-notes.md`, a raw read
of chapters 24 and 29; paraphrase only):

- The boot URI arrives in the DHCP `file` field or option 67. If it is written with an IP address the client needs no
  name resolution. If it carries a registered name (`http://reg-name:port/boot/image`) the client needs a name server and
  performs a DNS exchange; several addresses may come back and the driver chooses (UEFI 24.7.8, 24.7.8.2).
- The name server comes from DHCP. The offer-selection rules prefer an offer whose URI uses an IP address over one whose
  URI uses a domain name, and a name-based URI needs an offer that also supplies a name server (UEFI 24.7.5 to 24.7.8).
  So **a name-based boot URI works only if the lab DHCP side also hands out a DNS server** (DHCP option 6, RFC 2132 3.8,
  which is `dhcp4.options.core` and `httpboot.options` in `pxekit`'s matrix).
- A DNS node is added to the boot option's device path only when name servers are known (UEFI 24.7.3.1).

Consequence for scope: dnskit must answer exactly what a firmware stub resolver asks for a handful of lab names, and must
fail closed on everything else. What the Hyper-V Generation 2 firmware actually sends (A only, or A and AAAA; EDNS or
not; UDP only or TCP fallback; 0x20 case randomisation or not) is **not specified** in what has been read and needs a
capture (`ROADMAP.md` rows `src.uefi-dns`, `src.capture`, owner decision D6). The design below does not depend on the
answer: it handles all of those cases.

## Scope

- **Wire codec** (`dnskit::wire`): the 12-octet header, question, resource record, the name encoding with **name
  compression on read and on write**, RDATA for the types a lab zone uses (A, AAAA, NS, CNAME, SOA, PTR, MX, TXT), for the
  mail family (SRV, TLSA), and opaque RDATA for every other type (RFC 3597). EDNS(0) OPT pseudo-record (RFC 6891): UDP
  payload size, extended RCODE, version, DO flag, option list kept as raw option-code/data pairs and otherwise ignored.
- **Message and client layer** (`dnskit::wire::Message`, `dnskit::client`): query and response as typed values with checked invariants; a query builder and a
  response parser that a test (or `pxeserve`'s self-check) can use as a client. The codec builds a query and matches a
  response to it (ID, QNAME, QCLASS, QTYPE).
- **Stub resolver** (`dnskit::client::stub`, added 2026-12-13 for the mail family): the policy of asking recursive
  servers, still sans-I/O: which server, when to retry, TCP, EDNS fallback, CNAME chains, a cache of failures and the
  special-use names. Every choice is configurable, departures from an RFC included, so it can be used for research. It
  caches no responses, validates nothing and does not recurse.
- **Static zone** (`dnskit::zone`): an in-memory set of zones built from a Rust API or, through `zone::text`, from a
  subset of the RFC 1035 master-file format, validated at load: one SOA at the apex, no CNAME beside other data, one TTL
  per RRset, no data outside the zone, no delegation (zone cuts are rejected in v1), empty non-terminals understood.
- **Responder** (`dnskit::server`): a pure function from `(transport facts, request bytes)` to a decision, `Reply(bytes)`
  or `Drop(reason)`, implementing the authoritative side of RFC 1034 4.3.2 for the loaded zones: positive answers, CNAME
  chains inside the zone, NXDOMAIN and NODATA with the SOA in the authority section, REFUSED for names outside every
  loaded zone (`.onion`, `.localhost` and `.invalid` names are answered by rule, rows `resp.onion` and `resp.special-use`), NOTIMP for opcodes and QTYPEs it does not serve, FORMERR for malformed requests, UDP size limits with the
  TC bit, EDNS(0) negotiation.
- **TCP framing** (`dnskit::stream`): a bounded incremental reassembler for the two-octet length prefix and the matching
  writer, so a caller's byte stream becomes whole messages without the codec seeing a socket. Connection policy (idle
  timeout, connection cap) is data the caller's transport enforces; the core reports what it needs (`srv.limits`-style
  caps in `pxeserve`).
- **Simulated client harness** (test support): drives the responder with the client codec over a fake UDP and a fake TCP
  stream, so a UEFI-shaped exchange runs end to end in CI without a network.

## Link-local names and service discovery

Planned 2026-12-27. **Built:** the one-shot and DNS-SD part (M7) as the `mdns` feature, `dnskit::mdns`, with the lenient
decoding and TXT attributes, and LLMNR querying (M9) as the `llmnr` feature; see `ROADMAP.md`. M8 (continuous querying)
is not built. The questions "which hosts and services are on this link" are asked with the DNS
message format over multicast. dnskit takes the querying side of mDNS (RFC 6762), DNS-SD (RFC 6763) and LLMNR
(RFC 4795); the rows are `mdns.*`, `sd.*`, `link.*` and `llmnr.*` in `ROADMAP.md`, and what was read is in
`docs/rfc-map.md`.

- **mDNS one-shot queries and DNS-SD** (M7): browse, resolve, TXT attributes and service type enumeration.
- **Continuous mDNS querying** (M8): the retransmission schedule, known-answer suppression and a record cache.
- **LLMNR queries** (M9): for a name the caller already knows. Opt-in, never a default.

**The owner's terms.** LLMNR is opt-in and never default. Nothing is sent until the caller asks. There is no responder:
dnskit advertises nothing, answers no multicast query, and does not probe, announce or defend a name. Any use of a live
network needs the owner's explicit word; tests use recorded or specification-derived messages.

**What stays in `lankit`**, which consumes this: NetBIOS, WS-Discovery, the storage service types to browse for, and the
command line.

**Placement** (decision D15, decided 2026-12-27): two optional features of the `dnskit` crate, `mdns` (with DNS-SD) and
`llmnr`, both off by default. There is no separate crate. The code is sans-I/O like the rest of the library and adds no
dependency. The caller supplies received datagrams with their source and destination addresses, ports and interface, the
on-link prefixes, the time, and the random values the jitter rules need; the library returns what to send, where and
from which kind of source port, and what it learned. Sockets, multicast group membership and timers are the caller's
(decided, D17: `lankit` owns them). Turning a feature on must not change how ordinary DNS is decoded, because Cargo unifies features across a
dependency graph: the lenient decoding mDNS needs is chosen by the call, never by the feature.

**What the existing code needed**, as read on 2026-12-27 before the features were built (the additive hooks of D16 are now
`Message::decode_mdns`, crate-private):

- Header: nothing. `Header` keeps every bit on decode and encode, so LLMNR's differing flags pass through under the
  DNS field names: `aa` is LLMNR's C (conflict), `tc` is TC, `rd` is T (tentative), and `ra`, `z`, `ad`, `cd` are its
  four reserved bits (RFC 4795 2.1.1). `Query::new` sets RD, so an LLMNR query built with it must clear it.
- Class: nothing required. `Class` is a plain 16-bit value kept as received on questions and records, so the mDNS top
  bit survives and the `mdns` code masks it. The `client` response parser compares classes with IN and so does not see a
  record whose top bit is set: it must not be given a multicast response before the bit is masked.
- Names: nothing. A label holds any octets, dots and spaces included; `Name::labels` returns them raw, `Display` and
  `from_presentation` escape them, and `from_dotted` does not, so it is not for instance names. Case folding is ASCII
  only, which is the mDNS rule (RFC 6762 16).
- Decoding: two hooks. A zero-length TXT RDATA is `Error::EmptyTxt` and fails the whole message, while a DNS-SD client
  treats it as one empty string (RFC 6763 6.1). NSEC, DNAME and KX RDATA stay opaque, so a compressed name inside
  (which an mDNS receiver must decode, RFC 6762 18.14) cannot be expanded once the message is gone.
- Matching: `Pending::check` needs the query's ID and question, which suits a one-shot legacy reply (RFC 6762 6.7) and
  not a multicast response, so the `mdns` code does its own acceptance.

## Boundaries

- Sans-I/O: bytes in, bytes and decisions out. No sockets, files, clocks or randomness in the library. That includes the
  default hasher of `std::collections::HashMap`, which draws randomness, so zone and compression tables use ordered maps
  (`hostile.noio`). Query IDs are supplied by the caller. Time (TTL expiry, idle timers, rate windows) is the caller's.
  The `mdns` and `llmnr` features are held to the same rule, random delays included.
- `pxeserve` (in `pxekit`) owns the sockets, UDP and TCP port 53 binding (RFC 1035 4.2), the per-peer rate limiting, the
  connection cap and the log. The `dnskit` library never binds, never sleeps, never reads the file system.
- dnskit has **no DNS server binary** (D2 in `ROADMAP.md`). The intended consumer of the responder is `pxeserve`; a
  standalone `dnsserve` would be a second socket layer to maintain for a lab that already has one. The two binaries in the
  workspace are not servers: `dnskit-cli` (binary `dnskit`) opens no socket, and the unpublished `dnskit-tls` (binary
  `dnskit-dot` and
  `dnskit-doh`) sends the stub resolver's queries over DNS over TLS or HTTPS.
- The responder is authoritative-only. RA is always clear; a query with RD set is answered or refused from local data and
  never recursed (RFC 1035 4.1.1: recursive query support is optional).
- The link-local side only queries: no responder, nothing sent until the caller asks, LLMNR only when the caller
  switches it on, and no live network use without the owner's explicit word. The authoritative responder stays unicast.

## What is deliberately not built, and what would justify it

| Not built | Why not | Would be justified by |
|---|---|---|
| **Recursion, forwarding, caching** (RFC 1034 4.3.2 step 5, RFC 2308 caching, RFC 8767 serve-stale). The one planned cache, added 2026-12-27, holds the multicast DNS records a continuous query is watching (`mdns.cache`) | A recursive resolver is the largest part of a DNS implementation and an open resolver is the classic amplification platform; the lab's names are all local | The owner wanting lab guests to resolve *external* names through the lab server. That is a forwarder, not a codec feature, and needs its own plan (decision D3) |
| **DNSSEC** (RFC 4035 family) | No signing, no validation; every zone is unsigned. A query with DO=1 is answered as an unsigned zone would be (the DO flag itself is parsed, RFC 6891 6.1.4) | A firmware that insists on validated answers: nothing read says UEFI HTTP Boot does. Validation in the stub resolver is a different consumer (DANE); a proposal is in `docs/dnssec-design.md` |
| **Zone transfer and zone maintenance**: AXFR (RFC 5936), IXFR (RFC 1995), NOTIFY (RFC 1996), UPDATE (RFC 2136) | A static zone has one copy. AXFR is answered REFUSED (RFC 1035 4.1.1 names zone transfer as a policy refusal); NOTIFY, UPDATE and IQUERY opcodes get NOTIMP | A second authoritative server. Not in a lab |
| **DoT, DoH, DSO in the library or the responder** (RFC 7858, RFC 8484, RFC 8490) | They need TLS or HTTP with TLS, which `pxekit` refuses on principle (`http.tls.refused`); firmware boot-time resolvers have no certificate store to anchor them. RFC 8490 DSO needs persistent stateful sessions this server does not keep | Never for the boot path. A *different* consumer justified a DoT and a DoH client for the stub resolver: they live in the unpublished `crates/dnskit-tls`, so the library keeps no TLS dependency |
| **DNS Cookies** (RFC 7873, updated by RFC 9018) | Cookie support protects a server exposed to spoofed sources; the lab server is on a lab segment. The amplification stance below (small replies, TC to TCP) is cheaper | The server being reachable from an untrusted network (decision D4). The OPT parser keeps unknown options raw so cookies could be added without a wire change |
| **Dynamic, signed or generated answers** (views, geo, round robin, SRV synthesis, wildcard expansion beyond RFC 4592 rules) | A static map is auditable | Per-guest answers (for example name resolves to the host the guest was told about) can be done by building a zone per boot profile in the caller |
| **Delegation and referrals** (RFC 1034 4.3.2 step 3b, RFC 9471 glue and TC) | One flat lab domain needs no zone cut. Loading a zone with a non-apex NS is an error | A lab with a delegated subdomain. If built, RFC 9471 (glue that does not fit sets TC) comes with it |
| **An mDNS or LLMNR responder** (probing, announcing, defending names, advertising services). Until 2026-12-27 this row excluded mDNS, LLMNR and DNS-SD altogether; the owner's request brought the querying side into scope | Answering on a link claims names and adds a listener that any host there can reach; the consumer (`lankit`) only looks | An owner request |
| **IDN, punycode, name policy** | RFC 2181 11: the DNS itself restricts only label and name length; any binary label is legal. The codec keeps arbitrary label bytes; the zone loader may warn, and refuses nothing by default | None needed |

## Hostile-input stance

The responder is reachable by every guest on the lab segment, and UDP source addresses can be forged. Every parser takes
bytes from the network and must return an error or a shorter reading, never panic, never size an allocation from an
unchecked field, never loop on a field it has not bounded, and never reply with more than a bounded multiple of the
request.

**Compression loops and bad pointers.** RFC 1035 4.1.4 defines a pointer as the two-bit `11` prefix and a 14-bit offset
from the start of the message "to a prior occurance of the same name", with `10` and `01` reserved; RFC 6891 5 deprecates
the binary-label extension that used `01` (`MUST NOT generate or pass`). RFC 9267 2 (Informational) documents how
parsers that follow pointers blindly are exploited: an offset outside the message, a pointer to itself, two names
pointing at each other, unbounded jump chains overrunning a 255-octet buffer. The decoder therefore:

1. rejects label types `10` and `01`;
2. accepts a pointer only if its target offset is **strictly less than the offset of the pointer itself** and not inside
   the 12-octet header, which makes every chain strictly decreasing, so a loop is impossible by construction rather
   than by counting; a hard jump cap is kept as a second line of defence and as an explicit test;
3. counts the *expanded* length of the name as it goes and stops at 255 octets (RFC 1035 2.3.4; RFC 2181 11), and checks
   each label length against 63;
4. never reads past the end of the datagram, and measures RDLENGTH against the compressed length (RFC 1035 4.1.4,
   paragraph on length fields).

The "strictly earlier" rule is a design decision from the RFC 1035 phrase "prior occurrence"; RFC 1035 does not state a
loop rule, which is exactly what RFC 9267 says. It is pinned by tests (`hostile.loops`).

**Oversize.** Header counts are checked against the bytes that remain before anything is allocated: a question needs at
least five octets and a resource record at least eleven (name of one octet, TYPE, CLASS, TTL, RDLENGTH; RFC 1035 4.1.2,
4.1.3), so a count that cannot fit is a FORMERR, not a `Vec::with_capacity(65535)`. A TCP length prefix is bounded by the
configured maximum message size before any buffer grows, and the reassembler holds at most one partial message
(RFC 7766 8: a server must not close merely because the first read is partial, so the reassembler has to be incremental).
QDCOUNT above one on a standard query is FORMERR (RFC 9619 4).

**Amplification and reflection.**

- UDP replies are capped at the smaller of the requestor's advertised EDNS payload (values below 512 are treated as 512,
  RFC 6891 6.2.3), the 512-octet limit when there is no OPT (RFC 1035 4.2.1), and a configured server cap whose default is
  an owner decision (D5): RFC 9715 recommends composing UDP responses that fit the minimum of the requestor's size, the
  interface MTU and **1400**, and cites 1232 as the DNS Flag Day 2020 figure (RFC 9715 3.1 R3, Appendix A).
- An answer that does not fit sets TC (RFC 1035 4.2.1; the TC rules of RFC 2181 9: TC only when a required RRset did not
  fit, never because additional data did not). A truncated or minimal reply is the header, the question and, if the
  request had an OPT, an OPT (RFC 6891 7).
- QTYPE ANY gets one small RRset or a synthesised HINFO, not the whole node (RFC 8482 4, optional behaviour,
  `resp.any`). RFC 8482 7: the TC bit should not be set for that reduction.
- A message with QR=1 is never answered (no reply to a reply, so two servers cannot ping-pong), a message too short to
  have an ID is dropped silently, and the caller is told the peer class (unicast or not) so no reply goes to a broadcast
  or multicast source (`hostile.reflect`). A response is also never larger than a stated multiple of the request on UDP
  without TC being set, a design cap (`hostile.amplify`, D4) not taken from an RFC. Per-source rate limiting is the
  caller's (`srv.limits` in `pxeserve`) because it needs a clock.
- TCP is the escape hatch RFC 7766 requires (an authoritative server MUST support TCP; responses go back on the transport
  and connection the query arrived on, RFC 7766 5), and the cost is bounded by the caller's connection cap and idle
  timer (RFC 7766 6.2.2, 6.2.3: reset the idle timer on a full message, not on any segment).

**Link-local replies** (planned). Any host on the link can forge any mDNS or LLMNR reply. A result is a hint and never
an identity; it carries its source address and interface and is marked unauthenticated, and a client must not send
credentials to a discovered host unless the user picks it. The parsers and caches are bounded like every other: a flood
of answers gives a bounded set, not unbounded memory.

## Layering

| Module | Holds | Depends on |
|---|---|---|
| `wire` | header, name (with compression), question, RR, RDATA, OPT | nothing |
| `client` | query builder, response matcher and parser, stub resolver (`client::stub`) | `wire` |
| `zone` | zone model, validation, lookup (exact, CNAME, wildcard, empty non-terminal) | `wire` |
| `server` | the responder: policy, size limits, TC, EDNS negotiation | `wire`, `zone`, `client` (special-use names) |
| `stream` | TCP length-prefix reassembler and writer | `wire` |

The library is one crate, `dnskit`, with these modules (D1 in `ROADMAP.md`); `dnskit-cli` and `dnskit-tls` are separate
crates beside it. mDNS, DNS-SD and LLMNR are optional features of the library (D15); both are built, except M8.

## Name

`dnskit` and `dnskit-cli` 0.1.0 are published on crates.io under these names; `dnskit-tls` is not published
(`publish = false`). `dnskit` is not registered in `D:\code\PORTFOLIO.md`; see `docs/plan.md`.

## Ladder

M0 read the sources, say plainly which are not read, write `docs/sources.md`, `docs/rfc-map.md`, `ROADMAP.md` (this
pass). M1 the wire codec: header, names with compression, question, RR, known and unknown RDATA, TCP framing, the hostile
baseline. M2 EDNS(0) and size handling. M3 zones and the responder, including NXDOMAIN versus NODATA and empty
non-terminals. M4 the client codec and the simulated harness; optional master-file subset. M5 integration with `pxeserve`
and captured firmware exchanges. The order inside a milestone follows the sources: rows that wait for IANA registry
reads or for captures come last. Added 2026-12-27, after M6 and independent of M5: M7 mDNS one-shot queries and DNS-SD,
M8 continuous mDNS querying, M9 LLMNR.
