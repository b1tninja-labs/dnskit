# Proposal: pxekit adopts dnskit (owner decision D8 of dnskit)

Written 2026-12-06 against dnskit `6c1a15d` and pxekit `b2a2321` (`D:\code\pxekit`, read only). This is a hand-off for
the pxekit sessions if the owner answers D8 of this repository's `ROADMAP.md` "yes". It edits nothing in `pxekit`.
Every claim about pxekit cites the file and heading it was read from today; every claim about dnskit cites code or a
document in this repository. Where a source does not say, the text says so. Statements about dnskit rows and releases
were updated 2026-12-13 against dnskit `2bb5cbf`; the claims about pxekit were not re-checked.

Two things to keep apart. **D8 here** is "does pxekit adopt dnskit". **D8 there** (pxekit `ROADMAP.md` "Owner
decisions") is "configuration format", already built as a hand-written `key = value` file. Say "dnskit D8" when
talking to the pxekit sessions. dnskit's D6 and D7 are the shared Hyper-V capture (section 5).

## 1. What UEFI HTTP Boot needs from DNS, and when it needs none

Source: pxekit `docs/research/uefi-network-boot-notes.md`, a raw read of UEFI 2.11 chapters 24 and 29. Its own section
numbers are used below ("notes section N"); the UEFI section numbers are the ones the notes print.

- **A boot URI with an IP literal needs no DNS.** The URI arrives in the `file` field or option 67; the client records
  the URI, the offered address and "an optional name server (needed only if the URI has a registered name)"
  (notes section 3). The forms are `http://reg-name:port/boot/image`, `http://ipv4:port/boot/image` and
  `http://ipv6:port/boot/image`, port optional; "a name needs a DNS exchange" (notes section 3, UEFI 24.7.8).
- **Offer selection prefers IP literals** (notes section 3, UEFI 24.7.5 to 24.7.8): first an OFFER that gives address
  configuration, boot URI and, if the URI uses a name, a name server; otherwise offers are combined, "preferring URIs
  written with an IP address ... over URIs written with a domain name"; if nothing yields URI, address and (on demand)
  name server, the result is a failed configuration. So a name-based URI works only if the same exchange also supplies a
  name server (DHCP option 6 for IPv4).
- **A DNS exchange follows only for a registered name** (UEFI 24.7.8.2): several addresses may come back and the driver
  chooses (notes section 3). A DNS node is put in the boot option's device path only when name servers are known
  (UEFI 24.7.3.1, notes section 5).
- **No DHCP-delivered URI at all**: a boot option holding a URI device-path node or a short-form URI, or a UEFI
  application or user entry (notes section 2, UEFI 24.7.3.1). Then DHCP supplies no URI, but a registered name in that
  URI would still need a name server; an IP literal still needs none.
- **What the firmware's DNS client sends is mostly not specified.** From dnskit `ROADMAP.md` row `src.uefi-dns`
  (read by a research subagent 2026-12-05, second read 2026-12-12, not yet confirmed by a capture): DNS4 asks A, DNS6 asks AAAA; PTR and
  general lookup are optional; transport is UDP or TCP by the Protocol field with UDP-only allowed; the retry interval
  has a 2 second minimum. Not stated anywhere read: server order and failover, EDNS, TC handling, search suffix, CNAME
  following, default retry counts. Notes section 8 lists "What Hyper-V Generation 2 firmware actually sends" as
  capture-only.

**Today in pxekit**: the lab runs with IP literals and that works (`PLAN.md`, "What is deliberately not built": "No DNS,
NTP, SMB or NFS server. HTTP boot URIs use IP literals in the lab."). Name support is half-built and unconnected:
`pxekit-dhcp` has `NameInfo` (DNS servers as option 6, an optional domain as option 15) and
`Server::with_name_info` (`crates/pxekit-dhcp/src/v4/server.rs`); a URL whose host is a registered name is accepted by
the grammar but **not offered while no name server is configured** (`ROADMAP.md` rows `httpboot.uri`,
`httpboot.options`; `Server::unresolvable_http_targets`). `pxeserve` never calls `with_name_info` or
`unresolvable_http_targets` (grep of `crates/pxeserve`, 2026-12-06), has no config key for a name server, and so cannot
offer a name-based URL today.

## 2. The exact pxekit changes

All of this happens in pxekit, after the owner's yes. Nothing below is applied here.

### 2.1 `PLAN.md`

Replace the bullet under "What is deliberately not built":

> - **No DNS, NTP, SMB or NFS server.** HTTP boot URIs use IP literals in the lab.

with:

> - **No general DNS, and no NTP, SMB or NFS server.** `pxeserve` may answer DNS for the names the lab defines, only
>   through the sibling crate `dnskit`, only from a static zone loaded at start, only on the addresses it is told to
>   bind, and only to be the name server of a UEFI HTTP Boot client. It never recurses, forwards or caches; a name
>   outside the zone is REFUSED. With no `[dns]` section nothing listens on port 53 and boot URIs are IP literals as
>   before.

Also: the "Layering" table gets a row `external: dnskit` (sibling repository `../dnskit`, depends on nothing) and
`pxeserve` gains `dnskit` in its "Depends on" cell; "Hostile input" names `srv.dns.*` among the rows that carry it;
the scope list gains one bullet "DNS for lab names (`srv.dns.*`, through `dnskit`)"; `docs/layout.md` "Sibling crates"
table gains a `dnskit` line (`../../../dnskit/crates/dnskit`, used by `pxeserve`). Today `PLAN.md` line 3 and the
Scope list name no DNS; the description of the lab server as "a thin binary that drives the cores with sockets and a
clock" stays true.

### 2.2 `ROADMAP.md` rows

Row grammar is `Status | Obligation | Anchor | Test`, the id leads the Obligation cell and the milestone closes it. New
rows are `[open]` with a stub in `crates/pxekit/tests/roadmap_stubs.rs`, as that file's header rule requires. Paste:

```
| [open] | `httpboot.dns`: a configured HTTP Boot URL whose host is a registered name is offered only when the same OFFER carries option 6 naming every address `pxeserve` binds its DNS responder on, and the name resolves (A) through `dnskit` to an address the HTTP server is bound on; an IP-literal URL and a pxeserve with no `[dns]` section behave exactly as before (M3) | UEFI 2.11 24.7.4.1.1, 24.7.5 to 24.7.8, 24.7.8.2 (D:\reference; notes sections 2, 3); RFC 2132 3.8 (primarysource); dnskit `ROADMAP.md` `int.dhcp-option6` | `crates/pxekit/tests/roadmap_stubs.rs::httpboot_dns` (stub) |
| [open] | `srv.dns.bind`: with a `[dns]` section `pxeserve` binds UDP and TCP on the configured DNS port (default 53) on every specific IPv4 `bind` address and on no other; a wildcard bind gets no DNS responder; with no `[dns]` section nothing is bound; a bind failure names the service, protocol, address and port and exits 3 (M5) | `PLAN.md` lab-server stance; `srv.bind`, `srv.ports`; dnskit `ROADMAP.md` `int.pxeserve` | `crates/pxekit/tests/roadmap_stubs.rs::srv_dns_bind` (stub) |
| [open] | `srv.dns.zone`: the zone is built or loaded and validated before any socket opens: from the `zone` file with `dnskit::zone::text::parse`, else generated from `boot_host` and the HTTP bind address; a zone error names the key and the line; the zone file must be outside the served root; every registered-name host in `[http_boot]` must resolve through `ZoneSet::lookup` to an A record equal to an HTTP bind address, else the configuration is refused naming the key; dnskit zone warnings are logged at start (M5) | `srv.config`; dnskit `ROADMAP.md` `zone.validate`, `zone.lab-domain`, `zone.text`, `int.dhcp-option6` | `crates/pxekit/tests/roadmap_stubs.rs::srv_dns_zone` (stub) |
| [open] | `srv.dns.limits`: the DNS side has a cap on concurrent TCP connections, an idle time, a total time per connection, a maximum message size (the `Reassembler` maximum) and a per-peer query rate, each with a default, a config key and a test that makes it fire (M5) | `srv.limits`; dnskit `ROADMAP.md` `int.limits`, `hostile.stream` | `crates/pxekit/tests/roadmap_stubs.rs::srv_dns_limits` (stub) |
| [open] | `srv.dns.log`: every DNS packet decision is one `srv.log` line with `proto=dns`, peer, transaction id, QNAME, QTYPE, RCODE or drop reason and the decision (`served`, `refused`, `dropped`); no payload is logged; a client-controlled QNAME is sanitised like every other client string (M5) | `srv.log`; dnskit `ROADMAP.md` `int.pxeserve` | `crates/pxekit/tests/roadmap_stubs.rs::srv_dns_log` (stub) |
| [open] | `hv.gen2.http.name`: a Generation 2 guest boots a test UEFI image over UEFI HTTP Boot from a name-based URI, resolving the name through `pxeserve`'s DNS; the DNS queries the guest sent are recorded as a fixture; **blocked on the owner's Hyper-V capture (D7)** (M5) | UEFI 2.11 24.7.8.2 (D:\reference); `hv.gen2.http`, `hv.fixtures`; dnskit `ROADMAP.md` `src.capture`, `int.uefi.capture` | `crates/pxekit/tests/roadmap_stubs.rs::hv_gen2_http_name` (stub) |
```

Modified rows. Both are `[ok]` today; changing the obligation reopens them under pxekit's own flip rule (`ROADMAP.md`
"Status": a row flips only when the whole clause is covered), so each goes back to `[open]` with the old tests listed
after the word `partial`, and flips when `httpboot_dns` and `srv_dns_zone` pass and were broken once.

- `httpboot.uri`: replace "an IP-literal host (the lab server runs no DNS)" with "an IP-literal host, or a registered
  name only when `srv.dns.zone` and `httpboot.dns` hold (the lab runs DNS for names it defines through `dnskit` and for
  no others)". `https` stays refused. The tests already named, including
  `a_hostname_url_is_not_offered_while_no_name_server_is_configured`, still pass unchanged.
- `httpboot.options`: replace "DNS server and domain options are passed through when configured so a hostname URI
  works, but the server does not require them" with "DNS server (option 6) and domain (option 15) go to HTTP Boot clients
  only. Option 6 is never a free key: it is the address list of the DNS binds, so it cannot name a server that is not
  listening. An IP-literal URL still needs neither". The existing `NameInfo` tests stay.
- `srv.ports`: add UDP and TCP 53 (`[ports] dns`) to the configurable list.
- `srv.log`: add `dns` to the `proto` tokens.
- `srv.bind`: add "DNS replies are never sent from an interface that was not named".
- Milestone table and counts: M3 gains `httpboot.dns` (and `httpboot.uri`, `httpboot.options` return to `[open]`), M5
  gains five rows; the totals "83 rows" and the `[ok]` and `[open]` counts in the header paragraphs must be recounted by
  whoever flips the rows.
- `hv.fixtures`: add the DNS exchanges to the capture list (see section 5). `docs/fixtures.md` `proto` must gain `dns`
  (today `dhcp4`, `dhcp6`, `tftp`, `http`; the converter turns every TCP segment with payload into `http`, so DNS over
  TCP would be mislabelled). That is a `pxekit-fixtures` change and a new fixture-format row or a note on `hv.fixtures`.

### 2.3 `pxeserve` configuration

pxeserve's file is the hand-written `key = value` format with sections (`docs/running.md`, "Config file"). Unknown keys
and sections are errors that name them, and everything is validated before a socket opens (`srv.config`). Proposed:

```
[dns]
# presence of the section turns DNS on
boot_host = boot.lab.test           # the one name; under .test (RFC 2606, dnskit row zone.lab-domain)
# zone = D:\lab\dns\lab.zone         # optional: a master-file subset instead of the generated zone; outside root
ttl = 300                            # used by the generated zone

[ports]
dns = 53                             # UDP and TCP share the number

[limits]
max_dns_tcp_connections = 8
max_dns_message_bytes = 1232         # also the Reassembler maximum; below the 65535 of RFC 1035 4.2.2
```

Sharing with what exists: `idle_timeout_secs`, `total_transfer_secs`, `rate_burst`, `rate_per_sec` and
`rate_table_entries` already exist (`docs/running.md`, "Config file" limits list) and `limits.rs` has `Gate`, `Permit`
and `RateLimiter`; the DNS side should reuse them rather than add a second set. Only the two keys above are new.

The default for `max_dns_message_bytes` is a proposal; dnskit's own UDP default is `Config::udp_cap` 1232
(`crates/dnskit/src/server.rs`). `Reassembler::new(max)` takes any maximum up to `stream::MAX_MESSAGE_LEN` (65535).

### 2.4 The profile coupling: one value, three consumers

Today `[http_boot]` holds a complete URL per architecture (`16 = http://192.168.77.1:8080/snponly.efi`) and no
name-server value exists. The coupling that cannot disagree:

1. **Option 6** is not configurable. `pxeserve` builds `NameInfo { dns, domain }` from the addresses it actually bound
   the DNS responder on (the specific IPv4 `bind` addresses) and passes it to `Server::with_name_info`. There is no key
   to type a different address. (`pxekit-dhcp` already caps the list at 63 and refuses unspecified, broadcast and
   multicast servers, `NameInfo::validate`.)
2. **The zone's A record** is the HTTP bind address. With no `zone` key, `pxeserve` generates the zone from `boot_host`
   and that address, so the only typed value is `boot_host`. With a `zone` file, `srv.dns.zone` checks the file instead
   (point 3).
3. **The boot URI host** is checked, not trusted: for each `[http_boot]` URL whose host is a registered name, startup
   resolves it with `ZoneSet::lookup(name, Type::A, Class::IN)` (public; returns `Lookup::Answer` with the RRset) and
   refuses to start unless an A rdata equals an address the HTTP server is bound on. An IP-literal URL is untouched.

Result: change `boot_host` or the bind address and all three move together; type a URL for a name the zone lacks and the
server does not start. This is stronger than dnskit's row `int.dhcp-option6`, which asks only that option 6 equal the
bound DNS address.

Also log at start the list `Server::unresolvable_http_targets()` returns when it is non-empty (its doc comment says "a
caller logs this list at startup"; `pxeserve` does not today).

## 3. Dependency shape

- dnskit is std-only: `crates/dnskit/Cargo.toml` has no `[dependencies]`. It owns no socket, clock, thread, file or
  randomness; `crates/dnskit/tests/lint.rs` (`hostile.noio`) fails the build if library code names one.
- The line pxekit asked for is `dnskit = { version = "0.1.0" }`. Two caveats. (a) `publish = false` was removed in commit
  `6c1a15d` on the owner's decision of 2026-12-05 and the publishing manager's log records 0.1.0 of `dnskit` and
  `dnskit-cli` as published and verified that day; that log was read, crates.io itself was **not** queried here. The
  published 0.1.0 predates later fixes (an MSRV build failure on Rust 1.85, a zone-text `$TTL` default bug); depend on
  `0.2.0` (`CHANGELOG.md`; the 0.1.1 fixes were never published and ship in 0.2.0) or later, not on 0.1.0. (b) pxekit's convention for its siblings is a path dependency
  (`docs/layout.md`, "Sibling crates"; a checkout of `pxekit` alone does not build). Until the version you need is on crates.io
  (not checked here for 0.2.0), use
  `dnskit = { path = "../../../dnskit/crates/dnskit" }` from `crates/pxeserve/Cargo.toml`, and switch to the version
  line when it resolves. Pin exactly (for example `=0.2.0`) while the API may change: dnskit `README.md` says it "may
  still change before 1.0".
- Only `pxeserve` depends on it. `pxekit`'s `boot.hostile.noio` lint scans every crate under `crates/` except
  `pxeserve` (`ROADMAP.md` row text), so no lint change is needed; dnskit scans itself.
- **pxeserve owns port 53, UDP and TCP.** dnskit never binds. The socket layer follows the pattern of
  `crates/pxeserve/src/server.rs` (`bind_udp`, `TcpListener`, one thread per service, `Gate`, `RateLimiter`); a new
  `crates/pxeserve/src/server/dns.rs` beside `dhcp.rs`, `tftp.rs` and `http.rs`.
- **The call sequence** (from `crates/dnskit/src/server.rs` and `stream.rs`; the verified, longer form with defaults and
  caveats is `docs/integration.md`, and `crates/dnskit/examples/serve.rs` is a std-only loopback server that follows
  it, with real-socket tests in `crates/dnskit/tests/socket_interop.rs`):
  - Once: `ZoneSet::new()`, `insert(zone)`, `Responder::new(zones, Config::default())`. The `Responder` is `Clone` and
    immutable; a zone change is a restart.
  - UDP datagram: `responder.handle(&datagram, &RequestContext { transport: Transport::Udp, peer_is_unicast })`.
    `peer_is_unicast` is the **caller's** fact (not multicast, not broadcast, not unspecified; pxeserve already has
    `sources_that_cannot_be_answered`). `Reply::Send(bytes)` goes back to the sender from the socket's own address;
    `Reply::Drop(reason)` sends nothing.
  - TCP: one `stream::Reassembler::new(max)` per connection; loop `next_message(&mut input)`; for each message call
    `handle` with `RequestContext::tcp()`; write `stream::frame(&reply)` (the reply is **unframed**). `Err` from the
    reassembler is sticky: close the connection.
  - Time never enters dnskit; idle, total time and rate are pxeserve's.
- **Privilege and firewall.** Nothing verified exists for port 53: `docs/integration.md` records that Windows `nslookup`
  and `Resolve-DnsName` could not be pointed at a non-53 port here and that a Windows service already held port 53, so
  port 53 itself was not exercised.
  pxekit's `docs/running.md` says of its own ports: "Whether binding 67 and 69 needs elevation on Windows was not
  tested", the firewall commands there were "None of them ... run, and none ... checked against Microsoft's pages", and
  ICS is "reported, unconfirmed" as a holder of DHCP ports. A DNS section would add UDP and TCP 53 to that table and
  inherits every one of those caveats. Do not write "needs elevation" or "the DNS Server role conflicts" until someone
  runs it. A bind failure message should follow `srv.ports`: name service, protocol, address and port.

## 4. Threat model delta

pxekit's stance: the server "is reachable by every guest on it" (`PLAN.md`, "Hostile input"). A DNS responder adds one
more unauthenticated listener on UDP and TCP, answering whoever sends. What it adds and how dnskit answers (rows from
dnskit `ROADMAP.md`, stance from dnskit `PLAN.md` "Hostile-input stance"):

| Added risk | dnskit answer | What stays on pxeserve or is unsolved |
|---|---|---|
| **Amplification** by a spoofed UDP source | UDP reply capped at `request_len * amplification_multiple + minimal_len` (default 4, a design cap not an RFC figure, owner decision D4), else the minimal reply with TC (`hostile.amplify`); size capped at the smallest of 512 without OPT, the requestor's payload (floor 512) and `udp_cap` 1232 (`size.udp.limit`); ANY is one HINFO (`resp.any`); a name outside the zone is REFUSED with no data (`resp.refused`). Bounded, not eliminated: a spoofed query still draws up to about four times its size. TCP is not multiplied this way (the peer proved its address), documented in `server.rs`. | Per-peer rate limit, which needs a clock (`int.limits`). A spoofed source defeats a per-source limit; on a lab segment this is accepted, not solved. No DNS Cookies (D4: "no cookies in v1"). |
| **Reflection** | A QR=1 message is never answered; under three octets is dropped; a non-unicast peer is a `Drop`; the reply goes only to the sender (`hostile.reflect`, `DropReason`). | Passing `peer_is_unicast` correctly. |
| **Open resolver** | None: authoritative-only, RA always clear, recursion never (`PLAN.md`, "What is deliberately not built"). | Do not describe the server to guests as a resolver. A guest whose DHCP lease points at it for general use gets REFUSED for every outside name. |
| **Lab names disclosed** | Only names in the loaded zone answer; REFUSED "never says which zones exist"; AXFR and IXFR are REFUSED; NODATA and NXDOMAIN carry the SOA only (`resp.refused`, `resp.nxdomain`, `resp.nodata`). Any guest can still ask for any name one at a time. | Keep the zone to the boot host. Do not put secrets or inventory in names. |
| **Caching of lab names** | TTLs are the zone's, 0 to 2147483647 only (`dns.ttl`); the lab TTL is a pxeserve choice (the README example uses 300). The `.test` TLD means a leaked name cannot be a real one (`zone.lab-domain`, RFC 2606). | A guest or middlebox that cached an answer keeps it for the TTL after a bind address changes. Use a short TTL; there is no cache-flush protocol. A forged answer to a guest from another guest is outside the server's control (no DNSSEC, `PLAN.md`). |
| **Slow or huge TCP** | `Reassembler` holds at most one partial message, rejects a length over the maximum before buffering, and reports idleness as data (`hostile.stream`, `dns.stream.*`). | Connection cap, idle timer (reset only on a whole message), total time (`srv.dns.limits`). |
| **Malformed input** | Every parser returns an error or a shorter reading, no panic, no length sizes an allocation unchecked, compression loops cannot occur by construction (`hostile.truncate`, `hostile.alloc`, `hostile.loops`, `hostile.fuzz`, `resp.formerr`). The bytes of a bad query are never echoed. | Nothing. |

One more consequence for pxekit's own rows: `boot.hostile.amplify` (DHCP, TFTP, HTTP errors) should name DNS in its
text once `srv.dns.*` exist, with the dnskit multiple as the stated bound.

## 5. What must be captured before this is called done

The rows that say what the firmware does are **open** and rest on UEFI text that "says little about the client's
queries" (dnskit `ROADMAP.md`, owner decision D6). Of the rows below only `resp.uefi.a-aaaa` is done, and it has not been
checked against a capture:

| Row | State | Needs |
|---|---|---|
| `src.uefi-dns` (dnskit) | open, read twice (2026-12-05, 2026-12-12) | a capture confirming on-wire behaviour |
| `src.capture` (dnskit) | open, blocked on the owner's Hyper-V host | QTYPEs, whether an OPT is present and its payload size, UDP versus TCP, QNAME case, query count and timing, from a Generation 2 guest doing HTTP Boot with a name URI; stored as hex fixtures with date, host build and firmware |
| `resp.uefi.a-aaaa` (dnskit) | `[ok]`, built from the UEFI text (tests in `server_basic.rs` and `sim_udp.rs`) | a check against the capture (`int.uefi.capture`) |
| `int.uefi.capture` (dnskit) | open, blocked on D6/D7 | replay of the capture against the responder in the normal test run |
| `hv.fixtures`, `hv.arch-observed` (pxekit) | open, `fixtures/hyperv/` is empty; "the account used lacks Hyper-V Administrators (D7 still open)" | the same host session; dnskit D7 asks to capture once |

Capture mechanics in pxekit that must change: `scripts/capture-hyperv.ps1` adds `pktmon` filters for the lab subnet and
ports 67, 68 and 4011 only (its `-p` loop; `scripts/capture-hyperv.md` filter table). The subnet filter
(`-i 192.168.77.0/24`) would catch DNS to a lab address by design, but that is **unmeasured** (the script's own
"[unverified]" note on the capture point) and there is no `-p 53`. The script is "parse-checked only, never run"
(`ROADMAP.md`, `hv.fixtures`). `pxekit-fixtures` has no `dns` proto (section 2.2).

**The UDP-only firmware risk of the amplification default.** dnskit D4 recommends a small multiple (4) and relies on
"TC to TCP": a reply longer than `request_len * 4 + minimal_len` becomes the minimal reply with TC and the client is
expected to retry over TCP (`server.rs`, `hostile.amplify`). UEFI's DNS protocols allow UDP only (`src.uefi-dns`
above), and what the HTTP Boot driver does on TC is **not stated** in anything read. A firmware that is UDP-only, or
ignores TC, would fail on a truncated reply with no way to recover. For a boot host with a few A records and a
`.test` name the reply is far below the bound (a bare `boot.lab.test` A query is 30 octets; the bound is then 150),
so the risk is a zone with many A records for one name or a long SOA, not the one-record case. Rules for pxekit: keep
the generated zone to one name with one A record; make `amplification_multiple` an explicit `[dns]` key only if the
capture shows trouble (`Config` is public); and treat the capture as the test for TC handling. Do not call
`httpboot.dns` done on a simulated client alone.

## 6. Steps, effort in rows, and what pxekit must not assume

Effort counts ROADMAP rows touched. A row is "done" when pxekit's own three conditions hold (tests exist, pass, and were
broken once and failed).

| Step | Work | Rows |
|---|---|---|
| 0 | Owner answers dnskit D8 yes. Edit `PLAN.md`, `docs/layout.md`, add the rows with stubs (section 2). Docs only. | 6 new, 5 amended; none done |
| 1 | `Cargo.toml` dependency (path first). `[dns]`, `dns` port and the two limit keys in `config.rs`; validation before any socket (`srv.config` style). | `srv.dns.zone` (config half) |
| 2 | Zone build or load, the `ZoneSet::lookup` cross-check of every named `[http_boot]` host, zone outside root. | `srv.dns.zone` done |
| 3 | `NameInfo` from the DNS binds into the DHCP server; log `unresolvable_http_targets`. | `httpboot.dns`, `httpboot.options`, `httpboot.uri` back to `[ok]` |
| 4 | `server/dns.rs`: UDP and TCP sockets, `peer_is_unicast`, `Reassembler`, `frame`, shutdown with the other services. | `srv.dns.bind`, `srv.ports`, `srv.bind` |
| 5 | Limits with `Gate`, `RateLimiter`, the idle and total-time rules. | `srv.dns.limits` |
| 6 | Logging with `proto=dns`. | `srv.dns.log`, `srv.log` |
| 7 | A simulated DNS client in `simclient` using `dnskit::client` over loopback, and a UEFI-HTTP-Boot-by-name simulated run. | extends `srv.simclient` (stays open: built from the spec, not a capture) |
| 8 | Capture (blocked): `-p 53` and a `dns` fixture proto; owner captures once for pxekit D7 and dnskit D6/D7. | `hv.fixtures`, `hv.arch-observed`, `hv.gen2.http.name`; in dnskit `src.capture`, `src.uefi-dns`, `int.uefi.capture` |

About 11 pxekit rows are touched: 6 new and 5 amended. Steps 1 to 6 close five of the new rows plus the five amended
ones without hardware; `srv.simclient` stays open (partly built from the spec, not a capture); `hv.gen2.http.name` and
the fixture rows are blocked on the capture. dnskit rows that then close: `int.pxeserve`,
`int.dhcp-option6`, `int.limits` (they are cross-project rows; dnskit stubs `int_*` are still `#[ignore]`).

**What pxekit sessions must not assume**

- dnskit does **no recursion, forwarding or caching**. A query for any name outside the zone is REFUSED, RD or not (from the
  unreleased changes on, `.onion` and `.invalid` names are NXDOMAIN and `.localhost` names get the loopback address).
- It does **not choose or set a source address**: it has no sockets. On a multi-homed host a UDP reply leaves from the
  socket's address; the reply is right only if pxeserve answers from the address the query was sent to. That is why DNS
  is bound per specific `bind` address, and why a wildcard bind gets no DNS responder (consistent with how a wildcard
  bind already gets no DHCP responder, `docs/running.md` "What is bound"). dnskit's `hostile.reflect` row records the
  source-address duty as the caller's.
- It has **no clock**: no TTL expiry, idle timer or rate window. All time rules are pxeserve's.
- `Reply::Send` carries a FORMERR or REFUSED too; it is a decision about bytes, not about success. `Reply::Drop` is the
  only "send nothing".
- A TCP reply is **unframed**; the two-octet length is `stream::frame`'s job. A reassembler error is sticky; close.
- `peer_is_unicast` is a claim the caller makes; dnskit cannot check it.
- A zone is immutable once built; changing a name needs a restart.
- AAAA for a name with only A is NODATA (NOERROR, SOA), not NXDOMAIN (`resp.nodata`); a firmware that asks both gets
  independent, correct answers (row `resp.uefi.a-aaaa`, tested in dnskit, not yet against firmware).
- The firmware's query shape (EDNS, 0x20 case, TCP fallback, retries) is **unknown** until the capture. dnskit handles
  all of those cases by design (`PLAN.md`) but that is design, not observation.
- The API is 0.1.x and "may still change" (dnskit `README.md`). IPv6 name service (DHCPv6 option 23, `dhcp6.proxy`)
  is out of this proposal; pxekit's D3 keeps IPv6 PXE undecided.

## Gaps in dnskit

What this proposal needs that dnskit lacks or documents wrongly today. None are invented API; each is a missing piece
or a stale statement found while writing.

1. *(Closed after this proposal was drafted.)* `docs/integration.md`, `crates/dnskit/examples/serve.rs` and
   `crates/dnskit/tests/socket_interop.rs` now exist; the draft was written from a stale checkout that lacked them.
   Port 53 privilege and firewall behaviour is still unverified (see section 3).
2. **No structured outcome for logging.** `Reply` is `Send(Vec<u8>)` or `Drop(DropReason)`. pxeserve's `srv.log` wants
   QNAME, QTYPE and RCODE; today it must decode the request and the reply itself. A small `Outcome` or accessor would
   avoid a second parse. Optional; the workaround is `Message::decode`.
3. **No helper that checks a zone against a list of names and addresses.** pxeserve builds the section 2.4 cross-check
   from `ZoneSet::lookup`. Fine, but a shared function would stop each consumer re-deriving it.
4. *(Closed.)* The stale statements about "no code", `publish = false` and "Rust API only" in `PLAN.md`, `README.md` and the
   `zone.rs` module docs have been updated.
5. *(Closed.)* `crates/dnskit/tests/send_sync.rs` asserts at compile time that `Responder`, `ZoneSet` and `Zone` are `Send + Sync`,
   so pxeserve can share one `Arc<Responder>` across its UDP and TCP threads.
6. *(Closed.)* The `[ok]` rows in `ROADMAP.md` carry `file::function` test pointers.
7. **What the firmware actually sends is still open** (section 5): `src.uefi-dns`, `src.capture`,
   `int.uefi.capture`. dnskit cannot close them alone.
