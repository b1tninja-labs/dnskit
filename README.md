# dnskit

A sans-I/O DNS toolkit in Rust: a wire codec for DNS messages, TCP length-prefix framing, and a static-zone
authoritative responder that turns the bytes of one query into the bytes of one answer. It owns no socket, no clock
and no source of randomness; the caller supplies bytes, the peer class and the time.

## Status

**0.1.0, in progress: wire codec, static-zone responder.** What exists today:

- `dnskit::stream`: the TCP framer (`frame`) and the incremental `Reassembler`, with tests and a hostile-input suite.
- A source lint (`tests/lint.rs`) that fails the build if library code touches a socket, file, clock, thread,
  environment, randomness or `unsafe`.
- The module layout (`wire`, `zone`, `server`, `client`) is declared; those modules are still empty. The rows that
  build them are in `ROADMAP.md`, every one of them `[open]` until its tests exist and have been seen to fail.

The crate is not published (`publish = false`) and the API will change until 0.1.0 ships.

## What it is

- A codec for the DNS wire format (RFC 1035) with name compression on read and on write, EDNS(0) OPT (RFC 6891) and
  opaque RDATA for types it has no structure for (RFC 3597).
- A responder for a small, static, in-memory zone set, built so that a lab network-boot server can serve name-based
  UEFI HTTP Boot URIs.
- A stub-client codec: build a query, match and parse a response.
- Hostile-input first: every parser returns an error or a shorter reading, never a panic, and no length read from
  the network sizes an allocation before it is checked.

## What it is not

The full table, with reasons, is in `PLAN.md`. In short, not built: recursion, forwarding and caching; DNSSEC;
zone transfer, NOTIFY and UPDATE; DoT, DoH and DSO; DNS Cookies; delegation and referrals; mDNS, LLMNR and DNS-SD;
dynamic or generated answers. It is not a resolver and not an I/O framework: it never opens a socket.

## Usage

The API example lands with the codec. Until then there is nothing to call beyond `dnskit::stream`.

## Develop

    cargo fmt --check
    cargo clippy --all-targets -- -D warnings
    cargo test
    cargo doc --no-deps

Minimum supported Rust version: 1.85 (see `docs/msrv.md`). Contributing: `CONTRIBUTING.md`. Licence: Apache-2.0.
