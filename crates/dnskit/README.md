# dnskit

A sans-I/O DNS toolkit in Rust: a wire codec for DNS messages, TCP length-prefix framing, and a static-zone
authoritative responder that turns the bytes of one query into the bytes of one answer. It owns no socket, no clock
and no source of randomness.

## Status

**0.1.0, in progress: wire codec, static-zone responder.** Today the crate has `dnskit::stream` (the TCP framer and
an incremental reassembler) and a source lint that keeps the library free of I/O. The `wire`, `zone`, `server` and
`client` modules are declared but empty. The crate is not published yet, and the API will change until 0.1.0 ships.

## What it is

- A codec for the DNS wire format (RFC 1035) with name compression, EDNS(0) OPT and opaque RDATA for unknown types.
- A responder for a small, static, in-memory zone set, and a stub-client codec to build queries and parse replies.
- Hostile-input first: errors rather than panics, and no allocation sized from an unchecked length.

## What it is not

Not a resolver and not an I/O framework. Not built: recursion, forwarding and caching; DNSSEC; zone transfer,
NOTIFY and UPDATE; DoT, DoH and DSO; DNS Cookies; delegation; mDNS and LLMNR; dynamic answers. The reasons are in
`PLAN.md` in the repository.

## Usage

The API example lands with the codec. Until then there is nothing to call beyond `dnskit::stream`.

Minimum supported Rust version: 1.85. Licence: Apache-2.0. Repository: <https://github.com/b1tninja-labs/dnskit>.
