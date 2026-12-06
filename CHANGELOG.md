# Changelog

All notable changes to this project are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project intends to follow
[Semantic Versioning](https://semver.org/) once 0.1.0 is released.

## [Unreleased]

### Fixed

- Zone text: after `$TTL`, records without an explicit TTL take the `$TTL` value (RFC 2308 section 4); a record's own
  TTL no longer changes the default.
- Zones refuse an RRset too large for one TCP message; duplicate detection and the responder's additional-section
  fitting are no longer quadratic; the CNAME chain stops at the documented 8.

### Changed

- `Message::encode` refuses values the decoder would reject (empty TXT, wrong-arity name lists, malformed data under a
  structured type); `wire::Error` prints a readable message per variant.

### Added

- `examples/serve.rs`: a std-only UDP and TCP server driving the responder, with `docs/integration.md` and real-socket
  interop tests.

- `dnskit::wire`: the DNS wire codec: header, names with compression read (pointers must target a strictly earlier
  offset; loops, forward pointers and header pointers are distinct errors) and write, questions, records, typed and
  opaque RDATA (RFC 3597), the EDNS(0) OPT record, `Message::decode` and `encode` with a size cap.
- `dnskit::zone` and `zone::text`: validated static zones (one SOA, no CNAME beside data, one TTL per RRset, no
  delegation) and a master-file subset parser with line-numbered errors and input caps.
- `dnskit::server`: the `Responder` (a pure function from request bytes and a transport to a reply or a drop), with
  NXDOMAIN, NODATA and empty non-terminal handling, EDNS and BADVERS, UDP size and TC rules, an amplification cap, and
  the RFC 8906 conformance table.
- `dnskit::client`: `Query`, `Pending` and `PendingSet` matching, and `Response` parsing.
- `dnskit-cli` (binary `dnskit`): `decode`, `encode-query` and `answer --zone`.
- Deterministic mutation corpora over the codec, the client and the responder, and simulated UDP and TCP exchanges.

- `dnskit::stream`: `frame` and `frame_with_max` write a two-octet length prefix and a DNS message as one buffer;
  `Reassembler` reads a byte stream in arbitrary pieces, holds at most one partial message and refuses a zero,
  short or oversize length before buffering the body.
- `tests/lint.rs`: fails the build when library source names a socket, file, clock, thread, environment,
  randomness, hash map or `unsafe`.
- `tests/roadmap_stubs.rs`: one ignored test per open row of `ROADMAP.md`.
- Release metadata in `crates/dnskit/Cargo.toml`, a crate README and licence copy, and a tag-triggered release
  workflow. The crate remains `publish = false`.
