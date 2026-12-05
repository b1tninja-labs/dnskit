# Changelog

All notable changes to this project are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project intends to follow
[Semantic Versioning](https://semver.org/) once 0.1.0 is released.

## [Unreleased]

### Added

- `dnskit::stream`: `frame` and `frame_with_max` write a two-octet length prefix and a DNS message as one buffer;
  `Reassembler` reads a byte stream in arbitrary pieces, holds at most one partial message and refuses a zero,
  short or oversize length before buffering the body.
- `tests/lint.rs`: fails the build when library source names a socket, file, clock, thread, environment,
  randomness, hash map or `unsafe`.
- `tests/roadmap_stubs.rs`: one ignored test per open row of `ROADMAP.md`.
- Release metadata in `crates/dnskit/Cargo.toml`, a crate README and licence copy, and a tag-triggered release
  workflow. The crate remains `publish = false`.
