# Crate layout

A Cargo workspace. The root `Cargo.toml` holds shared package metadata and the lint table; each
member lives in `crates/<name>/` and inherits both with `workspace = true`. Add a crate by adding a
directory under `crates/`.

- Library code lives under `src/`; keep `lib.rs` to module declarations and re-exports.
- Integration tests live in `tests/` and use only the public API. Unit tests sit beside the code in
  `#[cfg(test)]` modules.
- Lints are configured in the manifest (`[lints]`), not with `#![...]` attributes scattered in files.

The members:

- `crates/dnskit`: the library, published. No dependency on the other members, and no cryptography.
- `crates/dnskit-cli`: the `dnskit` command-line tool.
- `crates/dnskit-tls`: the stub resolver over DNS over TLS and HTTPS. Not published.
- `crates/dnskit-dnssec`: DNSSEC records, canonical form and RRset signature verification, offline (stage 2 of
  `docs/dnssec-design.md`). Not published. It depends on `dnskit` and on the first-party `cryptokit`, which is not on
  crates.io yet and so is pinned to a git revision in its `Cargo.toml`; no `cryptokit` type is in its public API. Its
  `canonical_name_cmp` is the one place it orders names, to be replaced by `dnskit`'s when that has one.
  Its `denial` module (stage 4) holds the NSEC and NSEC3 proof logic as pure functions, in `denial/mod.rs` (types,
  limits and entry points), `nsec.rs`, `nsec3.rs` (hash, base32hex, closest encloser, Opt-Out), `wildcard.rs` (the next
  closer name of an expansion) and `names.rs` (label arithmetic). Its tests are `tests/denial_*.rs` with the captured
  responses in `tests/fixtures/denial_*.hex` (`tests/fixtures/fixtures-denial.md`).
