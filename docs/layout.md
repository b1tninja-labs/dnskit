# Crate layout

A Cargo workspace. The root `Cargo.toml` holds shared package metadata and the lint table; each
member lives in `crates/<name>/` and inherits both with `workspace = true`. Add a crate by adding a
directory under `crates/`.

- Library code lives under `src/`; keep `lib.rs` to module declarations and re-exports.
- Integration tests live in `tests/` and use only the public API. Unit tests sit beside the code in
  `#[cfg(test)]` modules.
- Lints are configured in the manifest (`[lints]`), not with `#![...]` attributes scattered in files.

The members:

- `crates/dnskit`: the library, published. No dependency on the other members, and no cryptography. The `mdns`
  feature adds `src/mdns/`: `engine` (questions sent, message checks, bounded lists), `oneshot`, `continuous` (with `cache`), `fair` (who holds what of a bounded list), `sd`
  and `negative` (the NSEC form of a negative answer).
- `crates/dnskit-cli`: the `dnskit` command-line tool.
- `crates/dnskit-tls`: the stub resolver over DNS over TLS and HTTPS. Not published.
- `crates/dnskit-dnssec`: DNSSEC records, canonical form, RRset signature verification, the validator state machine
  and the NSEC and NSEC3 denial proofs (stages 2 to 4 of `docs/dnssec-design.md`), sans-I/O. Not published. It
  depends on `dnskit` and on the first-party `cryptokit`, pinned to a git revision in its `Cargo.toml` (crates.io has
  0.1.0, which lacks Ed25519 and Ed448, and 0.2.0, which it has not moved to); no `cryptokit` type is in its public API. Its `canonical_name_cmp` is `dnskit`'s own `Name::canonical_cmp`.
  Using it, and what each result means: `docs/dnssec-usage.md`.

  Its modules, in the order a validation uses them:

  - `records`, `keys`, `canonical`, `verify`, `time`, `policy`, `algorithm`, `crypto`: stage 2, one RRset against its
    RRSIGs and keys.
  - `chain`: trust anchors, `ZoneStatus` and the typed reasons (`BogusReason`, `InsecureReason`), the per-validation
    `Budget`, and `validate_dnskey_set`, which authenticates a DNSKEY RRset by a DS set or an anchor.
  - `anchors`: the built-in root anchors, `root_anchors()`, with the date they were taken from IANA's file.
  - `validator`: `Validator` (stub, anchors, caches) and `Validation` (one question), the step/receive state machine.
    `cache` holds its TTL-capped caches and failure memory, `names` the name arithmetic it needs.
  - `proofs`: the crate-internal `DenialProofs` trait the validator asks, and `DenialProofsImpl`, which answers it with
    the `denial` module; `NoProofs` is a stand-in that proves nothing, for tests.
  - `denial` (stage 4): the NSEC and NSEC3 proof logic as pure functions of records the caller has verified, in
    `denial/mod.rs` (types, limits and entry points), `nsec.rs`, `nsec3.rs` (hash, base32hex, closest encloser,
    Opt-Out), `wildcard.rs` (the next closer name of an expansion) and `names.rs` (label arithmetic). Its tests are
    `tests/denial_*.rs` with the captured responses in `tests/fixtures/denial_*.hex`
    (`tests/fixtures/fixtures-denial.md`).
  - `validator_tests.rs` (unit tests, because they need the internal trait) and `tests/` (integration tests over the
    captured responses in `tests/fixtures`, with a README that says what each is and when it was captured).
