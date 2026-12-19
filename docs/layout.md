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
- `crates/dnskit-dnssec`: DNSSEC records, canonical form, RRset signature verification and the validator state
  machine (stages 2 and 3 of `docs/dnssec-design.md`), sans-I/O. Not published. It depends on `dnskit` and on the
  first-party `cryptokit`, which is not on crates.io yet and so is pinned to a git revision in its `Cargo.toml`; no
  `cryptokit` type is in its public API. Its `canonical_name_cmp` is `dnskit`'s own `Name::canonical_cmp`.

  Its modules, in the order a validation uses them:

  - `records`, `keys`, `canonical`, `verify`, `time`, `policy`, `algorithm`, `crypto`: stage 2, one RRset against its
    RRSIGs and keys.
  - `chain`: trust anchors, `ZoneStatus` and the typed reasons (`BogusReason`, `InsecureReason`), the per-validation
    `Budget`, and `validate_dnskey_set`, which authenticates a DNSKEY RRset by a DS set or an anchor.
  - `anchors`: the built-in root anchors, `root_anchors()`, with the date they were taken from IANA's file.
  - `validator`: `Validator` (stub, anchors, caches) and `Validation` (one question), the step/receive state machine.
    `cache` holds its TTL-capped caches and failure memory, `names` the name arithmetic it needs.
  - `proofs`: the crate-internal `DenialProofs` trait, the seam where the NSEC and NSEC3 proofs of stage 4 attach.
    `NoProofs` is the default until they do.
  - `validator_tests.rs` (unit tests, because they need the internal trait) and `tests/` (integration tests over the
    captured responses in `tests/fixtures`, with a README that says what each is and when it was captured).
