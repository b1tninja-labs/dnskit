# Crate layout

A Cargo workspace. The root `Cargo.toml` holds shared package metadata and the lint table; each
member lives in `crates/<name>/` and inherits both with `workspace = true`. Add a crate by adding a
directory under `crates/`.

- Library code lives under `src/`; keep `lib.rs` to module declarations and re-exports.
- Integration tests live in `tests/` and use only the public API. Unit tests sit beside the code in
  `#[cfg(test)]` modules.
- Lints are configured in the manifest (`[lints]`), not with `#![...]` attributes scattered in files.

The members:

- `crates/dnskit`: the library, published. No dependency on the other members, and none at all without features. The
  `mdns` feature adds `src/mdns/`: `engine` (questions sent, message checks, bounded lists), `oneshot`, `continuous`
  (with `cache`), `fair` (who holds what of a bounded list), `sd` and `negative` (the NSEC form of a negative answer).
  The `dnssec` feature adds `src/dnssec/`, described below.
- `crates/dnskit-cli`: the `dnskit` command-line tool.
- `crates/dnskit-tls`: the stub resolver over DNS over TLS and HTTPS. Not published. Its `dnssec` feature builds the
  `validate` example and the `live_interop` test, which carry the validator over DNS over HTTPS.

## `dnskit::dnssec`

`crates/dnskit/src/dnssec/`, behind the `dnssec` feature: DNSSEC records, canonical form, RRset signature verification,
the validator state machine and the NSEC and NSEC3 denial proofs (stages 2 to 4 of `docs/dnssec-design.md`), sans-I/O
and under the same lints as the rest of the crate. It depends on the first-party `cryptokit` from crates.io, optional;
no `cryptokit` type is in its public API. Its `canonical_name_cmp` is `Name::canonical_cmp`. Using it, and what each
result means: `docs/dnssec-usage.md`.

Its tests are the `crates/dnskit/tests/dnssec_*.rs` files, each gated on the feature, with their helpers in
`tests/dnssec_common` and `tests/dnssec_denial_support`, captured responses in `tests/dnssec_fixtures` and the saved
fuzz corpus in `tests/dnssec_corpus`. `dnssec_common` and `dnssec_fixtures` are in the published package, because the
unit tests use them.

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
  `tests/dnssec_denial_*.rs` with the captured responses in `tests/dnssec_fixtures/denial_*.hex`
  (`tests/dnssec_fixtures/fixtures-denial.md`).
- `validator_tests.rs` (unit tests, because they need the internal trait) and `tests/dnssec_*.rs` (integration tests over the
  captured responses in `tests/dnssec_fixtures`, with a README that says what each is and when it was captured).
