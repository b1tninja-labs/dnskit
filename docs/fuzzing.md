# Fuzzing

`dnskit` takes no third-party dependency, so it carries no `cargo fuzz` / `libfuzzer-sys` target (the crate would be a third-party
dependency). Std-only tests and a harness stand in for it.

## What runs in every `cargo test`

Deterministic, seeded mutation corpora, std only (xorshift64*, no clock, no `rand`):

- `crates/dnskit/tests/fuzz_corpus.rs`: bit flips, length, pointer and count edits of the shared fixtures through
  `Message::decode` and re-encode, `Reassembler` under random chunking, and the client parser and matcher.
- `crates/dnskit/tests/server_fuzz.rs`: the same runner through `Responder::handle` over UDP and TCP, around the
  truncation boundary, and with non-unicast peers.
- `crates/dnskit/tests/wire_hostile.rs`: hand-built truncation, allocation-bound and pointer-loop cases.
- `crates/dnskit/tests/fuzz_stdin_smoke.rs`: builds the harness below, runs it over its own seed corpus and over about
  2000 mutants of it, and asserts that a deliberate failure (`--selftest-panic`) exits non-zero.

A failure in these is reproducible from the seed and the printed index.

## The saved corpus

Files committed beside the tests and replayed by every `cargo test`. Each records its verdict, so a change in what the
library says about a saved input fails the run, as does a panic or a broken invariant.

- `crates/dnskit/tests/corpus/{wire,stream,responder,client,zone-text}/<verdict>--<n>.bin`, replayed by
  `tests/fuzz_replay.rs` through the invariants of `examples/fuzz_stdin.rs` below (`responder` over UDP and TCP). The
  verdict of a message or a reply is its response code (with the OPT record's bits), its AA and TC flags and the number
  of records in each section; a reply over TCP that differs from the one over UDP is recorded too.
- `crates/dnskit/tests/dnssec_corpus/*.case`, replayed by `tests/dnssec_hostile_fuzz.rs` (with the `dnssec` feature): responses mutated from the captured
  ones, the scenario they replace a response in, and the verdict (for an answer its security, kind, number of records,
  TTL cap and query count; for a failure the whole error; both with the questions asked and messages sent). The replay
  also applies the oracle of the fuzzer and runs every DNSSEC RDATA parser over the responses. It runs at the capture
  time, so what depends on a signature running out before a TTL does is pinned by `tests/dnssec_signed_cache.rs`, not here.

Each corpus has a `MANIFEST` of its files (for `.case` files, with the number of responses in each), and the replay
fails unless the two agree.

A verdict that changed on purpose is recorded by writing the corpus again. The generator removes the files it wrote
before (`<kind>/*.bin`, or `*.case` at the top of the validator's corpus), never anything under `by-hand/`, and writes
`MANIFEST`. Read the differences before committing them: it records whatever the library says now.

    DNSKIT_FUZZ_SAVE=$PWD/crates/dnskit/tests/corpus cargo test --release -p dnskit --test fuzz_replay regenerate_corpus -- --ignored
    DNSKIT_FUZZ_SAVE=$PWD/crates/dnskit/tests/dnssec_corpus cargo test --release -p dnskit --features dnssec --test dnssec_hostile_fuzz regenerate_corpus -- --ignored

An input that once crashed is added by hand after the fix, under `by-hand/`: `by-hand/<kind>/<verdict>--<n>.bin`, or
`by-hand/<name>.case`, with its line in `MANIFEST` (the failing replay prints what is missing, and the verdict it got).
A hand-added file is not renamed by the generator: after a change of verdict, edit its name or `expect` line.

## The long run

On demand only; no CI job runs it. Overflow checks and debug assertions are switched on so that an optimised build still
reports them. `DNSKIT_FUZZ_THREADS` defaults to at most 8 and `DNSKIT_FUZZ_SEED` picks the run.

    export CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS=true

    # codec, stream, responder, client and zone text: mutants of the saved corpus for DNSKIT_FUZZ_SECS
    DNSKIT_FUZZ_SECS=1500 DNSKIT_FUZZ_OUT=/path/outside/the/repo \
        cargo test --release -p dnskit --test fuzz_replay long_seeded_run -- --ignored --nocapture

    # the validator: mutated responses, judged against the unmutated answer
    DNSKIT_FUZZ_SECS=1500 cargo test --release -p dnskit --features dnssec --test dnssec_hostile_fuzz mutated -- --nocapture

The first writes an input that panics, or that runs for more than 30 seconds, to `DNSKIT_FUZZ_OUT` and fails; replay one
with the harness (`fuzz_stdin MODE FILE`). Which inputs a run reaches depends on how fast each thread goes, so the saved
file, not the seed, is what reproduces a failure. The second is reproducible by iteration: it prints the seed, and
`DNSKIT_FUZZ_ONLY=<n>` replays one iteration (a validation that hangs for 60 seconds is named the same way).

## The external-fuzzer harness: `examples/fuzz_stdin.rs`

A plain binary that reads one input and exits 0 unless the library misbehaves. It lets a coverage-guided fuzzer that
runs a command per input (AFL-style) drive the same code, with no change to the workspace.

    cargo build --release --example fuzz_stdin
    target/release/examples/fuzz_stdin MODE [FILE...]     # one input per FILE, or stdin if no FILE
    target/release/examples/fuzz_stdin --seed-corpus DIR  # DIR must exist and be empty

Modes, and what each one aborts on:

| Mode | Input | Aborts when |
| --- | --- | --- |
| `wire` | a DNS message | a successful `Message::decode` re-encodes (compressed or not, or under a size cap) to bytes that fail to decode, differ in meaning, or exceed the cap |
| `stream` | 5 steering octets, then a TCP octet stream | chunking changes what `Reassembler` yields, an error is not sticky, buffering passes the cap, or a yielded message does not frame and reassemble back |
| `responder-udp` | a request | a reply to fewer than 3 octets or to QR=1, a reply with a wrong ID or QR clear, a reply that neither decodes nor is the bare-header FORMERR, or a reply over the UDP limit (512 without an OPT, else the requestor's payload with a floor of 512, never above `Config::udp_cap`) |
| `responder-tcp` | a request | the same, without the UDP limit |
| `zone-text` | master-file text | a panic, a parsed zone that will not insert into a `ZoneSet`, or a query for one of its names that the served zone drops, answers undecodably or answers over UDP with more than 512 octets |
| `client` | a response | a panic, a CNAME chain over `MAX_CNAME_CHAIN`, more addresses than answers, or a reply from the wrong peer that is not ignored |
| `all` | any | any of the above |

The steering octets of `stream` are: octet 0 selects the size cap (64, 512 or 65535), octets 1 to 4 are chunk sizes
(1 to 40). The responder modes use the lab zone, rebuilt in the example as master-file text.

"Aborts" means the process calls `abort()` after printing the panic message, so the status is non-zero (SIGABRT on Unix)
and a fuzzer counts it as a crash. A normal run exits 0 whatever the library returns, `Ok` or `Err`. Exit 2 is a usage
error (unknown mode, unreadable file, bad `--seed-corpus` directory). Input is capped at 1 MiB; the rest is ignored.
Each successful run prints `ok N`, N being the number of inputs processed.

### Seed corpus

    mkdir /path/to/seeds
    target/release/examples/fuzz_stdin --seed-corpus /path/to/seeds

This creates `wire/`, `stream/`, `responder/`, `zone-text/` and `client/` with valid queries (plain, EDNS, with a
padded OPT), responses from the responder (compressed, CNAME chains, truncated, NXDOMAIN, REFUSED), framed TCP streams
and zone text. It refuses a directory that does not exist or is not empty, and never overwrites.

### With AFL

Nothing here is installed by the repository, and these command lines have not been run in this tree; they are the usual
shape for an instrumented stdin target. Install AFL++ or `cargo-afl` yourself first.

    # instrumented build (cargo-afl)
    cargo afl build --release --example fuzz_stdin
    BIN=target/release/examples/fuzz_stdin

    # one campaign per mode; the mode is a fixed argument, the input arrives on stdin
    cargo afl fuzz -i seeds/wire      -o out/wire      $BIN wire
    cargo afl fuzz -i seeds/stream    -o out/stream    $BIN stream
    cargo afl fuzz -i seeds/responder -o out/udp       $BIN responder-udp
    cargo afl fuzz -i seeds/responder -o out/tcp       $BIN responder-tcp
    cargo afl fuzz -i seeds/zone-text -o out/zone-text $BIN zone-text
    cargo afl fuzz -i seeds/client    -o out/client    $BIN client

With a plain AFL++ install, `afl-fuzz -i seeds/wire -o out/wire -- $BIN wire` works the same, and `@@` in place of
stdin passes the input as a file (`... -- $BIN wire @@`). An uninstrumented build can be fuzzed with QEMU mode
(`afl-fuzz -Q ...`). Findings are the files under `out/*/default/crashes/`; replay one with

    $BIN wire < out/wire/default/crashes/id:000000,...

Run `RUST_BACKTRACE=1` for the panic location. A fuzzer that only drives a command per input and watches its status
(honggfuzz in file mode, a shell loop) works the same way. The harness cannot be used with `cargo fuzz`, which needs a
`libfuzzer-sys` entry point.

### Checking the harness itself

`--selftest-panic` is a hidden flag that breaks an invariant on purpose; `fuzz_stdin_smoke` asserts the exit status is
non-zero and that the message reaches stderr. Mutation checks done when the harness was written: making the panic hook
exit 0 fails that test, and lowering the UDP reply limit in the responder check fails the mutant run.
