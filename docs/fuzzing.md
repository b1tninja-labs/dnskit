# Fuzzing

dnskit has no dependency, so it carries no `cargo fuzz` / `libfuzzer-sys` target (the crate would be a third-party
dependency). Two things stand in for it.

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
| `zone-text` | master-file text | a panic, or a parsed zone that will not insert into a `ZoneSet` |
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
