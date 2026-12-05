# dnskit-cli

A small, read-only command-line tool for the [`dnskit`](../dnskit) library. It builds a DNS query as hex and prints a
DNS message in readable form. It opens no socket, writes no file and picks no random numbers. The binary is called
`dnskit`.

## Usage

```text
dnskit decode <hex | @file | ->
dnskit encode-query <name> <type> [--edns SIZE] [--rd] [--id N] [--tcp]
dnskit answer --zone FILE            (not implemented yet)
dnskit --help | --version
```

Build a query, then read it back:

```text
$ dnskit encode-query www.example.test AAAA --rd --id 0x2a --edns 1232
002a0100000100000000000103777777076578616d706c65047465737400001c000100002904d0000000000000

$ dnskit encode-query www.example.test AAAA --rd --id 0x2a --edns 1232 | dnskit decode -
;; 45 octets, query
;; header: id=0x002a (42) opcode=Query rcode=NoError
;; flags: rd
;; counts: question=1 answer=0 authority=0 additional=1
;; EDNS: version 0, udp 1232, extended-rcode 0, flags 0x0000
;; QUESTION
www.example.test.	IN	AAAA
;; ANSWER
;; AUTHORITY
;; ADDITIONAL
```

`decode` takes the message as a hex string (whitespace is allowed), as `@file` holding raw bytes, or as `-` for hex on
standard input. It prints the header, flags, counts, the EDNS OPT record, and every record. Unknown record types print in
the RFC 3597 form (`\# 3 010203`). A TTL with the top bit set is printed raw and marked `(high-bit)`.

`encode-query` prints the query as hex. `<type>` is a mnemonic (`A`, `AAAA`, `MX`), `TYPEnnn` or a number. `--rd` sets
the recursion-desired flag (it is clear otherwise), `--id` sets the message ID (default 0, because this tool never picks
one at random), `--edns SIZE` adds an OPT record stating that UDP payload size (512 to 65535, DO clear), and `--tcp`
puts the two-octet length prefix in front (RFC 1035 4.2.2). Names are plain dotted names; a backslash is an ordinary
byte.

## Hostile input

Every input is capped before it is used: a message is at most 65535 octets, a file is read with a limit of one octet
more than that and refused if it hits it, and hex text on standard input is limited the same way. A malformed message,
including a compression pointer loop, prints `error: malformed DNS message: ...` on standard error and exits with
status 1. A bad command line exits with status 2. Success is 0. Nothing in the tool panics on input; the tests feed it
garbage hex, a 3 MiB file, a pointer to itself and a forward pointer.

## Extension point

`dnskit answer --zone FILE` is reserved. It will load a zone and answer a query from it once `dnskit::zone` and
`dnskit::server` exist. The marked place is `src/answer.rs`; the command currently exits with status 2 and says it is
not implemented.

## Changelog

- **Unreleased (0.1.0):** `decode`, `encode-query`, `--help` and `--version`. The `answer` command is a stub. Not
  published: `publish = false` in `Cargo.toml` until the crate name is confirmed free.

Minimum supported Rust version: 1.85. Licence: Apache-2.0.
