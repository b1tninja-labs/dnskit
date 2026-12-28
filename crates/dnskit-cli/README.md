# dnskit-cli

A small, read-only command-line tool for the [`dnskit`](../dnskit) library. It builds a DNS query as hex and prints a
DNS message in readable form. It opens no socket, writes no file and picks no random numbers. The binary is called
`dnskit`.

## Usage

```text
dnskit decode <hex | @file | ->
dnskit encode-query <name> <type> [--edns SIZE] [--rd] [--id N] [--tcp]
dnskit answer --zone FILE <name> <type> [--udp-size N | --edns SIZE] [--tcp] [--rd] [--hex]
dnskit answer --zone FILE --check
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
standard input. It prints the header, flags, counts, the EDNS OPT record, and every record. A type the zone format has no
text for prints in the RFC 3597 form (`TYPE13 \# 3 010203`), with its mnemonic and any names in a comment, so that the
record lines read back as zone text; long RDATA goes on several lines in parentheses. The loader still refuses MD, MF and
DNAME records, which a zone here cannot hold. A TTL with the top bit set is printed raw and marked `(high-bit)`.

`encode-query` prints the query as hex. `<type>` is a mnemonic, `TYPEnnn` or a number. `--rd` sets
the recursion-desired flag (it is clear otherwise), `--id` sets the message ID (default 0, because this tool never picks
one at random), `--edns SIZE` adds an OPT record stating that UDP payload size (512 to 65535, DO clear), and `--tcp`
puts the two-octet length prefix in front (RFC 1035 4.2.2). Names are plain dotted names; a backslash is an ordinary
byte.

The mnemonics are `A`, `NS`, `MD`, `MF`, `CNAME`, `SOA`, `MB`, `MG`, `MR`, `NULL`, `WKS`, `PTR`, `HINFO`, `MINFO`,
`MX`, `TXT`, `AAAA`, `SRV`, `OPT`, `TLSA`, `TSIG`, `IXFR`, `AXFR`, `MAILB`, `MAILA` and `ANY`, in either case. Any other
type is given by number or as `TYPEnnn`.

## Hostile input

Every input is capped before it is used: a message is at most 65535 octets, a file is read with a limit of one octet
more than that and refused if it hits it, and hex text on standard input is limited the same way. A malformed message,
including a compression pointer loop, prints `error: malformed DNS message: ...` on standard error and exits with
status 1. A bad command line exits with status 2. Success is 0. Nothing in the tool panics on input; the tests feed it
garbage hex, a 3 MiB file, a pointer to itself and a forward pointer.

## Answering from a zone file

`answer` loads a zone written in a subset of the RFC 1035 master-file format (`$ORIGIN`, `$TTL`, `@`, relative and
absolute names, blank owner, optional TTL and class `IN`, comments, parenthesised continuation; `SOA`, `NS`, `A`,
`AAAA`, `CNAME`, `PTR`, `MX`, `TXT`, `SRV` and `TLSA`, and other types only in the RFC 3597 generic form
`TYPEnnn \# length hex`; no `$INCLUDE`, no `$GENERATE`), builds the query with the
client codec, runs it through the library's `Responder` and prints the reply. The file is read with a limit of 1 MiB.

```text
$ cat lab.zone
$ORIGIN lab.test.
$TTL 3600
@       IN SOA ns hostmaster (
            2026120501 7200 900 1209600 300 )
        IN NS  ns
ns              A     192.0.2.53
a               A     192.0.2.10
                AAAA  2001:db8::10
www     600     CNAME a
note            TXT   "hello world" "say \"hi\""

$ dnskit answer --zone lab.zone www.lab.test A
;; 62 octets, response
;; header: id=0x0000 (0) opcode=Query rcode=NoError
;; flags: qr aa
;; counts: question=1 answer=2 authority=0 additional=0
;; QUESTION
www.lab.test.	IN	A
;; ANSWER
www.lab.test.	600	IN	CNAME	a.lab.test.
a.lab.test.	3600	IN	A	192.0.2.10
;; AUTHORITY
;; ADDITIONAL

$ dnskit answer --zone lab.zone nope.lab.test A | head -3     # NXDOMAIN, with the SOA in AUTHORITY
;; 81 octets, response
;; header: id=0x0000 (0) opcode=Query rcode=NXDomain
;; flags: qr aa

$ dnskit answer --zone lab.zone www.example.org A | head -2   # outside the zone: REFUSED
;; 33 octets, response
;; header: id=0x0000 (0) opcode=Query rcode=Refused

$ dnskit answer --zone lab.zone a.lab.test A --hex
0000840000010001000000000161036c616204746573740000010001c00c0001000100000e100004c000020a

$ dnskit answer --zone lab.zone --check
ok: zone lab.test. with 5 names and 7 records, 0 warning(s)
```

`--udp-size N` (or `--edns SIZE`, the same thing) puts an OPT record in the query stating that UDP payload size, 512 to
65535; without it the query has no EDNS and a UDP reply is limited to 512 octets. `--tcp` answers as over TCP, with no
truncation to the UDP limit. `--rd` sets recursion-desired in the query. `--hex` prints the reply as hex only, for
`dnskit decode -`. `--check` loads the zone and prints its warnings and a one-line summary; a TTL defaults to the last
stated one until a `$TTL` appears and to the `$TTL` value from then on, so a record with no TTL anywhere before it is
an error.

A zone file that is outside the subset or breaks a zone rule exits with status 1 and names the line:

```text
$ dnskit answer --zone bad.zone --check
error: zone file `bad.zone`: line 5: UnsupportedDirective("$INCLUDE")
```

A finding about the zone as a whole, such as a missing SOA, has no line to name and says `zone:` in its place:

```text
$ dnskit answer --zone nosoa.zone --check
error: zone file `nosoa.zone`: zone: lab.test. SOA: there is no SOA record at the zone origin
```

## Changelog

- **0.1.1:** built against `dnskit` 0.1.1; builds on Rust 1.85. **0.1.0:** `decode`, `encode-query`, `answer` (zone text
  from `dnskit::zone::text`), `--help` and `--version`.

Minimum supported Rust version: 1.85. Licence: Apache-2.0.
