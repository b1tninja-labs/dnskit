# dnskit

A sans-I/O DNS toolkit in Rust: a wire codec for DNS messages, TCP length-prefix framing, and a static-zone
authoritative responder that turns the bytes of one query into the bytes of one answer. It owns no socket, no clock
and no source of randomness; the caller supplies bytes, the peer class and the time.

## Status

**0.1.1, which is not published to crates.io** (see `CHANGELOG.md`). What exists and is tested (see `ROADMAP.md` for the row-by-row matrix):

- `dnskit::wire`: header, names with compression on read and write (a pointer must target a strictly earlier offset),
  questions, resource records, typed RDATA for A, AAAA, NS, CNAME, PTR, MX, SOA, TXT and opaque RDATA for every
  other type, and the EDNS(0) OPT record.
- `dnskit::stream`: the TCP length-prefix framer and an incremental `Reassembler`.
- `dnskit::zone` (with `zone::text`): a validated static zone set and a master-file subset parser.
- `dnskit::server`: the authoritative `Responder`: NXDOMAIN, NODATA and empty non-terminals, CNAME chains, REFUSED
  outside the zone, EDNS negotiation, UDP size limits with TC, an amplification cap, and the RFC 8906 test battery.
- `dnskit::client`: a query builder, response matcher (ID, question and peer) and response parser.
- `dnskit::client::stub`: a sans-I/O stub resolver over recursive servers (retries, TCP, EDNS fallback, CNAME chains,
  failure cache, special-use names), with every choice in a `Policy` that reports where it departs from an RFC.
  `cargo run --example resolve -- SERVER NAME [TYPE]` drives it over real sockets, each choice a command-line option.
- Hostile-input tests: deterministic mutation corpora over every parser and the responder, and a source lint that fails
  the build if library code touches a socket, file, clock, thread, environment, randomness, hash map or `unsafe`.

Not yet done: the firmware-side checks (`src.uefi-dns`, `src.capture`, `int.uefi.capture`) wait for a packet capture
from a Hyper-V guest, and integration with `pxeserve` (`int.*`) has not started. Wildcard synthesis (RFC 4592) exists
but is opt-in from the builder (`ZoneBuilder::enable_wildcards`). The API may still change before 1.0.

## What it is

- A codec for the DNS wire format (RFC 1035) with name compression on read and on write, EDNS(0) OPT (RFC 6891) and
  opaque RDATA for types it has no structure for (RFC 3597).
- A responder for a small, static, in-memory zone set, built so that a lab network-boot server can serve name-based
  UEFI HTTP Boot URIs.
- A stub-client codec and a sans-I/O stub resolver: the caller owns the sockets, the clock and the query IDs.
- Hostile-input first: every parser returns an error or a shorter reading, never a panic, and no length read from
  the network sizes an allocation before it is checked.

## What it is not

The full table, with reasons, is in `PLAN.md`. In short, not built: recursion, forwarding and the caching of DNS
responses (the one record cache is the mDNS continuous watch's); DNSSEC signing (validation is the `dnssec` feature);
zone transfer, NOTIFY and UPDATE; DoT, DoH and DSO in the library; DNS Cookies; an mDNS or LLMNR
responder (querying is the `mdns` and `llmnr` features, off by default); dynamic or generated answers. It is not a recursive resolver and not an I/O framework: the library never opens a socket.

A zone can delegate a subdomain to other name servers, which the responder then refers to with glue. Like wildcards it
is off until asked for (`ZoneBuilder::enable_delegation`); see the `zone` module documentation.

## Usage

```rust
use dnskit::client::Query;
use dnskit::server::{Config, Reply, RequestContext, Responder};
use dnskit::wire::{Message, Name, Rdata, Type};
use dnskit::zone::{text, ZoneSet};

// A lab zone under the reserved `.test` TLD, written as master-file text.
let zone_text = r"$ORIGIN lab.test.
$TTL 300
@ IN SOA ns hostmaster ( 1 7200 900 1209600 300 )
@ IN NS ns
ns A 192.0.2.53
boot A 192.0.2.10
";
let zone = text::parse(zone_text.as_bytes()).expect("a valid zone");
let mut zones = ZoneSet::new();
zones.insert(zone).expect("one zone");
let responder = Responder::new(zones, Config::default());

// The client side builds the question; the caller owns the ID (there is no randomness in the library).
let query = Query::new(0x2a, Name::from_dotted("boot.lab.test").unwrap(), Type::A)
    .unwrap()
    .recursion_desired(true);
let request = query.encode().unwrap();

// The responder is a pure function from bytes to bytes; the caller owns the sockets.
let Reply::Send(reply) = responder.handle(&request, &RequestContext::udp()) else {
    panic!("a unicast query is answered");
};
let message = Message::decode(&reply).unwrap();
assert!(message.header.aa);
assert!(matches!(message.answers[0].rdata, Rdata::A(a) if a.to_string() == "192.0.2.10"));
```

The command-line tool `dnskit-cli` (binary `dnskit`) decodes messages, encodes queries and runs the same
responder over a zone file: `dnskit answer --zone lab.zone boot.lab.test A`.

`crates/dnskit-tls` (not published) carries the stub resolver over DNS over TLS or HTTPS, with the server's key pinned; its
TLS dependencies stay out of the library. See its `README.md`.

## DNSSEC validation (`dnssec` feature)

Off by default: `dnskit = { version = "...", features = ["dnssec"] }` (not yet in a published release). It is the only
feature with a dependency, the first-party `cryptokit`. `dnskit::dnssec` holds the offline half of DNSSEC validation and
its state machine: the record types, key tags and DS digests, the canonical form, RRset signature verification with
limits, trust anchors (the built-in root DS records come from IANA's file, dated), the chain of trust from a DS or an
anchor to a signed answer, and `Validator`, which drives `StubResolver::resolve_raw` to say Secure, Insecure or Bogus for
an answer (positive answers, wildcard expansion, CNAME chains, unsigned answers under an insecure delegation, and
negative answers proved by NSEC or NSEC3, Opt-Out included). DNAME is validated, with its synthesised CNAME checked
(`docs/dnssec-design.md`). How to use it, and what each result means: `docs/dnssec-usage.md`; try it with
`cargo run -p dnskit-tls --features dnssec --example validate`.

## Link-local discovery (`mdns` feature)

Off by default: `dnskit = { version = "...", features = ["mdns"] }` (not yet in a published release). `dnskit::mdns`
asks, and never answers: `OneShot` for the records of a `.local` name, `Browse` for the instances of a service,
`Resolve` for one instance's SRV, TXT and addresses, `Types` for the service types on the link. `OneShot` and
`Resolve` also report the negative answers (NSEC) that say a name lacks a type. It is sans-I/O: the
caller supplies the datagrams with their addresses, ports and interface, the on-link prefixes, the time and the random
numbers, and sends what `start` returns from a port other than 5353. Nothing is sent until the caller asks. Any host on
the link can forge a reply, so a result names its source and is never authenticated. `Continuous` keeps watching names
(continuous querying, with known-answer suppression and a record cache); its queries go from port 5353. LLMNR querying is the separate `llmnr` feature (`dnskit::llmnr`).

## Develop

    cargo fmt --check
    cargo clippy --all-targets -- -D warnings
    cargo test
    cargo doc --no-deps

Minimum supported Rust version: 1.85 (see `docs/msrv.md`). Contributing: `CONTRIBUTING.md`. Licence: Apache-2.0.
