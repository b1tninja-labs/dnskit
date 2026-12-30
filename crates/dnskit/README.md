# dnskit

A sans-I/O DNS toolkit in Rust: a wire codec for DNS messages, TCP length-prefix framing, and a static-zone
authoritative responder that turns the bytes of one query into the bytes of one answer. It owns no socket, no clock
and no source of randomness.

## Status

**0.1.1, which is not published to crates.io** (see the changelog). What exists and is tested (see `ROADMAP.md` for the row-by-row matrix):

- `dnskit::wire`: header, names with compression on read and write (a pointer must target a strictly earlier offset),
  questions, resource records, typed RDATA for A, AAAA, NS, CNAME, PTR, MX, SOA, TXT and opaque RDATA for every
  other type, and the EDNS(0) OPT record.
- `dnskit::stream`: the TCP length-prefix framer and an incremental `Reassembler`.
- `dnskit::zone` (with `zone::text`): a validated static zone set and a master-file subset parser.
- `dnskit::server`: the authoritative `Responder`: NXDOMAIN, NODATA and empty non-terminals, CNAME chains, REFUSED
  outside the zone, EDNS negotiation, UDP size limits with TC, an amplification cap, and the RFC 8906 test battery.
- `dnskit::client`: a query builder, response matcher (ID, question and peer) and response parser.
- Hostile-input tests: deterministic mutation corpora over every parser and the responder, and a source lint that fails
  the build if library code touches a socket, file, clock, thread, environment, randomness, hash map or `unsafe`.

Not yet done: the firmware-side checks (`src.uefi-dns`, `src.capture`, `int.uefi.capture`) wait for a packet capture
from a Hyper-V guest, and integration with `pxeserve` (`int.*`) has not started. Wildcard synthesis (RFC 4592) exists
but is opt-in from the builder (`ZoneBuilder::enable_wildcards`). The API may still change before 1.0.

## What it is

- A codec for the DNS wire format (RFC 1035) with name compression, EDNS(0) OPT and opaque RDATA for unknown types.
- A responder for a small, static, in-memory zone set, and a stub-client codec to build queries and parse replies.
- Hostile-input first: errors rather than panics, and no allocation sized from an unchecked length.

## What it is not

Not a resolver and not an I/O framework. Not built: recursion, forwarding and the caching of DNS responses (the one
record cache is the mDNS continuous watch's); DNSSEC signing (validation is the `dnssec` feature); zone transfer, NOTIFY and
UPDATE; DoT, DoH and DSO; DNS Cookies; an mDNS or LLMNR responder (querying is the `mdns` and `llmnr` features, off by
default); dynamic answers. The reasons are in `PLAN.md` in the repository.

A zone can delegate a subdomain to other name servers, which the responder then refers to with glue. It is off until
asked for (`ZoneBuilder::enable_delegation`).

## DNSSEC validation (`dnssec` feature)

Off by default: `dnskit = { version = "...", features = ["dnssec"] }` (not yet in a published release). `dnskit::dnssec`
validates answers from a recursive resolver against trust anchors (the root by default), sans-I/O: `Validator` says
Secure, Insecure or Bogus. It does not sign. It is the only feature with a dependency, the first-party `cryptokit`. What
each result means and what it does not do: `docs/dnssec-usage.md` in the repository.

## Link-local discovery (`mdns` feature)

Off by default: `dnskit = { version = "...", features = ["mdns"] }` (not yet in a published release). `dnskit::mdns`
asks, and never answers: `OneShot` for the records of a `.local` name, `Browse` for the instances of a service,
`Resolve` for one instance's SRV, TXT and addresses, `Types` for the service types on the link. It is sans-I/O: the
caller supplies the datagrams with their addresses, ports and interface, the on-link prefixes, the time and the random
numbers, and sends what `start` returns from a port other than 5353. Nothing is sent until the caller asks. Any host on
the link can forge a reply, so a result names its source and is never authenticated. `Continuous` keeps watching names
(continuous querying, with known-answer suppression and a record cache); its queries go from port 5353. LLMNR querying
is the separate `llmnr` feature (`dnskit::llmnr`).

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

Minimum supported Rust version: 1.85. Licence: Apache-2.0. Repository: <https://github.com/b1tninja-labs/dnskit>.
