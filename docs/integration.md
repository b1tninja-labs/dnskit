# Driving dnskit from a socket layer

Row `int.pxeserve`. `dnskit` has no sockets and no clock; a caller supplies both. This page is the exact call
sequence a socket layer needs, and it is backed by a working one: `crates/dnskit/examples/serve.rs` uses `std::net`
and the public API of `dnskit` and nothing else, and `crates/dnskit/tests/socket_interop.rs` runs it on real
loopback sockets. Where this page says "verified" it names how; anything not checked is listed under "Not verified".

`serve` is an example target, so it is not in the published package (`include` in `Cargo.toml` lists `src/**` only).

## Running the example

    cargo run --example serve -- 127.0.0.1:5353 --zone lab.zone

The default address is `127.0.0.1:5353`, UDP and TCP on the same port. Anything that is not a loopback address is
refused unless `--allow-non-loopback` is given. `--once N` exits after N replies, `--max-conns`, `--idle-ms` and
`--max-msgs` set the TCP caps (below), and `--check-peer ADDR:PORT` prints whether a request from that source would
be answered (a test hook: a real socket cannot send from a broadcast or multicast source). On start it prints
`ready ADDR` on standard output, which is how the tests learn an ephemeral port, and it logs one line per decision to
standard error: peer, transport, the question when one parses, and the decision. Payloads are never logged. The
question name is printed in debug form, so a name with control octets cannot forge a second log line.

A bind failure names the port and the likely cause (port in use, rights, address not on this host). Port 0 asks the
operating system for a port: TCP is bound first and UDP is bound to the port TCP got.

## The call sequence

One `Responder` is built once from a `ZoneSet` and shared (`&Responder`; `handle` takes `&self`).

    let zone = dnskit::zone::text::parse(&bytes)?;         // or Zone::builder(..)
    let mut zones = ZoneSet::new();  zones.insert(zone)?;
    let responder = Responder::new(zones, Config::default());

### UDP

    loop {
        let (len, peer) = socket.recv_from(&mut buf)?;     // buf: 65535 octets
        let ctx = RequestContext { transport: Transport::Udp, peer_is_unicast: is_unicast(peer) };
        match responder.handle(&buf[..len], &ctx) {
            Reply::Send(bytes) => { socket.send_to(&bytes, peer)?; }
            Reply::Drop(_reason) => {}                     // send nothing
        }
    }

- `RequestContext::udp()` is the same thing with the peer taken as unicast. Use the struct form when the caller
  knows better; `peer_is_unicast` is the caller's job because the library never sees an address.
- The example treats a peer as unicast when, after `IpAddr::to_canonical`, it is not unspecified, not multicast, not
  `255.255.255.255`, and its port is not 0. A directed broadcast (`192.0.2.255` on a /24) cannot be recognised without
  the interface's netmask, which the library and the example do not have; that is a socket-layer decision.
- Use a 65535-octet receive buffer. `handle` copes with any length, including empty (a zero-length datagram is
  `Drop(TooShort)`).
- **A receive error is not fatal.** On Windows a datagram sent to a client that has already closed its socket makes
  a later `recv_from` fail with os error 10054 (`ConnectionReset`) although nothing is wrong with the next datagram.
  Verified: three queries sent from sockets that were closed at once produced three such errors in the example's log,
  and the next live query was answered. A loop that returns on `Err` stops the server; log and continue (the example
  also sleeps 5 ms so a persistent error cannot spin).
- `Reply::Send` bytes are already limited for UDP (see "Defaults"). Send them as they are, in one `send_to`.

### TCP

One `stream::Reassembler` per connection, fed with whatever each `read` returns:

    let mut re = Reassembler::new(MAX_REQUEST);            // refuses longer messages before buffering any body
    let mut last_whole = now();
    loop {
        // wait for readable, or for the idle deadline `last_whole + idle`, whichever is first
        let n = stream.read(&mut buf)?;                    // 0 = peer closed (re.is_idle() says if it was mid-message)
        let mut input = &buf[..n];
        loop {
            match re.next_message(&mut input) {
                Ok(Some(request)) => {
                    last_whole = now();                    // RFC 7766 6.2.3: reset on a WHOLE message only
                    let ctx = RequestContext { transport: Transport::Tcp, peer_is_unicast: .. };
                    if let Reply::Send(bytes) = responder.handle(&request, &ctx) {
                        stream.write_all(&stream::frame(&bytes)?)?;   // prefix and message in one write
                    }
                }
                Ok(None) => break,                         // need more octets
                Err(_) => return close(stream),            // sticky: framing is lost, close the connection
            }
        }
    }

- `RequestContext::tcp()` is the unicast shorthand. A TCP `Reply::Send` is not cut to the UDP limit and is not subject
  to the amplification cap (the handshake proved the address).
- `Reassembler::next_message` is called again with the same `input` until it returns `Ok(None)`: one read can hold
  several pipelined requests, and the example answers them in order. Verified with four frames in a single write and
  with one query written an octet at a time.
- **Idle timer.** `RFC 7766 6.2.3 paragraph 3` says servers SHOULD reset the idle timeout on a full message, not on
  any segment, because a peer that trickles octets would otherwise hold a slot for ever. The library has no clock;
  the caller keeps `last_whole` and resets it when a message completes (`Reassembler::completed()` moving is the same
  signal). The example does this and the test `trickling_octets_does_not_keep_a_connection_alive` sends one octet
  every 100 ms against a 600 ms timeout and watches the connection close.
- **Connection limits.** The library holds one partial message per `Reassembler`, at most `max_message + 2` octets.
  The caller bounds the rest: the example allows 32 connections at once (`--max-conns`; one thread each; a
  connection past the cap is accepted and closed at once, logged as `connection-cap`), 100 messages per connection (`--max-msgs`) and a
  10 s idle timeout (`--idle-ms`), a 5 s write timeout so a peer that never reads cannot pin a thread, and a 16 KiB
  request cap (a real query is a few hundred octets). These are example defaults, not library defaults.
- A framing error (length 0, length under 12, length over the cap) is reported before any body octet is buffered.
  The example closes the connection and leaves the others alone (verified).
- After closing, call `shutdown(Write)` rather than relying on drop: closing with unread input resets the connection,
  and a reset can discard replies the peer has not read yet.
- Messages that frame correctly but are garbage get a FORMERR reply and the connection stays open (verified).

### What the example does with a `Reply::Drop`

UDP: nothing is sent and the decision is logged. TCP: the connection is closed (`dropped-request`), because a drop on
a stream means the peer is not a normal client (a response, or a non-unicast source).

## Defaults

| Setting | Value | Where |
| --- | --- | --- |
| UDP cap, also the OPT payload size the reply advertises | 1232 (floor 512) | `Config::udp_cap` |
| Amplification multiple | 4 (floor 1) | `Config::amplification_multiple` |
| ANY | one synthesised HINFO (RFC 8482) | `Config::any` |
| UDP limit without an OPT in the query | 512 | RFC 1035 4.2.1, `server.rs` |
| TCP message size | 65535 | `stream::MAX_MESSAGE_LEN`; `Reassembler::new` takes a lower cap |

The amplification cap bites sooner than the size cap, and this was the one result of the interop run that is easy
to trip over. A reply over UDP is limited to `request_len * 4` plus the minimal reply, so a short query for a large
set gets TC even when the client advertised a large buffer. Observed with dnspython (see below): a 1067-octet answer
requested with an EDNS payload of 4096 over UDP came back truncated; the same question over TCP returned all eight
records. A client must be ready to retry over TCP whatever buffer size it states. The lab zone is small, so the lab
rarely hits this, but a boot client with a long TXT or many A records will.

## What the library does not do

The socket layer owns every item here; the example does only the ones marked.

- **Binding.** No sockets, no port choice, no address policy (the example refuses non-loopback unless told).
  RFC 2132 3.8 gives option 6 as a list of IPv4 addresses only, so a DNS client will use port 53: for the lab the
  responder must be on 53 of the address it hands out, and the example's 5353 default is for development.
- **Privilege.** No privilege drop, no capability handling. A server that must bind port 53 on a platform that
  reserves it has to arrange that itself (the example does not; its bind-failure message mentions the cause).
- **Rate limiting.** None per peer or per prefix. The example has none; it relies on the amplification cap for UDP
  and on its connection, message and idle caps for TCP.
- **Clock.** No timers: idle timeout, write timeout and any `--once` style exit are the caller's.
- **Logging.** The library returns data (`Reply`, `DropReason`, `StreamError`) and logs nothing. The example logs the
  decision per request without the payload.
- **Concurrency.** `Responder::handle` takes `&self` and has no interior mutability; share it by reference or `Arc`.
  The example uses a thread per TCP connection and one UDP thread. There is no async runtime anywhere.
- **Recursion, caching, zone transfer, dynamic update.** None. AXFR and IXFR are REFUSED.
- **Reloading a zone.** `Responder` owns its `ZoneSet`; build a new `Responder` and swap it.

## Relation to DHCP option 6 (`int.dhcp-option6`)

No code in `dnskit`, and nothing here changes `pxekit` (decision D8). The obligation: the IPv4 address that the lab
DHCP server puts in option 6 must be the address the responder is bound to, on port 53. Option 6 is a list of 4-octet
addresses with a length that is a multiple of 4 (RFC 2132 3.8), so it cannot carry a port; a responder on 5353 cannot
be found through DHCP. Take the bind address and the option value from one profile value so they cannot disagree. For
the same reason bind the specific address and not `0.0.0.0` on a host with several addresses; that part is a
recommendation, not something this run measured.

## Interop with independent clients, run 2026-12-05 on Windows 11 (10.0.26300)

The server was started with `target\debug\examples\serve.exe 127.0.0.1:5354 --zone lab.zone`. The zone is the library's
lab zone (`$ORIGIN lab.test.`, `$TTL 3600`) plus `boot A 192.0.2.10`, `multi` (two A records, TTL 120),
`v6 AAAA 2001:db8::1`, `alias CNAME boot` (TTL 600) and `big` (eight TXT strings of about 115 octets).

**nslookup and Resolve-DnsName could not be tested here, and that is not a verdict on the server.** Windows
`nslookup` has no working port option on this machine: `nslookup -port=5354 boot.lab.test 127.0.0.1` and, in
interactive mode, `set port=5354` both timed out ("DNS request timed out. timeout was 2 seconds") and the example's
log showed no request arrived, while a raw .NET `UdpClient` sent to the same address and port was answered (47
octets). A capture listener on UDP 5399 received nothing from `set port=5399` either, so `nslookup` here sends to
port 53 regardless. `Resolve-DnsName` has no port parameter (its parameters on this host include `-Server`, `-DnsOnly`,
`-TcpOnly`, `-DohServer`, `-DotServer`, not `-Port`). Port 53 itself is held by a `svchost` process on `0.0.0.0:53`
(`netstat -ano -p UDP`); the example did bind `127.0.0.2:53` without error, but datagrams sent to it never reached
the example. Stopping a system service to make room was out of scope, so a run of those two tools needs a host with
a free port 53, or a stub with port 53 on a dedicated address.

**dnspython 2.8.0** (an independent client library that does take a port) was run instead, with the script that
asked, over UDP unless noted:

| Query | Result |
| --- | --- |
| `A boot.lab.test`, no EDNS | NOERROR, flags `QR AA RD`, `192.0.2.10` TTL 3600 |
| `AAAA v6.lab.test`, EDNS 1232 | NOERROR, `2001:db8::1`, OPT echoed (edns version 0) |
| `A nothing.lab.test` | NXDOMAIN, `AA`, SOA in authority (84 octets) |
| `A alias.lab.test` | CNAME (600) and the A record, `AA` |
| `TXT big.lab.test`, no EDNS, `udp_with_fallback` | UDP reply 30 octets with TC and no records, then TCP: 8 TXT records, 1067 octets |
| `TXT big.lab.test`, EDNS 4096, UDP only | TC set (amplification cap, above) |
| `A boot.lab.test` and `A multi.lab.test` on one TCP connection | both answered in order, connection closed by the client |
| `SOA lab.test` | NOERROR, SOA record |
| `ANY boot.lab.test` | one HINFO `"RFC8482" ""`, TTL 300 |
| `A example.org` | REFUSED, no `AA` |

dnspython parsed every reply without complaint, followed the TC to TCP by itself, and sent EDNS only when asked to.
The server's log has one line per exchange (`rcode=3 tc=false bytes=84` and so on).

**`dnskit-cli decode`** of a reply captured from the running server (`alias.lab.test A`, id 0x4242, EDNS 1232):

    $ dnskit decode 42428500000100020000000105616c696173036c616204746573740000010001c00c0005000100000258000704626f6f74c012c02c0001000100000e100004c000020a00002904d0000000000000
    ;; 78 octets, response
    ;; header: id=0x4242 (16962) opcode=Query rcode=NoError
    ;; flags: qr aa rd
    ;; counts: question=1 answer=2 authority=0 additional=1
    ;; EDNS: version 0, udp 1232, extended-rcode 0, flags 0x0000
    ;; QUESTION
    alias.lab.test.	IN	A
    ;; ANSWER
    alias.lab.test.	600	IN	CNAME	boot.lab.test.
    boot.lab.test.	3600	IN	A	192.0.2.10

The NXDOMAIN reply decodes with `rcode=NXDomain`, the SOA (`lab.test. 300 ... 300`) in authority and the OPT in
additional.

### Things an independent client or the zone text did that are worth knowing

- **TTL inheritance in zone text (fixed after this run).** In the lab zone `v6 AAAA` came back with TTL 120 and `big TXT`
  with 600, not the `$TTL` of 3600, because the loader let a record's own TTL replace the default for later records. A
  review traced that to RFC 2308 section 4, which says records without an explicit TTL after `$TTL` take the `$TTL`
  value; the loader now does that (before any `$TTL`, the RFC 1035 rule of the last stated TTL still applies).
- Nothing else an independent client disliked was found. The one surprise for a client is the amplification TC above.

## Not verified

- `nslookup` and `Resolve-DnsName` against the example (see above), and any non-Windows client (`dig`, `kdig`,
  `drill` are not installed here).
- A TCP client that sends a request and then half-closes its write side before reading: the example would answer
  and then close; this was not run.
- Behaviour with IPv6 peers beyond the unicast classification (`--check-peer` covers `[::1]`, `[ff02::1]`, `[::]`,
  `[2001:db8::7]` and an IPv4-mapped broadcast); the example was only run on IPv4 loopback.
- Behaviour under load, many peers, or a sustained flood. The caps are tested one at a time.
- Whether a wildcard-bound UDP socket on a multi-homed host answers from the address that was queried.

## The tests, and how they were checked

`cargo test --test socket_interop` builds the example with `cargo build --example serve --message-format=json` and
runs the executable cargo names, on an ephemeral loopback port per test, with a read timeout on every socket and the
child killed on drop. Twelve tests: A answer and NXDOMAIN, TC over UDP then the full answer over TCP, pipelined TCP
and an octet-at-a-time query, garbage datagrams (empty, short, all-ones, huge counts, a looping name pointer, 60000
zero octets) followed by a normal query, hostile TCP framing, half a message then silence frees the slot, trickling
does not extend the idle timer, the connection cap, the message cap, `--once`, the non-unicast classification, and
the refusal of a non-loopback address plus a bind failure naming the port.

Mutation checks, each reverted afterwards: resetting the idle timer on every read made
`trickling_octets_does_not_keep_a_connection_alive` fail ("still open after 4 s of trickling"); replacing the cap
comparison with `usize::MAX` made `connection_cap_refuses_the_extra_connection` fail; making `peer_is_unicast` always
true made `non_unicast_peers_are_not_answered` fail on `255.255.255.255:5353`.
