# Driving dnskit from a socket layer

Row `int.pxeserve`. `dnskit` has no sockets and no clock; a caller supplies both. This page is the exact call
sequence a socket layer needs, and it is backed by a working one: `crates/dnskit/examples/serve.rs` uses `std::net`
and the public API of `dnskit` and nothing else, and `crates/dnskit/tests/socket_interop.rs` runs it on real
loopback sockets. Where this page says "verified" it names how; anything not checked is listed under "Not verified".

`serve` is an example target, so it is not in the published package (`include` in `Cargo.toml` lists `src/**` only).

## Running the example

    cargo run --example serve -- 127.0.0.1:5353 --zone lab.zone

The default address is `127.0.0.1:5353`, UDP and TCP on the same port. Anything that is not a loopback address is
refused unless `--allow-non-loopback` is given. `--once N` exits after N replies, `--max-conns`, `--idle-ms`,
`--max-msgs` and `--write-ms` set the TCP caps (below), `--quiet` turns logging off, `--dry-run` checks the arguments,
prints any warning and binds nothing, and `--check-peer ADDR:PORT` prints whether a request from that source would
be answered (a test hook: a real socket cannot send from a broadcast or multicast source). Every count and duration
must be at least 1: `--once 0` (which would have exited after the first reply) and `--max-msgs 0` (which would have
served one message) are refused, as are `--max-conns 0`, `--idle-ms 0` and `--write-ms 0`. A usage error, including a
refused non-loopback address, exits with status 2; a failure to load a zone or to bind exits with status 1. On start
the example prints `ready ADDR` on standard output, which is how the tests learn an ephemeral port, and it logs one
line per decision to standard error: peer, transport, the question when one parses, and the decision. Payloads are
never logged. The question name is printed in debug form, so a name with control octets cannot forge a second log
line.

**Logging never blocks the server.** Log lines go through a queue of 1024 lines to one logger thread. A full queue
drops the line and counts it; the logger writes at most 500 lines a second and counts the rest as suppressed. The two
counts are reported on standard error every 10 s while they change, and at the `--once` exit
(`log: dropped=N (queue full) suppressed=M ...`). Earlier the UDP thread wrote each line itself, and with standard
error a pipe that nobody read the server stopped answering after about 40 replies (reproduced 2026-12-05); a
supervisor that does not drain a child's standard error can now do no more harm than lose log lines. Verified by the
test `a_server_whose_stderr_is_never_read_keeps_answering` (5000 UDP queries and then a TCP query, all answered, on
Windows) and `log_volume_is_capped_and_the_loss_is_reported`.

A bind failure names the port and the likely cause (port in use, rights, address not on this host). For a named port,
TCP is bound and then UDP. **Port 0** binds UDP first, so the operating system picks a port it will give to UDP, and
then binds TCP to that port; if TCP refuses it, the UDP socket is dropped and the next attempt gets a fresh UDP port,
up to 16384 attempts (one per port of the Windows default dynamic range), and the port in the `ready` line is the one that finally worked. The earlier order (TCP first,
16 retries) failed on Windows: TCP ephemeral ports are handed out one after another and the system excludes ranges of
UDP ports (`netsh int ipv4 show excludedportrange protocol=udp`), so every retry could land in the same excluded
block. With the TCP cursor placed just below such a block, 100 consecutive `127.0.0.1:0` starts failed 12 times with
the old order (18 of 25 in an earlier run of the same harness; each failure was os error 10013) and 0 times with the
new one. The hint in a bind failure for port 0 no longer says "ports below 1024 need root", which cannot be the cause
of a port the operating system chose.

The attempts were first capped at 200, which was too few. A process's ephemeral ports start at a random place and then
come one after another, so a server that started in a run of TCP exclusions longer than 200 ports (400 on the machine
where this was found) used up every attempt and failed with os error 10013.

**A wildcard bind prints a warning.** RFC 2181 4.1 says a server answering over UDP must send the reply with the
source address set to the address the query was sent to. A socket bound to `0.0.0.0` or `[::]` leaves the choice of
source address to the operating system's routing, and the example does not use `IP_PKTINFO` to control it, so on a
host with several addresses a client may receive a reply from an address it did not ask and drop it. With
`--allow-non-loopback` and a wildcard address the example prints a `WARNING` that says so and recommends binding the
one specific address clients are told to use. It is printed even with `--quiet`. Verified with `--dry-run` (no socket
is opened); that the reply source really is wrong on a multi-homed host was not measured.

## The call sequence

One `Responder` is built once from a `ZoneSet` and shared (`&Responder`; `handle` takes `&self`).

    let zone = dnskit::zone::text::parse(&bytes)?;         // or Zone::builder(..)
    let mut zones = ZoneSet::new();  zones.insert(zone)?;
    let responder = Responder::new(zones, Config::default());

### UDP

    loop {
        let (len, peer) = match socket.recv_from(&mut buf) {   // buf: 65535 octets
            Ok(received) => received,
            Err(e) => {                                        // not fatal: see "A receive error" below
                log(&e);
                if e.kind() != io::ErrorKind::ConnectionReset {
                    thread::sleep(Duration::from_millis(5));
                }
                continue;
            }
        };
        let ctx = RequestContext { transport: Transport::Udp, peer_is_unicast: is_unicast(peer) };
        match responder.handle(&buf[..len], &ctx) {
            Reply::Send(bytes) => {
                if let Err(e) = socket.send_to(&bytes, peer) {
                    log(&e);                                   // this reply is lost; keep serving
                }
            }
            Reply::Drop(_reason) => {}                         // send nothing
        }
    }

`log` and `is_unicast` are the caller's functions.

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
  and the next live query was answered. A loop that returns on `Err` stops the server; log and continue. The example
  does not sleep after a `ConnectionReset`: each one stands for one earlier send, and a 5 ms sleep per error capped
  service near 200 datagrams a second (a burst of 5000 queries from sockets closed at once left a live client without
  an answer for over 10 s with the sleep, and 0.0 s without it, measured on Windows). It sleeps 5 ms after any other
  receive error, so a persistent one cannot spin.
- `Reply::Send` bytes are already limited for UDP (see "Defaults"). Send them as they are, in one `send_to`.

### TCP

One `stream::Reassembler` per connection, fed with whatever each `read` returns:

    // One connection: `stream` is the TcpStream, `peer` its address, `idle` the caller's idle timeout.
    let mut re = Reassembler::new(MAX_REQUEST);            // refuses longer messages before buffering any body
    let mut buf = [0u8; 4096];
    let mut last_whole = Instant::now();
    stream.set_write_timeout(Some(idle))?;                 // bounds one call only: see "Write deadline"
    'connection: loop {
        let left = idle.saturating_sub(last_whole.elapsed());
        if left.is_zero() {
            break;                                         // idle: no whole message for `idle`
        }
        stream.set_read_timeout(Some(left))?;
        let n = match stream.read(&mut buf) {
            Ok(0) => break,                                // peer closed (re.is_idle() says if it was mid-message)
            Ok(n) => n,
            Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted) => continue,
            Err(_) => break,
        };
        let mut input = &buf[..n];
        loop {
            match re.next_message(&mut input) {
                Ok(Some(request)) => {
                    last_whole = Instant::now();           // RFC 7766 6.2.3: reset on a WHOLE message only
                    let ctx = RequestContext { transport: Transport::Tcp, peer_is_unicast: is_unicast(peer) };
                    match responder.handle(&request, &ctx) {
                        Reply::Send(bytes) => stream.write_all(&stream::frame(&bytes)?)?, // prefix and message in one write
                        Reply::Drop(_reason) => break 'connection,
                    }
                }
                Ok(None) => break,                         // need more octets
                Err(_) => break 'connection,               // sticky: framing is lost, close the connection
            }
        }
    }
    let _ = stream.shutdown(Shutdown::Write);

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
  10 s idle timeout (`--idle-ms`), a 5 s overall deadline for writing one reply (`--write-ms`), and a 16 KiB
  request cap (a real query is a few hundred octets). These are example defaults, not library defaults.
- **Write deadline.** A socket write timeout bounds one `write` call, not the reply, so a reader that takes a few
  octets before each call expires could keep a thread for ever on a platform where a timed-out write keeps its partial
  progress. The example writes in a loop and gives each call only what is left of one deadline for the whole reply
  (`write_within`). Verified on Windows: with `--write-ms 1000`, a client that read one octet every 200 ms while
  thousands of pipelined requests were queued was cut off with `write-error` (test
  `a_reader_that_drains_slowly_cannot_pin_a_thread_past_the_write_deadline`; with the deadline raised to 100 s the
  test fails). An earlier review run saw the per-call timeout also cut such a reader on Windows (at 5.5 s), where a
  timed-out write is an error, so this test does not show the loop is better than the per-call timeout there; it
  shows the deadline is applied. The partial-progress case was not run on Linux.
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
| UDP cap, also the OPT payload size the reply advertises | 1232 (floor 512, ceiling 65507) | `Config::udp_cap` |
| Amplification multiple | 4 (floor 1) | `Config::amplification_multiple` |
| ANY | one synthesised HINFO (RFC 8482), with the zone's negative TTL unless `Config::any_hinfo_ttl` is set; a CNAME owner gets its CNAME | `Config::any`, `Config::any_hinfo_ttl` |
| UDP limit without an OPT in the query | 512 | RFC 1035 4.2.1, `server.rs` |
| TCP message size | 65535 | `stream::MAX_MESSAGE_LEN`; `Reassembler::new` takes a lower cap |

The amplification cap bites sooner than the size cap, and this was the one result of the interop run that is easy
to trip over. A reply over UDP is limited to `request_len * 4` plus the minimal reply, so a short query for a large
set gets TC even when the client advertised a large buffer. Observed with dnspython (see below): a 1067-octet answer
requested with an EDNS payload of 4096 over UDP came back truncated; the same question over TCP returned all eight
records. A client must be ready to retry over TCP whatever buffer size it states. The lab zone is small, so the lab
rarely hits this, but a boot client with a long TXT or many A records will.

### How many addresses one name holds over UDP

For a zone builder, with the default `Config` and a name as short as `boot.lab.test` (15 octets on the wire), these are
the most records a UDP reply carries. One more and the reply is TC with no records at all.

| Query | Request octets | A | AAAA |
| --- | --- | --- | --- |
| no EDNS | 31 | 7 | 4 |
| EDNS, no options (payload size 1232 or 4096) | 42 | 10 | 6 |
| EDNS with an 8-octet client cookie | 54 | 13 | 7 |

The limit is the amplification multiple, so it moves with the length of the request. TCP is not affected: the same
query over TCP returns every record. To change it, set `Config::amplification_multiple` (the `serve` example has no
option for it). With the multiple out of the way, the size limits alone allow 30 A or 17 AAAA without EDNS (512 octets),
and 74 or 42 with EDNS at 1232. A CNAME in front of the set, or a longer name, can leave room for fewer than the table
says. The numbers are pinned by `hostile_amplify_boundary_for_address_records_of_a_short_lab_name` in
`crates/dnskit/tests/server_basic.rs`.

## What the library does not do

The socket layer owns every item here; the example does only the ones marked.

- **Binding.** No sockets, no port choice, no address policy (the example refuses non-loopback unless told, and warns
  about a wildcard).
  RFC 2132 3.8 gives option 6 as a list of IPv4 addresses only, so a DNS client will use port 53: for the lab the
  responder must be on 53 of the address it hands out, and the example's 5353 default is for development.
- **Privilege.** No privilege drop, no capability handling. A server that must bind port 53 on a platform that
  reserves it has to arrange that itself (the example does not; its bind-failure message mentions the cause).
- **Rate limiting.** None per peer or per prefix. The example has none; it relies on the amplification cap for UDP
  and on its connection, message and idle caps for TCP.
- **Clock.** No timers: idle timeout, write timeout and any `--once` style exit are the caller's.
- **Logging.** The library returns data (`Reply`, `DropReason`, `StreamError`) and logs nothing. The example logs the
  decision per request without the payload, through a bounded queue, rate-limited (see above). A real server should
  decide for itself what to keep: one line per datagram is a disk-filling vector if the log is written unthrottled.
- **Concurrency.** `Responder::handle` takes `&self` and has no interior mutability; share it by reference or `Arc`.
  The example uses a thread per TCP connection and one UDP thread. There is no async runtime anywhere.
- **Recursion, caching, zone transfer, dynamic update.** None. AXFR and IXFR are REFUSED.
- **Reloading a zone.** `Responder` owns its `ZoneSet`; build a new `Responder` and swap it.
- **Delegation.** Off unless a zone is built with `ZoneBuilder::enable_delegation`. A delegating zone decides which
  zones loaded below it are consulted: only those a cut covers. Loading a zone for a name is not enough to serve it
  under such a parent, and the parent's NS records do not have to name this server.

## Relation to DHCP option 6 (`int.dhcp-option6`)

No code in `dnskit`, and nothing here changes `pxekit` (decision D8). The obligation: the IPv4 address that the lab
DHCP server puts in option 6 must be the address the responder is bound to, on port 53. Option 6 is a list of 4-octet
addresses with a length that is a multiple of 4 (RFC 2132 3.8), so it cannot carry a port; a responder on 5353 cannot
be found through DHCP. Take the bind address and the option value from one profile value so they cannot disagree. For
the same reason bind the specific address and not `0.0.0.0` on a host with several addresses; that part is a
recommendation, not something this run measured, and the example prints a warning for a wildcard bind (above).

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
| `ANY boot.lab.test` | one HINFO `"RFC8482" ""`, TTL 300 (the zone's negative TTL, the default) |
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
- Whether a wildcard-bound UDP socket on a multi-homed host answers from the address that was queried (the example
  warns about it but it was not measured; no wildcard socket was opened in testing).
- The write deadline when the platform keeps partial progress of a timed-out write (Linux): not run.
- Anything on a platform other than Windows 11. The port-0 failure and the `ConnectionReset` behaviour are Windows
  findings; the code paths are the same elsewhere but were not run.

## The tests, and how they were checked

`cargo test --test socket_interop` builds the example with `cargo build --example serve --message-format=json` and
runs the executable cargo names, on an ephemeral loopback port per test, with a read timeout on every socket and the
child killed on drop. The example is built in the dev profile, or with `--release` when the tests were built without
debug assertions; timing assertions use generous bounds (a log wait is never under 10 s). Twenty tests run by default
and one, `port_zero_starts_succeed_one_hundred_times`, is `#[ignore = "slow"]`. The first twelve: A answer and NXDOMAIN, TC over UDP then the full answer over TCP, pipelined TCP
and an octet-at-a-time query, garbage datagrams (empty, short, all-ones, huge counts, a looping name pointer, 60000
zero octets) followed by a normal query, hostile TCP framing, half a message then silence frees the slot, trickling
does not extend the idle timer, the connection cap, the message cap, `--once`, the non-unicast classification, and
the refusal of a non-loopback address plus a bind failure naming the port. Then: ten consecutive port-0 starts (and
the ignored hundred), a server whose standard error is never read, the log volume cap and its report, `--quiet`, a
burst of 5000 closed-socket queries, a slowly draining reader against `--write-ms`, zero counts refused with status 2,
and the wildcard warning through `--dry-run`.

Checked against the earlier version of the example (the same tests run on it): the unread-standard-error test, the
log volume test and the burst test failed on it (the burst test with os error 10060, no answer in 5 s), and the tests
of the new options failed or hung because it did not know them. The port-0 loop passed on it when the TCP cursor happened to
sit outside an excluded block; the failures above need the cursor placed just below one.

Mutation checks, each reverted afterwards: resetting the idle timer on every read made
`trickling_octets_does_not_keep_a_connection_alive` fail ("still open after 4 s of trickling"); replacing the cap
comparison with `usize::MAX` made `connection_cap_refuses_the_extra_connection` fail; making `peer_is_unicast` always
true made `non_unicast_peers_are_not_answered` fail on `255.255.255.255:5353`.
