//! A tiny DNS server: the smallest socket layer that can drive the sans-I/O `dnskit` library.
//!
//! This is an example target, not part of the published package. It exists to prove that the public API alone is
//! enough to run a real server on real sockets, and `docs/integration.md` records the call sequence it uses.
//! It uses `std::net` only: one UDP socket, one TCP listener, one thread per TCP connection up to a hard cap.
//!
//! ```text
//! cargo run --example serve -- [ADDR:PORT] --zone FILE [options]
//!
//!   ADDR:PORT              where to listen, UDP and TCP on the same port (default 127.0.0.1:5353; port 0 picks one)
//!   --zone FILE            a master-file zone (repeatable); at most 1 MiB each
//!   --allow-non-loopback   required to bind anything but a loopback address
//!   --once N               exit after N replies were sent (used by the tests)
//!   --max-conns N          TCP connections served at once (default 32); further ones are closed at once
//!   --idle-ms N            close a TCP connection that completes no whole message for N ms (default 10000)
//!   --max-msgs N           close a TCP connection after N messages (default 100)
//!   --check-peer ADDR      print whether a request from that peer would be answered, then exit (test hook)
//! ```
//!
//! On start it prints `ready ADDR` on standard output (the real port when 0 was asked for). It logs one line per
//! decision on standard error: peer, transport, the question when one parses, and the decision. Payloads are
//! never logged, and the question name is printed in debug form so a hostile name cannot forge a log line.

use dnskit::server::{Config, DropReason, Reply, RequestContext, Responder, Transport};
use dnskit::stream::{self, Reassembler};
use dnskit::wire::Message;
use dnskit::zone::{ZoneSet, text};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

/// The largest zone file read.
const MAX_ZONE_FILE: u64 = 1 << 20;
/// The largest request a TCP peer may frame. Real queries are a few hundred octets; this bounds each connection's
/// buffer, so memory is at most `max_conns * (MAX_REQUEST + 2)` plus read buffers.
const MAX_REQUEST: usize = 16 * 1024;
/// How long a reply write may block before the connection is given up on.
const WRITE_TIMEOUT: Duration = Duration::from_secs(5);

/// Parsed command line.
struct Options {
    addr: SocketAddr,
    zones: Vec<String>,
    allow_non_loopback: bool,
    once: Option<usize>,
    max_conns: usize,
    idle: Duration,
    max_msgs: usize,
    check_peer: Option<SocketAddr>,
}

/// State shared by the UDP thread, the accept loop and every connection thread.
struct Shared {
    responder: Responder,
    once: Option<usize>,
    sent: AtomicUsize,
    active: AtomicUsize,
    max_conns: usize,
    idle: Duration,
    max_msgs: usize,
}

/// Counts one live TCP connection; the count falls when this is dropped, even if the thread panics.
struct ConnGuard(Arc<Shared>);

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Ordering::SeqCst);
    }
}

fn log(peer: SocketAddr, proto: &str, question: &str, decision: &str) {
    // `writeln!` to a closed stderr is an error to ignore; `eprintln!` would panic on it.
    let _ = writeln!(
        io::stderr(),
        "peer={peer} proto={proto} {question} {decision}"
    );
}

/// Whether a reply to this source address is allowed: not unspecified, multicast, broadcast, or port 0.
fn peer_is_unicast(peer: SocketAddr) -> bool {
    let ip = peer.ip().to_canonical();
    peer.port() != 0
        && !ip.is_unspecified()
        && !ip.is_multicast()
        && ip != IpAddr::V4(Ipv4Addr::BROADCAST)
}

/// The question of a request when it parses, for the log only. Debug-quoted so control octets are escaped.
fn describe_question(request: &[u8]) -> String {
    match Message::decode(request)
        .ok()
        .and_then(|m| m.questions.into_iter().next())
    {
        Some(q) => format!("q={:?} qtype={}", q.name.to_string(), q.qtype.0),
        None => "q=unparseable".to_owned(),
    }
}

/// A one-word summary of a reply for the log: its RCODE and TC flag. Never the payload.
fn describe_reply(reply: &[u8]) -> String {
    match Message::decode(reply) {
        Ok(m) => format!(
            "decision=answer rcode={} tc={} bytes={}",
            m.rcode().0,
            m.header.tc,
            reply.len()
        ),
        Err(_) => format!("decision=answer bytes={}", reply.len()),
    }
}

const fn describe_drop(reason: DropReason) -> &'static str {
    match reason {
        DropReason::NonUnicastPeer => "decision=drop reason=non-unicast-peer",
        DropReason::TooShort => "decision=drop reason=too-short",
        DropReason::IsResponse => "decision=drop reason=is-response",
    }
}

impl Shared {
    /// Run one request through the library and log the decision. `Some` is what to send back, unframed.
    fn decide(&self, request: &[u8], peer: SocketAddr, transport: Transport) -> Option<Vec<u8>> {
        let proto = match transport {
            Transport::Udp => "udp",
            Transport::Tcp => "tcp",
        };
        let ctx = RequestContext {
            transport,
            peer_is_unicast: peer_is_unicast(peer),
        };
        let question = describe_question(request);
        match self.responder.handle(request, &ctx) {
            Reply::Send(bytes) => {
                log(peer, proto, &question, &describe_reply(&bytes));
                Some(bytes)
            }
            Reply::Drop(reason) => {
                log(peer, proto, &question, describe_drop(reason));
                None
            }
        }
    }

    /// Count a reply sent; leave the process when `--once` is reached.
    fn after_send(&self) {
        let n = self.sent.fetch_add(1, Ordering::SeqCst) + 1;
        if self.once.is_some_and(|limit| n >= limit) {
            // Let the last reply leave the socket before the process goes.
            thread::sleep(Duration::from_millis(200));
            std::process::exit(0);
        }
    }
}

fn udp_loop(sock: &UdpSocket, shared: &Shared) {
    // The largest datagram a UDP socket can deliver; a smaller buffer would make Windows fail the receive.
    let mut buf = vec![0u8; 65_535];
    loop {
        let (len, peer) = match sock.recv_from(&mut buf) {
            Ok(x) => x,
            Err(e) => {
                // Windows reports an earlier ICMP port-unreachable as a receive error (ConnectionReset). It
                // is not fatal and says nothing about this datagram: log and keep serving.
                let _ = writeln!(io::stderr(), "udp recv error: {} ({:?})", e, e.kind());
                thread::sleep(Duration::from_millis(5));
                continue;
            }
        };
        let Some(request) = buf.get(..len) else {
            continue;
        };
        if let Some(reply) = shared.decide(request, peer, Transport::Udp) {
            match sock.send_to(&reply, peer) {
                Ok(_) => shared.after_send(),
                Err(e) => log(
                    peer,
                    "udp",
                    "",
                    &format!("decision=send-failed err={:?}", e.kind()),
                ),
            }
        }
    }
}

/// Serve one TCP connection until it ends. Returns the reason, for the log.
fn serve_tcp(stream: &mut TcpStream, peer: SocketAddr, shared: &Shared) -> &'static str {
    if stream.set_write_timeout(Some(WRITE_TIMEOUT)).is_err() {
        return "set-write-timeout-failed";
    }
    let mut reassembler = Reassembler::new(MAX_REQUEST);
    let mut buf = [0u8; 4096];
    // RFC 7766 6.2.3: the idle timer is reset by a whole message, not by octets. A peer that trickles one octet
    // at a time must not keep a slot forever.
    let mut last_whole_message = Instant::now();
    let mut handled = 0usize;
    loop {
        let remaining = shared.idle.saturating_sub(last_whole_message.elapsed());
        if remaining.is_zero() {
            return "idle-timeout";
        }
        if stream.set_read_timeout(Some(remaining)).is_err() {
            return "set-read-timeout-failed";
        }
        let n = match stream.read(&mut buf) {
            Ok(0) => {
                return if reassembler.is_idle() {
                    "closed-by-peer"
                } else {
                    "closed-by-peer-mid-message"
                };
            }
            Ok(n) => n,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) =>
            {
                continue;
            }
            Err(_) => return "read-error",
        };
        let Some(mut input) = buf.get(..n) else {
            return "read-error";
        };
        loop {
            match reassembler.next_message(&mut input) {
                Ok(Some(request)) => {
                    last_whole_message = Instant::now();
                    handled += 1;
                    if let Some(reply) = shared.decide(&request, peer, Transport::Tcp) {
                        let Ok(framed) = stream::frame(&reply) else {
                            return "frame-failed";
                        };
                        // One write per reply, length prefix and message together (RFC 7766 8).
                        if stream.write_all(&framed).is_err() {
                            return "write-error";
                        }
                        shared.after_send();
                    } else {
                        return "dropped-request";
                    }
                    if handled >= shared.max_msgs {
                        return "message-cap";
                    }
                }
                Ok(None) => break,
                Err(_) => return "framing-error",
            }
        }
    }
}

fn accept_loop(listener: &TcpListener, shared: &Arc<Shared>) {
    for conn in listener.incoming() {
        let mut stream = match conn {
            Ok(s) => s,
            Err(e) => {
                let _ = writeln!(io::stderr(), "tcp accept error: {:?}", e.kind());
                thread::sleep(Duration::from_millis(10));
                continue;
            }
        };
        let Ok(peer) = stream.peer_addr() else {
            continue;
        };
        if shared.active.fetch_add(1, Ordering::SeqCst) >= shared.max_conns {
            shared.active.fetch_sub(1, Ordering::SeqCst);
            log(peer, "tcp", "", "decision=refuse reason=connection-cap");
            let _ = stream.shutdown(Shutdown::Both);
            continue;
        }
        let guard = ConnGuard(Arc::clone(shared));
        let worker = Arc::clone(shared);
        let spawned = thread::Builder::new().name("conn".into()).spawn(move || {
            let _guard = guard;
            let why = serve_tcp(&mut stream, peer, &worker);
            log(peer, "tcp", "", &format!("decision=close reason={why}"));
            // FIN after the queued replies; a plain drop with unread input would reset and could eat them.
            let _ = stream.shutdown(Shutdown::Write);
        });
        if spawned.is_err() {
            // The closure, and with it the guard, was dropped: the slot is already free again.
            log(
                peer,
                "tcp",
                "",
                "decision=refuse reason=thread-spawn-failed",
            );
        }
    }
}

fn parse_args(args: &[String]) -> Result<Options, String> {
    let mut o = Options {
        addr: SocketAddr::from(([127, 0, 0, 1], 5353)),
        zones: Vec::new(),
        allow_non_loopback: false,
        once: None,
        max_conns: 32,
        idle: Duration::from_secs(10),
        max_msgs: 100,
        check_peer: None,
    };
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        let mut value = |name: &str| it.next().cloned().ok_or(format!("{name} needs a value"));
        match arg.as_str() {
            "--zone" => o.zones.push(value("--zone")?),
            "--allow-non-loopback" => o.allow_non_loopback = true,
            "--once" => o.once = Some(num(&value("--once")?)?),
            "--max-conns" => o.max_conns = num(&value("--max-conns")?)?,
            "--max-msgs" => o.max_msgs = num(&value("--max-msgs")?)?,
            "--idle-ms" => {
                let ms: u64 = value("--idle-ms")?
                    .parse()
                    .map_err(|_| "--idle-ms needs a number".to_owned())?;
                o.idle = Duration::from_millis(ms);
            }
            "--check-peer" => {
                o.check_peer = Some(
                    value("--check-peer")?
                        .parse()
                        .map_err(|_| "--check-peer needs ADDR:PORT".to_owned())?,
                );
            }
            flag if flag.starts_with("--") => return Err(format!("unknown option {flag}")),
            addr => {
                o.addr = addr
                    .parse()
                    .map_err(|_| format!("{addr:?} is not an ADDR:PORT"))?;
            }
        }
    }
    if o.zones.is_empty() {
        return Err("at least one --zone FILE is required".to_owned());
    }
    Ok(o)
}

fn num(s: &str) -> Result<usize, String> {
    s.parse().map_err(|_| format!("{s:?} is not a number"))
}

fn load_zones(files: &[String]) -> Result<ZoneSet, String> {
    let mut set = ZoneSet::new();
    for file in files {
        let meta = std::fs::metadata(file).map_err(|e| format!("{file}: {e}"))?;
        if meta.len() > MAX_ZONE_FILE {
            return Err(format!("{file}: larger than {MAX_ZONE_FILE} octets"));
        }
        let bytes = std::fs::read(file).map_err(|e| format!("{file}: {e}"))?;
        let zone = text::parse(&bytes).map_err(|e| format!("{file}: {e}"))?;
        for w in zone.warnings() {
            let _ = writeln!(io::stderr(), "{file}: warning: {w:?}");
        }
        set.insert(zone)
            .map_err(|d| format!("{file}: zone {} is already loaded", d.0))?;
    }
    Ok(set)
}

/// The likely cause of a bind failure, in words a person can act on.
fn bind_hint(e: &io::Error) -> &'static str {
    match e.kind() {
        io::ErrorKind::AddrInUse => {
            "another process already holds this port (another DNS server, a previous run of this one, or on Windows \
             a port reserved by the system)"
        }
        io::ErrorKind::PermissionDenied => {
            "ports below 1024 need root or administrator rights, and on Windows some ranges are reserved (see \
             `netsh int ipv4 show excludedportrange protocol=udp`)"
        }
        io::ErrorKind::AddrNotAvailable => {
            "this address is not assigned to any interface of this host"
        }
        _ => "see the error",
    }
}

/// Bind the TCP listener, then the UDP socket on the same port. With port 0 a collision on the UDP side retries.
fn bind(addr: SocketAddr) -> Result<(TcpListener, UdpSocket), String> {
    let attempts = if addr.port() == 0 { 16 } else { 1 };
    let mut last = String::new();
    for _ in 0..attempts {
        let tcp = TcpListener::bind(addr).map_err(|e| {
            format!(
                "cannot bind TCP {addr} (port {}): {e}: {}",
                addr.port(),
                bind_hint(&e)
            )
        })?;
        let real = tcp.local_addr().map_err(|e| e.to_string())?;
        match UdpSocket::bind(real) {
            Ok(udp) => return Ok((tcp, udp)),
            Err(e) => {
                last = format!(
                    "cannot bind UDP {real} (port {}): {e}: {}",
                    real.port(),
                    bind_hint(&e)
                );
            }
        }
    }
    Err(last)
}

fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args_os()
        .skip(1)
        .map(|a| {
            a.into_string()
                .map_err(|_| "argument is not valid UTF-8".to_owned())
        })
        .collect::<Result<_, _>>()?;
    let o = parse_args(&args)?;
    if !o.addr.ip().is_loopback() && !o.allow_non_loopback {
        return Err(format!(
            "refusing to bind {}: it is not a loopback address; pass --allow-non-loopback to serve beyond this host",
            o.addr
        ));
    }
    let responder = Responder::new(load_zones(&o.zones)?, Config::default());

    if let Some(peer) = o.check_peer {
        let query = [
            0x12, 0x34, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, b'x', 0, 0, 1, 0, 1,
        ];
        let ctx = RequestContext {
            transport: Transport::Udp,
            peer_is_unicast: peer_is_unicast(peer),
        };
        match responder.handle(&query, &ctx) {
            Reply::Send(_) => println!("send"),
            Reply::Drop(reason) => println!("drop {reason:?}"),
        }
        return Ok(());
    }

    let (tcp, udp) = bind(o.addr)?;
    let real = tcp.local_addr().map_err(|e| e.to_string())?;
    let shared = Arc::new(Shared {
        responder,
        once: o.once,
        sent: AtomicUsize::new(0),
        active: AtomicUsize::new(0),
        max_conns: o.max_conns,
        idle: o.idle,
        max_msgs: o.max_msgs,
    });
    println!("ready {real}");
    let _ = io::stdout().flush();

    let udp_shared = Arc::clone(&shared);
    thread::Builder::new()
        .name("udp".into())
        .spawn(move || udp_loop(&udp, &udp_shared))
        .map_err(|e| format!("cannot start the UDP thread: {e}"))?;
    accept_loop(&tcp, &shared);
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            let _ = writeln!(io::stderr(), "serve: {msg}");
            ExitCode::from(1)
        }
    }
}
