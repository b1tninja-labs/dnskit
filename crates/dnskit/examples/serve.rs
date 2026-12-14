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
//!   --write-ms N           give a TCP reply N ms in total to be written, however it trickles out (default 5000)
//!   --quiet                log nothing on standard error
//!   --dry-run              check the arguments, print any warning, bind nothing, exit 0
//!   --check-peer ADDR      print whether a request from that peer would be answered, then exit (test hook)
//! ```
//!
//! Every count and duration must be at least 1; `0` is refused as a usage error (exit status 2).
//!
//! On start it prints `ready ADDR` on standard output (the real port when 0 was asked for). It logs one line per
//! decision on standard error: peer, transport, the question when one parses, and the decision. Payloads are
//! never logged, and the question name is printed in debug form so a hostile name cannot forge a log line.
//!
//! Logging never blocks the server. Lines go through a bounded queue to one logger thread; when the queue is full
//! the line is dropped and counted, and the logger writes at most [`LOG_LINES_PER_SECOND`] lines per second and
//! counts the rest as suppressed. The counts are reported every [`LOG_REPORT_EVERY`] while they change, and at the
//! `--once` exit. If standard error is a pipe nobody reads, the logger thread blocks and lines are dropped; the
//! UDP thread and the accept loop never wait for it.

use dnskit::server::{Config, DropReason, Reply, RequestContext, Responder, Transport};
use dnskit::stream::{self, Reassembler};
use dnskit::wire::Message;
use dnskit::zone::{ZoneSet, text};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::process::ExitCode;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, SyncSender, TrySendError};
use std::sync::{Arc, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

/// The largest zone file read.
const MAX_ZONE_FILE: u64 = 1 << 20;
/// The largest request a TCP peer may frame. Real queries are a few hundred octets; this bounds each connection's
/// buffer, so memory is at most `max_conns * (MAX_REQUEST + 2)` plus read buffers.
const MAX_REQUEST: usize = 16 * 1024;
/// The default total time one reply may take to be written, however slowly the peer reads it.
const DEFAULT_WRITE_DEADLINE: Duration = Duration::from_secs(5);
/// How many log lines wait for the logger thread before further ones are dropped.
const LOG_QUEUE: usize = 1024;
/// The most lines the logger writes in one second; the rest are counted as suppressed.
const LOG_LINES_PER_SECOND: u32 = 500;
/// How often the logger reports its drop and suppression counts while they are changing.
const LOG_REPORT_EVERY: Duration = Duration::from_secs(10);
/// The longest the `--once` exit waits for its log report to be written.
const LOG_EXIT_WAIT: Duration = Duration::from_secs(2);
/// How many fresh UDP ports are tried, when asked for port 0, to find one that TCP can also bind. One per port of
/// the Windows default dynamic range (49152 to 65535), so the search gets past any run of ports TCP excludes.
const PORT_ZERO_ATTEMPTS: usize = 16_384;

/// Parsed command line.
struct Options {
    addr: SocketAddr,
    zones: Vec<String>,
    allow_non_loopback: bool,
    once: Option<usize>,
    max_conns: usize,
    idle: Duration,
    max_msgs: usize,
    write_deadline: Duration,
    quiet: bool,
    dry_run: bool,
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
    write_deadline: Duration,
}

/// Counts one live TCP connection; the count falls when this is dropped, even if the thread panics.
struct ConnGuard(Arc<Shared>);

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Ordering::SeqCst);
    }
}

/// The queue to the logger thread; unset with `--quiet`, so nothing is logged.
static LOG_TX: OnceLock<SyncSender<String>> = OnceLock::new();
/// Lines dropped because the queue was full (the logger thread was blocked or behind).
static LOG_DROPPED: AtomicU64 = AtomicU64::new(0);
/// Lines the logger took off the queue but did not write because of the per-second limit.
static LOG_SUPPRESSED: AtomicU64 = AtomicU64::new(0);

/// The one line that reports the log counts, or `None` when nothing was lost.
fn log_counts_line() -> Option<String> {
    let dropped = LOG_DROPPED.load(Ordering::Relaxed);
    let suppressed = LOG_SUPPRESSED.load(Ordering::Relaxed);
    (dropped > 0 || suppressed > 0).then(|| {
        format!(
            "log: dropped={dropped} (queue full) suppressed={suppressed} (over {LOG_LINES_PER_SECOND} lines a second)"
        )
    })
}

/// Write one line to standard error. A failed write (closed stderr) is ignored; `eprintln!` would panic on it.
fn write_stderr(line: &str) {
    let _ = writeln!(io::stderr(), "{line}");
}

/// The logger thread: writes queued lines, at most [`LOG_LINES_PER_SECOND`] a second.
fn logger_thread(rx: &mpsc::Receiver<String>) {
    let mut window = Instant::now();
    let mut in_window = 0u32;
    let mut last_report = Instant::now();
    let mut reported = (0, 0);
    loop {
        match rx.recv_timeout(Duration::from_secs(1)) {
            Ok(line) => {
                if window.elapsed() >= Duration::from_secs(1) {
                    window = Instant::now();
                    in_window = 0;
                }
                if in_window < LOG_LINES_PER_SECOND {
                    in_window += 1;
                    write_stderr(&line);
                } else {
                    LOG_SUPPRESSED.fetch_add(1, Ordering::Relaxed);
                }
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return,
        }
        if last_report.elapsed() >= LOG_REPORT_EVERY {
            last_report = Instant::now();
            let now = (
                LOG_DROPPED.load(Ordering::Relaxed),
                LOG_SUPPRESSED.load(Ordering::Relaxed),
            );
            if now != reported {
                reported = now;
                if let Some(line) = log_counts_line() {
                    write_stderr(&line);
                }
            }
        }
    }
}

/// Start the logger thread, unless `quiet`.
fn start_logger(quiet: bool) -> Result<(), String> {
    if quiet {
        return Ok(());
    }
    let (tx, rx) = mpsc::sync_channel(LOG_QUEUE);
    thread::Builder::new()
        .name("logger".into())
        .spawn(move || logger_thread(&rx))
        .map_err(|e| format!("cannot start the logger thread: {e}"))?;
    let _ = LOG_TX.set(tx);
    Ok(())
}

/// Queue one line without ever waiting: a full queue drops the line and counts it.
fn log_line(line: String) {
    if let Some(tx) = LOG_TX.get() {
        match tx.try_send(line) {
            Ok(()) | Err(TrySendError::Disconnected(_)) => {}
            Err(TrySendError::Full(_)) => {
                LOG_DROPPED.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

/// Report the log counts at exit. Written from its own thread, because standard error may be a pipe nobody reads
/// and the exit must not wait for it.
fn report_log_counts_at_exit() {
    if let Some(line) = log_counts_line() {
        let (done, written) = mpsc::channel();
        let _ = thread::Builder::new()
            .name("log-report".into())
            .spawn(move || {
                write_stderr(&line);
                let _ = done.send(());
            });
        // Returns as soon as the line is out, or at once if the thread could not start.
        let _ = written.recv_timeout(LOG_EXIT_WAIT);
    }
}

fn log(peer: SocketAddr, proto: &str, question: &str, decision: &str) {
    let line = if question.is_empty() {
        format!("peer={peer} proto={proto} {decision}")
    } else {
        format!("peer={peer} proto={proto} {question} {decision}")
    };
    log_line(line);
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
            report_log_counts_at_exit();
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
                // is not fatal and says nothing about this datagram: log and keep serving at once. Each one
                // stands for one earlier send, so a flow of them is not a spin and must not be slowed. Any
                // other error could repeat without end, so that kind waits a moment.
                log_line(format!("udp recv error: {} ({:?})", e, e.kind()));
                if e.kind() != io::ErrorKind::ConnectionReset {
                    thread::sleep(Duration::from_millis(5));
                }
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

/// Write all of `buf` within `total` from now, however the peer drains it. `set_write_timeout` bounds one call, and a
/// peer that takes a few octets just before each call expires would keep a loop of calls going for ever; here every
/// call gets only what is left of one overall deadline.
fn write_within(stream: &mut TcpStream, mut buf: &[u8], total: Duration) -> io::Result<()> {
    let end = Instant::now() + total;
    while !buf.is_empty() {
        let left = end.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        stream.set_write_timeout(Some(left))?;
        match stream.write(buf) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(n) => buf = buf.get(n..).unwrap_or_default(),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Serve one TCP connection until it ends. Returns the reason, for the log.
fn serve_tcp(stream: &mut TcpStream, peer: SocketAddr, shared: &Shared) -> &'static str {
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
                        // One write per reply, length prefix and message together (RFC 7766 8); a reply that
                        // does not go out in one call is continued under the same overall deadline.
                        if write_within(stream, &framed, shared.write_deadline).is_err() {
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
                log_line(format!("tcp accept error: {:?}", e.kind()));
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
            let why = serve_tcp(&mut stream, peer, &worker);
            log(peer, "tcp", "", &format!("decision=close reason={why}"));
            // Free the slot before the peer can see the close: a client that reconnects on FIN must not be refused.
            drop(guard);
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
        write_deadline: DEFAULT_WRITE_DEADLINE,
        quiet: false,
        dry_run: false,
        check_peer: None,
    };
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        let mut value = |name: &str| it.next().cloned().ok_or(format!("{name} needs a value"));
        match arg.as_str() {
            "--zone" => o.zones.push(value("--zone")?),
            "--allow-non-loopback" => o.allow_non_loopback = true,
            "--quiet" => o.quiet = true,
            "--dry-run" => o.dry_run = true,
            "--once" => o.once = Some(num("--once", &value("--once")?)?),
            "--max-conns" => o.max_conns = num("--max-conns", &value("--max-conns")?)?,
            "--max-msgs" => o.max_msgs = num("--max-msgs", &value("--max-msgs")?)?,
            "--idle-ms" => o.idle = millis("--idle-ms", &value("--idle-ms")?)?,
            "--write-ms" => o.write_deadline = millis("--write-ms", &value("--write-ms")?)?,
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

/// A count that must be at least 1: `--once 0` would exit after the first reply and `--max-msgs 0` would serve one,
/// so a zero is refused rather than guessed at.
fn num(name: &str, s: &str) -> Result<usize, String> {
    match s.parse::<usize>() {
        Ok(0) => Err(format!("{name} must be at least 1, not 0")),
        Ok(n) => Ok(n),
        Err(_) => Err(format!("{name}: {s:?} is not a number")),
    }
}

/// A duration in milliseconds that must be at least 1.
fn millis(name: &str, s: &str) -> Result<Duration, String> {
    match s.parse::<u64>() {
        Ok(0) => Err(format!("{name} must be at least 1, not 0")),
        Ok(ms) => Ok(Duration::from_millis(ms)),
        Err(_) => Err(format!("{name}: {s:?} is not a number")),
    }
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
            log_line(format!("{file}: warning: {w:?}"));
        }
        set.insert(zone)
            .map_err(|d| format!("{file}: zone {} is already loaded", d.0))?;
    }
    Ok(set)
}

/// The likely cause of a bind failure, in words a person can act on. `ephemeral` is true when port 0 was asked for,
/// so the port in the message was chosen by the operating system and "ports below 1024" cannot be the cause.
fn bind_hint(e: &io::Error, ephemeral: bool) -> &'static str {
    match (e.kind(), ephemeral) {
        (io::ErrorKind::AddrInUse, false) => {
            "another process already holds this port (another DNS server, a previous run of this one, or on Windows \
             a port reserved by the system)"
        }
        (io::ErrorKind::AddrInUse, true) => {
            "the port the operating system chose is already in use by another socket on this transport"
        }
        (io::ErrorKind::PermissionDenied, false) => {
            "ports below 1024 need root or administrator rights, and on Windows some ranges are reserved (see \
             `netsh int ipv4 show excludedportrange protocol=tcp` and `protocol=udp`)"
        }
        (io::ErrorKind::PermissionDenied, true) => {
            "the port came from the operating system, so rights are not the cause; on Windows a port can be in an \
             excluded range for one transport and not the other (see `netsh int ipv4 show excludedportrange \
             protocol=tcp` and `protocol=udp`)"
        }
        (io::ErrorKind::AddrNotAvailable, _) => {
            "this address is not assigned to any interface of this host"
        }
        _ => "see the error",
    }
}

/// A bind failure for one transport, naming the port and the likely cause.
fn bind_error(transport: &str, addr: SocketAddr, ephemeral: bool, e: &io::Error) -> String {
    format!(
        "cannot bind {transport} {addr} (port {}): {e}: {}",
        addr.port(),
        bind_hint(e, ephemeral)
    )
}

/// Bind the TCP listener and the UDP socket on one port.
///
/// A named port binds TCP, then UDP, once. Port 0 binds UDP first, so the operating system picks a port it will
/// give to UDP (it skips the ranges it excludes for UDP), and then asks TCP for that same port. If TCP refuses it (in
/// use, or excluded for TCP on Windows) the UDP socket is dropped and the next attempt gets a fresh UDP port from
/// the operating system, up to [`PORT_ZERO_ATTEMPTS`] times. On Windows a process's ephemeral ports start at a
/// random place and then come one after another, skipping only the ranges excluded for that transport, so a retry
/// lands next to the last try. A run of ports excluded for the other transport can be long (400 ports for TCP on
/// the machine where 200 attempts failed with os error 10013), and the attempts must outlast it.
fn bind(addr: SocketAddr) -> Result<(TcpListener, UdpSocket), String> {
    if addr.port() != 0 {
        let tcp = TcpListener::bind(addr).map_err(|e| bind_error("TCP", addr, false, &e))?;
        let udp = UdpSocket::bind(addr).map_err(|e| bind_error("UDP", addr, false, &e))?;
        return Ok((tcp, udp));
    }
    let mut last = String::new();
    for _ in 0..PORT_ZERO_ATTEMPTS {
        let udp = match UdpSocket::bind(addr) {
            Ok(udp) => udp,
            Err(e) => {
                last = bind_error("UDP", addr, true, &e);
                continue;
            }
        };
        let real = udp.local_addr().map_err(|e| e.to_string())?;
        match TcpListener::bind(real) {
            Ok(tcp) => return Ok((tcp, udp)),
            Err(e) => last = bind_error("TCP", real, true, &e),
        }
    }
    Err(format!(
        "{last} (gave up after {PORT_ZERO_ATTEMPTS} attempts, each with a fresh port)"
    ))
}

/// What a wildcard bind costs, as a warning; `None` for a specific address.
fn wildcard_warning(addr: SocketAddr) -> Option<String> {
    addr.ip().to_canonical().is_unspecified().then(|| {
        format!(
            "serve: WARNING: {addr} is a wildcard address. A UDP reply must leave from the address the query was sent \
             to (RFC 2181 4.1), and a socket bound to a wildcard lets the operating system choose the reply's source \
             address from its routing table. This example does not control that (it does not use IP_PKTINFO), so on a \
             host with more than one address a client can get a reply from an address it did not ask and discard it. \
             Bind the one specific address clients are told to use, not a wildcard."
        )
    })
}

fn run(o: &Options) -> Result<(), String> {
    start_logger(o.quiet)?;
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
        write_deadline: o.write_deadline,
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

/// Parse the command line and apply the address policy. An error here is a usage error.
fn usage() -> Result<Options, String> {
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
    Ok(o)
}

fn main() -> ExitCode {
    let o = match usage() {
        Ok(o) => o,
        Err(msg) => {
            write_stderr(&format!("serve: {msg}"));
            return ExitCode::from(2);
        }
    };
    // Printed straight to standard error, before the logger exists, so `--quiet` does not hide it.
    if let Some(warning) = wildcard_warning(o.addr) {
        write_stderr(&warning);
    }
    if o.dry_run {
        println!("dry-run ok {}", o.addr);
        return ExitCode::SUCCESS;
    }
    match run(&o) {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            write_stderr(&format!("serve: {msg}"));
            ExitCode::from(1)
        }
    }
}
