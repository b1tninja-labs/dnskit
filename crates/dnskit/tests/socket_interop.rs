//! Row `int.pxeserve`: a socket layer drives the sans-I/O library through its public API alone, on real sockets.
//!
//! The socket layer is `examples/serve.rs`. These tests run it as a child process on an ephemeral loopback port and
//! talk to it with a real `UdpSocket` and `TcpStream`, building and reading messages with the library's own client
//! codec and `stream` module.
//!
//! # How the example is found
//!
//! `env!("CARGO_BIN_EXE_...")` exists for binaries only, and `cargo test --test socket_interop` does not build
//! examples. So the first test to need the server runs `cargo build --example serve --message-format=json` (the
//! `CARGO` the test run was started with, against this package's manifest) and takes the executable path from the
//! `compiler-artifact` message cargo prints. Asking cargo, rather than guessing `<target>/<profile>/examples/`,
//! stays right when `CARGO_TARGET_DIR` or the newer separate `build-dir` layout moves files around (with the
//! toolchain used here the test binary lives under `target/debug/build/dnskit/HASH/`, not `target/debug/deps/`,
//! so deriving the path from `current_exe()` does not work). The example is built in the dev profile whatever
//! profile the tests run in. If the build fails the test fails with the command and its output, not a hang.
//!
//! Nothing here needs port 53 or administrator rights; every port is chosen by the operating system, and every
//! socket has a timeout.

use dnskit::client::{Outcome, Pending, Transport};
use dnskit::client::{Query, Response};
use dnskit::stream::{Reassembler, frame};
use dnskit::wire::{Name, Rcode, Type};
use std::fmt::Write as _;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

const LAB_ZONE: &str = "\
$ORIGIN lab.test.
$TTL 3600
@ IN SOA ns hostmaster ( 2026120501 7200 900 1209600 300 )
@ IN NS ns
ns A 192.0.2.53
a-only A 192.0.2.10
multi 120 A 192.0.2.11
multi 120 A 192.0.2.12
alias 600 CNAME a-only
";

/// A TXT set whose answer is far over 512 octets, so a UDP reply without EDNS is cut and TC is set.
fn big_zone_text() -> String {
    let mut z = String::from(LAB_ZONE);
    for i in 0..14u8 {
        let s = char::from(b'a' + i).to_string().repeat(100);
        writeln!(z, "big TXT \"{s}\"").expect("write to String");
    }
    z
}

/// Build the example once per test process; return the path of the executable.
fn example_path() -> &'static PathBuf {
    static PATH: OnceLock<PathBuf> = OnceLock::new();
    PATH.get_or_init(|| {
        let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
        let mut cmd = Command::new(&cargo);
        cmd.args([
            "build",
            "--example",
            "serve",
            "--message-format=json",
            "--manifest-path",
        ])
        .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml"));
        let out = cmd.output().expect("run cargo build --example serve");
        assert!(
            out.status.success(),
            "{cmd:?} failed:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        let path = stdout
            .lines()
            .filter(|l| {
                l.contains("\"reason\":\"compiler-artifact\"") && l.contains("\"name\":\"serve\"")
            })
            .find_map(|l| {
                let rest = l.split("\"executable\":\"").nth(1)?;
                let raw = rest.split('"').next()?;
                // JSON writes a backslash as two; a Windows path has no other escape.
                Some(PathBuf::from(raw.replace("\\\\", "\\")))
            })
            .unwrap_or_else(|| panic!("cargo reported no executable for the example:\n{stdout}"));
        assert!(
            path.is_file(),
            "built example not found at {}",
            path.display()
        );
        path
    })
}

fn temp_zone(text: &str) -> PathBuf {
    static N: AtomicUsize = AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!(
        "dnskit-interop-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let file = dir.join("lab.zone");
    std::fs::write(&file, text).expect("write zone");
    file
}

/// A running example server. Dropping it kills the child and removes the zone file.
struct Server {
    child: Child,
    addr: SocketAddr,
    stderr: Arc<Mutex<String>>,
    zone: PathBuf,
}

impl Server {
    fn start(extra: &[&str]) -> Self {
        Self::start_with_zone(&big_zone_text(), extra)
    }

    fn start_with_zone(zone_text: &str, extra: &[&str]) -> Self {
        let zone = temp_zone(zone_text);
        let mut child = Command::new(example_path())
            .arg("127.0.0.1:0")
            .arg("--zone")
            .arg(&zone)
            .args(extra)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn example");
        let stderr = Arc::new(Mutex::new(String::new()));
        let sink = Arc::clone(&stderr);
        let err = child.stderr.take().expect("stderr piped");
        std::thread::spawn(move || {
            for line in BufReader::new(err).lines().map_while(Result::ok) {
                let mut s = sink.lock().expect("lock");
                s.push_str(&line);
                s.push('\n');
            }
        });
        let out = child.stdout.take().expect("stdout piped");
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let mut line = String::new();
            let _ = BufReader::new(out).read_line(&mut line);
            let _ = tx.send(line);
        });
        let mut server = Self {
            child,
            addr: "127.0.0.1:0".parse().expect("addr"),
            stderr,
            zone,
        };
        let line = rx
            .recv_timeout(Duration::from_secs(10))
            .unwrap_or_else(|_| panic!("server did not print ready; stderr:\n{}", server.log()));
        let addr = line
            .trim()
            .strip_prefix("ready ")
            .unwrap_or_else(|| panic!("unexpected first line {line:?}; stderr:\n{}", server.log()));
        server.addr = addr.parse().expect("ready address");
        server
    }

    fn log(&self) -> String {
        self.stderr.lock().expect("lock").clone()
    }

    /// Poll the log until `needle` appears or the timeout passes.
    fn wait_log(&self, needle: &str, within: Duration) -> bool {
        let end = Instant::now() + within;
        while Instant::now() < end {
            if self.log().contains(needle) {
                return true;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        self.log().contains(needle)
    }

    fn udp(&self) -> UdpSocket {
        let s = UdpSocket::bind("127.0.0.1:0").expect("bind client socket");
        s.set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");
        s.connect(self.addr).expect("connect udp");
        s
    }

    fn tcp(&self) -> TcpStream {
        let s =
            TcpStream::connect_timeout(&self.addr, Duration::from_secs(5)).expect("connect tcp");
        s.set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");
        s.set_write_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");
        s
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if let Some(dir) = self.zone.parent() {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

fn query(id: u16, name: &str, t: Type) -> Query {
    Query::new(id, Name::from_dotted(name).expect("name"), t).expect("query")
}

/// Read one framed message from `s` using the library's reassembler. `None` on EOF, reset or timeout.
fn read_framed(s: &mut TcpStream, re: &mut Reassembler) -> Option<Vec<u8>> {
    let mut buf = [0u8; 4096];
    loop {
        let mut empty: &[u8] = &[];
        if let Ok(Some(m)) = re.next_message(&mut empty) {
            return Some(m);
        }
        let n = s.read(&mut buf).ok().filter(|&n| n > 0)?;
        let mut input = &buf[..n];
        if let Ok(Some(m)) = re.next_message(&mut input) {
            // Replies are read one at a time in these tests; push back nothing because tests read in order and the
            // server never sends two replies in one segment to a caller that has not asked for the second.
            assert!(
                input.is_empty(),
                "two replies arrived in one read; use read_all_framed"
            );
            return Some(m);
        }
    }
}

/// Read until `count` whole messages arrived or the stream ended.
fn read_all_framed(s: &mut TcpStream, count: usize) -> Vec<Vec<u8>> {
    let mut re = Reassembler::default();
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    while out.len() < count {
        let Some(n) = s.read(&mut buf).ok().filter(|&n| n > 0) else {
            break;
        };
        let mut input = &buf[..n];
        while let Ok(Some(m)) = re.next_message(&mut input) {
            out.push(m);
        }
    }
    out
}

fn expect_response(
    pending: &Pending<SocketAddr>,
    peer: SocketAddr,
    t: Transport,
    bytes: &[u8],
) -> Response {
    match pending.check(&peer, t, bytes) {
        Outcome::Response(r) => *r,
        other => panic!("expected an accepted response, got {other:?}"),
    }
}

/// True when reading `s` shows the server closed it (EOF or reset) within `within`.
fn closed_within(s: &mut TcpStream, within: Duration) -> bool {
    s.set_read_timeout(Some(within)).expect("timeout");
    let mut b = [0u8; 64];
    match s.read(&mut b) {
        Ok(0) => true,
        Ok(_) => false,
        Err(e) => !matches!(
            e.kind(),
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
        ),
    }
}

#[test]
fn udp_answer_and_nxdomain() {
    let srv = Server::start(&[]);
    let sock = srv.udp();
    let mut buf = vec![0u8; 65_535];

    let q = query(0x1001, "a-only.lab.test", Type::A);
    sock.send(&q.encode().expect("encode")).expect("send");
    let n = sock.recv(&mut buf).expect("reply");
    let pending = Pending::from_query(srv.addr, Transport::Udp, &q);
    let r = expect_response(&pending, srv.addr, Transport::Udp, &buf[..n]);
    assert!(r.message.header.aa);
    assert_eq!(r.rcode, Rcode::NOERROR);
    assert_eq!(r.addresses.len(), 1);
    assert_eq!(r.addresses[0].addr.to_string(), "192.0.2.10");

    let q = query(0x1002, "nothing.lab.test", Type::A);
    sock.send(&q.encode().expect("encode")).expect("send");
    let n = sock.recv(&mut buf).expect("reply");
    let pending = Pending::from_query(srv.addr, Transport::Udp, &q);
    let r = expect_response(&pending, srv.addr, Transport::Udp, &buf[..n]);
    assert_eq!(r.rcode, Rcode::NXDOMAIN);
    assert!(r.message.header.aa);
    assert!(
        srv.wait_log("rcode=3", Duration::from_secs(2)),
        "{}",
        srv.log()
    );
}

#[test]
fn truncated_over_udp_then_complete_over_tcp() {
    let srv = Server::start(&[]);
    let sock = srv.udp();
    let mut buf = vec![0u8; 65_535];
    let q = query(0x2001, "big.lab.test", Type::TXT);
    sock.send(&q.encode().expect("encode")).expect("send");
    let n = sock.recv(&mut buf).expect("reply");
    assert!(
        n <= 512,
        "a query without EDNS gets at most 512 octets over UDP, got {n}"
    );
    let pending = Pending::from_query(srv.addr, Transport::Udp, &q);
    match pending.check(&srv.addr, Transport::Udp, &buf[..n]) {
        Outcome::RetryOverTcp(r) => assert!(r.truncated),
        other => panic!("expected RetryOverTcp, got {other:?}"),
    }

    // The retry: the same question over a stream.
    let mut tcp = srv.tcp();
    let local = tcp.local_addr().expect("local");
    tcp.write_all(&frame(&q.encode().expect("encode")).expect("frame"))
        .expect("send");
    let mut re = Reassembler::default();
    let reply = read_framed(&mut tcp, &mut re).expect("tcp reply");
    assert!(
        reply.len() > 1400,
        "the full set is over a kilobyte, got {}",
        reply.len()
    );
    let pending = Pending::from_query(local, Transport::Tcp, &q);
    let r = expect_response(&pending, local, Transport::Tcp, &reply);
    assert!(!r.truncated);
    assert_eq!(r.message.answers.len(), 14);
}

#[test]
fn pipelined_tcp_queries_are_answered_in_order() {
    let srv = Server::start(&[]);
    let mut tcp = srv.tcp();
    let local = tcp.local_addr().expect("local");
    let queries = [
        query(0x3001, "a-only.lab.test", Type::A),
        query(0x3002, "nothing.lab.test", Type::A),
        query(0x3003, "multi.lab.test", Type::A),
        query(0x3004, "alias.lab.test", Type::A),
    ];
    // All four frames in one write, so they arrive back to back.
    let mut wire = Vec::new();
    for q in &queries {
        wire.extend(frame(&q.encode().expect("encode")).expect("frame"));
    }
    tcp.write_all(&wire).expect("send");
    let replies = read_all_framed(&mut tcp, queries.len());
    assert_eq!(replies.len(), 4);
    let mut counts = Vec::new();
    for (q, bytes) in queries.iter().zip(&replies) {
        let pending = Pending::from_query(local, Transport::Tcp, q);
        let r = expect_response(&pending, local, Transport::Tcp, bytes);
        counts.push((r.rcode, r.addresses.len()));
    }
    assert_eq!(
        counts,
        [
            (Rcode::NOERROR, 1),
            (Rcode::NXDOMAIN, 0),
            (Rcode::NOERROR, 2),
            (Rcode::NOERROR, 1)
        ]
    );

    // And one query dribbled out one octet at a time still gets its answer.
    let q = query(0x3005, "a-only.lab.test", Type::A);
    for b in frame(&q.encode().expect("encode")).expect("frame") {
        tcp.write_all(&[b]).expect("send octet");
        std::thread::sleep(Duration::from_millis(2));
    }
    let replies = read_all_framed(&mut tcp, 1);
    assert_eq!(replies.len(), 1);
}

#[test]
fn garbage_datagrams_do_not_stop_the_server() {
    let srv = Server::start(&[]);
    let sock = srv.udp();
    let mut buf = vec![0u8; 65_535];
    let mut junk: Vec<Vec<u8>> = vec![
        vec![],
        vec![0],
        vec![1, 2],
        vec![1, 2, 0x80], // a response, too short to say more
        vec![0xff; 5],    // a query-ish stub
        vec![0x00; 12],   // a header of zeros
        vec![0xff; 12],   // all flags and counts set
        vec![
            0x12, 0x34, 0x01, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        ], // huge counts, no body
        vec![0x41; 1500],
        vec![0u8; 60_000],
    ];
    // A query whose name pointer loops on itself.
    junk.push(vec![
        0x12, 0x34, 0x01, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0, 0x0c, 0, 1, 0, 1,
    ]);
    for datagram in &junk {
        // Some of these are legitimately answered (FORMERR); drain whatever comes back without requiring it.
        sock.send(datagram).expect("send junk");
    }
    sock.set_read_timeout(Some(Duration::from_millis(300)))
        .expect("timeout");
    while sock.recv(&mut buf).is_ok() {}
    sock.set_read_timeout(Some(Duration::from_secs(5)))
        .expect("timeout");

    let q = query(0x4001, "a-only.lab.test", Type::A);
    sock.send(&q.encode().expect("encode")).expect("send");
    let n = sock
        .recv(&mut buf)
        .expect("the server still answers after garbage");
    let pending = Pending::from_query(srv.addr, Transport::Udp, &q);
    let r = expect_response(&pending, srv.addr, Transport::Udp, &buf[..n]);
    assert_eq!(r.addresses.len(), 1);
    assert!(srv.log().contains("reason=too-short"), "{}", srv.log());
}

#[test]
fn hostile_tcp_framing_closes_only_that_connection() {
    let srv = Server::start(&[]);
    // A zero length, a length under a header, and a length over the server's request cap each end the connection.
    for prefix in [[0u8, 0], [0, 5], [0xff, 0xff]] {
        let mut s = srv.tcp();
        s.write_all(&prefix).expect("send prefix");
        assert!(
            closed_within(&mut s, Duration::from_secs(3)),
            "prefix {prefix:?} was not closed"
        );
    }
    assert!(
        srv.wait_log("reason=framing-error", Duration::from_secs(2)),
        "{}",
        srv.log()
    );
    // A query that is the right length but whose content is garbage gets a reply and the connection survives.
    let mut s = srv.tcp();
    s.write_all(&frame(&[0x77; 40]).expect("frame"))
        .expect("send");
    assert_eq!(
        read_all_framed(&mut s, 1).len(),
        1,
        "FORMERR for a bad body"
    );
    let q = query(0x5001, "a-only.lab.test", Type::A);
    s.write_all(&frame(&q.encode().expect("encode")).expect("frame"))
        .expect("send");
    assert_eq!(read_all_framed(&mut s, 1).len(), 1);
}

#[test]
fn half_a_message_then_silence_is_closed_and_frees_the_slot() {
    let srv = Server::start(&["--idle-ms", "500", "--max-conns", "1"]);
    let mut stalled = srv.tcp();
    // The prefix says 30 octets; only 3 arrive.
    stalled.write_all(&[0, 30, 1, 2, 3]).expect("send");
    let start = Instant::now();
    assert!(
        closed_within(&mut stalled, Duration::from_secs(4)),
        "{}",
        srv.log()
    );
    assert!(
        start.elapsed() >= Duration::from_millis(400),
        "closed too early: {:?}",
        start.elapsed()
    );
    assert!(
        srv.wait_log("reason=idle-timeout", Duration::from_secs(2)),
        "{}",
        srv.log()
    );

    // With a cap of one, a working connection now proves the slot was released.
    let mut s = srv.tcp();
    let q = query(0x6001, "a-only.lab.test", Type::A);
    s.write_all(&frame(&q.encode().expect("encode")).expect("frame"))
        .expect("send");
    assert_eq!(
        read_all_framed(&mut s, 1).len(),
        1,
        "slot was not freed: {}",
        srv.log()
    );
}

#[test]
fn trickling_octets_does_not_keep_a_connection_alive() {
    // RFC 7766 6.2.3: only a whole message resets the idle timer.
    let srv = Server::start(&["--idle-ms", "600"]);
    let mut s = srv.tcp();
    s.set_read_timeout(Some(Duration::from_millis(100)))
        .expect("timeout");
    // A length prefix of 1000, then one body octet every 100 ms: never a whole message.
    s.write_all(&[0x03, 0xe8]).expect("send");
    let start = Instant::now();
    let mut closed = None;
    while start.elapsed() < Duration::from_secs(4) {
        if s.write_all(&[0x55]).is_err() {
            closed = Some(start.elapsed());
            break;
        }
        let mut b = [0u8; 8];
        match s.read(&mut b) {
            Ok(0) => {
                closed = Some(start.elapsed());
                break;
            }
            Ok(_) => {}
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) => {}
            Err(_) => {
                closed = Some(start.elapsed());
                break;
            }
        }
    }
    let after =
        closed.unwrap_or_else(|| panic!("still open after 4 s of trickling: {}", srv.log()));
    assert!(
        after < Duration::from_millis(2500),
        "closed late: {after:?}"
    );
    assert!(
        srv.wait_log("reason=idle-timeout", Duration::from_secs(2)),
        "{}",
        srv.log()
    );
}

#[test]
fn connection_cap_refuses_the_extra_connection() {
    let srv = Server::start(&["--max-conns", "2", "--idle-ms", "20000"]);
    let first = srv.tcp();
    let second = srv.tcp();
    // Give the accept loop time to count both before the third arrives (accepts are sequential, so this is
    // belt and braces).
    std::thread::sleep(Duration::from_millis(100));
    let mut c = srv.tcp();
    let q = query(0x7001, "a-only.lab.test", Type::A);
    let _ = c.write_all(&frame(&q.encode().expect("encode")).expect("frame"));
    assert!(
        closed_within(&mut c, Duration::from_secs(3)),
        "the third connection was served instead of refused: {}",
        srv.log()
    );
    assert!(
        srv.wait_log("reason=connection-cap", Duration::from_secs(2)),
        "{}",
        srv.log()
    );

    // Free one slot and a new connection is served.
    drop(first);
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let mut d = srv.tcp();
        let _ = d.write_all(&frame(&q.encode().expect("encode")).expect("frame"));
        if read_all_framed(&mut d, 1).len() == 1 {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "no slot was freed: {}",
            srv.log()
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    drop(second);
}

#[test]
fn message_cap_closes_after_n_messages() {
    let srv = Server::start(&["--max-msgs", "2"]);
    let mut s = srv.tcp();
    let mut wire = Vec::new();
    for id in 0..3u16 {
        wire.extend(
            frame(
                &query(0x8000 + id, "a-only.lab.test", Type::A)
                    .encode()
                    .expect("encode"),
            )
            .expect("frame"),
        );
    }
    s.write_all(&wire).expect("send");
    assert_eq!(
        read_all_framed(&mut s, 3).len(),
        2,
        "only two replies before the close"
    );
    assert!(
        srv.wait_log("reason=message-cap", Duration::from_secs(2)),
        "{}",
        srv.log()
    );
}

#[test]
fn once_exits_after_n_replies() {
    let mut srv = Server::start(&["--once", "2"]);
    let sock = srv.udp();
    let mut buf = [0u8; 512];
    for id in [1u16, 2] {
        sock.send(
            &query(id, "a-only.lab.test", Type::A)
                .encode()
                .expect("encode"),
        )
        .expect("send");
        sock.recv(&mut buf).expect("reply");
    }
    let end = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(status) = srv.child.try_wait().expect("try_wait") {
            assert!(status.success());
            break;
        }
        assert!(
            Instant::now() < end,
            "server did not exit after --once replies"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn non_unicast_peers_are_not_answered() {
    // A real socket cannot send from a broadcast or multicast source, so the example has a hook that runs the
    // same decision on a made-up peer address.
    let zone = temp_zone(LAB_ZONE);
    let check = |peer: &str| {
        let out = Command::new(example_path())
            .args(["--check-peer", peer, "--zone"])
            .arg(&zone)
            .output()
            .expect("run");
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    };
    for peer in [
        "255.255.255.255:5353",
        "224.0.0.1:5353",
        "0.0.0.0:5353",
        "[ff02::1]:5353",
        "[::]:5353",
        "[::ffff:255.255.255.255]:5353",
        "127.0.0.1:0",
    ] {
        assert_eq!(check(peer), "drop NonUnicastPeer", "{peer}");
    }
    for peer in [
        "127.0.0.1:5353",
        "192.0.2.7:40000",
        "[::1]:5353",
        "[2001:db8::7]:40000",
    ] {
        assert_eq!(check(peer), "send", "{peer}");
    }
    if let Some(dir) = zone.parent() {
        let _ = std::fs::remove_dir_all(dir);
    }
}

#[test]
fn refuses_non_loopback_and_names_the_port_on_a_bind_failure() {
    let zone = temp_zone(LAB_ZONE);
    let out = Command::new(example_path())
        .args(["0.0.0.0:0", "--zone"])
        .arg(&zone)
        .output()
        .expect("run");
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("--allow-non-loopback"), "{err}");

    // A port already held by this test process.
    let held = TcpListener::bind("127.0.0.1:0").expect("hold a port");
    let port = held.local_addr().expect("addr").port();
    let out = Command::new(example_path())
        .arg(format!("127.0.0.1:{port}"))
        .arg("--zone")
        .arg(&zone)
        .output()
        .expect("run");
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains(&port.to_string()), "the port is named: {err}");
    assert!(
        err.contains("already holds this port"),
        "the likely cause is named: {err}"
    );
    if let Some(dir) = zone.parent() {
        let _ = std::fs::remove_dir_all(dir);
    }
}
