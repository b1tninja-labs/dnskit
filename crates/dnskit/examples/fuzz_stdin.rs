//! A dependency-free stdin harness for external fuzzers (AFL-style or libFuzzer-style drivers that run a binary).
//!
//! ```text
//! fuzz_stdin MODE [FILE...]        run one input per FILE, or one input from stdin when no FILE is given
//! fuzz_stdin --seed-corpus DIR     write a seed corpus into the empty directory DIR
//! ```
//!
//! `MODE` is one of `wire`, `stream`, `responder-udp`, `responder-tcp`, `zone-text`, `client` or `all`. Every mode
//! pushes the input through the public API and checks invariants. The process **aborts** (non-zero exit, message on
//! stderr) only when an invariant breaks or the library panics; it exits 0 for any input the library handles
//! correctly, whether the result is `Ok` or `Err`. A usage mistake exits 2. Input is capped at `MAX_INPUT` octets;
//! the rest is ignored. See `docs/fuzzing.md`.
//!
//! `--selftest-panic` is hidden: it breaks an invariant on purpose, so a test can prove the harness can fail.

use dnskit::client::{MAX_CNAME_CHAIN, Outcome, Pending, Query, Response, Transport};
use dnskit::server::{Config, Reply, RequestContext, Responder};
use dnskit::stream::{Reassembler, StreamError, frame};
use dnskit::wire::{EncodeOptions, Message, Name, Type};
use dnskit::zone::{Zone, ZoneSet, text};
use std::fmt::Write as _;
use std::fs;
use std::io::{self, Read};
use std::net::SocketAddr;
use std::path::Path;
use std::process::ExitCode;

/// The most octets read from one input. Anything beyond is ignored.
const MAX_INPUT: u64 = 1 << 20;

const MODES: &[&str] = &[
    "wire",
    "stream",
    "responder-udp",
    "responder-tcp",
    "zone-text",
    "client",
];

/// The lab zone as master-file text (the records of `tests/lab/mod.rs`, written as text).
fn lab_zone_text() -> String {
    let mut z = String::from(
        "\
$ORIGIN lab.test.
$TTL 3600
@ IN SOA ns hostmaster ( 2026120501 7200 900 1209600 300 )
@ NS ns
ns A 192.0.2.53
a-only A 192.0.2.10
multi 120 A 192.0.2.11
multi 120 A 192.0.2.12
multi 120 A 192.0.2.13
v6 AAAA 2001:db8::1
alias 600 CNAME a-only
alias2 600 CNAME alias
loop1 60 CNAME loop2
loop2 60 CNAME loop1
gone 60 CNAME nothing-here
away 60 CNAME www.elsewhere.test.
mail MX 10 mx
mail MX 20 mx
mx A 192.0.2.25
mx AAAA 2001:db8::25
leaf.a.b.c A 192.0.2.99
MixedCase A 192.0.2.77
note TXT \"hello world\" plain \"say \\\"hi\\\"\"
_sip._udp SRV 0 1 5060 mx
_443._tcp TLSA 3 1 1 ( abababababababababababababababab
    ab abababababababababababababababab )
rp TYPE17 \\# 14 026e73036c616204746573740000
",
    );
    for (owner, count, len) in [("mid", 3u8, 80), ("mid2", 6, 80), ("big", 14, 100)] {
        for i in 0..count {
            let s = char::from(b'a' + i).to_string().repeat(len);
            let _ = writeln!(z, "{owner} 3600 TXT \"{s}\"");
        }
    }
    z.push_str("bigalias 60 CNAME big\n");
    z
}

pub(crate) fn responder() -> Responder {
    let zone = text::parse(lab_zone_text().as_bytes())
        .unwrap_or_else(|e| panic!("harness bug: the built-in lab zone does not load: {e}"));
    let mut set = ZoneSet::new();
    set.insert(zone)
        .unwrap_or_else(|e| panic!("harness bug: {e:?}"));
    Responder::new(set, Config::default())
}

fn run_wire(data: &[u8]) {
    let Ok(msg) = Message::decode(data) else {
        return;
    };
    let _ = msg.edns();
    let _ = msg.rcode();
    for compress in [true, false] {
        let opts = EncodeOptions {
            compress,
            max_size: None,
        };
        let Ok(enc) = msg.encode(&opts) else {
            continue;
        };
        let again = Message::decode(&enc.bytes).unwrap_or_else(|e| {
            panic!("re-encoded message (compress={compress}) does not decode: {e:?}")
        });
        assert_eq!(
            again, msg,
            "re-encode (compress={compress}) changed the meaning"
        );
    }
    for cap in [12usize, 64, 512] {
        let opts = EncodeOptions {
            compress: true,
            max_size: Some(cap),
        };
        if let Ok(enc) = msg.encode(&opts) {
            assert!(enc.bytes.len() <= cap, "capped encode exceeded {cap}");
            let _ = Message::decode(&enc.bytes);
        }
    }
}

/// What a reassembler yielded: the messages, the error that stopped it, and the octets still buffered.
type Yield = (Vec<Vec<u8>>, Option<StreamError>, usize);

/// Feed `data` through a fresh reassembler. `chunks` are the piece sizes, cycled; `None` feeds everything at once.
fn reassemble(max: usize, data: &[u8], chunks: Option<&[usize]>) -> Yield {
    let mut re = Reassembler::new(max);
    let mut out = Vec::new();
    let mut rest = data;
    let mut i = 0usize;
    while !rest.is_empty() {
        let take = chunks.map_or(rest.len(), |c| {
            c.get(i % c.len().max(1)).copied().unwrap_or(1).max(1)
        });
        i += 1;
        let (head, tail) = rest.split_at(take.min(rest.len()));
        rest = tail;
        let mut piece = head;
        loop {
            match re.next_message(&mut piece) {
                Ok(Some(m)) => {
                    assert!(m.len() <= re.max_message(), "message over the cap");
                    out.push(m);
                }
                Ok(None) => break,
                Err(e) => {
                    assert_eq!(re.next_message(&mut piece), Err(e), "error is not sticky");
                    return (out, Some(e), re.buffered_len());
                }
            }
        }
        assert!(
            re.buffered_len() <= re.max_message() + 2,
            "buffered beyond the cap"
        );
    }
    (out, None, re.buffered_len())
}

/// The first five octets pick the size cap and four chunk sizes; the rest is the octet stream.
fn run_stream(data: &[u8]) {
    let Some((head, body)) = data.split_at_checked(5) else {
        return;
    };
    let max = [64usize, 512, 65_535][usize::from(head[0]) % 3];
    let chunks: Vec<usize> = head[1..].iter().map(|b| 1 + usize::from(*b % 40)).collect();
    let whole = reassemble(max, body, None);
    let pieces = reassemble(max, body, Some(&chunks));
    assert_eq!(
        whole, pieces,
        "chunking changed what the reassembler yields"
    );
    for m in &whole.0 {
        let _ = Message::decode(m);
        let framed = frame(m).unwrap_or_else(|e| panic!("a yielded message does not frame: {e}"));
        let again = reassemble(65_535, &framed, Some(&chunks));
        assert_eq!(
            again.0.as_slice(),
            std::slice::from_ref(m),
            "frame round trip"
        );
    }
}

/// The largest UDP reply the documented rule allows for `request`: 512 without an OPT, else the requestor's payload
/// (floor 512), never above the configured cap.
fn udp_limit(request: &[u8], cap: usize) -> usize {
    let payload = Message::decode(request)
        .ok()
        .and_then(|m| m.edns().ok().flatten())
        .map_or(0, |e| usize::from(e.udp_payload));
    if payload == 0 {
        512
    } else {
        payload.max(512).min(cap)
    }
}

fn run_responder(data: &[u8], udp: bool) {
    let r = responder();
    let ctx = if udp {
        RequestContext::udp()
    } else {
        RequestContext::tcp()
    };
    let is_response = data.get(2).is_some_and(|f| f & 0x80 != 0);
    let reply = match r.handle(data, &ctx) {
        Reply::Drop(why) => {
            assert!(
                data.len() < 3 || is_response,
                "dropped a request that is not a response: {why:?}"
            );
            return;
        }
        Reply::Send(bytes) => bytes,
    };
    assert!(
        data.len() >= 3 && !is_response,
        "replied to {} octets / a response",
        data.len()
    );
    assert!(reply.len() >= 12, "reply shorter than a header");
    assert_eq!(
        reply.get(..2),
        data.get(..2),
        "reply ID differs from request ID"
    );
    assert!(reply[2] & 0x80 != 0, "reply does not have QR set");
    if udp {
        let limit = udp_limit(data, usize::from(r.config().udp_cap));
        assert!(
            reply.len() <= limit,
            "UDP reply of {} octets exceeds the limit {limit}",
            reply.len()
        );
    }
    match Message::decode(&reply) {
        Ok(m) => assert!(m.header.qr, "decoded reply is not a response"),
        Err(e) => {
            // The only reply allowed not to decode is the minimal FORMERR: a bare header.
            assert_eq!(
                reply.len(),
                12,
                "undecodable reply ({e:?}) is not header-only"
            );
            assert_eq!(reply[3] & 0x0f, 1, "undecodable reply is not FORMERR");
        }
    }
}

/// Serve a zone the text parsed to, and ask it about its own names: a loaded zone never breaks a reply.
fn serve_zone(zone: Zone) {
    let mut names: Vec<_> = zone.nodes().map(|n| n.name().clone()).take(24).collect();
    let extra: Vec<_> = names
        .iter()
        .take(8)
        .filter_map(|n| Name::from_dotted(&format!("zz.{n}")).ok())
        .collect();
    names.extend(extra);
    let mut set = ZoneSet::new();
    assert!(set.insert(zone).is_ok(), "a parsed zone does not insert");
    let r = Responder::new(set, Config::default());
    for name in names {
        for qtype in [
            Type::A,
            Type::NS,
            Type::CNAME,
            Type::SOA,
            Type::MX,
            Type::ANY,
        ] {
            let q = Query::new(7, name.clone(), qtype)
                .and_then(|q| q.encode())
                .expect("a query for a loaded name encodes");
            for ctx in [RequestContext::udp(), RequestContext::tcp()] {
                let Reply::Send(reply) = r.handle(&q, &ctx) else {
                    panic!("a query for {name} {qtype:?} was dropped");
                };
                let m = Message::decode(&reply)
                    .unwrap_or_else(|e| panic!("reply for {name} {qtype:?}: {e:?}"));
                assert!(m.header.qr && m.header.id == 7, "{name} {qtype:?}");
            }
            let Reply::Send(udp) = r.handle(&q, &RequestContext::udp()) else {
                unreachable!("answered above");
            };
            assert!(udp.len() <= 512, "{name} {qtype:?}: {} over UDP", udp.len());
        }
    }
}

fn run_zone_text(data: &[u8]) {
    if let Ok(zone) = text::parse(data) {
        let _ = zone.negative_ttl();
        serve_zone(zone);
    }
    if let Ok(origin) = Name::from_dotted("lab.test") {
        let _ = text::parse_with_origin(data, &origin);
    }
}

fn run_client(data: &[u8]) {
    if let Ok(r) = Response::parse(data) {
        assert!(
            r.cname_chain.len() <= MAX_CNAME_CHAIN,
            "CNAME chain too long"
        );
        assert!(
            r.addresses.len() <= r.message.answers.len(),
            "more addresses than answers"
        );
    }
    let Ok(name) = Name::from_dotted("www.lab.test") else {
        return;
    };
    let Ok(q) = Query::new(0x1234, name, Type::A) else {
        return;
    };
    let server = SocketAddr::from(([192, 0, 2, 1], 53));
    let other = SocketAddr::from(([192, 0, 2, 2], 53));
    let pending = Pending::from_query(server, Transport::Udp, &q);
    assert!(
        matches!(
            pending.check(&other, Transport::Udp, data),
            Outcome::Ignore(_)
        ),
        "a reply from the wrong peer was not ignored"
    );
    let _ = pending.check(&server, Transport::Udp, data);
    let _ = pending.check(&server, Transport::Tcp, data);
}

pub(crate) fn run_mode(mode: &str, data: &[u8]) {
    match mode {
        "wire" => run_wire(data),
        "stream" => run_stream(data),
        "responder-udp" => run_responder(data, true),
        "responder-tcp" => run_responder(data, false),
        "zone-text" => run_zone_text(data),
        "client" => run_client(data),
        _ => {
            for m in MODES {
                run_mode(m, data);
            }
        }
    }
}

fn read_limited(src: impl Read) -> io::Result<Vec<u8>> {
    let mut buf = Vec::new();
    src.take(MAX_INPUT).read_to_end(&mut buf)?;
    Ok(buf)
}

// --- seed corpus ---------------------------------------------------------------------------------------------

fn write_new(dir: &Path, name: &str, bytes: &[u8]) -> io::Result<()> {
    use io::Write as _;
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(dir.join(name))?;
    f.write_all(bytes)
}

fn query(id: u16, name: &str, t: Type, edns: Option<u16>) -> Vec<u8> {
    let name = Name::from_dotted(name).expect("seed name");
    let mut q = Query::new(id, name, t).expect("seed query");
    if let Some(p) = edns {
        q = q.edns(p).expect("seed edns");
    }
    q.encode().expect("seed encode")
}

fn reply_to(r: &Responder, request: &[u8]) -> Vec<u8> {
    match r.handle(request, &RequestContext::tcp()) {
        Reply::Send(b) => b,
        Reply::Drop(d) => panic!("seed request dropped: {d:?}"),
    }
}

pub(crate) fn seed_corpus(dir: &Path) -> io::Result<()> {
    if !dir.is_dir() {
        return Err(io::Error::other(format!(
            "{} is not an existing directory",
            dir.display()
        )));
    }
    if fs::read_dir(dir)?.next().is_some() {
        return Err(io::Error::other(format!("{} is not empty", dir.display())));
    }
    let r = responder();
    let requests = [
        query(1, "a-only.lab.test", Type::A, None),
        query(2, "multi.lab.test", Type::A, Some(1232)),
        query(3, "v6.lab.test", Type::AAAA, Some(4096)),
        query(4, "alias2.lab.test", Type::A, Some(512)),
        query(5, "big.lab.test", Type::TXT, None),
        query(6, "big.lab.test", Type::TXT, Some(4096)),
        query(7, "lab.test", Type::SOA, Some(1232)),
        query(8, "nothing.lab.test", Type::A, None),
        query(9, "www.elsewhere.test", Type::A, None),
        query(10, "mail.lab.test", Type::MX, None),
        query(11, "loop1.lab.test", Type::A, None),
        query(13, "_sip._udp.lab.test", Type::SRV, None),
        query(14, "_443._tcp.lab.test", Type::TLSA, Some(1232)),
        query(15, "rp.lab.test", Type(17), None),
    ];
    // A TXT query with a 480-octet answer, plus a 500-octet option (code 12) in its OPT, so the amplification allowance
    // is large enough for a reply over 512 octets and the UDP size limit is actually exercised.
    let mut padded = query(12, "mid2.lab.test", Type::TXT, Some(4096));
    padded.truncate(padded.len() - 2);
    padded.extend_from_slice(&504u16.to_be_bytes());
    padded.extend_from_slice(&[0, 12, 0x01, 0xf4]);
    padded.resize(padded.len() + 500, 0);
    let mut requests = requests.to_vec();
    requests.push(padded);
    let replies: Vec<Vec<u8>> = requests.iter().map(|q| reply_to(&r, q)).collect();
    // A header-only message: a query with no question.
    let bare = [0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0];

    for sub in ["wire", "stream", "responder", "zone-text", "client"] {
        fs::create_dir(dir.join(sub))?;
    }
    for (i, q) in requests.iter().enumerate() {
        write_new(&dir.join("wire"), &format!("query-{i:02}.bin"), q)?;
        write_new(&dir.join("responder"), &format!("query-{i:02}.bin"), q)?;
    }
    write_new(&dir.join("responder"), "header-only.bin", &bare)?;
    write_new(&dir.join("wire"), "header-only.bin", &bare)?;
    for (i, p) in replies.iter().enumerate() {
        write_new(&dir.join("wire"), &format!("reply-{i:02}.bin"), p)?;
        write_new(&dir.join("client"), &format!("reply-{i:02}.bin"), p)?;
    }
    // Streams: five steering octets (cap selector, four chunk sizes), then framed messages.
    let steer = [2u8, 0, 3, 7, 15];
    let streams: [Vec<&Vec<u8>>; 3] = [
        vec![&requests[0]],
        vec![&requests[1], &replies[1], &requests[4]],
        vec![&replies[5], &replies[2]],
    ];
    for (i, s) in streams.iter().enumerate() {
        let mut bytes = steer.to_vec();
        for m in s {
            bytes.extend(frame(m).map_err(io::Error::other)?);
        }
        write_new(&dir.join("stream"), &format!("stream-{i}.bin"), &bytes)?;
    }
    write_new(
        &dir.join("zone-text"),
        "lab.zone",
        lab_zone_text().as_bytes(),
    )?;
    write_new(
        &dir.join("zone-text"),
        "small.zone",
        b"$ORIGIN x.test.\n$TTL 60\n@ SOA ns h ( 1 2 3 4 5 )\n@ NS ns\nns A 192.0.2.1\n",
    )?;
    Ok(())
}

fn usage() -> ExitCode {
    eprintln!(
        "usage: fuzz_stdin MODE [FILE...]\n       fuzz_stdin --seed-corpus DIR\nMODE: {}, all",
        MODES.join(", ")
    );
    ExitCode::from(2)
}

fn run_inputs(mode: &str, files: &[String]) -> ExitCode {
    let inputs: Vec<io::Result<Vec<u8>>> = if files.is_empty() {
        vec![read_limited(io::stdin().lock())]
    } else {
        files
            .iter()
            .map(|f| fs::File::open(f).and_then(read_limited))
            .collect()
    };
    let mut count = 0usize;
    for input in inputs {
        match input {
            Ok(data) => {
                run_mode(mode, &data);
                count += 1;
            }
            Err(e) => {
                eprintln!("read error: {e}");
                return ExitCode::from(2);
            }
        }
    }
    println!("ok {count}");
    ExitCode::SUCCESS
}

fn main() -> ExitCode {
    // An external fuzzer sees a crash as a signal or a non-zero status; make every panic one, message kept.
    let default = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        default(info);
        std::process::abort();
    }));
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [flag] if flag == "--selftest-panic" => {
            assert_eq!(1 + 1, 3, "selftest: the harness reports a broken invariant");
            ExitCode::SUCCESS
        }
        [flag, dir] if flag == "--seed-corpus" => match seed_corpus(Path::new(dir)) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("seed corpus: {e}");
                ExitCode::from(2)
            }
        },
        [mode, files @ ..] if mode == "all" || MODES.contains(&mode.as_str()) => {
            run_inputs(mode, files)
        }
        _ => usage(),
    }
}
