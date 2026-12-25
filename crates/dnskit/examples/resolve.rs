//! A stub resolver on real sockets, with every policy choice on the command line, for trying servers and policies.
//!
//! ```text
//! cargo run --example resolve -- 192.0.2.53:53 example.test A
//! cargo run --example resolve -- 127.0.0.1:5354 boot.lab.test AAAA --attempts 5 --timeout-ms 300 --tcp always
//! ```
//!
//! Each step is printed, then the answer and what the policy does against an RFC. It is a driver for
//! `dnskit::client::stub`: the sockets, the clock and the query IDs are here, the decisions are in the library.

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::io::{ErrorKind, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use dnskit::client::stub::{EdnsFallback, Policy, Step, StubResolver, TcpUse};
use dnskit::client::{MAX_RESPONSE_LEN, Transport};
use dnskit::stream::{self, Reassembler};
use dnskit::wire::{Name, Type};

const USAGE: &str = "usage: resolve SERVER[:PORT][,SERVER...] NAME [TYPE] [options]
  TYPE                 A (default), AAAA, MX, TXT, NS, SOA, PTR, CNAME, SRV, TLSA, ANY or a number
  --attempts N         sends per server and transport (default 2)
  --timeout-ms N       first wait (default 5000)
  --backoff N          wait multiplier per pass (default 2)
  --deadline-ms N      whole resolution (default 30000)
  --edns N|off         UDP payload size (default 1232)
  --edns-fallback M    formerr (default), timeout, never
  --tcp M              truncation (default), always, never
  --no-rd --ad --do    header and OPT bits
  --send-special       send .onion, .local, localhost and .invalid names
  --no-failure-cache
  --repeat N           ask N times with one resolver, to see the failure cache";

struct Args {
    servers: Vec<SocketAddr>,
    name: Name,
    qtype: Type,
    policy: Policy,
    repeat: u32,
}

fn server(s: &str) -> Result<SocketAddr, String> {
    s.parse()
        .or_else(|_| s.parse().map(|ip| SocketAddr::new(ip, 53)))
        .map_err(|_| format!("{s}: not an address"))
}

fn qtype(s: &str) -> Result<Type, String> {
    Ok(match s.to_ascii_uppercase().as_str() {
        "A" => Type::A,
        "AAAA" => Type::AAAA,
        "MX" => Type::MX,
        "TXT" => Type::TXT,
        "NS" => Type::NS,
        "SOA" => Type::SOA,
        "PTR" => Type::PTR,
        "SRV" => Type::SRV,
        "TLSA" => Type::TLSA,
        "CNAME" => Type::CNAME,
        "ANY" => Type::ANY,
        n => Type(n.parse().map_err(|_| format!("{n}: unknown type"))?),
    })
}

fn number(value: Option<String>, flag: &str) -> Result<u32, String> {
    value
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| format!("{flag} needs a number"))
}

fn args(mut words: impl Iterator<Item = String>) -> Result<Args, String> {
    let mut positional = Vec::new();
    let mut policy = Policy::default();
    let mut repeat = 1;
    while let Some(word) = words.next() {
        match word.as_str() {
            "--attempts" => policy.attempts = number(words.next(), &word)?,
            "--timeout-ms" => {
                policy.timeout = Duration::from_millis(number(words.next(), &word)?.into());
            }
            "--backoff" => policy.backoff = number(words.next(), &word)?,
            "--deadline-ms" => {
                policy.deadline = Duration::from_millis(number(words.next(), &word)?.into());
            }
            "--edns" => {
                policy.edns_payload = match words.next().as_deref() {
                    Some("off") => None,
                    v => Some(
                        v.and_then(|v| v.parse().ok())
                            .ok_or("--edns needs a size or off")?,
                    ),
                };
            }
            "--edns-fallback" => {
                policy.edns_fallback = match words.next().as_deref() {
                    Some("formerr") => EdnsFallback::OnFormErr,
                    Some("timeout") => EdnsFallback::OnFormErrOrTimeout,
                    Some("never") => EdnsFallback::Never,
                    _ => return Err("--edns-fallback: formerr, timeout or never".into()),
                };
            }
            "--tcp" => {
                policy.tcp = match words.next().as_deref() {
                    Some("truncation") => TcpUse::OnTruncation,
                    Some("always") => TcpUse::Always,
                    Some("never") => TcpUse::Never,
                    _ => return Err("--tcp: truncation, always or never".into()),
                };
            }
            "--no-rd" => policy.recursion_desired = false,
            "--ad" => policy.authentic_data = true,
            "--do" => policy.dnssec_ok = true,
            "--send-special" => {
                policy.local_names.onion = false;
                policy.local_names.local = false;
                policy.local_names.localhost = false;
                policy.local_names.invalid = false;
            }
            "--no-failure-cache" => policy.failures = None,
            "--repeat" => repeat = number(words.next(), &word)?,
            f if f.starts_with("--") => return Err(format!("{f}: unknown option")),
            _ => positional.push(word),
        }
    }
    let (Some(servers), Some(name)) = (positional.first(), positional.get(1)) else {
        return Err("a server and a name are needed".into());
    };
    Ok(Args {
        servers: servers.split(',').map(server).collect::<Result<_, _>>()?,
        name: Name::from_presentation(name).map_err(|e| format!("{name}: {e}"))?,
        qtype: qtype(positional.get(2).map_or("A", String::as_str))?,
        policy,
        repeat,
    })
}

/// A query ID. `RandomState` is seeded from the operating system for each process and varied for each instance; that
/// is enough for a tool, and a real caller should take its IDs from the operating system's generator.
fn id() -> u16 {
    let [a, b, ..] = RandomState::new().build_hasher().finish().to_be_bytes();
    u16::from_be_bytes([a, b])
}

/// The time left before `end`.
fn left(end: Instant) -> Option<Duration> {
    end.checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
}

/// Send and hand what comes back to `take` until it accepts, the time runs out or the socket fails.
fn exchange(
    server: SocketAddr,
    transport: Transport,
    message: &[u8],
    timeout: Duration,
    mut take: impl FnMut(&[u8]) -> bool,
) -> std::io::Result<()> {
    let end = Instant::now() + timeout;
    let mut buffer = vec![0; MAX_RESPONSE_LEN];
    if transport == Transport::Udp {
        let local: SocketAddr = if server.is_ipv4() {
            (Ipv4Addr::UNSPECIFIED, 0).into()
        } else {
            (Ipv6Addr::UNSPECIFIED, 0).into()
        };
        let socket = UdpSocket::bind(local)?;
        socket.connect(server)?;
        socket.send(message)?;
        while let Some(wait) = left(end) {
            socket.set_read_timeout(Some(wait))?;
            let n = socket.recv(&mut buffer)?;
            if take(&buffer[..n]) {
                return Ok(());
            }
        }
    } else {
        let mut connection = TcpStream::connect_timeout(&server, timeout)?;
        let framed = stream::frame(message).map_err(|_| ErrorKind::InvalidInput)?;
        connection.write_all(&framed)?;
        let mut messages = Reassembler::default();
        while let Some(wait) = left(end) {
            connection.set_read_timeout(Some(wait))?;
            let n = connection.read(&mut buffer)?;
            if n == 0 {
                return Err(ErrorKind::UnexpectedEof.into());
            }
            let mut input = &buffer[..n];
            while let Some(message) = messages
                .next_message(&mut input)
                .map_err(|_| ErrorKind::InvalidData)?
            {
                if take(&message) {
                    return Ok(());
                }
            }
        }
    }
    Err(ErrorKind::TimedOut.into())
}

/// Look the name up and print what happens. `Ok(false)` when a lookup failed; an error is one in the arguments.
fn run(args: Args) -> Result<bool, String> {
    let mut answered = true;
    let start = Instant::now();
    let mut stub = StubResolver::new(args.policy, args.servers.len()).map_err(|e| e.to_string())?;
    for departure in stub.policy().departures() {
        let level = if departure.is_must() {
            "MUST"
        } else {
            "SHOULD"
        };
        println!(";; policy departs from a {level}: {departure:?}");
    }
    for _ in 0..args.repeat {
        let mut question = stub
            .resolve(args.name.clone(), args.qtype, start.elapsed())
            .map_err(|e| e.to_string())?;
        loop {
            match question.step(&mut stub, start.elapsed(), id()) {
                Step::Send {
                    server,
                    transport,
                    message,
                    timeout,
                } => {
                    let address = args.servers[server];
                    println!(";; ask {address} over {transport:?}, wait {timeout:?}");
                    let outcome =
                        exchange(
                            address,
                            transport,
                            &message,
                            timeout,
                            |bytes| match question.receive(&mut stub, start.elapsed(), bytes) {
                                None => true,
                                Some(reason) => {
                                    println!(";; ignored a message: {reason:?}");
                                    false
                                }
                            },
                        );
                    if let Err(error) = outcome {
                        println!(";; nothing usable: {}", error.kind());
                    }
                }
                Step::Done(Ok(answer)) => {
                    println!(
                        ";; {:?} from {:?}, AD={}, truncated={}, negative TTL {:?}",
                        answer.rcode,
                        answer.source,
                        answer.authentic_data,
                        answer.truncated,
                        answer.negative_ttl
                    );
                    for target in &answer.cname_chain {
                        println!(";; CNAME to {target}");
                    }
                    for record in &answer.records {
                        println!("{} {} {:?}", record.name, record.ttl.get(), record.rdata);
                    }
                    break;
                }
                Step::Done(Err(failure)) => {
                    println!(";; failed: {failure:?}");
                    answered = false;
                    break;
                }
            }
        }
    }
    Ok(answered)
}

/// The whole program, given the words after its name; the result is the exit status.
pub(crate) fn run_words(words: impl Iterator<Item = String>) -> u8 {
    match args(words).and_then(run) {
        Ok(true) => 0,
        Ok(false) => 1,
        Err(message) => {
            eprintln!("{message}\n{USAGE}");
            1
        }
    }
}

fn main() -> ExitCode {
    ExitCode::from(run_words(std::env::args().skip(1)))
}
