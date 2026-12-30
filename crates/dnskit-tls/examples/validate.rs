//! A DNSSEC validator on real I/O: sockets to a recursive resolver, or DNS over HTTPS.
//!
//! ```text
//! cargo run -p dnskit-tls --features dnssec --example validate -- cloudflare.com A --doh https://1.1.1.1/dns-query
//! cargo run -p dnskit-tls --features dnssec --example validate -- isc.org NS --server 9.9.9.9 --udp
//! ```
//!
//! It validates against the built-in root anchors with the system's Unix time, and prints the verdict (Secure,
//! Insecure with its reason, Bogus with its reason or Indeterminate), the records and how many queries it took. The
//! sockets, the clock and the query IDs are here; every decision is in `dnskit::dnssec`.

#[path = "../tests/live_support/mod.rs"]
mod live_support;

use std::io::{ErrorKind, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use dnskit::client::stub::{Policy, StubResolver, TcpUse};
use dnskit::client::{MAX_RESPONSE_LEN, Transport};
use dnskit::dnssec::{
    ValStep, Validated, ValidationError, Validator, ValidatorConfig, root_anchors,
};
use dnskit::stream::{self, Reassembler};
use dnskit::wire::{Name, Type};
use live_support::{Doh, query_id, unix_now};

const USAGE: &str = "usage: validate NAME [TYPE] [options]
  TYPE            A (default), AAAA, MX, TXT, NS, SOA, DS, DNSKEY, TLSA, CNAME, ANY or a number
  --server IP     a recursive resolver, port 53 unless IP:PORT is given (default 1.1.1.1)
  --udp           ask over UDP first and go to TCP on truncation (default: TCP only)
  --doh URL       DNS over HTTPS instead of port 53, e.g. https://1.1.1.1/dns-query
  --pin BASE64    the SHA-256 pin of the DoH server's key (repeat for a backup); without one the first key is
                  trusted and its pin is printed
  --sha1          also verify RSASHA1 signatures (a departure from RFC 9905)
  --unix SECONDS  the Unix time to validate at (default: now)";

struct Args {
    name: Name,
    qtype: Type,
    server: SocketAddr,
    udp: bool,
    doh: Option<String>,
    pins: Vec<String>,
    sha1: bool,
    unix: Option<u64>,
}

fn qtype(s: &str) -> Result<Type, String> {
    Ok(match s.to_ascii_uppercase().as_str() {
        "A" => Type::A,
        "AAAA" => Type::AAAA,
        "MX" => Type::MX,
        "TXT" => Type::TXT,
        "NS" => Type::NS,
        "SOA" => Type::SOA,
        "DS" => Type(43),
        "DNSKEY" => Type(48),
        "TLSA" => Type::TLSA,
        "CNAME" => Type::CNAME,
        "ANY" => Type::ANY,
        n => Type(n.parse().map_err(|_| format!("{n}: unknown type"))?),
    })
}

fn args() -> Result<Args, String> {
    let mut words = std::env::args().skip(1);
    let mut positional = Vec::new();
    let mut a = Args {
        name: Name::root(),
        qtype: Type::A,
        server: (Ipv4Addr::new(1, 1, 1, 1), 53).into(),
        udp: false,
        doh: None,
        pins: Vec::new(),
        sha1: false,
        unix: None,
    };
    while let Some(word) = words.next() {
        let mut value = || words.next().ok_or_else(|| format!("{word} needs a value"));
        match word.as_str() {
            "--server" => {
                let s = value()?;
                a.server = s
                    .parse()
                    .or_else(|_| s.parse().map(|ip| SocketAddr::new(ip, 53)))
                    .map_err(|_| format!("{s}: not an address"))?;
            }
            "--udp" => a.udp = true,
            "--doh" => a.doh = Some(value()?),
            "--pin" => a.pins.push(value()?),
            "--sha1" => a.sha1 = true,
            "--unix" => a.unix = Some(value()?.parse().map_err(|_| "--unix needs seconds")?),
            f if f.starts_with("--") => return Err(format!("{f}: unknown option")),
            _ => positional.push(word),
        }
    }
    let Some(name) = positional.first() else {
        return Err("a name is needed".into());
    };
    a.name = Name::from_presentation(name).map_err(|e| format!("{name}: {e}"))?;
    a.qtype = qtype(positional.get(1).map_or("A", String::as_str))?;
    Ok(a)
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

fn run(args: &Args) -> Result<bool, String> {
    // A signed answer is often too big for UDP, and the validator refuses a policy that never uses TCP.
    let policy = Policy {
        tcp: if args.udp && args.doh.is_none() {
            TcpUse::OnTruncation
        } else {
            TcpUse::Always
        },
        // Over DoH the queries are padded (RFC 8467 4.1) as `dnskit-tls` pads its own.
        padding: args.doh.is_some().then_some(128),
        ..Policy::default()
    };
    let stub = StubResolver::new(policy, 1).map_err(|e| e.to_string())?;
    let mut config = ValidatorConfig::default();
    config.policy.allow_sha1_signatures = args.sha1;
    if args.sha1 {
        println!(";; departure: RSASHA1 signatures are accepted (RFC 9905 section 2)");
    }
    let mut validator = Validator::new(stub, root_anchors(), config).map_err(|e| e.to_string())?;
    let mut doh = args
        .doh
        .as_deref()
        .map(|url| Doh::from_url(url, &args.pins))
        .transpose()?;
    let unix = args.unix.unwrap_or_else(unix_now);
    let start = Instant::now();
    let mut validation = validator
        .validate(args.name.clone(), args.qtype, start.elapsed(), unix)
        .map_err(|e| format!("{e:?}"))?;
    let mut sends = 0;
    let result = loop {
        match validation.step(&mut validator, start.elapsed(), query_id()) {
            ValStep::Send {
                transport,
                message,
                timeout,
                ..
            } => {
                sends += 1;
                let mut take =
                    |bytes: &[u8]| match validation.receive(&mut validator, start.elapsed(), bytes)
                    {
                        None => true,
                        Some(reason) => {
                            println!(";; ignored a message: {reason:?}");
                            false
                        }
                    };
                if let Some(doh) = &mut doh {
                    println!(
                        ";; ask {} over DoH, wait {timeout:?}",
                        args.doh.as_deref().unwrap_or("")
                    );
                    if let Err(e) = doh.exchange(&message, timeout, &mut take) {
                        println!(";; nothing usable: {e}");
                    }
                } else {
                    println!(
                        ";; ask {} over {transport:?}, wait {timeout:?}",
                        args.server
                    );
                    if let Err(e) = exchange(args.server, transport, &message, timeout, &mut take) {
                        println!(";; nothing usable: {}", e.kind());
                    }
                }
            }
            ValStep::Done(result) => break result,
        }
    };
    if let Some(doh) = &doh {
        let how = if args.pins.is_empty() {
            "trusted on first use; pass --pin to hold the server to it"
        } else {
            "matched"
        };
        println!(
            ";; DoH server key pin {} ({how}), {} connection(s)",
            doh.seen_pin(),
            doh.connections()
        );
    }
    println!(
        ";; {sends} messages sent, {:?} elapsed, validated at Unix time {unix}",
        start.elapsed()
    );
    let age = doh.as_ref().map_or(0, |d| d.max_age);
    Ok(report(&result, age))
}

/// Print the verdict; true when it is an answer rather than Bogus or Indeterminate.
fn report(result: &Result<Validated, ValidationError>, age: u32) -> bool {
    match result {
        Ok(v) => {
            println!(
                ";; {:?}: {} {:?} is {:?} (final name {}, queries {}, keep at most {}s)",
                v.security,
                v.qname,
                v.qtype,
                v.kind,
                v.final_name,
                v.queries,
                live_support::retention(v.ttl_cap, age)
            );
            for record in &v.records {
                // The TTL the server gave less the `Age` of the reply, as the retention above is.
                let ttl = record.ttl.get().saturating_sub(age);
                println!("{} {} {:?}", record.name, ttl, record.rdata);
            }
            true
        }
        Err(ValidationError::Bogus(reason)) => {
            println!(";; Bogus: {reason}");
            false
        }
        Err(ValidationError::Indeterminate(reason)) => {
            println!(";; Indeterminate: {reason}");
            false
        }
        Err(other) => {
            println!(";; {other}");
            false
        }
    }
}

fn main() -> ExitCode {
    match args().and_then(|a| run(&a)) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(2),
        Err(message) => {
            eprintln!("{message}\n{USAGE}");
            ExitCode::FAILURE
        }
    }
}
