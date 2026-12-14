//! `dnskit-dot`: look names up over DNS over TLS, with the server's key pinned.

use std::net::SocketAddr;
use std::process::ExitCode;

use dnskit::client::stub::Policy;
use dnskit::wire::{Name, Type};
use dnskit_tls::{DotClient, PORT, Pin};

const USAGE: &str = "usage: dnskit-dot --pin BASE64 [--pin BASE64] [--sni NAME] SERVER[:PORT] NAME [NAME...] [--type TYPE]
  SERVER  an IP address; the port is 853 unless given
  --pin   base64 SHA-256 of the server's public key; a second one for a backup key
  --type  A (default), AAAA, MX, TXT, NS, SOA, PTR, CNAME, SRV, TLSA or a number
All names are asked over one connection.";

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
        n => Type(n.parse().map_err(|_| format!("{n}: unknown type"))?),
    })
}

fn run() -> Result<(), String> {
    let mut words = std::env::args().skip(1);
    let (mut pins, mut sni, mut kind, mut positional) = (Vec::new(), None, Type::A, Vec::new());
    while let Some(word) = words.next() {
        let mut value = || words.next().ok_or_else(|| format!("{word} needs a value"));
        match word.as_str() {
            "--pin" => pins.push(Pin::parse(&value()?)?),
            "--sni" => sni = Some(value()?),
            "--type" => kind = qtype(&value()?)?,
            f if f.starts_with("--") => return Err(format!("{f}: unknown option")),
            _ => positional.push(word),
        }
    }
    let [server, names @ ..] = positional.as_slice() else {
        return Err("a server and a name are needed".into());
    };
    if names.is_empty() {
        return Err("a name is needed".into());
    }
    let server: SocketAddr = server
        .parse()
        .or_else(|_| server.parse().map(|ip| SocketAddr::new(ip, PORT)))
        .map_err(|_| format!("{server}: not an address"))?;
    let mut client =
        DotClient::new(server, sni, pins, Policy::default()).map_err(|e| e.to_string())?;
    let mut failed = false;
    for text in names {
        let name = Name::from_presentation(text).map_err(|e| format!("{text}: {e}"))?;
        match client.resolve(name, kind).map_err(|e| e.to_string())? {
            Ok(answer) => {
                println!(
                    ";; {text}: {:?}, AD={}",
                    answer.rcode, answer.authentic_data
                );
                for record in &answer.records {
                    println!("{} {} {:?}", record.name, record.ttl.get(), record.rdata);
                }
            }
            Err(failure) => {
                failed = true;
                println!(";; {text}: failed: {failure:?}");
                if let Some(error) = client.last_error() {
                    println!(";; transport: {error}");
                }
            }
        }
    }
    println!(";; connections opened: {}", client.connections());
    if failed {
        return Err("a lookup failed".into());
    }
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("{message}\n{USAGE}");
            ExitCode::FAILURE
        }
    }
}
