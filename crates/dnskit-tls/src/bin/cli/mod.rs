//! The command line the two binaries share.

use std::net::{IpAddr, SocketAddr};
use std::process::ExitCode;

use dnskit::client::stub::{Answer, Failure};
use dnskit::wire::{Name, Type};
use dnskit_tls::{Error, Pin};

/// What both clients do.
pub trait Resolver {
    fn resolve(&mut self, name: Name, qtype: Type) -> Result<Result<Answer, Failure>, Error>;
    fn connections(&self) -> u32;
    fn last_error(&self) -> Option<&str>;
}

/// Implement [`Resolver`] for a client by its own methods of the same names.
macro_rules! resolver {
    ($client:ty) => {
        impl cli::Resolver for $client {
            fn resolve(
                &mut self,
                name: Name,
                qtype: Type,
            ) -> Result<Result<Answer, Failure>, Error> {
                <$client>::resolve(self, name, qtype)
            }
            fn connections(&self) -> u32 {
                <$client>::connections(self)
            }
            fn last_error(&self) -> Option<&str> {
                <$client>::last_error(self)
            }
        }
    };
}
pub(crate) use resolver;

/// The words of a command line.
pub struct Args {
    pub server: SocketAddr,
    pub pins: Vec<Pin>,
    pub sni: Option<String>,
    #[allow(dead_code)] // only dnskit-doh reads it
    pub path: Option<String>,
    kind: Type,
    names: Vec<(String, Name)>,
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
        n => Type(n.parse().map_err(|_| format!("{n}: unknown type"))?),
    })
}

/// Read the command line; `--path` is an option only when `takes_path`.
fn parse(port: u16, takes_path: bool) -> Result<Args, String> {
    let mut words = std::env::args().skip(1);
    let (mut pins, mut sni, mut path, mut kind) = (Vec::new(), None, None, Type::A);
    let mut positional = Vec::new();
    while let Some(word) = words.next() {
        let mut value = || words.next().ok_or_else(|| format!("{word} needs a value"));
        match word.as_str() {
            "--pin" => pins.push(Pin::parse(&value()?)?),
            "--sni" => sni = Some(value()?),
            "--path" if takes_path => path = Some(value()?),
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
    let names = names
        .iter()
        .map(|text| match Name::from_presentation(text) {
            Ok(name) => Ok((text.clone(), name)),
            Err(e) => Err(format!("{text}: {e}")),
        })
        .collect::<Result<_, _>>()?;
    let server = server
        .parse()
        .or_else(|_| server.parse::<IpAddr>().map(|ip| SocketAddr::new(ip, port)))
        .map_err(|_| format!("{server}: not an address"))?;
    Ok(Args {
        server,
        pins,
        sni,
        path,
        kind,
        names,
    })
}

fn lookup(client: &mut impl Resolver, names: &[(String, Name)], kind: Type) -> Result<(), String> {
    let mut failed = false;
    for (text, name) in names {
        match client
            .resolve(name.clone(), kind)
            .map_err(|e| e.to_string())?
        {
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

/// The whole of a binary: read the command line, make the client and look every name up over it.
pub fn run<R: Resolver>(
    usage: &str,
    port: u16,
    takes_path: bool,
    client: impl FnOnce(&Args) -> Result<R, Error>,
) -> ExitCode {
    // The usage text goes with what is wrong on the command line, not with a lookup that failed.
    let made = parse(port, takes_path).and_then(|args| match client(&args) {
        Ok(client) => Ok((args, client)),
        Err(e) => Err(e.to_string()),
    });
    let (args, mut client) = match made {
        Ok(made) => made,
        Err(message) => {
            eprintln!("{message}\n{usage}");
            return ExitCode::FAILURE;
        }
    };
    match lookup(&mut client, &args.names, args.kind) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("{message}");
            ExitCode::FAILURE
        }
    }
}
