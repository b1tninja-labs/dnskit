//! `dnskit-doh`: look names up over DNS over HTTPS, with the server's key pinned.

mod cli;

use std::process::ExitCode;

use dnskit::client::stub::{Answer, Failure, Policy};
use dnskit::wire::{Name, Type};
use dnskit_tls::{DOH_PATH, DOH_PORT, DohClient, Error};

cli::resolver!(DohClient);

const USAGE: &str = "usage: dnskit-doh --pin BASE64 [--pin BASE64] [--sni NAME] [--path PATH] SERVER[:PORT] NAME [NAME...] [--type TYPE]
  SERVER  an IP address; the port is 443 unless given
  --pin   base64 SHA-256 of the server's public key; a second one for a backup key
  --sni   the server's name, sent as SNI and in Host
  --path  the path of the server's URI template, /dns-query unless given
  --type  A (default), AAAA, MX, TXT, NS, SOA, PTR, CNAME, SRV, TLSA or a number
All names are asked over one connection.";

fn main() -> ExitCode {
    cli::run(USAGE, DOH_PORT, true, |args| {
        DohClient::new(
            args.server,
            args.sni.clone(),
            args.path.as_deref().unwrap_or(DOH_PATH),
            args.pins.clone(),
            Policy::default(),
        )
    })
}
