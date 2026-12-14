//! `dnskit-dot`: look names up over DNS over TLS, with the server's key pinned.

mod cli;

use std::process::ExitCode;

use dnskit::client::stub::{Answer, Failure, Policy};
use dnskit::wire::{Name, Type};
use dnskit_tls::{DotClient, Error, PORT};

cli::resolver!(DotClient);

const USAGE: &str = "usage: dnskit-dot --pin BASE64 [--pin BASE64] [--sni NAME] SERVER[:PORT] NAME [NAME...] [--type TYPE]
  SERVER  an IP address; the port is 853 unless given
  --pin   base64 SHA-256 of the server's public key; a second one for a backup key
  --type  A (default), AAAA, MX, TXT, NS, SOA, PTR, CNAME, SRV, TLSA or a number
All names are asked over one connection.";

fn main() -> ExitCode {
    cli::run(USAGE, PORT, false, |args| {
        DotClient::new(
            args.server,
            args.sni.clone(),
            args.pins.clone(),
            Policy::default(),
        )
    })
}
