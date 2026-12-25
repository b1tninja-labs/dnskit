//! `dnskit`: a read-only command-line front end for the `dnskit` library.
//!
//! It opens no socket and writes no file. It reads one hex string, one file (size-capped) or standard input, and
//! prints. Every input is treated as hostile: sizes are capped before anything is allocated from them, and a bad
//! message is an error message and a non-zero exit status, never a panic.
//!
//! Exit status: 0 success, 1 the input was bad (malformed hex, unreadable file, undecodable message, bad zone file), 2 the command
//! line was bad.

mod answer;
mod encode;
mod input;
mod render;

use std::io::{self, Read, Write};
use std::process::ExitCode;

/// Why a command stopped.
#[derive(Debug, PartialEq, Eq)]
pub enum CliError {
    /// The command line is wrong (exit 2).
    Usage(String),
    /// The input is wrong or could not be read (exit 1).
    Input(String),
}

const HELP: &str = "\
dnskit - read-only DNS message tool

USAGE
    dnskit decode <hex | @file | ->
    dnskit encode-query <name> <type> [--edns SIZE] [--rd] [--id N] [--tcp]
    dnskit answer --zone FILE <name> <type> [--udp-size N | --edns SIZE] [--tcp] [--rd] [--hex]
    dnskit answer --zone FILE --check
    dnskit --help | --version

COMMANDS
    decode         Print a DNS message: header, flags, questions, records, EDNS.
                   <hex>   the message as hex (whitespace allowed)
                   @file   the message as raw bytes read from a file (at most 65535 octets)
                   -       the message as hex on standard input
    encode-query   Print a query as hex.
                   <type>      a mnemonic (A, AAAA, MX, ...), TYPEnnn, or a number
                   --edns SIZE add an OPT record stating this UDP payload size (512 to 65535), DO clear
                   --rd        set the recursion-desired flag (clear otherwise)
                   --id N      the message ID, decimal or 0x hex (default 0; this tool never picks one at random)
                   --tcp       prefix the two-octet TCP length (RFC 1035 4.2.2)
    answer         Load a zone file (master-file subset, at most 1 MiB) and print the reply the responder gives.
                   <type>      as for encode-query
                   --udp-size N, --edns SIZE
                               the query carries an OPT record stating this UDP payload size (512 to 65535);
                               without it the query has no OPT and a UDP reply is limited to 512 octets
                   --tcp       answer as over TCP (no truncation to the UDP limit)
                   --rd        set the recursion-desired flag in the query
                   --hex       print the reply as hex only, ready for `dnskit decode -`
                   --check     only load the zone: print its warnings and a summary, exit 0, or exit 1 with the
                               first problem and its line number (none for one about the whole zone)

EXIT STATUS
    0 success, 1 bad input (the message does not decode), 2 bad command line
";

fn main() -> ExitCode {
    // `args_os` and a lossy-free conversion: `env::args` would panic on a non-UTF-8 argument.
    let mut args = Vec::new();
    for a in std::env::args_os().skip(1) {
        if let Ok(s) = a.into_string() {
            args.push(s);
        } else {
            let _ = writeln!(io::stderr(), "error: argument is not valid UTF-8");
            return ExitCode::from(2);
        }
    }
    let code = run(
        &args,
        &mut io::stdin().lock(),
        &mut io::stdout().lock(),
        &mut io::stderr().lock(),
    );
    ExitCode::from(code)
}

/// Run one command line (without the program name). Returns the exit status.
fn run(args: &[String], stdin: &mut dyn Read, out: &mut dyn Write, err: &mut dyn Write) -> u8 {
    match dispatch(args, stdin) {
        Ok(text) => {
            if out.write_all(text.as_bytes()).is_err() {
                return 1;
            }
            0
        }
        Err(CliError::Usage(m)) => {
            let _ = writeln!(err, "error: {m}\nTry `dnskit --help`.");
            2
        }
        Err(CliError::Input(m)) => {
            let _ = writeln!(err, "error: {m}");
            1
        }
    }
}

fn dispatch(args: &[String], stdin: &mut dyn Read) -> Result<String, CliError> {
    let Some((cmd, rest)) = args.split_first() else {
        return Err(CliError::Usage("no command given".into()));
    };
    let asks_help = rest
        .iter()
        .take_while(|a| *a != "--")
        .any(|a| a == "--help" || a == "-h");
    match cmd.as_str() {
        "--help" | "-h" | "help" => Ok(HELP.to_string()),
        "decode" | "encode-query" | "answer" if asks_help => Ok(HELP.to_string()),
        "--version" | "-V" => Ok(format!("dnskit {}\n", env!("CARGO_PKG_VERSION"))),
        "decode" => decode(rest, stdin),
        "encode-query" => encode::run(rest),
        "answer" => answer::run(rest),
        other => Err(CliError::Usage(format!("unknown command `{other}`"))),
    }
}

fn decode(rest: &[String], stdin: &mut dyn Read) -> Result<String, CliError> {
    match rest {
        [src] => {
            let bytes = input::read_source(src, stdin)?;
            render::decode_report(&bytes)
        }
        [] => Err(CliError::Usage(
            "decode needs one argument: <hex>, @file or -".into(),
        )),
        _ => Err(CliError::Usage("decode takes exactly one argument".into())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run_str(args: &[&str], stdin: &[u8]) -> (u8, String, String) {
        let args: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let mut input = stdin;
        let code = run(&args, &mut input, &mut out, &mut err);
        (
            code,
            String::from_utf8(out).unwrap(),
            String::from_utf8(err).unwrap(),
        )
    }

    #[test]
    fn no_command_is_usage_error() {
        let (code, out, err) = run_str(&[], b"");
        assert_eq!((code, out.as_str()), (2, ""));
        assert!(err.contains("no command"));
    }

    #[test]
    fn help_and_version() {
        let (code, out, _) = run_str(&["--help"], b"");
        assert_eq!(code, 0);
        assert!(out.contains("encode-query"));
        let (code, out, _) = run_str(&["--version"], b"");
        assert_eq!(code, 0);
        assert!(out.starts_with(&format!("dnskit {}", env!("CARGO_PKG_VERSION"))));
    }

    #[test]
    fn the_readme_lists_every_type_mnemonic() {
        let readme = include_str!("../README.md").replace("\r\n", "\n");
        let list = readme
            .split("\n\n")
            .find(|p| p.starts_with("The mnemonics are"))
            .expect("a paragraph listing the mnemonics");
        for t in (0..=255u16).map(dnskit::wire::Type) {
            let Some(mnemonic) = t.mnemonic() else {
                continue;
            };
            let typed = if mnemonic == "*" { "ANY" } else { mnemonic };
            assert_eq!(encode::parse_type(typed), Ok(t));
            assert!(list.contains(&format!("`{typed}`")), "{typed}");
        }
    }

    #[test]
    fn unknown_command_is_usage_error() {
        assert_eq!(run_str(&["frobnicate"], b"").0, 2);
    }

    #[test]
    fn decode_reads_hex_from_stdin() {
        let (code, out, _) = run_str(
            &["decode", "-"],
            b"12 34 01 00 00 01 00 00 00 00 00 00 03 77 77 77 00 00 01 00 01\n",
        );
        assert_eq!(code, 0, "{out}");
        assert!(out.contains("id=0x1234"), "{out}");
        assert!(out.contains("www."), "{out}");
    }

    #[test]
    fn decode_error_exits_one_and_prints_nothing_on_stdout() {
        let (code, out, err) = run_str(&["decode", "1234"], b"");
        assert_eq!(code, 1);
        assert_eq!(out, "");
        assert!(err.starts_with("error:"), "{err}");
    }
}
