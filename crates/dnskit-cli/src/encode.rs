//! `dnskit encode-query <name> <type> [--edns SIZE] [--rd] [--id N] [--tcp]`.

use std::fmt::Write as _;

use dnskit::client::Query;
use dnskit::stream::frame;
use dnskit::wire::{Name, Type};

use crate::CliError;

fn usage(m: impl Into<String>) -> CliError {
    CliError::Usage(m.into())
}

/// A TYPE given as a mnemonic (`AAAA`), `TYPEnnn` (RFC 3597 5) or a number.
pub fn parse_type(s: &str) -> Result<Type, CliError> {
    let upper = s.to_ascii_uppercase();
    let number = |digits: &str| {
        if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        digits.parse::<u16>().ok()
    };
    if let Some(n) = number(&upper).or_else(|| upper.strip_prefix("TYPE").and_then(number)) {
        return Ok(Type(n));
    }
    // The registry's mnemonic for 255 is `*`; `ANY` is the name RFC 8482 and the tools use for it.
    if upper == "ANY" {
        return Ok(Type::ANY);
    }
    if let Some(t) = (0..=255u16)
        .map(Type)
        .find(|t| t.mnemonic().is_some_and(|m| m.eq_ignore_ascii_case(s)))
    {
        return Ok(t);
    }
    Err(usage(format!("unknown record type `{s}`")))
}

fn parse_id(s: &str) -> Result<u16, CliError> {
    let parsed = match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        Some(h) => u16::from_str_radix(h, 16),
        None => s.parse::<u16>(),
    };
    parsed.map_err(|_| {
        usage(format!(
            "--id must be 0 to 65535, decimal or 0x hex, not `{s}`"
        ))
    })
}

fn parse_edns(s: &str) -> Result<u16, CliError> {
    s.parse::<u16>().map_err(|_| {
        usage(format!(
            "--edns must be a number from 512 to 65535, not `{s}`"
        ))
    })
}

#[derive(Default)]
struct Options {
    positional: Vec<String>,
    edns: Option<u16>,
    rd: bool,
    id: Option<u16>,
    tcp: bool,
}

fn parse_args(args: &[String]) -> Result<Options, CliError> {
    let mut o = Options::default();
    let mut it = args.iter();
    let mut only_positional = false;
    while let Some(a) = it.next() {
        if only_positional || !a.starts_with('-') || a == "-" {
            o.positional.push(a.clone());
            continue;
        }
        let (flag, inline) = match a.split_once('=') {
            Some((f, v)) if f.starts_with("--") => (f, Some(v.to_string())),
            _ => (a.as_str(), None),
        };
        let mut value = |name: &str| -> Result<String, CliError> {
            inline
                .clone()
                .or_else(|| it.next().cloned())
                .ok_or_else(|| usage(format!("{name} needs a value")))
        };
        match flag {
            "--" => only_positional = true,
            "--rd" if inline.is_none() => o.rd = true,
            "--tcp" if inline.is_none() => o.tcp = true,
            "--edns" => {
                if o.edns.is_some() {
                    return Err(usage("--edns given twice"));
                }
                o.edns = Some(parse_edns(&value("--edns")?)?);
            }
            "--id" => {
                if o.id.is_some() {
                    return Err(usage("--id given twice"));
                }
                o.id = Some(parse_id(&value("--id")?)?);
            }
            other => return Err(usage(format!("unknown option `{other}`"))),
        }
    }
    Ok(o)
}

pub fn run(args: &[String]) -> Result<String, CliError> {
    let o = parse_args(args)?;
    let [name, rtype] = o.positional.as_slice() else {
        return Err(usage(
            "encode-query needs <name> and <type>: dnskit encode-query www.example.test A",
        ));
    };
    let name = Name::from_dotted(name).map_err(|e| usage(format!("bad name `{name}`: {e}")))?;
    let mut q = Query::new(o.id.unwrap_or(0), name, parse_type(rtype)?)
        .map_err(|e| usage(e.to_string()))?
        .recursion_desired(o.rd);
    if let Some(size) = o.edns {
        q = q.edns(size).map_err(|e| usage(e.to_string()))?;
    }
    let mut bytes = q.encode().map_err(|e| usage(e.to_string()))?;
    if o.tcp {
        bytes = frame(&bytes).map_err(|e| usage(e.to_string()))?;
    }
    let mut hex = String::with_capacity(bytes.len() * 2 + 1);
    for b in &bytes {
        let _ = write!(hex, "{b:02x}");
    }
    hex.push('\n');
    Ok(hex)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run_str(args: &[&str]) -> Result<String, CliError> {
        let v: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
        run(&v)
    }

    #[test]
    fn types_by_name_number_and_typennn() {
        assert_eq!(parse_type("a").unwrap(), Type::A);
        assert_eq!(parse_type("AAAA").unwrap(), Type::AAAA);
        assert_eq!(parse_type("28").unwrap(), Type::AAAA);
        assert_eq!(parse_type("type65").unwrap(), Type(65));
        assert_eq!(parse_type("*").unwrap(), Type::ANY);
        assert_eq!(parse_type("ANY").unwrap(), Type::ANY);
        assert_eq!(parse_type("any").unwrap(), Type::ANY);
        for bad in ["", "TYPE", "TYPE70000", "NOPE", "-1", "TYPE-1"] {
            assert!(parse_type(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn plain_query_hex() {
        // ID 0, RD clear, no EDNS: www.test A IN.
        assert_eq!(
            run_str(&["www.test", "A"]).unwrap(),
            "000000000001000000000000037777770474657374000001 0001\n".replace(' ', "")
        );
    }

    #[test]
    fn rd_id_and_tcp_prefix() {
        let plain = run_str(&["a.test", "A", "--rd", "--id", "0x1234"]).unwrap();
        assert!(plain.starts_with("12340100"), "{plain}");
        let tcp = run_str(&["a.test", "A", "--tcp", "--id=7"]).unwrap();
        // 12 header + (1+1)+(4+1)+1 name = 8, + 4 = 24 octets: prefix 0x0018.
        assert!(tcp.starts_with("0018"), "{tcp}");
        assert_eq!(tcp.trim().len(), (2 + 24) * 2);
    }

    #[test]
    fn edns_adds_an_opt_record() {
        let h = run_str(&["a.test", "A", "--edns", "1232"]).unwrap();
        // Header with ARCOUNT 1, the question, then the OPT RR: root, type 41, class 1232 (0x04d0), TTL 0, RDLEN 0.
        let want = "000000000001000000000001 016104746573740000010001 00 0029 04d0 00000000 0000";
        assert_eq!(h, format!("{}\n", want.replace(' ', "")));
    }

    #[test]
    fn bad_arguments_are_usage_errors() {
        let bad: [&[&str]; 9] = [
            &[],
            &["a.test"],
            &["a.test", "A", "extra"],
            &["a.test", "A", "--edns", "100"],
            &["a.test", "A", "--edns"],
            &["a.test", "A", "--id", "70000"],
            &["a.test", "A", "--bogus"],
            &["a.test", "OPT"],
            &["a..test", "A"],
        ];
        for args in bad {
            assert!(
                matches!(run_str(args), Err(CliError::Usage(_))),
                "{args:?} accepted"
            );
        }
        assert!(run_str(&[&"a".repeat(64), "A"]).is_err());
    }
}
