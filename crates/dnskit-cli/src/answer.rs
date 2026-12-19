//! `dnskit answer --zone FILE <name> <type> [--udp-size N | --edns SIZE] [--tcp] [--rd] [--hex]` and
//! `dnskit answer --zone FILE --check`.
//!
//! The zone text is read with a size cap, loaded by `dnskit::zone::text`, and the query is built with the client codec
//! and run through the `Responder`. Nothing is sent anywhere and nothing is written.

use std::fmt::Write as _;

use dnskit::client::Query;
use dnskit::server::{Config, Reply, RequestContext, Responder};
use dnskit::wire::{Name, Type};
use dnskit::zone::text::{self, MAX_INPUT_LEN};
use dnskit::zone::{Zone, ZoneSet, ZoneWarningKind};

use crate::{CliError, encode, input, render};

fn usage(m: impl Into<String>) -> CliError {
    CliError::Usage(m.into())
}

// One bool per command-line switch; a state machine would only rename them.
#[allow(clippy::struct_excessive_bools)]
#[derive(Default)]
struct Options {
    positional: Vec<String>,
    zone: Option<String>,
    edns: Option<u16>,
    tcp: bool,
    rd: bool,
    hex: bool,
    check: bool,
}

fn parse_size(flag: &str, s: &str) -> Result<u16, CliError> {
    s.parse::<u16>().ok().filter(|&n| n >= 512).ok_or_else(|| {
        usage(format!(
            "{flag} must be a number from 512 to 65535, not `{s}`"
        ))
    })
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
            "--tcp" if inline.is_none() => o.tcp = true,
            "--rd" if inline.is_none() => o.rd = true,
            "--hex" if inline.is_none() => o.hex = true,
            "--check" if inline.is_none() => o.check = true,
            "--zone" => {
                if o.zone.is_some() {
                    return Err(usage("--zone given twice"));
                }
                o.zone = Some(value("--zone")?);
            }
            "--edns" | "--udp-size" => {
                if o.edns.is_some() {
                    return Err(usage("--edns and --udp-size give one size, and only once"));
                }
                o.edns = Some(parse_size(flag, &value(flag)?)?);
            }
            other => return Err(usage(format!("unknown option `{other}`"))),
        }
    }
    Ok(o)
}

fn warning_text(w: &dnskit::zone::ZoneWarning) -> String {
    let target_text = |rtype: Type, target: &Name, what: &str| {
        let t = rtype.mnemonic().unwrap_or("record");
        format!("the {t} target {} {what}", render::name_text(target))
    };
    let why = match &w.kind {
        ZoneWarningKind::UnusualLabel => {
            "a label has an octet outside letters, digits, `-` and `_`".to_owned()
        }
        ZoneWarningKind::WildcardLabel => {
            "a `*` label is an ordinary label here: wildcards are not synthesised".to_owned()
        }
        ZoneWarningKind::OriginOutsideTestTld => "the zone origin is not under `.test`".to_owned(),
        ZoneWarningKind::MissingApexNs => "the zone has no NS records at its origin".to_owned(),
        ZoneWarningKind::TargetIsAlias { rtype, target } => {
            target_text(*rtype, target, "is an alias")
        }
        ZoneWarningKind::TargetHasNoAddress { rtype, target } => {
            target_text(*rtype, target, "has no address record")
        }
        // `ZoneWarningKind` is `#[non_exhaustive]`: a warning a later `dnskit` adds is still shown.
        other => format!("{other:?}"),
    };
    format!("warning: {}: {why}\n", render::name_text(&w.owner))
}

fn load_zone(path: &str) -> Result<Zone, CliError> {
    let bytes = input::read_file_capped(path, MAX_INPUT_LEN, "zone file")?;
    text::parse(&bytes).map_err(|e| CliError::Input(format!("zone file `{path}`: {e}")))
}

fn record_count(z: &Zone) -> usize {
    z.nodes()
        .map(|n| n.rrsets().map(|s| s.rdata().len()).sum::<usize>())
        .sum()
}

pub fn run(args: &[String]) -> Result<String, CliError> {
    let o = parse_args(args)?;
    let path = o
        .zone
        .as_deref()
        .ok_or_else(|| usage("answer needs --zone FILE"))?;
    if o.check {
        if !o.positional.is_empty() || o.edns.is_some() || o.tcp || o.rd || o.hex {
            return Err(usage("--check takes only --zone FILE"));
        }
        let zone = load_zone(path)?;
        let mut out: String = zone.warnings().iter().map(warning_text).collect();
        let _ = writeln!(
            out,
            "ok: zone {} with {} names and {} records, {} warning(s)",
            render::name_text(zone.origin()),
            zone.nodes().count(),
            record_count(&zone),
            zone.warnings().len()
        );
        return Ok(out);
    }
    let [name, rtype] = o.positional.as_slice() else {
        return Err(usage(
            "answer needs <name> and <type>: dnskit answer --zone lab.zone www.lab.test A",
        ));
    };
    let qname = Name::from_dotted(name).map_err(|e| usage(format!("bad name `{name}`: {e}")))?;
    let mut query = Query::new(0, qname, encode::parse_type(rtype)?)
        .map_err(|e| usage(e.to_string()))?
        .recursion_desired(o.rd);
    if let Some(size) = o.edns {
        query = query.edns(size).map_err(|e| usage(e.to_string()))?;
    }
    let request = query.encode().map_err(|e| usage(e.to_string()))?;
    let zone = load_zone(path)?;
    let mut set = ZoneSet::new();
    set.insert(zone)
        .map_err(|e| CliError::Input(e.to_string()))?;
    let responder = Responder::new(set, Config::default());
    let ctx = if o.tcp {
        RequestContext::tcp()
    } else {
        RequestContext::udp()
    };
    let Reply::Send(reply) = responder.handle(&request, &ctx) else {
        return Err(CliError::Input("the responder sent no reply".into()));
    };
    if o.hex {
        let mut hex = String::with_capacity(reply.len() * 2 + 1);
        for b in &reply {
            let _ = write!(hex, "{b:02x}");
        }
        hex.push('\n');
        return Ok(hex);
    }
    let mut out = String::new();
    out.push_str(&render::decode_report(&reply)?);
    Ok(out)
}
