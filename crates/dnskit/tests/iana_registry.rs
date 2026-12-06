//! ROADMAP `src.iana`: the numeric constants in `src/wire/codes.rs` agree with the IANA DNS parameters registry.
//!
//! Two parts:
//!
//! * an always-on table of the (name, value) pairs the responder logic depends on, checked against the constants;
//! * a registry part that scans `dns-parameters.xml` (std only, no XML crate) and checks every constant named in
//!   `codes.rs`. It is SKIPPED, with a message and a passing result, when the file is absent (CI machines). Set
//!   `DNSKIT_IANA_REGISTRY` to point at another copy.
//!
//! Name normalisation (registry text vs dnskit mnemonic): both sides are lower-cased with runs of whitespace
//! collapsed. The registry text yields several candidates and any one equal to the mnemonic is a match: the whole
//! text; the text with a leading `QCLASS ` removed ("QCLASS NONE" -> "none"); the text before the first ` (`
//! (`IQuery  (Inverse Query, OBSOLETE)` -> `iquery`); and the content of a final parenthesised group that is a
//! single token ("Internet (IN)" -> "in", "DNS Stateful Operations (DSO)" -> "dso", "QCLASS * (ANY)" -> "any").
//! A value covered by a registry row that is Unassigned, Reserved or Private Use is an error, and a value with
//! no registry row at all is an error.

use dnskit::wire::{Class, Opcode, OptionCode, Rcode, Type};

const DEFAULT_PATH: &str = r"D:\reference\iana\dns-parameters.xml";
const CODES_RS: &str = include_str!("../src/wire/codes.rs");

fn norm(s: &str) -> String {
    s.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase()
}

fn candidates(text: &str) -> Vec<String> {
    let t = text.trim();
    let mut out = vec![norm(t)];
    if let Some(rest) = t.strip_prefix("QCLASS ") {
        out.push(norm(rest));
    }
    if let Some(i) = t.find(" (") {
        out.push(norm(&t[..i]));
    }
    if let Some(inner) = t
        .strip_suffix(')')
        .and_then(|x| x.rsplit_once('('))
        .map(|(_, i)| i.trim())
    {
        if !inner.is_empty() && !inner.contains(char::is_whitespace) && !inner.contains(',') {
            out.push(norm(inner));
        }
    }
    out
}

fn is_unassigned(text: &str) -> bool {
    let n = norm(text);
    ["unassigned", "reserved", "private use"]
        .iter()
        .any(|p| n.starts_with(p))
}

// ---- always-on part -------------------------------------------------------------------------------------------

type Row3<'a> = (&'a str, u32, u32, Option<&'static str>);

fn check_named(space: &str, rows: &[Row3<'_>]) {
    for &(name, value, actual, mnemonic) in rows {
        assert_eq!(
            actual, value,
            "{space} {name}: constant has the wrong value"
        );
        let m = mnemonic.unwrap_or_else(|| panic!("{space} {name} ({value}) has no mnemonic"));
        assert_eq!(
            norm(m),
            norm(name),
            "{space} {value}: mnemonic {m:?} != {name:?}"
        );
    }
}

macro_rules! rows {
    ($ty:ident, $($c:ident = $name:literal, $v:literal;)*) => {
        [$(($name, $v, u32::from($ty::$c.0), $ty::$c.mnemonic()),)*]
    };
}

#[test]
fn responder_constants_are_pinned() {
    check_named(
        "opcode",
        &rows!(Opcode, QUERY = "Query", 0; NOTIFY = "Notify", 4; UPDATE = "Update", 5; DSO = "DSO", 6;),
    );
    check_named(
        "rcode",
        &rows!(Rcode,
            NOERROR = "NoError", 0; FORMERR = "FormErr", 1; SERVFAIL = "ServFail", 2; NXDOMAIN = "NXDomain", 3;
            NOTIMP = "NotImp", 4; REFUSED = "Refused", 5; BADVERS = "BADVERS", 16;),
    );
    check_named(
        "type",
        &rows!(Type,
            A = "A", 1; NS = "NS", 2; CNAME = "CNAME", 5; SOA = "SOA", 6; PTR = "PTR", 12; MX = "MX", 15;
            TXT = "TXT", 16; AAAA = "AAAA", 28; OPT = "OPT", 41; TSIG = "TSIG", 250; IXFR = "IXFR", 251;
            AXFR = "AXFR", 252; MAILB = "MAILB", 253; MAILA = "MAILA", 254; ANY = "*", 255;),
    );
    check_named(
        "option",
        &rows!(OptionCode,
            NSID = "NSID", 3; COOKIE = "COOKIE", 10; PADDING = "Padding", 12; EXTENDED_DNS_ERROR = "Extended DNS Error", 15;),
    );
    // BADSIG shares 16 with BADVERS; the registry lists both rows.
    assert_eq!(Rcode::BADSIG, Rcode::BADVERS);
}

#[test]
fn unnamed_responder_options_stay_consistent() {
    // 20 (MQTYPE-Query) and 21 (MQTYPE-Response) are registered but not named by dnskit today. If somebody names
    // them, the name must be the registry one.
    for (v, name) in [(20_u16, "MQTYPE-Query"), (21, "MQTYPE-Response")] {
        if let Some(m) = OptionCode(v).mnemonic() {
            assert_eq!(norm(m), norm(name), "option {v}");
        }
    }
}

// ---- registry scanner -----------------------------------------------------------------------------------------

#[derive(Debug)]
struct Row {
    lo: u32,
    hi: u32,
    text: String,
}

fn unescape(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

fn strip_tags(s: &str) -> String {
    let mut out = String::new();
    let mut in_tag = false;
    for ch in s.chars() {
        match ch {
            '<' => in_tag = true,
            '>' => in_tag = false,
            c if !in_tag => out.push(c),
            _ => {}
        }
    }
    unescape(&out)
}

fn tag<'a>(body: &'a str, name: &str) -> Option<&'a str> {
    let open = format!("<{name}>");
    let start = body.find(&open)? + open.len();
    let end = body[start..].find(&format!("</{name}>"))? + start;
    Some(&body[start..end])
}

fn parse_value(v: &str) -> Option<(u32, u32)> {
    let v = v.trim();
    match v.split_once('-') {
        Some((a, b)) => Some((a.trim().parse().ok()?, b.trim().parse().ok()?)),
        None => v.parse().ok().map(|n| (n, n)),
    }
}

/// Records of the `<registry id="...">` section, taking the name from `<name>`, else `<type>`, else `<description>`.
fn section(xml: &str, id: &str) -> Vec<Row> {
    let marker = format!("<registry id=\"{id}\"");
    let start = xml
        .find(&marker)
        .unwrap_or_else(|| panic!("registry {id} missing"));
    let after = start + marker.len();
    let end = xml[after..]
        .find("<registry id=")
        .map_or(xml.len(), |i| after + i);
    let mut rows = Vec::new();
    let mut rest = &xml[start..end];
    while let Some(i) = rest.find("<record") {
        let tail = &rest[i..];
        let Some(close) = tail.find("</record>") else {
            break;
        };
        let rec = &tail[..close];
        rest = &tail[close..];
        let Some((lo, hi)) = tag(rec, "value").and_then(parse_value) else {
            continue;
        };
        let text = ["name", "type", "description"]
            .iter()
            .find_map(|t| tag(rec, t))
            .map(strip_tags);
        if let Some(text) = text {
            rows.push(Row { lo, hi, text });
        }
    }
    assert!(!rows.is_empty(), "registry {id} parsed no records");
    rows
}

type Group = (String, Vec<(String, u32, String)>);

/// (ident, value, mnemonic) for every `IDENT = N => "S",` line of `codes.rs`, grouped by `code_type!` item.
fn dnskit_constants() -> Vec<Group> {
    let mut groups: Vec<Group> = Vec::new();
    for line in CODES_RS.lines() {
        let l = line.trim();
        if let Some(head) = l
            .strip_suffix("(u16) {")
            .or_else(|| l.strip_suffix("(u8) {"))
        {
            if !head.contains(' ') {
                groups.push((head.to_owned(), Vec::new()));
            }
        } else if let Some((lhs, rhs)) = l.split_once(" => ") {
            let Some((ident, val)) = lhs.split_once(" = ") else {
                continue;
            };
            let Some(s) = rhs
                .trim_end_matches(',')
                .strip_prefix('"')
                .and_then(|r| r.strip_suffix('"'))
            else {
                continue;
            };
            if let (Ok(v), Some(g)) = (val.parse(), groups.last_mut()) {
                g.1.push((ident.to_owned(), v, s.to_owned()));
            }
        }
    }
    groups
}

fn mnemonic_of(space: &str, v: u32) -> Option<&'static str> {
    let w = u16::try_from(v).unwrap();
    match space {
        "Type" => Type(w).mnemonic(),
        "Class" => Class(w).mnemonic(),
        "Opcode" => Opcode(u8::try_from(v).unwrap()).mnemonic(),
        "Rcode" => Rcode(w).mnemonic(),
        "OptionCode" => OptionCode(w).mnemonic(),
        other => panic!("unknown space {other}"),
    }
}

#[test]
fn constants_match_registry() {
    let path = std::env::var("DNSKIT_IANA_REGISTRY").unwrap_or_else(|_| DEFAULT_PATH.to_owned());
    let Ok(xml) = std::fs::read_to_string(&path) else {
        eprintln!("SKIP constants_match_registry: {path} not found; registry cross-check not run");
        return;
    };
    let updated = tag(&xml, "updated").unwrap_or("unknown").trim().to_owned();
    println!("IANA dns-parameters registry revision checked: {updated} ({path})");

    let spaces = [
        ("Type", "dns-parameters-4"),
        ("Class", "dns-parameters-2"),
        ("Opcode", "dns-parameters-5"),
        ("Rcode", "dns-parameters-6"),
        ("OptionCode", "dns-parameters-11"),
    ];
    let consts = dnskit_constants();
    let mut checked = 0;
    for (space, id) in spaces {
        let rows = section(&xml, id);
        let group = consts
            .iter()
            .find(|(n, _)| n == space)
            .unwrap_or_else(|| panic!("{space} not found in codes.rs"));
        assert!(!group.1.is_empty(), "{space}: no constants scanned");
        let mut all = group.1.clone();
        if space == "Rcode" {
            all.push((
                "BADSIG".to_owned(),
                u32::from(Rcode::BADSIG.0),
                "BADSIG".to_owned(),
            ));
        }
        for (ident, value, mnemonic) in &all {
            let covering: Vec<&Row> = rows
                .iter()
                .filter(|r| r.lo <= *value && *value <= r.hi)
                .collect();
            assert!(
                !covering.is_empty(),
                "{space}::{ident} = {value}: no registry row"
            );
            if let Some(bad) = covering.iter().find(|r| is_unassigned(&r.text)) {
                panic!("{space}::{ident} = {value}: registry says {:?}", bad.text);
            }
            assert!(
                covering
                    .iter()
                    .any(|r| candidates(&r.text).contains(&norm(mnemonic))),
                "{space}::{ident} = {value}: mnemonic {mnemonic:?} matches none of {:?}",
                covering.iter().map(|r| &r.text).collect::<Vec<_>>()
            );
            if ident != "BADSIG" {
                assert_eq!(
                    mnemonic_of(space, *value),
                    Some(mnemonic.as_str()),
                    "{space}::{ident} mnemonic() drifted from source"
                );
            }
            checked += 1;
        }
    }
    println!("checked {checked} constants against registry revision {updated}");
}

#[test]
fn scanner_normalisation_rules() {
    assert!(candidates("Internet (IN)").contains(&"in".to_owned()));
    assert!(candidates("QCLASS * (ANY)").contains(&"any".to_owned()));
    assert!(candidates("QCLASS NONE").contains(&"none".to_owned()));
    assert!(candidates("IQuery  (Inverse Query, OBSOLETE)").contains(&"iquery".to_owned()));
    assert!(candidates("DNS Stateful Operations (DSO)").contains(&"dso".to_owned()));
    assert!(is_unassigned("Reserved for Private Use") && is_unassigned("Unassigned"));
    assert!(!is_unassigned("Query"));
}
