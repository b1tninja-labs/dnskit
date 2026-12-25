//! ROADMAP `src.iana`: the protocol numbers the crate uses agree with the IANA DNS parameters registry.
//!
//! Two parts:
//!
//! * always-on tests that hold the code to values pinned here (a snapshot of the IANA `dns-parameters` registry,
//!   `https://www.iana.org/assignments/dns-parameters`, updated 2026-12-07, last compared 2026-12-25): every constant in `src/wire/codes.rs`, and the numbers
//!   written elsewhere in `src/` (header and EDNS flag bits, EDNS version, label type bits, query and meta types, the
//!   zone-text type table);
//! * registry tests that scan `dns-parameters.xml` (std only, no XML crate) and check the same values. They fail when
//!   a number the code uses is no longer assigned, is renamed or has moved; entries added for things the code does not
//!   use pass, and the registry's revision date is printed, not compared. They are SKIPPED, with a message and a
//!   passing result, when the file is absent at its default path (CI machines). `DNSKIT_IANA_REGISTRY` points at
//!   another copy, and a path set there must be readable.
//!
//! The release workflow (`.github/workflows/release.yml`) fetches the current registry from IANA and runs these tests
//! against it. It looks for the `: IANA dns-parameters revision` line of each registry test by test name: renaming one
//! means updating the workflow.
//!
//! The registry does not assign the positions of QR, OPCODE and RCODE in the header (RFC 1035 4.1.1), the layout of
//! the OPT TTL (RFC 6891 6.1.3), or size and length limits.
//!
//! Name normalisation (registry text vs dnskit mnemonic): both sides are lower-cased with runs of whitespace
//! collapsed. The registry text yields several candidates and any one equal to the mnemonic is a match: the whole
//! text; the text with a leading `QCLASS ` removed ("QCLASS NONE" -> "none"); the text before the first ` (`
//! (`IQuery  (Inverse Query, OBSOLETE)` -> `iquery`); and the content of a final parenthesised group that is a
//! single token ("Internet (IN)" -> "in", "DNS Stateful Operations (DSO)" -> "dso", "QCLASS * (ANY)" -> "any").
//! A value covered by a registry row that is Unassigned, Reserved or Private Use is an error, and a value with
//! no registry row at all is an error.

use dnskit::client::{self, Query};
use dnskit::server::{Config, DropReason, Reply, RequestContext, Responder};
use dnskit::wire::{
    Class, Counts, Edns, EncodeOptions, Error, Header, Message, Name, Opcode, OptionCode, Question,
    Rcode, Rdata, Soa, Type,
};
use dnskit::zone::text::{self, TextErrorKind};
use dnskit::zone::{Zone, ZoneSet};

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

/// (space, ident, pinned value, pinned mnemonic, constant's value, constant's mnemonic).
type Pin = (
    &'static str,
    &'static str,
    u32,
    &'static str,
    u32,
    Option<&'static str>,
);

macro_rules! pins {
    ($out:ident, $ty:ident, $($c:ident = $name:literal, $v:literal;)*) => {
        $out.extend([$((
            stringify!($ty), stringify!($c), $v, $name, u32::from($ty::$c.0), $ty::$c.mnemonic(),
        ),)*]);
    };
}

fn pinned() -> Vec<Pin> {
    let mut out = Vec::new();
    pins!(out, Type,
        A = "A", 1; NS = "NS", 2; MD = "MD", 3; MF = "MF", 4; CNAME = "CNAME", 5; SOA = "SOA", 6; MB = "MB", 7;
        MG = "MG", 8; MR = "MR", 9; NULL = "NULL", 10; WKS = "WKS", 11; PTR = "PTR", 12; HINFO = "HINFO", 13;
        MINFO = "MINFO", 14; MX = "MX", 15; TXT = "TXT", 16; AAAA = "AAAA", 28; SRV = "SRV", 33; OPT = "OPT", 41; TLSA = "TLSA", 52;
        TSIG = "TSIG", 250; IXFR = "IXFR", 251; AXFR = "AXFR", 252; MAILB = "MAILB", 253; MAILA = "MAILA", 254;
        ANY = "*", 255;);
    pins!(out, Class, IN = "IN", 1; CH = "CH", 3; HS = "HS", 4; NONE = "NONE", 254; ANY = "ANY", 255;);
    pins!(out, Opcode,
        QUERY = "Query", 0; IQUERY = "IQuery", 1; STATUS = "Status", 2; NOTIFY = "Notify", 4;
        UPDATE = "Update", 5; DSO = "DSO", 6;);
    pins!(out, Rcode,
        NOERROR = "NoError", 0; FORMERR = "FormErr", 1; SERVFAIL = "ServFail", 2; NXDOMAIN = "NXDomain", 3;
        NOTIMP = "NotImp", 4; REFUSED = "Refused", 5; YXDOMAIN = "YXDomain", 6; YXRRSET = "YXRRSet", 7;
        NXRRSET = "NXRRSet", 8; NOTAUTH = "NotAuth", 9; NOTZONE = "NotZone", 10; DSOTYPENI = "DSOTYPENI", 11;
        BADVERS = "BADVERS", 16; BADCOOKIE = "BADCOOKIE", 23;);
    pins!(out, OptionCode,
        NSID = "NSID", 3; CLIENT_SUBNET = "edns-client-subnet", 8; COOKIE = "COOKIE", 10;
        TCP_KEEPALIVE = "edns-tcp-keepalive", 11; PADDING = "Padding", 12;
        EXTENDED_DNS_ERROR = "Extended DNS Error", 15;);
    out
}

#[test]
fn named_constants_are_pinned() {
    for (space, ident, value, name, actual, mnemonic) in pinned() {
        assert_eq!(actual, value, "{space}::{ident}: wrong value");
        assert_eq!(mnemonic, Some(name), "{space}::{ident}: wrong mnemonic");
    }
    // BADSIG shares 16 with BADVERS; the registry lists both rows.
    assert_eq!(Rcode::BADSIG.0, 16);
}

#[test]
fn every_constant_in_codes_rs_is_pinned() {
    let mut source: Vec<(String, String, u32)> = dnskit_constants()
        .into_iter()
        .flat_map(|(space, group)| {
            group
                .into_iter()
                .map(move |(ident, v, _)| (space.clone(), ident, v))
        })
        .collect();
    let mut table: Vec<(String, String, u32)> = pinned()
        .into_iter()
        .map(|(space, ident, v, ..)| (space.to_owned(), ident.to_owned(), v))
        .collect();
    source.sort();
    table.sort();
    assert_eq!(source, table, "codes.rs and pinned() differ");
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

/// The registry text, its revision printed; `None` (a SKIP) only when nothing is at the default path.
fn registry(test: &str) -> Option<String> {
    let chosen = std::env::var("DNSKIT_IANA_REGISTRY").ok();
    let path = chosen.as_deref().unwrap_or(DEFAULT_PATH);
    let xml = match std::fs::read_to_string(path) {
        Ok(xml) => xml,
        Err(e) if chosen.is_none() && e.kind() == std::io::ErrorKind::NotFound => {
            eprintln!("SKIP {test}: {path} not found; registry cross-check not run");
            return None;
        }
        Err(e) => panic!("{test}: cannot read {path}: {e}"),
    };
    let updated = tag(&xml, "updated").expect("registry has no <updated>");
    println!(
        "{test}: IANA dns-parameters revision {} ({path})",
        updated.trim()
    );
    Some(xml)
}

#[test]
fn constants_match_registry() {
    let Some(xml) = registry("constants_match_registry") else {
        return;
    };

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
    println!("checked {checked} constants against the registry");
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

// ---- numbers written outside codes.rs -------------------------------------------------------------------------

/// Header flags by bit, bit 0 being the most significant of the 16 after the ID; `None` is the reserved bit.
const HEADER_FLAGS: [(u32, Option<&str>); 7] = [
    (5, Some("AA")),
    (6, Some("TC")),
    (7, Some("RD")),
    (8, Some("RA")),
    (9, None),
    (10, Some("AD")),
    (11, Some("CD")),
];
/// EDNS header flags by bit, bit 0 being the most significant. The code uses only DO.
const EDNS_FLAGS: [(u32, &str); 1] = [(0, "DO")];
/// The EDNS version the code speaks.
const EDNS_VERSION: u8 = 0;
/// DNS label types: the two top bits of a label's first octet.
const NORMAL: u8 = 0b00;
const EXTENDED: u8 = 0b01;
const UNALLOCATED: u8 = 0b10;
const COMPRESSED: u8 = 0b11;
/// Types the code writes as bare numbers and has no public constant for.
const BARE_TYPES: [(u32, &str); 12] = [
    (0, "Reserved"),
    (17, "RP"),
    (18, "AFSDB"),
    (21, "RT"),
    (24, "SIG"),
    (26, "PX"),
    (30, "NXT"),
    (35, "NAPTR"),
    (39, "DNAME"),
    (128, "NXNAME"),
    (249, "TKEY"),
    (65535, "Reserved"),
];

fn records<'a>(xml: &'a str, id: &str) -> Vec<&'a str> {
    let start = xml
        .find(&format!("<registry id=\"{id}\""))
        .unwrap_or_else(|| panic!("registry {id} missing"));
    let body = &xml[start + 1..];
    let body = &body[..body.find("<registry id=").unwrap_or(body.len())];
    body.split("<record")
        .skip(1)
        .filter_map(|r| r.split_once("</record>").map(|(rec, _)| rec))
        .collect()
}

fn field(rec: &str, name: &str) -> String {
    tag(rec, name).map(strip_tags).unwrap_or_default()
}

#[test]
fn bits_and_bare_numbers_match_registry() {
    let Some(xml) = registry("bits_and_bare_numbers_match_registry") else {
        return;
    };
    let flags = |id: &str| -> Vec<(String, String)> {
        records(&xml, id)
            .iter()
            .map(|r| (field(r, "bit").to_lowercase(), field(r, "flag")))
            .collect()
    };
    let header: Vec<(String, String)> = HEADER_FLAGS
        .iter()
        .map(|&(bit, f)| (format!("bit {bit}"), f.unwrap_or("").to_owned()))
        .collect();
    assert_eq!(flags("dns-parameters-12"), header, "header flags");
    // Only what the code reads: other EDNS flags and later EDNS versions may be assigned without affecting it.
    let edns_flags = flags("dns-parameters-13");
    for (bit, f) in EDNS_FLAGS {
        let want = (format!("bit {bit}"), f.to_owned());
        assert!(
            edns_flags.contains(&want),
            "EDNS header flag {f} at bit {bit}"
        );
    }

    let version = EDNS_VERSION.to_string();
    assert!(
        records(&xml, "dns-parameters-14")
            .iter()
            .any(|r| field(r, "value") == version
                && field(r, "description") == format!("EDNS version {version}")),
        "EDNS version {version}"
    );

    let labels = records(&xml, "dns-parameters-10");
    for (bits, starts) in [
        (NORMAL, "Normal label"),
        (EXTENDED, "Extended label type"),
        (UNALLOCATED, "Unallocated"),
        (COMPRESSED, "Compressed label"),
    ] {
        let value = format!("{} {}", bits >> 1, bits & 1);
        let rec = labels
            .iter()
            .find(|r| field(r, "value") == value)
            .unwrap_or_else(|| panic!("label type {value} missing"));
        assert!(
            field(rec, "description").starts_with(starts),
            "label type {value}"
        );
    }

    let types = section(&xml, "dns-parameters-4");
    for (v, name) in BARE_TYPES {
        assert!(
            types
                .iter()
                .any(|r| r.lo == v && r.hi == v && r.text == name),
            "type {v} is not {name}"
        );
    }
}

fn name(s: &str) -> Name {
    Name::from_dotted(s).unwrap()
}

fn soa() -> Rdata {
    Rdata::Soa(Soa {
        mname: name("ns.lab.test"),
        rname: name("host.lab.test"),
        serial: 1,
        refresh: 2,
        retry: 3,
        expire: 4,
        minimum: 5,
    })
}

fn responder() -> Responder {
    let zone = Zone::builder(name("lab.test"))
        .add(name("lab.test"), 60, soa())
        .build()
        .unwrap();
    let mut zones = ZoneSet::new();
    zones.insert(zone).unwrap();
    Responder::new(zones, Config::default())
}

fn reply(request: &[u8]) -> Vec<u8> {
    match responder().handle(request, &RequestContext::udp()) {
        Reply::Send(bytes) => bytes,
        Reply::Drop(why) => panic!("dropped: {why:?}"),
    }
}

/// The reply to a query for `lab.test` of `qtype`, with an OPT of `version` when given.
fn ask(qtype: u16, version: Option<u8>) -> Message {
    let additional = version
        .map(|version| {
            Edns {
                udp_payload: 1232,
                extended_rcode: 0,
                version,
                flags: 0,
                options: Vec::new(),
            }
            .to_record()
        })
        .into_iter()
        .collect();
    let query = Message {
        questions: vec![Question {
            name: name("lab.test"),
            qtype: Type(qtype),
            qclass: Class::IN,
        }],
        additional,
        ..Message::default()
    };
    let bytes = query.encode(&EncodeOptions::default()).unwrap().bytes;
    Message::decode(&reply(&bytes)).unwrap()
}

/// The header's flags in [`HEADER_FLAGS`] order, then QR.
fn flag_values(h: &Header) -> [bool; 8] {
    [h.aa, h.tc, h.rd, h.ra, h.z, h.ad, h.cd, h.qr]
}

#[test]
fn header_bits_are_pinned() {
    // QR, OPCODE and RCODE positions: RFC 1035 4.1.1.
    let bits = HEADER_FLAGS.iter().map(|&(bit, _)| bit).chain([0]);
    for (i, bit) in bits.enumerate() {
        let word = 0x8000_u16 >> bit;
        let [hi, lo] = word.to_be_bytes();
        let (h, _) = Header::decode(&[0, 0, hi, lo, 0, 0, 0, 0, 0, 0, 0, 0]).unwrap();
        let mut only = [false; 8];
        only[i] = true;
        assert_eq!(flag_values(&h), only, "decode bit {bit}");
        assert_eq!((h.opcode.0, h.rcode.0), (0, 0), "bit {bit}");
        let out = h.encode(Counts::default());
        assert_eq!(
            u16::from_be_bytes([out[2], out[3]]),
            word,
            "encode bit {bit}"
        );
    }
    let h = Header {
        opcode: Opcode(0x0f),
        ..Header::default()
    };
    assert_eq!(h.encode(Counts::default())[2..4], [0x78, 0x00]);
    let h = Header {
        rcode: Rcode(0x0f),
        ..Header::default()
    };
    assert_eq!(h.encode(Counts::default())[2..4], [0x00, 0x0f]);
}

#[test]
fn responder_reads_the_flag_octet_at_the_same_bits() {
    // A message that does not decode (QDCOUNT 1, no question): the responder picks the bits out itself.
    let out = reply(&[0, 1, 0x29, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    assert_eq!(out[2], 0x80 | 0x29, "QR, OPCODE 5 and RD");
    assert_eq!(out[3] & 0x0f, 4, "NOTIMP");
    assert_eq!(
        responder().handle(
            &[0, 1, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            &RequestContext::udp()
        ),
        Reply::Drop(DropReason::IsResponse)
    );
}

#[test]
fn label_type_bits_are_pinned() {
    let decode = |tail: &[u8], at: usize| {
        let mut msg = vec![0; 12];
        msg.extend_from_slice(tail);
        Name::decode(&msg, at, msg.len()).map(|(n, _)| n)
    };
    let mut longest = vec![(NORMAL << 6) | 63];
    longest.extend([b'a'; 63]);
    longest.push(0);
    assert!(decode(&longest, 12).is_ok());
    for low in [0, 0x3f] {
        assert_eq!(
            decode(&[(EXTENDED << 6) | low, 0], 12),
            Err(Error::ExtendedLabelType)
        );
        assert_eq!(
            decode(&[(UNALLOCATED << 6) | low, 0], 12),
            Err(Error::ReservedLabelType)
        );
    }
    let pointed = decode(&[1, b'a', 0, COMPRESSED << 6, 12], 15);
    assert_eq!(pointed, Ok(name("a")));
    let question = Question {
        name: name("a"),
        qtype: Type::A,
        qclass: Class::IN,
    };
    let twice = Message {
        questions: vec![question.clone(), question],
        ..Message::default()
    };
    let bytes = twice.encode(&EncodeOptions::default()).unwrap().bytes;
    assert_eq!(bytes[19..21], [COMPRESSED << 6, 12]);
}

#[test]
fn edns_flag_bits_and_version_are_pinned() {
    let edns = |flags| Edns {
        udp_payload: 512,
        extended_rcode: 0xab,
        version: 0xcd,
        flags,
        options: Vec::new(),
    };
    let [(do_bit, _)] = EDNS_FLAGS;
    for bit in 0..16 {
        assert_eq!(edns(0x8000 >> bit).dnssec_ok(), bit == do_bit, "bit {bit}");
    }
    // The OPT TTL: extended RCODE, version, flags (RFC 6891 6.1.3).
    assert_eq!(edns(0xef01).to_record().ttl.get(), 0xabcd_ef01);

    let query = Query::new(1, name("lab.test"), Type::A)
        .unwrap()
        .edns(1232)
        .unwrap()
        .to_message();
    let sent = query.edns().unwrap().unwrap();
    assert_eq!((sent.version, sent.flags), (EDNS_VERSION, 0));

    let served = ask(1, Some(EDNS_VERSION));
    assert_eq!(served.rcode(), Rcode::NOERROR);
    let refused = ask(1, Some(EDNS_VERSION + 1));
    assert_eq!(refused.rcode().0, 16, "BADVERS");
    assert_eq!(refused.edns().unwrap().unwrap().version, EDNS_VERSION);
}

#[test]
fn query_and_meta_types_are_pinned() {
    for t in [41, 249, 250, 253, 254] {
        assert_eq!(ask(t, None).rcode().0, 4, "type {t}: NOTIMP");
    }
    for t in [251, 252] {
        assert_eq!(ask(t, None).rcode().0, 5, "type {t}: REFUSED");
    }
    for t in [128, 248, 256] {
        assert_eq!(ask(t, None).rcode().0, 0, "type {t}: an ordinary type");
    }
    for t in [0, 41, 250] {
        assert_eq!(
            Query::new(1, name("lab.test"), Type(t)),
            Err(client::Error::InvalidQtype(Type(t)))
        );
    }

    // What the builder stores.
    let stores = |t: u16| {
        let data = Rdata::Unknown {
            rtype: Type(t),
            data: vec![1],
        };
        Zone::builder(name("lab.test"))
            .add(name("lab.test"), 60, soa())
            .add(name("x.lab.test"), 60, data)
            .build()
            .is_ok()
    };
    for t in [
        0, 3, 4, 39, 41, 128, 129, 248, 249, 250, 251, 252, 253, 254, 255, 65535,
    ] {
        assert!(!stores(t), "type {t} stored");
    }
    for t in [127, 256] {
        assert!(stores(t), "type {t} refused");
    }
}

fn load(line: &str) -> Result<Zone, TextErrorKind> {
    let zone = format!("$ORIGIN lab.test.\n$TTL 60\n@ SOA ns host 1 2 3 4 5\n{line}\n");
    text::parse(zone.as_bytes()).map_err(|e| e.kind)
}

fn loaded(line: &str, owner: &str, t: u16) -> Rdata {
    let zone = load(line).unwrap_or_else(|e| panic!("{line}: {e:?}"));
    let node = zone.node(&name(owner)).expect("owner");
    node.rrset(Type(t)).expect("rrset").rdata()[0].clone()
}

#[test]
fn zone_text_type_numbers_are_pinned() {
    // (mnemonic, number, owner, presentation RDATA, the same RDATA as RFC 3597 hex)
    let rows = [
        ("A", 1, "x", "192.0.2.1", "4 c0000201"),
        ("NS", 2, "@", "a.", "3 016100"),
        ("CNAME", 5, "x", "a.", "3 016100"),
        ("PTR", 12, "x", "a.", "3 016100"),
        ("MX", 15, "x", "7 a.", "5 0007016100"),
        ("TXT", 16, "x", "a", "2 0161"),
        (
            "AAAA",
            28,
            "x",
            "::1",
            "16 00000000000000000000000000000001",
        ),
        ("SRV", 33, "x", "1 2 3 a.", "9 000100020003016100"),
        ("TLSA", 52, "x", "3 1 1 ab", "4 030101ab"),
    ];
    for (mnemonic, t, owner, plain, hex) in rows {
        let full = if owner == "@" {
            "lab.test".to_owned()
        } else {
            format!("{owner}.lab.test")
        };
        let want = loaded(&format!("{owner} {mnemonic} {plain}"), &full, t);
        for line in [
            format!("{owner} TYPE{t} {plain}"),
            format!("{owner} TYPE{t} \\# {hex}"),
        ] {
            assert_eq!(loaded(&line, &full, t), want, "{line}");
        }
    }
    // SOA has one place, the apex, so the generic form stands alone.
    let zone = text::parse(
        b"$ORIGIN lab.test.\n@ 60 TYPE6 \\# 22 00 00 0000000100000002000000030000000400000005\n",
    )
    .unwrap();
    assert_eq!(zone.soa().0.minimum, 5);
    for (t, names) in [(7, 1), (8, 1), (9, 1), (14, 2)] {
        let line = format!("x TYPE{t} \\# {} {}", 3 * names, "016100".repeat(names));
        let rdata = loaded(&line, "x.lab.test", t);
        assert!(
            matches!(&rdata, Rdata::Names { names: n, .. } if n.len() == names),
            "type {t}: {rdata:?}"
        );
    }
    for t in [
        0, 3, 4, 39, 41, 128, 129, 248, 249, 250, 251, 252, 253, 254, 255, 65535,
    ] {
        assert_eq!(
            load(&format!("x TYPE{t} \\# 0")).err(),
            Some(TextErrorKind::RefusedType(t))
        );
    }
    for t in [127, 256, 65280, 65534] {
        assert!(load(&format!("x TYPE{t} \\# 1 00")).is_ok(), "type {t}");
    }
    assert!(load("x CLASS1 A 192.0.2.1").is_ok());
    assert!(matches!(
        load("x CLASS3 A 192.0.2.1"),
        Err(TextErrorKind::UnsupportedClass(_))
    ));
}
