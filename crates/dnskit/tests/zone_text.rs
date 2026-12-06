//! Row `zone.text`: the master-file subset, through the public API only.

use dnskit::wire::{Name, Rdata, Type};
use dnskit::zone::text::{
    MAX_ENTRY_LINES, MAX_INPUT_LEN, MAX_LINE_LEN, NameProblem, TextErrorKind, parse,
    parse_with_origin,
};
use dnskit::zone::{Zone, ZoneErrorKind};
use std::fmt::Write as _;
use std::net::{Ipv4Addr, Ipv6Addr};

fn n(s: &str) -> Name {
    Name::from_dotted(s).unwrap()
}

/// The `.test` lab zone, as a person would write it.
const LAB: &str = "\
; lab zone for the dnskit tests
$ORIGIN lab.test.
$TTL 3600
@       IN SOA ns hostmaster (
            2026120501 ; serial
            7200       ; refresh
            900        ; retry
            1209600    ; expire
            300 )      ; minimum
        IN NS  ns
ns              A     192.0.2.53
a               A     192.0.2.10
                AAAA  2001:db8::10
www     600     CNAME a
mail    IN 120  A     192.0.2.25
@               MX    10 mail
                MX    20 mail.other.test.
note            TXT   \"hello world\" plain \"say \\\"hi\\\" \\065\\;\" ; trailing comment
sub.deep        A     192.0.2.99
";

fn lab() -> Zone {
    parse(LAB.as_bytes()).unwrap_or_else(|e| panic!("{e}"))
}

fn rrset(z: &Zone, owner: &str, t: Type) -> (u32, Vec<Rdata>) {
    let node = z
        .node(&n(owner))
        .unwrap_or_else(|| panic!("no node {owner}"));
    let s = node
        .rrset(t)
        .unwrap_or_else(|| panic!("no {t:?} at {owner}"));
    (s.ttl().get(), s.rdata().to_vec())
}

#[test]
fn lab_zone_loads_with_origin_soa_and_no_warnings() {
    let z = lab();
    assert_eq!(z.origin(), &n("lab.test"));
    let (soa, ttl) = z.soa();
    assert_eq!(ttl.get(), 3600);
    assert_eq!(soa.mname, n("ns.lab.test"));
    assert_eq!(soa.rname, n("hostmaster.lab.test"));
    assert_eq!(
        (soa.serial, soa.refresh, soa.retry, soa.expire, soa.minimum),
        (2_026_120_501, 7200, 900, 1_209_600, 300)
    );
    assert!(z.warnings().is_empty(), "{:?}", z.warnings());
}

#[test]
fn records_of_each_type() {
    let z = lab();
    assert_eq!(
        rrset(&z, "ns.lab.test", Type::A),
        (3600, vec![Rdata::A(Ipv4Addr::new(192, 0, 2, 53))])
    );
    // blank owner: the previous owner `a`.
    assert_eq!(
        rrset(&z, "a.lab.test", Type::AAAA),
        (
            3600,
            vec![Rdata::Aaaa("2001:db8::10".parse::<Ipv6Addr>().unwrap())]
        )
    );
    assert_eq!(
        rrset(&z, "lab.test", Type::NS),
        (3600, vec![Rdata::Ns(n("ns.lab.test"))])
    );
    // an explicit TTL on the record.
    assert_eq!(
        rrset(&z, "www.lab.test", Type::CNAME),
        (600, vec![Rdata::Cname(n("a.lab.test"))])
    );
    // class before TTL.
    assert_eq!(rrset(&z, "mail.lab.test", Type::A).0, 120);
    // relative and absolute names in RDATA.
    assert_eq!(
        rrset(&z, "lab.test", Type::MX),
        (
            3600, // `$TTL 3600` is in force; mail's explicit 120 does not change the default (RFC 2308 4)
            vec![
                Rdata::Mx {
                    preference: 10,
                    exchange: n("mail.lab.test")
                },
                Rdata::Mx {
                    preference: 20,
                    exchange: n("mail.other.test")
                },
            ]
        )
    );
}

#[test]
fn txt_with_spaces_and_escapes() {
    let z = lab();
    let (_, r) = rrset(&z, "note.lab.test", Type::TXT);
    assert_eq!(
        r,
        vec![Rdata::Txt(vec![
            b"hello world".to_vec(),
            b"plain".to_vec(),
            b"say \"hi\" A;".to_vec(),
        ])]
    );
}

#[test]
fn empty_non_terminal_comes_from_the_model() {
    let z = lab();
    let deep = z.node(&n("deep.lab.test")).unwrap();
    assert_eq!(deep.rrsets().count(), 0);
    assert!(z.node(&n("sub.deep.lab.test")).is_some());
}

#[test]
fn ttl_defaults_to_last_stated_value_before_dollar_ttl() {
    // RFC 1035 5.1: with no `$TTL` yet, an omitted TTL is the last one stated.
    let t = "$ORIGIN z.test.
@ 100 SOA n h 1 2 3 4 5
@ NS n
x A 192.0.2.1
y 9 A 192.0.2.2
w A 192.0.2.3
";
    let z = parse(t.as_bytes()).unwrap();
    assert_eq!(rrset(&z, "z.test", Type::NS).0, 100);
    assert_eq!(rrset(&z, "x.z.test", Type::A).0, 100);
    assert_eq!(rrset(&z, "y.z.test", Type::A).0, 9);
    assert_eq!(rrset(&z, "w.z.test", Type::A).0, 9);
}

#[test]
fn dollar_ttl_is_the_default_after_it_whatever_records_state() {
    // RFC 2308 4: every record after `$TTL` without its own TTL takes the `$TTL` value.
    let t = "$ORIGIN z.test.
@ 100 SOA n h 1 2 3 4 5
@ NS n
x A 192.0.2.1
$TTL 7
y A 192.0.2.2
z 9 A 192.0.2.3
w A 192.0.2.4
$TTL 11
v A 192.0.2.5
";
    let z = parse(t.as_bytes()).unwrap();
    assert_eq!(rrset(&z, "z.test", Type::NS).0, 100);
    assert_eq!(rrset(&z, "x.z.test", Type::A).0, 100);
    assert_eq!(rrset(&z, "y.z.test", Type::A).0, 7);
    assert_eq!(rrset(&z, "z.z.test", Type::A).0, 9);
    assert_eq!(rrset(&z, "w.z.test", Type::A).0, 7);
    assert_eq!(rrset(&z, "v.z.test", Type::A).0, 11);
}

#[test]
fn name_forms_and_escapes() {
    let t = "$ORIGIN z.test.\n$TTL 60\n@ SOA n h 1 2 3 4 5\n\
             a\\.b A 192.0.2.1\n\
             c\\046d A 192.0.2.2\n\
             abs.z.test. A 192.0.2.3\n\
             \\255x A 192.0.2.4\n";
    let z = parse(t.as_bytes()).unwrap();
    // `a\.b` is one label containing a dot; `\046` is a dot too.
    let one = Name::from_labels([b"a.b".as_slice(), b"z", b"test"]).unwrap();
    assert!(z.node(&one).is_some());
    let two = Name::from_labels([b"c.d".as_slice(), b"z", b"test"]).unwrap();
    assert!(z.node(&two).is_some());
    assert!(z.node(&n("abs.z.test")).is_some());
    let high = Name::from_labels([b"\xffx".as_slice(), b"z", b"test"]).unwrap();
    assert!(z.node(&high).is_some());
}

#[test]
fn supplied_origin_and_dollar_origin_changes() {
    let t = "$TTL 60\n@ SOA n h 1 2 3 4 5\n$ORIGIN sub.z.test.\nhost A 192.0.2.1\n@ A 192.0.2.2\n";
    let z = parse_with_origin(t.as_bytes(), &n("z.test")).unwrap();
    assert_eq!(z.origin(), &n("z.test"));
    assert!(z.node(&n("host.sub.z.test")).is_some());
    assert!(z.node(&n("sub.z.test")).is_some());
    // without an origin argument, the first $ORIGIN is the zone's.
    let e = parse(t.as_bytes()).unwrap_err();
    assert_eq!((e.line, e.kind), (2, TextErrorKind::NoOrigin));
}

#[test]
fn crlf_and_missing_final_newline() {
    let t = "$ORIGIN z.test.\r\n$TTL 60\r\n@ SOA n h 1 2 3 4 5\r\nx A 192.0.2.1";
    assert!(parse(t.as_bytes()).is_ok());
}

fn err(t: &str) -> (usize, TextErrorKind) {
    let e = parse(t.as_bytes()).expect_err(t);
    (e.line, e.kind)
}

const HEAD: &str = "$ORIGIN z.test.\n$TTL 60\n@ SOA n h 1 2 3 4 5\n";

fn err_after_head(tail: &str) -> (usize, TextErrorKind) {
    let (line, kind) = err(&format!("{HEAD}{tail}"));
    (line.saturating_sub(3), kind)
}

#[test]
#[allow(clippy::too_many_lines)] // one table of refused inputs
fn refused_syntax_carries_line_numbers() {
    assert_eq!(
        err_after_head("$INCLUDE other.zone\n"),
        (1, TextErrorKind::UnsupportedDirective("$INCLUDE".into()))
    );
    assert_eq!(
        err_after_head("\n\n$GENERATE 1-5 h$ A 10.0.0.$\n"),
        (3, TextErrorKind::UnsupportedDirective("$GENERATE".into()))
    );
    assert_eq!(
        err_after_head("$FOO 1\n"),
        (1, TextErrorKind::UnknownDirective("$FOO".into()))
    );
    assert_eq!(
        err_after_head("x A 192.0.2.1\ny MX 10 mail\nz HINFO a b\n"),
        (3, TextErrorKind::UnsupportedType("HINFO".into()))
    );
    assert_eq!(
        err_after_head("x CH A 192.0.2.1\n"),
        (1, TextErrorKind::UnsupportedClass("CH".into()))
    );
    assert_eq!(
        err_after_head("x 2147483648 A 192.0.2.1\n"),
        (1, TextErrorKind::TtlOutOfRange)
    );
    assert_eq!(
        err_after_head("x 99999999999999999999999 A 192.0.2.1\n"),
        (1, TextErrorKind::TtlOutOfRange)
    );
    assert_eq!(
        err_after_head("x 1h A 192.0.2.1\n"),
        (1, TextErrorKind::BadTtl)
    );
    assert_eq!(err_after_head("$TTL 1h\n"), (1, TextErrorKind::BadTtl));
    assert_eq!(
        err_after_head("$TTL 2147483648\n"),
        (1, TextErrorKind::TtlOutOfRange)
    );
    assert_eq!(err_after_head("$TTL\n"), (1, TextErrorKind::MissingOperand));
    assert_eq!(
        err_after_head("$TTL 1 2\n"),
        (1, TextErrorKind::TrailingTokens)
    );
    assert_eq!(
        err_after_head("x A 192.0.2.300\n"),
        (1, TextErrorKind::BadAddress)
    );
    assert_eq!(
        err_after_head("x AAAA ::g\n"),
        (1, TextErrorKind::BadAddress)
    );
    assert_eq!(
        err_after_head("x A 192.0.2.1 extra\n"),
        (1, TextErrorKind::TrailingTokens)
    );
    assert_eq!(
        err_after_head("x MX 70000 m\n"),
        (1, TextErrorKind::BadNumber("MX preference"))
    );
    assert_eq!(
        err_after_head("x MX 10\n"),
        (1, TextErrorKind::MissingRdata("domain name"))
    );
    assert_eq!(
        err_after_head("x TXT\n"),
        (1, TextErrorKind::MissingRdata("character-string"))
    );
    assert_eq!(
        err_after_head("a..b A 192.0.2.1\n"),
        (1, TextErrorKind::BadName(NameProblem::EmptyLabel))
    );
    assert_eq!(
        err_after_head("a\\\n"),
        (1, TextErrorKind::BadName(NameProblem::BadEscape))
    );
    assert_eq!(
        err_after_head("a\\256 A 192.0.2.1\n"),
        (1, TextErrorKind::BadName(NameProblem::BadEscape))
    );
    let long = "l".repeat(64);
    assert_eq!(
        err_after_head(&format!("{long} A 192.0.2.1\n")),
        (1, TextErrorKind::BadName(NameProblem::LabelTooLong))
    );
    assert_eq!(
        err_after_head("x TXT \"abc\n"),
        (1, TextErrorKind::UnterminatedString)
    );
    assert_eq!(
        err_after_head(&format!("x TXT \"{}\"\n", "t".repeat(256))),
        (1, TextErrorKind::TxtStringTooLong)
    );
    assert_eq!(
        err_after_head("x A 192.0.2.1 )\n"),
        (1, TextErrorKind::UnbalancedParen)
    );
    assert_eq!(
        err_after_head("x A ( ( 192.0.2.1 ) )\n"),
        (1, TextErrorKind::NestedParen)
    );
    assert_eq!(
        err_after_head("x A\u{1}192.0.2.1\n"),
        (1, TextErrorKind::InvalidByte)
    );
}

#[test]
fn directive_must_start_in_column_zero() {
    // indented, so a record with a blank owner and the unsupported type `$TTL`.
    assert_eq!(
        err_after_head("x A 192.0.2.1\n  $TTL 5\n"),
        (2, TextErrorKind::UnsupportedType("$TTL".into()))
    );
}

#[test]
fn whole_text_errors() {
    assert_eq!(
        err("$TTL 60\n@ SOA n h 1 2 3 4 5\n"),
        (2, TextErrorKind::NoOrigin)
    );
    assert_eq!(
        err("$ORIGIN z.test.\n  A 192.0.2.1\n"),
        (2, TextErrorKind::NoPreviousOwner)
    );
    assert_eq!(
        err("$ORIGIN z.test.\n@ SOA n h 1 2 3 4 5\n"),
        (2, TextErrorKind::NoTtl)
    );
    assert_eq!(
        err("$ORIGIN z.test.\n$TTL 5\n@ SOA n h 1 2 3 (\n 4\n"),
        (3, TextErrorKind::UnterminatedParen)
    );
    assert_eq!(err("").0, 0);
}

#[test]
fn zone_model_errors_get_the_record_line() {
    // the second SOA is line 4; a missing SOA is a whole-zone finding.
    let (line, kind) =
        err("$ORIGIN z.test.\n$TTL 5\n@ SOA n h 1 2 3 4 5\n@ SOA n h 1 2 3 4 5 ; again\n");
    assert_eq!(line, 4);
    assert!(matches!(
        kind,
        TextErrorKind::Zone(ref ze) if ze.kind == ZoneErrorKind::DuplicateRecord
            || ze.kind == ZoneErrorKind::MultipleSoa
    ));
    let (line, kind) = err("$ORIGIN z.test.\n$TTL 5\nx A 192.0.2.1\n");
    assert_eq!(line, 0);
    assert!(matches!(
        kind,
        TextErrorKind::Zone(ref ze) if ze.kind == ZoneErrorKind::MissingSoa
    ));
    let (line, kind) = err(&format!("{HEAD}x CNAME y\nx A 192.0.2.1\n"));
    assert_eq!(line, 4);
    assert!(matches!(
        kind,
        TextErrorKind::Zone(ref ze) if ze.kind == ZoneErrorKind::CnameWithOtherData
    ));
    let (line, kind) = err(&format!("{HEAD}x.other.test. A 192.0.2.1\n"));
    assert_eq!(line, 4);
    assert!(matches!(
        kind,
        TextErrorKind::Zone(ref ze) if ze.kind == ZoneErrorKind::OutOfZone
    ));
}

#[test]
fn warnings_survive_the_load() {
    let t = "$ORIGIN example.org.\n$TTL 5\n@ SOA n h 1 2 3 4 5\n";
    let z = parse(t.as_bytes()).unwrap();
    assert_eq!(z.warnings().len(), 1);
}

#[test]
fn limits() {
    let big = vec![b'\n'; MAX_INPUT_LEN + 1];
    assert_eq!(parse(&big).unwrap_err().kind, TextErrorKind::InputTooLarge);
    let long_line = format!("{HEAD}x TXT \"{}\"\n", "a".repeat(MAX_LINE_LEN));
    let e = parse(long_line.as_bytes()).unwrap_err();
    assert_eq!((e.line, e.kind), (4, TextErrorKind::LineTooLong));
    // a comment is a line like any other.
    let long_comment = format!("{HEAD}; {}\n", "a".repeat(MAX_LINE_LEN));
    assert_eq!(
        parse(long_comment.as_bytes()).unwrap_err().kind,
        TextErrorKind::LineTooLong
    );
    // an entry that never closes is cut at the line cap, not read to the end of the input.
    let mut open = String::from(HEAD);
    open.push_str("x TXT (\n");
    for _ in 0..=MAX_ENTRY_LINES {
        open.push_str("a\n");
    }
    let e = parse(open.as_bytes()).unwrap_err();
    assert_eq!((e.line, e.kind), (4, TextErrorKind::EntryTooLong));
    // too many tokens on one line.
    let many = format!("{HEAD}x TXT {}\n", "a ".repeat(600));
    assert_eq!(
        parse(many.as_bytes()).unwrap_err().kind,
        TextErrorKind::TooManyTokens
    );
    // a big but legal text loads.
    let mut ok = String::from(HEAD);
    for i in 0..5000 {
        let _ = writeln!(ok, "h{i} A 192.0.2.1");
    }
    assert!(parse(ok.as_bytes()).is_ok());
}

#[test]
fn source_text_has_no_hash_collections() {
    let src = include_str!("../src/zone/text.rs");
    assert!(!src.contains(&["Hash", "Map"].concat()));
    assert!(!src.contains(&["Hash", "Set"].concat()));
}

struct Xorshift(u64);

impl Xorshift {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(n).unwrap()).unwrap()
    }
}

#[test]
fn mutated_zone_text_never_panics() {
    const SPICE: &[&[u8]] = &[
        b"(",
        b")",
        b"\"",
        b"\\",
        b";",
        b"$",
        b"@",
        b".",
        b"\n",
        b"\r",
        b" ",
        b"\t",
        b"\\0",
        b"\\999",
        b"$INCLUDE ",
        b"$TTL ",
        b"$ORIGIN ",
        b"\x00",
        b"\xff",
        b"2147483648",
        b"..",
    ];
    let seed = LAB.as_bytes();
    let mut rng = Xorshift(0x9e37_79b9_7f4a_7c15);
    let mut loaded = 0usize;
    for _ in 0..20_000 {
        let mut t = seed.to_vec();
        for _ in 0..=rng.below(4) {
            let at = rng.below(t.len() + 1);
            match rng.below(5) {
                0 => {
                    if at < t.len() {
                        t.remove(at);
                    }
                }
                1 => {
                    if at < t.len() {
                        t[at] = u8::try_from(rng.next() & 0xff).unwrap();
                    }
                }
                2 => {
                    let s = SPICE[rng.below(SPICE.len())];
                    for (k, &b) in s.iter().enumerate() {
                        t.insert((at + k).min(t.len()), b);
                    }
                }
                3 => {
                    let end = (at + rng.below(64)).min(t.len());
                    t.drain(at.min(end)..end);
                }
                _ => {
                    // duplicate a slice somewhere else
                    let end = (at + rng.below(200)).min(t.len());
                    let chunk = t[at.min(end)..end].to_vec();
                    let to = rng.below(t.len() + 1);
                    for (k, b) in chunk.into_iter().enumerate() {
                        t.insert((to + k).min(t.len()), b);
                    }
                }
            }
        }
        if parse(&t).is_ok() {
            loaded += 1;
        }
    }
    // the mutations are not so destructive that nothing loads, nor so gentle that everything does.
    assert!(loaded > 100 && loaded < 19_000, "{loaded}");
}
