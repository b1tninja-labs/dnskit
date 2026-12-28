//! Row `zone.text`: the master-file subset, through the public API only.

#[path = "lab/mod.rs"]
mod lab;

use dnskit::server::{Config, Responder};
use dnskit::wire::{Name, Rdata, Type};
use dnskit::zone::text::{
    MAX_ENTRY_LINES, MAX_INPUT_LEN, MAX_LINE_LEN, NameProblem, TextErrorKind, parse,
    parse_with_origin,
};
use dnskit::zone::{Zone, ZoneErrorKind, ZoneSet};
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

#[test]
fn a_leading_byte_order_mark_is_skipped() {
    let t = "\u{feff}$ORIGIN z.test.\n$TTL 60\n@ SOA n h 1 2 3 4 5\n";
    assert_eq!(parse(t.as_bytes()).unwrap().origin(), &n("z.test"));
    // Only at the start of the text: a second one, or one on a later line, is an octet like any other.
    assert!(parse(format!("\u{feff}{t}").as_bytes()).is_err());
    assert!(parse(t.replace("$TTL", "\u{feff}$TTL").as_bytes()).is_err());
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
    let t = "$ORIGIN example.org.\n$TTL 5\n@ SOA n h 1 2 3 4 5\n@ NS ns.example.net.\n";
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

fn generic_one(tail: &str) -> Rdata {
    let z = parse(format!("{HEAD}{tail}\n").as_bytes()).unwrap_or_else(|e| panic!("{tail}: {e}"));
    let node = z.node(&n("x.z.test")).expect("x.z.test");
    let mut sets = node.rrsets();
    let set = sets.next().expect("one rrset");
    assert!(sets.next().is_none());
    assert_eq!(set.rdata().len(), 1);
    set.rdata()[0].clone()
}

#[test]
fn generic_syntax_for_unknown_types() {
    // RFC 3597 5 example: hex split over words and lines, parentheses allowed.
    let want = Rdata::Unknown {
        rtype: Type(731),
        data: vec![0xab, 0xcd, 0xef, 0x01, 0x23, 0x45],
    };
    assert_eq!(generic_one("x TYPE731 \\# 6 abcd ( ef 01 23 45 )"), want);
    assert_eq!(generic_one("x IN type731 \\# 6 ABCDEF012345"), want);
    assert_eq!(generic_one("x 30 IN TYPE731 \\# 6 AbCd EF01 2345"), want);
    assert_eq!(
        generic_one("x TYPE62347 \\# 0"),
        Rdata::Unknown {
            rtype: Type(62347),
            data: Vec::new()
        }
    );
    // The hex may start on the next physical line.
    assert_eq!(
        generic_one("x TYPE731 \\# 6 (\n abcd\n ef0123\n 45 )"),
        want
    );
}

#[test]
fn generic_syntax_for_known_types_is_the_known_type() {
    // RFC 3597 5: an RR of known type written in the \# format is still that type.
    let a = Rdata::A(Ipv4Addr::new(192, 0, 2, 1));
    assert_eq!(generic_one("x TYPE1 \\# 4 c0000201"), a);
    assert_eq!(generic_one("x A \\# 4 C0 00 02 01"), a);
    // TYPEn with the type-specific text (RFC 3597 5 last example).
    assert_eq!(generic_one("x CLASS1 TYPE1 192.0.2.1"), a);
    assert_eq!(generic_one("x TYPE1 192.0.2.1"), a);
    assert_eq!(
        generic_one("x TYPE28 \\# 16 20010db8000000000000000000000010"),
        Rdata::Aaaa("2001:db8::10".parse().unwrap())
    );
    // 01 'a' 01 'b' 00 : the uncompressed name a.b.
    // NS is only held at the apex.
    let z = parse(format!("{HEAD}@ TYPE2 \\# 5 0161016200\n").as_bytes()).unwrap();
    assert_eq!(rrset(&z, "z.test", Type::NS).1, vec![Rdata::Ns(n("a.b"))]);
    assert_eq!(generic_one("x PTR \\# 5 0161016200"), Rdata::Ptr(n("a.b")));
    assert_eq!(
        generic_one("x TYPE15 \\# 7 000a0161016200"),
        Rdata::Mx {
            preference: 10,
            exchange: n("a.b")
        }
    );
    assert_eq!(
        generic_one("x TYPE16 \\# 5 026869016f"),
        Rdata::Txt(vec![b"hi".to_vec(), b"o".to_vec()])
    );
    assert_eq!(
        generic_one("x TYPE7 \\# 5 0161016200"),
        Rdata::Names {
            rtype: Type::MB,
            names: vec![n("a.b")]
        }
    );
    let t = "$ORIGIN z.test.\n$TTL 60\n@ TYPE6 \\# 30 0161016200 0162016300 00000001 00000002 00000003 00000004 00000005\n";
    let z = parse(t.as_bytes()).unwrap();
    let (soa, _) = z.soa();
    assert_eq!(
        (&soa.mname, &soa.rname, soa.serial, soa.minimum),
        (&n("a.b"), &n("b.c"), 1, 5)
    );
}

#[test]
#[allow(clippy::too_many_lines)] // one table of refused inputs
fn generic_syntax_refusals() {
    let k = |tail: &str| err_after_head(&format!("{tail}\n")).1;
    // length and hex.
    assert_eq!(
        k("x TYPE731 \\# 5 abcdef012345"),
        TextErrorKind::GenericLengthMismatch {
            declared: 5,
            actual: 6
        }
    );
    assert_eq!(
        k("x TYPE731 \\# 7 abcdef012345"),
        TextErrorKind::GenericLengthMismatch {
            declared: 7,
            actual: 6
        }
    );
    assert_eq!(
        k("x TYPE731 \\# 0 00"),
        TextErrorKind::GenericLengthMismatch {
            declared: 0,
            actual: 1
        }
    );
    assert_eq!(
        k("x TYPE731 \\# 2 abc"),
        TextErrorKind::BadHex,
        "odd digit count"
    );
    assert_eq!(
        k("x TYPE731 \\# 2 ab c d"),
        TextErrorKind::BadHex,
        "each word needs an even digit count"
    );
    assert_eq!(k("x TYPE731 \\# 1 zz"), TextErrorKind::BadHex);
    assert_eq!(k("x TYPE731 \\# 1 \"ab\""), TextErrorKind::BadHex);
    assert_eq!(
        k("x TYPE731 \\#"),
        TextErrorKind::MissingRdata("generic length")
    );
    assert_eq!(
        k("x TYPE731 \\# -1"),
        TextErrorKind::BadNumber("generic length")
    );
    assert_eq!(
        k("x TYPE731 \\# 65536"),
        TextErrorKind::BadNumber("generic length")
    );
    assert_eq!(
        k("x TYPE731 \\# 0x1 00"),
        TextErrorKind::BadNumber("generic length")
    );
    // an unknown type needs the generic form; the marker must be the bare token.
    assert_eq!(
        k("x TYPE731 abcd"),
        TextErrorKind::UnsupportedType("TYPE731".into())
    );
    assert_eq!(
        k("x TYPE731 \"\\#\" 0"),
        TextErrorKind::UnsupportedType("TYPE731".into())
    );
    assert_eq!(k("x TYPE70000 \\# 0"), TextErrorKind::BadNumber("type"));
    assert_eq!(
        k("x TYPE \\# 0"),
        TextErrorKind::UnsupportedType("TYPE".into())
    );
    // refused types: reserved, MD, MF, DNAME, OPT, NXNAME, TKEY, TSIG and the query types.
    for t in [
        0u16, 3, 4, 39, 41, 128, 129, 248, 249, 250, 251, 252, 253, 254, 255, 65535,
    ] {
        assert_eq!(
            k(&format!("x TYPE{t} \\# 0")),
            TextErrorKind::RefusedType(t),
            "TYPE{t}"
        );
    }
    assert_eq!(k("x TYPE255 192.0.2.1"), TextErrorKind::RefusedType(255));
    // 127 and 256 are ordinary.
    assert!(parse(format!("{HEAD}x TYPE127 \\# 0\ny TYPE256 \\# 0\n").as_bytes()).is_ok());
    // known types: wrong length and bad content.
    assert_eq!(k("x TYPE1 \\# 3 c00002"), TextErrorKind::BadRdata("A"));
    assert_eq!(k("x A \\# 0"), TextErrorKind::BadRdata("A"));
    assert_eq!(
        k("x TYPE28 \\# 4 c0000201"),
        TextErrorKind::BadRdata("AAAA")
    );
    // a compression pointer has no message to point into.
    assert_eq!(
        k("x TYPE2 \\# 2 c00c"),
        TextErrorKind::BadRdata("domain name")
    );
    // a name that does not end, and one with bytes after it.
    assert_eq!(
        k("x TYPE2 \\# 2 0161"),
        TextErrorKind::BadRdata("domain name")
    );
    assert_eq!(k("x TYPE2 \\# 4 01610000"), TextErrorKind::BadRdata("NS"));
    assert_eq!(k("x TYPE2 \\# 2 0000"), TextErrorKind::BadRdata("NS"));
    assert_eq!(k("x TYPE15 \\# 1 00"), TextErrorKind::BadRdata("MX"));
    assert_eq!(k("x TYPE16 \\# 0"), TextErrorKind::BadRdata("TXT"));
    assert_eq!(k("x TYPE16 \\# 2 0301"), TextErrorKind::BadRdata("TXT"));
    // the zone model still has its say: no CNAME beside other data.
    let (line, kind) = err(&format!("{HEAD}x TYPE5 \\# 3 016100\nx TYPE731 \\# 0\n"));
    assert_eq!(line, 4);
    assert!(matches!(
        kind,
        TextErrorKind::Zone(ref ze) if ze.kind == ZoneErrorKind::CnameWithOtherData
    ));
}

#[test]
fn generic_rdata_over_65535_octets_is_refused() {
    let big = "ab".repeat(2000); // 2000 octets a line
    // 33 lines is 66000 octets against a declared 65535: too long, not a mismatch.
    let mut t = String::from(HEAD);
    t.push_str("x TYPE731 \\# 65535 (\n");
    for _ in 0..33 {
        let _ = writeln!(t, "{big}");
    }
    t.push_str(")\n");
    assert_eq!(
        parse(t.as_bytes()).unwrap_err().kind,
        TextErrorKind::GenericTooLong
    );
    // exactly 65535 octets is within the parser's own limit, but the zone model refuses an RRset that cannot be sent
    // whole over TCP (`MAX_RRSET_WIRE_LEN`), so the layers disagree on purpose and the zone's refusal wins.
    let mut t = String::from(HEAD);
    t.push_str("x TYPE731 \\# 65535 (\n");
    for _ in 0..32 {
        let _ = writeln!(t, "{big}");
    }
    let _ = writeln!(t, "{}", "cd".repeat(65535 - 64_000));
    t.push_str(")\n");
    assert!(matches!(
        parse(t.as_bytes()).unwrap_err().kind,
        TextErrorKind::Zone(ref ze) if ze.kind == ZoneErrorKind::RrsetTooLarge
    ));
    // a large RDATA that fits the zone's limit loads, bit for bit.
    let mut t = String::from(HEAD);
    t.push_str("x TYPE731 \\# 60000 (\n");
    for _ in 0..29 {
        let _ = writeln!(t, "{big}");
    }
    let _ = writeln!(t, "{}", "cd".repeat(60_000 - 58_000));
    t.push_str(")\n");
    let Rdata::Unknown { data, .. } = generic_one_text(&t) else {
        panic!("not unknown")
    };
    assert_eq!(data.len(), 60_000);
    assert_eq!(data[57_999], 0xab);
    assert_eq!(data[58_000], 0xcd);
}

fn generic_one_text(t: &str) -> Rdata {
    let z = parse(t.as_bytes()).unwrap_or_else(|e| panic!("{e}"));
    let node = z.node(&n("x.z.test")).expect("x.z.test");
    node.rrset(Type(731)).expect("rrset").rdata()[0].clone()
}

#[test]
fn generic_unknown_type_is_served_bit_exact() {
    let t = format!(
        "{HEAD}x TYPE731 \\# 6 abcd ef 01 23 45\ne TYPE62347 \\# 0\nh 7 TYPE1 \\# 4 c0000201\n"
    );
    let z = parse(t.as_bytes()).unwrap();
    let mut set = ZoneSet::new();
    set.insert(z).unwrap();
    let r = Responder::new(set, Config::default());
    let ask = |name: &str, ty: u16| lab::parse(&lab::udp(&r, &lab::Req::new(name, Type(ty))));
    let m = ask("x.z.test", 731);
    assert_eq!(m.answers.len(), 1);
    assert_eq!(
        m.answers[0].rdata,
        Rdata::Unknown {
            rtype: Type(731),
            data: vec![0xab, 0xcd, 0xef, 1, 0x23, 0x45]
        }
    );
    // the raw octets on the wire: type 731, class IN, ttl 60, rdlength 6, data.
    let raw = lab::udp(&r, &lab::Req::new("x.z.test", Type(731)));
    let tail = &raw[raw.len() - (2 + 2 + 4 + 2 + 6)..];
    assert_eq!(tail, &lab::hex("02db 0001 0000003c 0006 abcdef012345")[..]);
    let m = ask("e.z.test", 62347);
    assert_eq!(
        m.answers[0].rdata,
        Rdata::Unknown {
            rtype: Type(62347),
            data: Vec::new()
        }
    );
    let m = ask("h.z.test", 1);
    assert_eq!(m.answers[0].rdata, Rdata::A(Ipv4Addr::new(192, 0, 2, 1)));
    assert_eq!(m.answers[0].ttl.get(), 7);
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
        b"\\#",
        b"\\# ",
        b" TYPE",
        b"TYPE65536",
        b"TYPE41 ",
        b"TYPE255 ",
        b" 65535 ",
        b"0",
        b"abc",
        b"ffffffff",
        b"c0",
    ];
    // RFC 3597 5 generic syntax: unknown and known types, split hex, empty RDATA, a name, a TXT.
    const GENERIC: &str = "\
$ORIGIN g.test.
$TTL 60
@   SOA ns h 1 2 3 4 5
@   NS  ns
ns  TYPE1 \\# 4 c0000235
a   TYPE731 \\# 6 abcd ( ef 01 23 45 )
b   CLASS1 TYPE62347 \\# 0
c   TYPE12 \\# 5 0161016200
d   TYPE15 \\# 7 000a0161016200
e   TYPE16 \\# 5 026869016f
f   TYPE28 \\# 16 20010db8 00000000 00000000 00000010
g   TYPE1 192.0.2.7
";
    let seeds = [LAB.as_bytes(), GENERIC.as_bytes()];
    let mut rng = Xorshift(0x9e37_79b9_7f4a_7c15);
    let mut loaded = 0usize;
    let mut generic_loaded = 0usize;
    for round in 0..20_000usize {
        let mut t = seeds[round % 2].to_vec();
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
            generic_loaded += round % 2;
        }
    }
    // the mutations are not so destructive that nothing loads, nor so gentle that everything does.
    assert!(loaded > 100 && loaded < 19_000, "{loaded}");
    // the generic seed is fragile (a hex digit lost breaks a record), but some mutants still load.
    assert!(generic_loaded > 0, "{generic_loaded}");
    assert!(
        parse(GENERIC.as_bytes()).is_ok(),
        "the unmutated seed loads"
    );
}

#[test]
fn reserved_type_65535_is_refused_in_generic_form() {
    // IANA lists 65535 as Reserved (RFC 6895 3.1); 65280 to 65534 are private use and stay allowed.
    let t = format!("{HEAD}x TYPE65535 \\# 0\n");
    assert_eq!(
        parse(t.as_bytes()).unwrap_err().kind,
        TextErrorKind::RefusedType(65535)
    );
    let t = format!("{HEAD}x TYPE65534 \\# 0\n");
    assert!(parse(t.as_bytes()).is_ok());
}

#[test]
fn zone_error_line_is_the_one_at_the_owner_that_failed() {
    // Records at other owners, and of other types at the same owner, must not be taken for the failing one: the
    // duplicate is on line 5, and the owner is matched without regard to case.
    let (line, kind) = err(
        "$ORIGIN z.test.\n$TTL 5\n@ SOA n h 1 2 3 4 5\nX A 192.0.2.1\nx A 192.0.2.1\nX AAAA 2001:db8::1\ny A 192.0.2.2\n",
    );
    assert!(matches!(
        kind,
        TextErrorKind::Zone(ref ze) if ze.kind == ZoneErrorKind::DuplicateRecord
    ));
    assert_eq!(line, 5);
}

#[test]
fn zone_error_line_matches_the_owner_in_any_case() {
    // The node keeps the case of its first record (`X`), the failing record is `x` on line 5: the line is found
    // although the two spellings differ.
    let (line, kind) =
        err("$ORIGIN z.test.\n$TTL 5\n@ SOA n h 1 2 3 4 5\nX A 192.0.2.1\nx CNAME a\n");
    assert!(matches!(
        kind,
        TextErrorKind::Zone(ref ze) if ze.kind == ZoneErrorKind::CnameWithOtherData
    ));
    assert_eq!(line, 5);
}

/// A zone whose records on lines 1 to 5 are sound, followed by `tail` from line 6.
fn line_of_refusal(tail: &str) -> (usize, ZoneErrorKind) {
    let text =
        format!("$ORIGIN a.test.\n$TTL 60\n@ SOA n h 1 2 3 4 5\n@ NS ns\nns A 192.0.2.1\n{tail}");
    let (line, kind) = err(&text);
    let TextErrorKind::Zone(ze) = kind else {
        panic!("not a zone refusal: {kind:?}");
    };
    (line, ze.kind)
}

#[test]
fn a_ttl_mismatch_is_reported_at_the_record_that_disagrees() {
    let (line, kind) = line_of_refusal("x 10 TXT a\nx 10 TXT b\nx 20 TXT c\nx 10 TXT d\n");
    assert_eq!(line, 8);
    assert!(matches!(kind, ZoneErrorKind::TtlMismatch { .. }));
}

#[test]
fn a_duplicate_is_reported_at_the_second_copy() {
    let (line, kind) = line_of_refusal("x TXT a\nx TXT b\nx TXT a\nx TXT z\n");
    assert_eq!((line, kind), (8, ZoneErrorKind::DuplicateRecord));
}

#[test]
fn a_second_cname_is_reported_at_the_second_cname() {
    let (line, kind) = line_of_refusal("x CNAME a\nx CNAME b\nx CNAME c\n");
    assert_eq!((line, kind), (7, ZoneErrorKind::MultipleCname));
}

#[test]
fn an_unstorable_type_is_reported_at_the_first_record_of_that_type_that_fails() {
    let (line, kind) = line_of_refusal("x TYPE17 \\# 2 0000\nx TYPE17 \\# 4 0000c00c\n");
    assert_eq!((line, kind), (7, ZoneErrorKind::InvalidType));
}

#[test]
fn an_owner_with_master_file_specials_round_trips_through_display() {
    let owners = [
        "a;b",
        "(x)",
        "q\"q",
        "$dollar",
        "dot.in",
        "back\\slash",
        "sp ace",
        "tab\t",
        "@",
        "a;b(c)\"d",
    ];
    for label in owners {
        let owner = Name::from_labels([label.as_bytes().to_vec(), b"z".to_vec(), b"test".to_vec()])
            .unwrap();
        let text = format!("{HEAD}{owner} 60 TXT t\n");
        let zone = parse(text.as_bytes()).unwrap_or_else(|e| panic!("{owner}: {e}"));
        let node = zone.node(&owner);
        assert!(node.is_some(), "{owner} not in the zone");
    }
}

#[test]
fn zone_text_configures_the_builder_it_loads_into() {
    use dnskit::zone::text::parse_with;
    let text = b"$ORIGIN example.org.\n@ 60 IN SOA ns admin 1 1 1 1 60\n@ 60 IN NS ns\n*.domain 60 IN TXT \"v=spf1 -all\"\n";
    let plain = parse(text).unwrap();
    assert!(!plain.wildcards_enabled());
    assert!(plain.node(&n("x.domain.example.org")).is_none());
    let zone = parse_with(text, None, |b| {
        b.enable_wildcards()
            .allow_non_test_origin("a documentation name")
    })
    .unwrap();
    assert!(zone.wildcards_enabled());
    assert!(
        zone.source_of_synthesis(&n("x.domain.example.org"))
            .is_some()
    );
    assert!(zone.warnings().len() < plain.warnings().len());
    // A record the configuration adds does not move the line an error is reported at.
    let bad = b"$ORIGIN lab.test.\n@ 60 IN SOA ns admin 1 1 1 1 60\nx.other. 60 IN A 192.0.2.1\n";
    let extra =
        |b: dnskit::zone::ZoneBuilder| b.add(n("e.lab.test"), 60, Rdata::A(Ipv4Addr::LOCALHOST));
    assert_eq!(parse_with(bad, None, extra).unwrap_err().line, 3);
}
