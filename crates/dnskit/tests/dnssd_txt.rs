//! ROADMAP `sd.txt`: DNS-SD TXT strings as key and value pairs.
#![cfg(feature = "mdns")]

use dnskit::dnssd_txt::{TxtAttributes, TxtValue};

fn strings(parts: &[&[u8]]) -> Vec<Vec<u8>> {
    parts.iter().map(|p| p.to_vec()).collect()
}

#[test]
fn sd_txt_the_key_ends_at_the_first_equals_and_values_are_bytes() {
    let s = strings(&[b"path=/a=b", b"bin=\x00\xff "]);
    let t = TxtAttributes::new(&s);
    assert_eq!(t.get("path"), TxtValue::Value(b"/a=b"));
    assert_eq!(t.get("bin"), TxtValue::Value(b"\x00\xff "));
    assert_eq!(t.get("path=/a"), TxtValue::Absent);
}

#[test]
fn sd_txt_case_is_ignored_and_the_first_of_a_repeated_key_wins() {
    let s = strings(&[b"PaperSize=A4", b"papersize=Letter", b"PAPERSIZE", b"two=2"]);
    let t = TxtAttributes::new(&s);
    assert_eq!(t.get("papersize"), TxtValue::Value(b"A4"));
    assert_eq!(t.get("PAPERSIZE"), TxtValue::Value(b"A4"));
    let all: Vec<_> = t.iter().collect();
    assert_eq!(
        all,
        [
            (&b"PaperSize"[..], Some(&b"A4"[..])),
            (&b"two"[..], Some(&b"2"[..])),
        ]
    );
}

#[test]
fn sd_txt_no_value_empty_value_and_absent_are_distinct() {
    let s = strings(&[b"passreq", b"PlugIns="]);
    let t = TxtAttributes::new(&s);
    assert_eq!(t.get("passreq"), TxtValue::NoValue);
    assert_eq!(t.get("plugins"), TxtValue::Value(b""));
    assert_eq!(t.get("color"), TxtValue::Absent);
    assert_eq!(t.get("pass"), TxtValue::Absent);
    let all: Vec<_> = t.iter().collect();
    assert_eq!(
        all,
        [(&b"passreq"[..], None), (&b"PlugIns"[..], Some(&b""[..]))]
    );
}

#[test]
fn sd_txt_a_string_with_no_key_is_ignored() {
    let s = strings(&[b"=orphan", b"", b"=", b"a=1"]);
    let t = TxtAttributes::new(&s);
    assert_eq!(t.get(""), TxtValue::Absent);
    assert_eq!(t.iter().count(), 1);
    assert_eq!(t.get("a"), TxtValue::Value(b"1"));
}

#[test]
fn sd_txt_no_record_and_an_empty_record_read_alike() {
    let one_empty_string = strings(&[b""]);
    for s in [&[][..], &one_empty_string[..]] {
        let t = TxtAttributes::new(s);
        assert_eq!(t.iter().count(), 0);
        assert_eq!(t.get(""), TxtValue::Absent);
        assert_eq!(t.get("a"), TxtValue::Absent);
    }
}
