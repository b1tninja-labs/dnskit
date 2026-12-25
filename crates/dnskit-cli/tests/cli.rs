//! The `dnskit` binary, run as a process.

use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

fn dnskit(args: &[&str], stdin: Option<&[u8]>) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_dnskit"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut pipe = child.stdin.take().unwrap();
        if let Some(data) = stdin {
            // The child may exit before reading everything (an over-long input): a broken pipe is fine.
            let _ = pipe.write_all(data);
        }
    }
    child.wait_with_output().unwrap()
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

fn scratch(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name)
}

const WWW_QUERY: &str = "123401000001000000000000037777770474657374000001 0001";

#[test]
fn help_and_version() {
    let o = dnskit(&["--help"], None);
    assert_eq!(o.status.code(), Some(0));
    let help = text(&o.stdout);
    assert!(
        help.contains("decode") && help.contains("encode-query"),
        "{help}"
    );
    let o = dnskit(&["--version"], None);
    assert_eq!(o.status.code(), Some(0));
    assert_eq!(
        text(&o.stdout),
        format!("dnskit {}\n", env!("CARGO_PKG_VERSION"))
    );
}

#[test]
fn every_subcommand_takes_help() {
    for args in [
        &["decode", "--help"][..],
        &["encode-query", "--help"],
        &["encode-query", "www.test", "A", "-h"],
        &["answer", "-h"],
        &["answer", "--zone", "none.zone", "--help"],
    ] {
        let o = dnskit(args, None);
        assert_eq!(o.status.code(), Some(0), "{args:?}: {}", text(&o.stderr));
        assert!(text(&o.stdout).contains("USAGE"), "{args:?}");
    }
    // After `--` it is a name, not an option.
    let o = dnskit(&["encode-query", "--", "--help", "A"], None);
    assert!(!text(&o.stdout).contains("USAGE"));
}

#[test]
fn encode_then_decode_round_trip() {
    let o = dnskit(
        &["encode-query", "www.test", "A", "--rd", "--id", "0x1234"],
        None,
    );
    assert_eq!(o.status.code(), Some(0), "{}", text(&o.stderr));
    let hex = text(&o.stdout);
    assert_eq!(hex.trim(), WWW_QUERY.replace(' ', ""));
    let d = dnskit(&["decode", hex.trim()], None);
    assert_eq!(d.status.code(), Some(0), "{}", text(&d.stderr));
    let out = text(&d.stdout);
    assert!(out.contains("id=0x1234"), "{out}");
    assert!(out.contains("flags: rd"), "{out}");
    assert!(out.contains("www.test.\tIN\tA"), "{out}");
}

#[test]
fn decode_quotes_zone_file_specials_in_a_name() {
    let o = dnskit(&["encode-query", "a;b(c)\"d.test", "A"], None);
    assert_eq!(o.status.code(), Some(0), "{}", text(&o.stderr));
    let d = dnskit(&["decode", text(&o.stdout).trim()], None);
    assert_eq!(d.status.code(), Some(0), "{}", text(&d.stderr));
    let out = text(&d.stdout);
    assert!(out.contains("a\\;b\\(c\\)\\\"d.test.\tIN\tA"), "{out}");
}

#[test]
fn encode_edns_and_tcp() {
    let o = dnskit(
        &[
            "encode-query",
            "www.test",
            "AAAA",
            "--edns",
            "1232",
            "--tcp",
        ],
        None,
    );
    assert_eq!(o.status.code(), Some(0), "{}", text(&o.stderr));
    let hex = text(&o.stdout);
    let hex = hex.trim();
    let raw: Vec<u8> = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect();
    let prefix = usize::from(u16::from_be_bytes([raw[0], raw[1]]));
    assert_eq!(prefix, raw.len() - 2);
    // The framed body decodes, with EDNS shown.
    let body: String = hex[4..].to_string();
    let d = dnskit(&["decode", &body], None);
    let out = text(&d.stdout);
    assert!(out.contains("EDNS: version 0, udp 1232"), "{out}");
    assert!(out.contains("www.test.\tIN\tAAAA"), "{out}");
}

#[test]
fn decode_from_file_and_stdin() {
    let raw: Vec<u8> = (0..WWW_QUERY.replace(' ', "").len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&WWW_QUERY.replace(' ', "")[i..i + 2], 16).unwrap())
        .collect();
    let path = scratch("query.bin");
    std::fs::write(&path, &raw).unwrap();
    let arg = format!("@{}", path.display());
    let o = dnskit(&["decode", &arg], None);
    assert_eq!(o.status.code(), Some(0), "{}", text(&o.stderr));
    assert!(text(&o.stdout).contains("id=0x1234"));
    let o = dnskit(&["decode", "-"], Some(WWW_QUERY.as_bytes()));
    assert_eq!(o.status.code(), Some(0), "{}", text(&o.stderr));
    assert!(text(&o.stdout).contains("www.test."));
}

// ---- hostile inputs ----

fn assert_clean_failure(o: &Output, code: i32) {
    assert_eq!(o.status.code(), Some(code), "stderr: {}", text(&o.stderr));
    let err = text(&o.stderr);
    assert!(err.starts_with("error:"), "{err}");
    assert!(!err.contains("panicked"), "{err}");
    assert_eq!(text(&o.stdout), "");
}

#[test]
fn garbage_hex_is_an_error() {
    for bad in ["zzzz", "123", "12 3x", "0x1234", "ééé"] {
        assert_clean_failure(&dnskit(&["decode", bad], None), 1);
    }
    assert_clean_failure(&dnskit(&["decode", "-"], Some(b"\xff\xfe\x00 garbage")), 1);
}

#[test]
fn short_and_truncated_messages_are_errors() {
    assert_clean_failure(&dnskit(&["decode", ""], None), 1);
    assert_clean_failure(&dnskit(&["decode", "1234"], None), 1);
    // Header claims a question that is not there.
    assert_clean_failure(&dnskit(&["decode", "000001000001000000000000"], None), 1);
}

#[test]
fn compression_loop_is_a_clean_error() {
    // QDCOUNT 1, then a name that is a pointer to its own offset (12), then QTYPE and QCLASS.
    let o = dnskit(&["decode", "000001000001000000000000 c00c 0001 0001"], None);
    assert_clean_failure(&o, 1);
    assert!(text(&o.stderr).contains("Pointer"), "{}", text(&o.stderr));
    // A forward pointer, and a pointer into the header.
    assert_clean_failure(
        &dnskit(
            &["decode", "000001000001000000000000 c010 0001 0001 00"],
            None,
        ),
        1,
    );
    assert_clean_failure(
        &dnskit(&["decode", "000001000001000000000000 c000 0001 0001"], None),
        1,
    );
}

#[test]
fn huge_file_is_refused_without_reading_it_all() {
    let path = scratch("huge.bin");
    std::fs::write(&path, vec![0u8; 3 * 1024 * 1024]).unwrap();
    let arg = format!("@{}", path.display());
    let o = dnskit(&["decode", &arg], None);
    assert_clean_failure(&o, 1);
    assert!(
        text(&o.stderr).contains("at most 65535"),
        "{}",
        text(&o.stderr)
    );
}

#[test]
fn huge_stdin_is_refused() {
    let big = vec![b'0'; 2 * 1024 * 1024];
    assert_clean_failure(&dnskit(&["decode", "-"], Some(&big)), 1);
    // Many hex digits over the 65535-octet limit, through stdin (an argument is limited by the OS first).
    let long_hex = "00".repeat(70_000);
    assert_clean_failure(&dnskit(&["decode", "-"], Some(long_hex.as_bytes())), 1);
}

#[test]
fn missing_file_and_directory_are_errors() {
    assert_clean_failure(&dnskit(&["decode", "@/no/such/file/here"], None), 1);
    let dir = scratch("");
    assert_clean_failure(
        &dnskit(&["decode", &format!("@{}", dir.display())], None),
        1,
    );
}

#[test]
fn max_size_file_of_zeros_decodes_or_fails_cleanly() {
    // 65535 zero octets: a valid header with all counts zero followed by trailing data.
    let path = scratch("zeros.bin");
    std::fs::write(&path, vec![0u8; 65_535]).unwrap();
    let o = dnskit(&["decode", &format!("@{}", path.display())], None);
    assert_clean_failure(&o, 1);
    assert!(
        text(&o.stderr).contains("TrailingData"),
        "{}",
        text(&o.stderr)
    );
}

#[test]
fn bad_command_lines_exit_two() {
    for args in [
        &[][..],
        &["nope"],
        &["decode"],
        &["decode", "a", "b"],
        &["encode-query"],
        &["encode-query", "a.test"],
        &["encode-query", "a.test", "A", "--edns", "5"],
        &["encode-query", "a.test", "A", "--id", "99999"],
        &["encode-query", "a.test", "OPT"],
        &["encode-query", "a..test", "A"],
        &["answer", "--zone", "z.txt"],
    ] {
        let o = dnskit(args, None);
        assert_eq!(o.status.code(), Some(2), "{args:?}: {}", text(&o.stderr));
        assert!(text(&o.stderr).starts_with("error:"), "{args:?}");
    }
}
