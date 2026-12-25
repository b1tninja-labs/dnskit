//! `dnskit answer`, run as a process.

use std::fmt::Write as _;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

fn dnskit(args: &[&str], stdin: Option<&[u8]>) -> Output {
    use std::io::Write;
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

fn assert_clean_failure(o: &Output, code: i32) {
    assert_eq!(o.status.code(), Some(code), "stderr: {}", text(&o.stderr));
    let err = text(&o.stderr);
    assert!(err.starts_with("error:"), "{err}");
    assert!(!err.contains("panicked"), "{err}");
    assert_eq!(text(&o.stdout), "");
}

const LAB_ZONE: &str = "\
; the .test lab zone
$ORIGIN lab.test.
$TTL 3600
@       IN SOA ns hostmaster (
            2026120501 7200 900 1209600 300 )
        IN NS  ns
ns              A     192.0.2.53
a               A     192.0.2.10
                AAAA  2001:db8::10
www     600     CNAME a
note            TXT   \"hello world\" \"say \\\"hi\\\"\"
";

fn zone_file(name: &str, body: &[u8]) -> String {
    let path = scratch(name);
    std::fs::write(&path, body).unwrap();
    path.display().to_string()
}

fn answer(zone: &str, rest: &[&str]) -> Output {
    let mut args = vec!["answer", "--zone", zone];
    args.extend_from_slice(rest);
    dnskit(&args, None)
}

#[test]
fn answer_a_record() {
    let z = zone_file("lab_a.zone", LAB_ZONE.as_bytes());
    let o = answer(&z, &["a.lab.test", "A", "--rd"]);
    assert_eq!(o.status.code(), Some(0), "{}", text(&o.stderr));
    let out = text(&o.stdout);
    assert!(out.contains("rcode=NoError"), "{out}");
    assert!(out.contains("flags: qr aa rd"), "{out}");
    assert!(
        out.contains("a.lab.test.\t3600\tIN\tA\t192.0.2.10"),
        "{out}"
    );
}

#[test]
fn answer_follows_cname_and_prints_txt_escapes() {
    let z = zone_file("lab_c.zone", LAB_ZONE.as_bytes());
    let out = text(&answer(&z, &["www.lab.test", "A"]).stdout);
    assert!(
        out.contains("www.lab.test.\t600\tIN\tCNAME\ta.lab.test."),
        "{out}"
    );
    assert!(
        out.contains("a.lab.test.\t3600\tIN\tA\t192.0.2.10"),
        "{out}"
    );
    let out = text(&answer(&z, &["note.lab.test", "TXT", "--udp-size", "1232"]).stdout);
    assert!(out.contains("EDNS: version 0, udp 1232"), "{out}");
    assert!(
        out.contains("TXT\t\"hello world\" \"say \\\"hi\\\"\""),
        "{out}"
    );
}

#[test]
fn answer_nxdomain_nodata_and_refused() {
    let z = zone_file("lab_n.zone", LAB_ZONE.as_bytes());
    let out = text(&answer(&z, &["nope.lab.test", "A"]).stdout);
    assert!(out.contains("rcode=NXDomain"), "{out}");
    assert!(out.contains("lab.test.\t300\tIN\tSOA"), "{out}");
    let out = text(&answer(&z, &["a.lab.test", "MX"]).stdout);
    assert!(
        out.contains("rcode=NoError") && out.contains("answer=0 authority=1"),
        "{out}"
    );
    let out = text(&answer(&z, &["www.example.org", "A"]).stdout);
    assert!(out.contains("rcode=Refused"), "{out}");
    assert!(!out.contains("flags: qr aa"), "{out}");
}

#[test]
fn answer_hex_round_trips_through_decode() {
    let z = zone_file("lab_h.zone", LAB_ZONE.as_bytes());
    let o = answer(&z, &["a.lab.test", "A", "--hex"]);
    let hex = text(&o.stdout);
    assert_eq!(hex.lines().count(), 1, "{hex}");
    assert!(hex.starts_with("00008400"), "{hex}");
    let d = dnskit(&["decode", "-"], Some(hex.as_bytes()));
    assert!(text(&d.stdout).contains("192.0.2.10"));
}

#[test]
fn answer_prints_an_owner_that_reads_back_as_zone_text() {
    let z = zone_file(
        "special.zone",
        b"$ORIGIN s.test.\n$TTL 60\n@ SOA n h 1 2 3 4 5\n@ NS n\nn A 192.0.2.1\na\\;b\\(c\\)\\\"d A 192.0.2.7\n",
    );
    let o = answer(&z, &["a;b(c)\"d.s.test", "A"]);
    assert_eq!(o.status.code(), Some(0), "{}", text(&o.stderr));
    let out = text(&o.stdout);
    let owner = "a\\;b\\(c\\)\\\"d.s.test.";
    assert!(
        out.contains(&format!("{owner}\t60\tIN\tA\t192.0.2.7")),
        "{out}"
    );
    // The printed owner, pasted back into a zone, is the same name and not a comment.
    let again = zone_file(
        "special2.zone",
        format!("$ORIGIN s.test.\n$TTL 60\n@ SOA n h 1 2 3 4 5\n@ NS n\nn A 192.0.2.1\n{owner} A 192.0.2.7\n")
            .as_bytes(),
    );
    let c = answer(&again, &["--check"]);
    assert!(
        text(&c.stdout).contains("with 3 names and 4 records"),
        "{}{}",
        text(&c.stdout),
        text(&c.stderr)
    );
}

#[test]
fn answer_truncates_over_udp_but_not_tcp() {
    let mut body = String::from("$ORIGIN big.test.\n$TTL 60\n@ SOA n h 1 2 3 4 5\n");
    for i in 0..60 {
        let _ = writeln!(body, "big TXT \"{}\"", format!("{i:03}").repeat(80));
    }
    let z = zone_file("big.zone", body.as_bytes());
    let udp = text(&answer(&z, &["big.big.test", "TXT"]).stdout);
    assert!(udp.contains("flags: qr aa tc"), "{udp}");
    let tcp = text(&answer(&z, &["big.big.test", "TXT", "--tcp"]).stdout);
    assert!(tcp.contains("flags: qr aa\n"), "{tcp}");
    assert!(tcp.contains("answer=60"), "{tcp}");
}

#[test]
fn answer_check() {
    let z = zone_file("lab_k.zone", LAB_ZONE.as_bytes());
    let o = answer(&z, &["--check"]);
    assert_eq!(o.status.code(), Some(0), "{}", text(&o.stderr));
    assert_eq!(
        text(&o.stdout),
        "ok: zone lab.test. with 5 names and 7 records, 0 warning(s)\n"
    );
    let warn = zone_file(
        "warn.zone",
        b"$ORIGIN example.org.\n$TTL 5\n@ SOA n h 1 2 3 4 5\n@ NS ns.example.net.\n",
    );
    let o = answer(&warn, &["--check"]);
    assert_eq!(o.status.code(), Some(0));
    let out = text(&o.stdout);
    assert!(
        out.starts_with("warning: example.org.: the zone origin is not under `.test`"),
        "{out}"
    );
    assert!(out.ends_with("1 warning(s)\n"), "{out}");
}

#[test]
fn answer_check_words_the_ns_and_mx_warnings() {
    let bare = zone_file(
        "bare.zone",
        b"$ORIGIN z.test.\n$TTL 5\n@ SOA n h 1 2 3 4 5\n@ MX 1 gone\nm MX 1 c\nc CNAME gone\n",
    );
    let o = answer(&bare, &["--check"]);
    assert_eq!(o.status.code(), Some(0), "{}", text(&o.stderr));
    assert_eq!(
        text(&o.stdout),
        "warning: z.test.: the zone has no NS records at its origin\n\
         warning: m.z.test.: the MX target c.z.test. is an alias\n\
         warning: z.test.: the MX target gone.z.test. has no address record\n\
         ok: zone z.test. with 3 names and 4 records, 3 warning(s)\n"
    );
}

#[test]
fn bad_zone_file_exits_one_with_a_line_number() {
    let z = zone_file(
        "bad.zone",
        b"$ORIGIN z.test.\n$TTL 5\n@ SOA n h 1 2 3 4 5\n\n$INCLUDE x\n",
    );
    for rest in [&["--check"][..], &["a.z.test", "A"][..]] {
        let o = answer(&z, rest);
        assert_clean_failure(&o, 1);
        let err = text(&o.stderr);
        assert!(err.contains("line 5"), "{err}");
        assert!(err.contains("$INCLUDE"), "{err}");
    }
    // A finding about the zone as a whole has no line to name, and says so in words.
    let no_soa = zone_file("nosoa.zone", b"$ORIGIN z.test.\n$TTL 5\nx A 192.0.2.1\n");
    let o = answer(&no_soa, &["--check"]);
    assert_clean_failure(&o, 1);
    let err = text(&o.stderr);
    assert!(
        err.ends_with(
            "nosoa.zone`: zone: z.test. SOA: there is no SOA record at the zone origin\n"
        ),
        "{err}"
    );
    let empty = zone_file("empty.zone", b"; nothing\n");
    let o = answer(&empty, &["--check"]);
    assert_clean_failure(&o, 1);
    let err = text(&o.stderr);
    assert!(
        err.ends_with("empty.zone`: zone: there is no $ORIGIN line\n"),
        "{err}"
    );
    assert_clean_failure(&answer("/no/such/zone/file", &["--check"]), 1);
}

#[test]
fn huge_zone_file_is_refused() {
    let z = zone_file("huge.zone", &vec![b'\n'; 3 * 1024 * 1024]);
    let o = answer(&z, &["--check"]);
    assert_clean_failure(&o, 1);
    assert!(
        text(&o.stderr).contains("larger than 1048576"),
        "{}",
        text(&o.stderr)
    );
    // binary garbage within the cap is a clean error too.
    let garbage: Vec<u8> = (0..100_000u32)
        .map(|i| u8::try_from((i.wrapping_mul(2_654_435_761) >> 13) & 0xff).unwrap())
        .collect();
    let z = zone_file("garbage.zone", &garbage);
    assert_clean_failure(&answer(&z, &["--check"]), 1);
}

#[test]
fn answer_usage_errors() {
    let z = zone_file("lab_u.zone", LAB_ZONE.as_bytes());
    assert_clean_failure(&dnskit(&["answer"], None), 2);
    assert_clean_failure(&dnskit(&["answer", "--zone"], None), 2);
    assert_clean_failure(&answer(&z, &[]), 2);
    assert_clean_failure(&answer(&z, &["a.lab.test"]), 2);
    assert_clean_failure(&answer(&z, &["a.lab.test", "A", "--udp-size", "100"]), 2);
    assert_clean_failure(
        &answer(
            &z,
            &["a.lab.test", "A", "--edns", "600", "--udp-size", "700"],
        ),
        2,
    );
    assert_clean_failure(&answer(&z, &["a.lab.test", "A", "--bogus"]), 2);
    assert_clean_failure(&answer(&z, &["--check", "a.lab.test", "A"]), 2);
    assert_clean_failure(&answer(&z, &["a..lab.test", "A"]), 2);
}
