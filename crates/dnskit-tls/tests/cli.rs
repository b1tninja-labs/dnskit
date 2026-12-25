//! The command lines of `dnskit-dot` and `dnskit-doh`, run as processes.

use std::net::TcpListener;
use std::process::Command;
use std::thread;

const PIN: &str = "OkCoZLDeKGGlGxCMfmhTZJnb+K91RmUVTiwkDfRJc3E=";

fn stderr(binary: &str, args: &[&str]) -> String {
    let o = Command::new(binary).args(args).output().unwrap();
    assert_eq!(o.status.code(), Some(1), "{args:?}");
    String::from_utf8_lossy(&o.stderr).into_owned()
}

#[test]
fn usage_is_printed_for_a_bad_command_line_only() {
    // A server that hangs up at once.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let server = listener.local_addr().unwrap().to_string();
    thread::spawn(move || listener.incoming().for_each(drop));
    for binary in [
        env!("CARGO_BIN_EXE_dnskit-dot"),
        env!("CARGO_BIN_EXE_dnskit-doh"),
    ] {
        let failed = stderr(binary, &["--pin", PIN, &server, "x.test"]);
        assert!(failed.contains("a lookup failed"), "{failed}");
        assert!(!failed.contains("usage:"), "{failed}");
        for bad in [
            &[server.as_str(), "x.test"][..],
            &["--pin", PIN, &server, "a..b"],
            &["--pin", PIN, "--sni", "dns.test:853", &server, "x.test"],
        ] {
            let refused = stderr(binary, bad);
            assert!(refused.contains("usage:"), "{bad:?}: {refused}");
        }
    }
}
