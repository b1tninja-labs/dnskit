//! Row `hostile.noio`: the library contains no socket, file, clock, thread, environment or randomness API
//! (including the randomly seeded default hasher) and no `unsafe`. This test reads `src/` and fails on a match.
//!
//! Comments are blanked before matching so that prose may name what the library refuses to do. String
//! literals are not blanked: a banned token in a string is still reported.

use std::fs;
use std::path::{Path, PathBuf};

/// Tokens that must not appear in library code. Each is matched on identifier boundaries.
const BANNED: &[&str] = &[
    "unsafe",
    "std::net::UdpSocket",
    "TcpStream",
    "TcpListener",
    "std::fs",
    "std::time::SystemTime",
    "Instant",
    "std::env",
    "std::thread",
    "HashMap",
    "HashSet",
    "RandomState",
    "rand",
];

/// Replaces every comment octet with a space, keeping newlines so line numbers survive.
fn blank_comments(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    let mut block_depth = 0usize;
    while let Some(&b) = bytes.get(i) {
        let next = bytes.get(i + 1).copied();
        if block_depth > 0 {
            if b == b'*' && next == Some(b'/') {
                block_depth -= 1;
                out.extend_from_slice(b"  ");
                i += 2;
            } else if b == b'/' && next == Some(b'*') {
                block_depth += 1;
                out.extend_from_slice(b"  ");
                i += 2;
            } else {
                out.push(if b == b'\n' { b'\n' } else { b' ' });
                i += 1;
            }
        } else if b == b'/' && next == Some(b'*') {
            block_depth = 1;
            out.extend_from_slice(b"  ");
            i += 2;
        } else if b == b'/' && next == Some(b'/') {
            while let Some(&c) = bytes.get(i) {
                if c == b'\n' {
                    break;
                }
                out.push(b' ');
                i += 1;
            }
        } else {
            out.push(b);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn is_ident(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// Returns `(line, token)` for each banned token found in `src`, comments excluded.
fn violations(src: &str) -> Vec<(usize, &'static str)> {
    let code = blank_comments(src);
    let mut found = Vec::new();
    for (n, line) in code.lines().enumerate() {
        for &token in BANNED {
            let mut from = 0;
            while let Some(pos) = line[from..].find(token) {
                let start = from + pos;
                let end = start + token.len();
                let before = line[..start].chars().next_back();
                let after = line[end..].chars().next();
                if !before.is_some_and(is_ident) && !after.is_some_and(is_ident) {
                    found.push((n + 1, token));
                }
                from = end;
            }
        }
    }
    found
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let entries = fs::read_dir(dir).unwrap_or_else(|e| panic!("read {}: {e}", dir.display()));
    for entry in entries {
        let path = entry.expect("directory entry").path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

#[test]
fn hostile_noio() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    rust_files(&src, &mut files);
    assert!(
        !files.is_empty(),
        "no source files found under {}",
        src.display()
    );
    // The feature-gated modules are read too, whatever features this test was built with.
    assert!(
        files.iter().any(|f| f.ends_with("dnssec/validator.rs")),
        "the walk missed src/dnssec"
    );
    let mut report = Vec::new();
    for file in &files {
        let text = fs::read_to_string(file).unwrap_or_else(|e| panic!("{}: {e}", file.display()));
        for (line, token) in violations(&text) {
            report.push(format!("{}:{line}: banned `{token}`", file.display()));
        }
    }
    assert!(
        report.is_empty(),
        "library code must be sans-I/O:\n{}",
        report.join("\n")
    );
}

#[test]
fn lint_catches_each_banned_token() {
    for &token in BANNED {
        let hits = violations(&format!("fn f() {{ let _ = {token}; }}"));
        assert_eq!(hits, vec![(1, token)], "token {token}");
    }
}

#[test]
fn lint_ignores_comments_and_respects_identifier_boundaries() {
    assert_eq!(
        violations("// unsafe HashMap rand\n/// Instant\n"),
        Vec::new()
    );
    assert_eq!(
        violations("/* std::fs\n TcpStream */ fn f() {}"),
        Vec::new()
    );
    assert_eq!(
        violations("/* outer /* nested */ unsafe */ fn f() {}"),
        Vec::new()
    );
    assert_eq!(
        violations("let operand = 1; let random_id = 2;"),
        Vec::new()
    );
    assert_eq!(violations("#![forbid(unsafe_code)]"), Vec::new());
    assert_eq!(violations("// c\nunsafe { }"), vec![(2, "unsafe")]);
}

/// A build without features has no dependency: every entry of `[dependencies]` is optional, no feature is on by
/// default, and only `dnssec` enables one.
#[test]
fn features_off_has_no_dependency() {
    let manifest = fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml"))
        .expect("Cargo.toml");
    let mut table = "";
    let mut dependencies = Vec::new();
    for line in manifest.lines().map(str::trim) {
        if line.starts_with('[') {
            table = line;
            // `[dependencies.x]` and `[target.*.dependencies]` would get past the check below.
            let other = line.contains("dependencies") && line != "[dependencies]";
            assert!(
                !other || line == "[dev-dependencies]",
                "unexpected table {line}"
            );
        } else if line.is_empty() || line.starts_with('#') {
        } else if table == "[dependencies]" {
            assert!(line.contains("optional = true"), "not optional: {line}");
            dependencies.push(line.split_whitespace().next().unwrap_or_default());
        } else if table == "[features]" {
            assert!(!line.starts_with("default"), "a default feature: {line}");
            assert!(
                !line.contains("dep:") || line.starts_with("dnssec "),
                "only `dnssec` enables a dependency: {line}"
            );
        }
    }
    assert_eq!(dependencies, ["cryptokit"]);
}
