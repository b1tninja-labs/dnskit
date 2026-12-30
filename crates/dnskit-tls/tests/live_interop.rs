//! Validation of real names against the public DNS, over DNS over HTTPS to a public resolver.
//!
//! Every test here is ignored: it needs the network, the answers change and a signature that is valid today is
//! expired next month. Run it on purpose:
//!
//! ```text
//! cargo test -p dnskit-tls --features dnssec --test live_interop -- --ignored --nocapture
//! ```
//!
//! It validates with the built-in root anchors and the system's Unix time. Settings, all optional:
//!
//! - `LIVE_DOH_URL`, default `https://1.1.1.1/dns-query`.
//! - `LIVE_DOH_PIN`, the base64 SHA-256 pin of that server's key; without one the first key seen is trusted.
//! - `LIVE_SAVE_DIR`, a directory to write the query and reply of every exchange of a case that disagrees with what
//!   is known, as `NAME-TYPE-N.query.bin` and `.reply.bin`.
//!
//! The resolver is a public service: the cases are few (about a hundred queries in all), run one after another, and
//! a pause separates them.

mod live_support;

use std::time::{Duration, Instant};

use dnskit::client::stub::{Policy, StubResolver, TcpUse};
use dnskit::dnssec::{
    AnswerKind, Security, Validated, ValidationError, Validator, ValidatorConfig, root_anchors,
};
use dnskit::wire::{Name, Type};
use live_support::{Doh, drive, unix_now};

/// What a case is known to come to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Expect {
    Secure(AnswerKind),
    Insecure(AnswerKind),
    Bogus,
}

struct Case {
    name: &'static str,
    qtype: Type,
    expect: Expect,
    why: &'static str,
}

const DNSKEY: Type = Type(48);

const CASES: &[Case] = &[
    Case {
        name: "cloudflare.com",
        qtype: Type::A,
        expect: Expect::Secure(AnswerKind::Positive),
        why: "a signed positive answer",
    },
    Case {
        name: "iana.org",
        qtype: Type::A,
        expect: Expect::Secure(AnswerKind::Positive),
        why: "a signed positive answer",
    },
    Case {
        name: "x7q9zz-nonexistent.isc.org",
        qtype: Type::A,
        expect: Expect::Secure(AnswerKind::NxDomain),
        why: "a signed name error under a signed zone",
    },
    Case {
        name: "debian.org",
        qtype: Type(13),
        expect: Expect::Secure(AnswerKind::NoData),
        why: "no data, proved by an NSEC3 record (HINFO)",
    },
    Case {
        name: "x7q9zz-nonexistent.com",
        qtype: Type::A,
        expect: Expect::Insecure(AnswerKind::NxDomain),
        why: "a name error covered by an Opt-Out NSEC3 span of com",
    },
    Case {
        name: "dnssec-failed.org",
        qtype: Type::A,
        expect: Expect::Bogus,
        why: "a zone whose DS does not match its keys, on purpose",
    },
    Case {
        name: "google.com",
        qtype: Type::A,
        expect: Expect::Insecure(AnswerKind::Positive),
        why: "an insecure delegation under a signed com",
    },
    Case {
        name: "x7q9zz-nonexistent.dnsviz.net",
        qtype: Type::A,
        expect: Expect::Secure(AnswerKind::Positive),
        why: "an answer synthesised from a wildcard",
    },
    Case {
        name: "iana.org",
        qtype: DNSKEY,
        expect: Expect::Secure(AnswerKind::Positive),
        why: "a DNSKEY RRset at a zone apex",
    },
];

fn validator() -> Validator {
    let policy = Policy {
        tcp: TcpUse::Always,
        // Over DoH the queries are padded (RFC 8467 4.1) as `dnskit-tls` pads its own.
        padding: Some(128),
        ..Policy::default()
    };
    let stub = StubResolver::new(policy, 1).expect("a stub resolver");
    Validator::new(stub, root_anchors(), ValidatorConfig::default()).expect("a validator")
}

/// The verdict in the words of [`Expect`] and the case's table row.
fn describe(result: &Result<Validated, ValidationError>) -> (Option<Expect>, String) {
    match result {
        Ok(v) => {
            let text = format!("{:?} {:?}", v.security, v.kind);
            let expect = match v.security {
                Security::Secure => Some(Expect::Secure(v.kind)),
                _ => Some(Expect::Insecure(v.kind)),
            };
            (expect, text)
        }
        Err(ValidationError::Bogus(r)) => (Some(Expect::Bogus), format!("Bogus: {r}")),
        Err(other) => (None, other.to_string()),
    }
}

fn save(dir: &str, case: &Case, doh: &Doh) {
    let stem = format!("{}-{}", case.name, case.qtype.0);
    std::fs::create_dir_all(dir).expect("the save directory");
    for (n, (query, reply)) in doh.tape.iter().enumerate() {
        std::fs::write(format!("{dir}/{stem}-{n:02}.query.bin"), query).expect("a query file");
        std::fs::write(format!("{dir}/{stem}-{n:02}.reply.bin"), reply).expect("a reply file");
    }
}

#[test]
#[ignore = "live network"]
fn real_names_validate_as_they_are_known_to() {
    let url = std::env::var("LIVE_DOH_URL").unwrap_or_else(|_| "https://1.1.1.1/dns-query".into());
    let pins: Vec<String> = std::env::var("LIVE_DOH_PIN").into_iter().collect();
    let save_dir = std::env::var("LIVE_SAVE_DIR").ok();
    let mut doh = Doh::from_url(&url, &pins).expect("a DoH URL");
    doh.record = save_dir.is_some();
    let unix = unix_now();
    println!("validating at Unix time {unix} over {url}");
    let mut rows = Vec::new();
    let mut disagreements = Vec::new();
    let mut total = 0;
    for case in CASES {
        std::thread::sleep(Duration::from_millis(750));
        doh.tape.clear();
        let mut validator = validator();
        let name = Name::from_presentation(case.name).expect("a name");
        let start = Instant::now();
        let mut validation = validator
            .validate(name, case.qtype, start.elapsed(), unix)
            .expect("a question");
        let (result, sends) = drive(&mut validator, &mut validation, &mut doh, start, false);
        total += sends;
        let (got, text) = describe(&result);
        let agrees = got == Some(case.expect);
        let row = format!(
            "{:<34} {:<6} expected {:<28} got {:<46} queries {:>2}  {}",
            case.name,
            case.qtype.0,
            format!("{:?}", case.expect),
            text,
            sends,
            if agrees { "ok" } else { "DISAGREES" },
        );
        println!("{row}");
        if !agrees {
            disagreements.push(format!("{row}\n    ({})", case.why));
            if let Some(dir) = &save_dir {
                save(dir, case, &doh);
            }
        }
        rows.push(row);
    }
    println!("{total} queries in all; server key pin {}", doh.seen_pin());
    assert!(
        disagreements.is_empty(),
        "the validator disagrees with what is known about {} of {} names:\n{}",
        disagreements.len(),
        CASES.len(),
        disagreements.join("\n")
    );
}
