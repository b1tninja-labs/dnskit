//! A deterministic mutation fuzzer for the whole validator (stage 5 of `docs/dnssec-design.md`).
//!
//! Each scenario is a validation over the scripted network of the captured responses. An iteration copies the network,
//! mutates one or two of the responses the validation asked for (byte flips, truncation, duplicated, removed,
//! reordered and moved records, edited TTLs, RRSIG fields, NSEC and NSEC3 fields, stripped DNSSEC records), and runs
//! the validation. It must not panic, must end within the query budget and in bounded time, and must not be Secure
//! unless the answer is what the unmutated Secure answer was. See `tests/dnssec_common/hostile.rs` for the oracle.
//!
//! The default run is a few hundred iterations. `DNSKIT_FUZZ_ITERS=50000 cargo test --release --features dnssec --test dnssec_hostile_fuzz`
//! is a real pass; `DNSKIT_FUZZ_SECS` ends it after that long instead of at the count. `DNSKIT_FUZZ_SEED` changes the run,
//! and `DNSKIT_FUZZ_ONLY=<n>` replays iteration `n` with its mutations printed.
//!
//! `tests/dnssec_corpus` holds mutated responses that were saved with their verdicts; `the_saved_corpus_replays` runs them in
//! every `cargo test`, and `regenerate_corpus` (ignored) writes them again. See `docs/fuzzing.md`.

#![cfg(feature = "dnssec")]
#![allow(
    clippy::too_many_lines,
    clippy::similar_names,
    reason = "a scenario table and a fuzz iteration are long by nature"
)]

#[path = "dnssec_common/mod.rs"]
mod common;
#[path = "dnssec_common/hostile.rs"]
mod hostile;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use common::capture::{CAPTURE_TIME, keys_of};
use common::name;
use dnskit::dnssec::{
    Dnskey, Ds, Nsec, Nsec3, Nsec3Param, Rrsig, TrustAnchors, Validated, ValidationError,
    canonical_rdata, root_anchors,
};
use dnskit::wire::{Message, Rdata, Type};
use hostile::{
    Net, Rng, Run, ask, base_seed, cname_chain, iterations, judge, mutate_response, only_iteration,
    outcome_word, to_hex, unsigned_answer, validator, workers,
};

#[derive(Clone, Copy)]
enum Anchor {
    None,
    Root,
    Ksk(&'static str, &'static str),
}

impl Anchor {
    fn build(self) -> TrustAnchors {
        match self {
            Self::None => TrustAnchors::new(),
            Self::Root => root_anchors(),
            Self::Ksk(zone, fixture) => {
                let mut anchors = TrustAnchors::new();
                let ksk = keys_of(fixture)
                    .into_iter()
                    .find(dnskit::dnssec::Dnskey::is_sep)
                    .unwrap();
                anchors.push_dnskey(name(zone), ksk);
                anchors
            }
        }
    }

    const fn anchored(self) -> bool {
        !matches!(self, Self::None)
    }
}

struct Scenario {
    name: &'static str,
    anchor: Anchor,
    qname: &'static str,
    qtype: Type,
    setup: fn(&mut Net),
}

fn nothing(_: &mut Net) {}

fn chain_of_three(net: &mut Net) {
    net.put(&cname_chain(3, Some("c3.example.test"), "c0.example.test"));
}

fn chain_cut_short(net: &mut Net) {
    net.put(&cname_chain(1, None, "c0.example.test"));
    net.put(&unsigned_answer(
        "c1.example.test",
        Rdata::A([192, 0, 2, 7].into()),
        Type::A,
    ));
}

const ROOT_NX: &str = "x7q9zz-nonexistent";

fn scenarios() -> Vec<Scenario> {
    use Anchor::{Ksk, Root};
    let s = |name, anchor, qname, qtype, setup| Scenario {
        name,
        anchor,
        qname,
        qtype,
        setup,
    };
    vec![
        s(
            "root chain, DNSKEY of example.com",
            Root,
            "example.com",
            dnskit::dnssec::types::DNSKEY,
            nothing as fn(&mut Net),
        ),
        s(
            "cloudflare A (ECDSA)",
            Ksk("cloudflare.com", "cloudflare_dnskey"),
            "cloudflare.com",
            Type::A,
            nothing,
        ),
        s(
            "verisign A (RSA)",
            Ksk("verisign.com", "verisign_dnskey"),
            "verisign.com",
            Type::A,
            nothing,
        ),
        s(
            "isc A",
            Ksk("isc.org", "isc_dnskey"),
            "isc.org",
            Type::A,
            nothing,
        ),
        s(
            "www.dnsviz.net CNAME",
            Ksk("dnsviz.net", "dnsviz_dnskey"),
            "www.dnsviz.net",
            Type::A,
            nothing,
        ),
        s(
            "dnsviz wildcard CNAME",
            Ksk("dnsviz.net", "dnsviz_dnskey"),
            "x7q9zz-nonexistent.dnsviz.net",
            Type::A,
            nothing,
        ),
        s(
            "isc NODATA (NSEC)",
            Ksk("isc.org", "isc_dnskey"),
            "isc.org",
            Type::HINFO,
            nothing,
        ),
        s(
            "isc NXDOMAIN (NSEC)",
            Ksk("isc.org", "isc_dnskey"),
            "x7q9zz-nonexistent.isc.org",
            Type::A,
            nothing,
        ),
        s(
            "debian NODATA (NSEC3)",
            Ksk("debian.org", "debian_dnskey"),
            "debian.org",
            Type::HINFO,
            nothing,
        ),
        s(
            "debian NXDOMAIN (NSEC3)",
            Ksk("debian.org", "debian_dnskey"),
            "x7q9zz-nonexistent.debian.org",
            Type::A,
            nothing,
        ),
        s(
            "com NXDOMAIN (NSEC3 Opt-Out)",
            Ksk("com", "com_dnskey"),
            "x7q9zz-nonexistent.com",
            Type::A,
            nothing,
        ),
        s("root NXDOMAIN (NSEC)", Root, ROOT_NX, Type::A, nothing),
        s(
            "ao DS (insecure delegation)",
            Root,
            "ao",
            dnskit::dnssec::types::DS,
            nothing,
        ),
        s(
            "google.com DS (Opt-Out)",
            Root,
            "google.com",
            dnskit::dnssec::types::DS,
            nothing,
        ),
        s(
            "dnssec-failed.org A (bogus chain)",
            Root,
            "dnssec-failed.org",
            Type::A,
            nothing,
        ),
        s(
            "unsigned CNAME chain",
            Anchor::None,
            "c0.example.test",
            Type::A,
            chain_of_three,
        ),
        s(
            "unsigned CNAME chain cut short",
            Anchor::None,
            "c0.example.test",
            Type::A,
            chain_cut_short,
        ),
    ]
}

/// What a scenario does when nothing is mutated.
struct Baseline {
    net: Net,
    result: Result<Validated, ValidationError>,
    /// The questions the validation asked, once each.
    asked: Vec<hostile::Key>,
}

fn baseline(s: &Scenario) -> Baseline {
    let mut net = Net::captured();
    (s.setup)(&mut net);
    let mut v = validator(s.anchor.build());
    let run = ask(&net, &mut v, s.qname, s.qtype, 1);
    let mut asked = Vec::new();
    for k in &run.asked {
        if !asked.contains(k) {
            asked.push(k.clone());
        }
    }
    Baseline {
        net,
        result: run.result.expect("the unmutated run ends"),
        asked,
    }
}

#[derive(Default)]
struct Stats {
    iterations: usize,
    skipped: usize,
    mutated_responses: usize,
    outcomes: BTreeMap<(String, &'static str), usize>,
    sends: usize,
    max_sends: usize,
    max_distinct: usize,
    max_elapsed: Duration,
    findings: Vec<Finding>,
}

struct Finding {
    iteration: usize,
    scenario: &'static str,
    what: String,
    mutations: Vec<String>,
    responses: Vec<(hostile::Key, String)>,
}

/// The responses that replace captured ones, by question.
type Responses = Vec<(hostile::Key, Vec<u8>)>;

/// The scenario's network with one or two of the responses it asks for mutated, what was done, and the new responses.
fn mutated_net(base: &Baseline, rng: &mut Rng) -> (Net, Vec<String>, Responses) {
    let mut net = base.net.clone();
    let mut log = Vec::new();
    let mut changed = Responses::new();
    let targets = if rng.chance(20) { 2 } else { 1 };
    for _ in 0..targets {
        let k = rng.pick(&base.asked).clone();
        let original = net.get(&k).cloned().unwrap_or_default();
        log.push(format!("response to {} type {}:", k.0, k.1));
        if let Some(bytes) = mutate_response(&original, rng, &mut log) {
            changed.push((k.clone(), bytes.clone()));
            net.put_for(k, bytes);
        }
    }
    (net, log, changed)
}

/// Every DNSSEC RDATA parser over every record of a response; a parse either succeeds or is refused.
fn parse_records(bytes: &[u8]) {
    let Ok(m) = Message::decode(bytes) else {
        return;
    };
    for r in m.answers.iter().chain(&m.authority).chain(&m.additional) {
        let _ = Rrsig::from_rdata(&r.rdata);
        if let Ok(key) = Dnskey::from_rdata(&r.rdata) {
            assert_eq!(Dnskey::from_bytes(&key.to_rdata()).as_ref(), Ok(&key));
            let _ = key.key_tag();
        }
        let _ = Ds::from_rdata(&r.rdata);
        if let Ok(nsec) = Nsec::from_rdata(&r.rdata) {
            let _ = nsec.types.types();
        }
        let _ = Nsec3::from_rdata(&r.rdata);
        let _ = Nsec3Param::from_rdata(&r.rdata);
        let _ = canonical_rdata(&r.rdata);
    }
}

/// One iteration. Returns what it saw, or a finding.
fn one(
    iteration: usize,
    seed: u64,
    scenarios: &[Scenario],
    bases: &[Baseline],
    verbose: bool,
) -> (Option<(usize, &'static str, Run)>, Vec<Finding>) {
    let idx = iteration % scenarios.len();
    let (scn, base) = (&scenarios[idx], &bases[idx]);
    let mut rng = Rng::new(seed.wrapping_add((iteration as u64).wrapping_mul(0x9E37_79B9)));
    let (mut net, log, changed) = mutated_net(base, &mut rng);
    if changed.is_empty() {
        return (None, Vec::new());
    }
    if rng.chance(6) {
        net.flood = 2;
    }
    let mut problems: Vec<String> = Vec::new();
    let mut report = |what: String| problems.push(what);
    if verbose {
        eprintln!("scenario: {}\nmutations: {log:#?}", scn.name);
        for (k, b) in &changed {
            eprintln!("{k:?}: {}", to_hex(b));
        }
    }
    // Warm caches first in one run in five; a poisoned cache is checked in another.
    let mode = rng.below(5);
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        for (_, bytes) in &changed {
            parse_records(bytes);
        }
        let mut v = validator(scn.anchor.build());
        if mode == 0 {
            let clean = ask(&base.net, &mut v, scn.qname, scn.qtype, 5);
            assert!(clean.result.is_some());
        }
        let name = common::name(scn.qname);
        let start = if mode == 0 {
            Duration::from_secs(400)
        } else {
            Duration::ZERO
        };
        let mut validation = v
            .validate(name, scn.qtype, start, CAPTURE_TIME + start.as_secs())
            .unwrap();
        let run = net.drive(
            &mut v,
            &mut validation,
            start,
            &mut Rng::new(iteration as u64),
        );
        // A mutated answer that was accepted must not change what a clean one gets afterwards.
        let after = (mode == 1).then(|| {
            let at = Duration::from_secs(400);
            let mut validation = v
                .validate(common::name(scn.qname), scn.qtype, at, CAPTURE_TIME + 400)
                .unwrap();
            base.net
                .drive(&mut v, &mut validation, at, &mut Rng::new(9))
        });
        (run, after)
    }));
    let (run, after) = match outcome {
        Ok(x) => x,
        Err(payload) => {
            let msg = payload
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| payload.downcast_ref::<&str>().map(|s| (*s).to_string()))
                .unwrap_or_default();
            return (
                None,
                findings_of(
                    iteration,
                    scn,
                    &log,
                    &changed,
                    vec![format!("PANIC: {msg}")],
                ),
            );
        }
    };
    match &run.result {
        None => report(format!("the validation did not end in {} sends", run.sends)),
        Some(result) => {
            if let Some(why) = judge(&base.result, result, scn.anchor.anchored()) {
                report(why);
            }
            if let Ok(v) = result {
                if v.queries > 64 {
                    report(format!(
                        "{} queries reported, over the budget of 64",
                        v.queries
                    ));
                }
            }
        }
    }
    if run.distinct > 64 {
        report(format!(
            "{} distinct questions asked, over the budget of 64",
            run.distinct
        ));
    }
    if run.elapsed > Duration::from_secs(10) {
        report(format!("took {:?}", run.elapsed));
    }
    if let (Some(after), Ok(base_ok)) = (&after, &base.result) {
        match after.result.as_ref() {
            Some(Ok(got)) => {
                if hostile::content(got) != hostile::content(base_ok)
                    || outcome_word(&Ok(got.clone())) != outcome_word(&Ok(base_ok.clone()))
                {
                    report(format!(
                        "a clean question after the mutated one got {:?} (unmutated: {:?})",
                        got.security, base_ok.security
                    ));
                }
            }
            other => report(format!(
                "a clean question after the mutated one got {other:?}"
            )),
        }
    }
    (
        Some((idx, scn.name, run)),
        findings_of(iteration, scn, &log, &changed, problems),
    )
}

fn findings_of(
    iteration: usize,
    scn: &Scenario,
    log: &[String],
    changed: &[(hostile::Key, Vec<u8>)],
    problems: Vec<String>,
) -> Vec<Finding> {
    problems
        .into_iter()
        .map(|what| Finding {
            iteration,
            scenario: scn.name,
            what,
            mutations: log.to_vec(),
            responses: changed
                .iter()
                .map(|(k, b)| (k.clone(), to_hex(b)))
                .collect(),
        })
        .collect()
}

#[test]
fn mutated_responses_never_validate_as_something_they_are_not() {
    let scenarios = scenarios();
    let bases: Vec<Baseline> = scenarios.iter().map(baseline).collect();
    let secs = std::env::var("DNSKIT_FUZZ_SECS")
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok());
    let total = iterations(if secs.is_some() { usize::MAX } else { 600 });
    let seed = base_seed(0x00D5_5EC5);
    let stats = Mutex::new(Stats::default());
    let only = only_iteration();
    let started = std::time::Instant::now();
    let threads = if only.is_some() { 1 } else { workers() };
    // The iteration each worker is on, for the watchdog.
    let running: Vec<Mutex<Option<(usize, std::time::Instant)>>> =
        (0..threads).map(|_| Mutex::new(None)).collect();
    let live = AtomicUsize::new(threads);
    std::thread::scope(|scope| {
        for (w, slot) in running.iter().enumerate() {
            let (scenarios, bases, stats) = (&scenarios, &bases, &stats);
            let live = &live;
            scope.spawn(move || {
                let mut i = w;
                while i < total && secs.is_none_or(|s| started.elapsed().as_secs() < s) {
                    if only.is_none_or(|o| o == i) {
                        *slot.lock().unwrap() = Some((i, std::time::Instant::now()));
                        let (seen, findings) = one(i, seed, scenarios, bases, only.is_some());
                        let mut st = stats.lock().unwrap();
                        st.iterations += 1;
                        match seen {
                            None => st.skipped += 1,
                            Some((_, name, run)) => {
                                st.mutated_responses += 1;
                                let word = run.result.as_ref().map_or("none", outcome_word);
                                *st.outcomes.entry((name.to_string(), word)).or_default() += 1;
                                st.sends += run.sends;
                                st.max_sends = st.max_sends.max(run.sends);
                                st.max_distinct = st.max_distinct.max(run.distinct);
                                st.max_elapsed = st.max_elapsed.max(run.elapsed);
                            }
                        }
                        st.findings.extend(findings);
                        *slot.lock().unwrap() = None;
                    }
                    i += threads;
                }
                live.fetch_sub(1, Ordering::Relaxed);
            });
        }
        // A validation that never returns cannot be stopped from outside: name it and end the process.
        scope.spawn(|| {
            while live.load(Ordering::Relaxed) > 0 {
                for slot in &running {
                    if let Some((i, began)) = *slot.lock().unwrap() {
                        if began.elapsed() > Duration::from_secs(60) {
                            eprintln!("HANG: DNSKIT_FUZZ_SEED={seed} DNSKIT_FUZZ_ONLY={i}");
                            std::process::exit(3);
                        }
                    }
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        });
    });
    let st = stats.into_inner().unwrap();
    eprintln!(
        "hostile fuzz: {} iterations ({} produced no mutation), seed {seed}, {} threads, {:?}; {} queries sent, at most {} \
         per validation ({} distinct), slowest validation {:?}",
        st.iterations,
        st.skipped,
        threads,
        started.elapsed(),
        st.sends,
        st.max_sends,
        st.max_distinct,
        st.max_elapsed
    );
    let words: BTreeSet<&str> = st.outcomes.keys().map(|k| k.1).collect();
    let mut by_word: BTreeMap<&str, usize> = BTreeMap::new();
    for ((_, w), n) in &st.outcomes {
        *by_word.entry(w).or_default() += n;
    }
    eprintln!("outcomes: {by_word:?}");
    if std::env::var("DNSKIT_FUZZ_DETAIL").is_ok() {
        for ((s, w), n) in &st.outcomes {
            eprintln!("  {s:40} {w:14} {n}");
        }
    }
    if !st.findings.is_empty() {
        // Group by what went wrong, in the first words, and show one of each.
        let mut groups: BTreeMap<String, Vec<&Finding>> = BTreeMap::new();
        for f in &st.findings {
            let head: String = f.what.chars().take(50).collect();
            groups
                .entry(format!("{} | {head}", f.scenario))
                .or_default()
                .push(f);
        }
        for (g, fs) in &groups {
            let f = fs[0];
            eprintln!(
                "\nFINDING class [{g}] x{}; first at iteration {}: {}\n  mutations: {:?}",
                fs.len(),
                f.iteration,
                f.what,
                f.mutations
            );
            if std::env::var("DNSKIT_FUZZ_HEX").is_ok() {
                for (k, h) in &f.responses {
                    eprintln!("  response to {k:?}: {h}");
                }
            }
        }
        panic!(
            "{} findings in {} classes; replay with DNSKIT_FUZZ_SEED={seed} DNSKIT_FUZZ_ONLY=<iteration>",
            st.findings.len(),
            groups.len()
        );
    }
    if total >= 200 && only.is_none() {
        // The mutations bite, and some change nothing that matters: a fuzzer whose runs all end the same way is not one.
        assert!(words.contains("bogus"), "{by_word:?}");
        assert!(words.contains("secure"), "{by_word:?}");
    }
}

#[test]
fn the_unmutated_scenarios_end_as_documented() {
    // The oracle is relative to these, so they are pinned: a scenario that silently turned Bogus would weaken it.
    let expected: BTreeMap<&str, Vec<&str>> = BTreeMap::from([
        ("root chain, DNSKEY of example.com", vec!["secure"]),
        ("cloudflare A (ECDSA)", vec!["secure"]),
        ("verisign A (RSA)", vec!["secure"]),
        ("isc A", vec!["secure"]),
        ("www.dnsviz.net CNAME", vec!["secure"]),
        ("dnsviz wildcard CNAME", vec!["secure"]),
        ("isc NODATA (NSEC)", vec!["secure"]),
        ("isc NXDOMAIN (NSEC)", vec!["secure"]),
        ("debian NODATA (NSEC3)", vec!["secure"]),
        ("debian NXDOMAIN (NSEC3)", vec!["secure"]),
        ("com NXDOMAIN (NSEC3 Opt-Out)", vec!["insecure"]),
        ("root NXDOMAIN (NSEC)", vec!["secure"]),
        ("ao DS (insecure delegation)", vec!["secure"]),
        ("google.com DS (Opt-Out)", vec!["insecure"]),
        ("dnssec-failed.org A (bogus chain)", vec!["bogus"]),
        ("unsigned CNAME chain", vec!["insecure"]),
        ("unsigned CNAME chain cut short", vec!["insecure"]),
    ]);
    let mut wrong = Vec::new();
    for s in scenarios() {
        let b = baseline(&s);
        assert_ne!(b.asked.len(), 0);
        if !expected[s.name].contains(&outcome_word(&b.result)) {
            wrong.push(format!(
                "{}: {:?}",
                s.name,
                b.result.as_ref().map(|v| (&v.security, v.kind))
            ));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
fn the_oracle_can_fail() {
    // A fuzzer that cannot report is not one: feed the oracle altered results.
    let scenarios = scenarios();
    let base = baseline(&scenarios[1]);
    let good = base.result.clone();
    assert_eq!(judge(&good, &good, true), None);
    // Other records, still Secure.
    let mut forged = good.clone().unwrap();
    forged.records[0].rdata = Rdata::A([192, 0, 2, 66].into());
    assert!(judge(&good, &Ok(forged.clone()), true).is_some());
    // Records dropped.
    let mut fewer = good.clone().unwrap();
    fewer.records.pop();
    assert!(judge(&good, &Ok(fewer), true).is_some());
    // A different kind.
    let mut kind = good.clone().unwrap();
    kind.kind = dnskit::dnssec::AnswerKind::NxDomain;
    assert!(judge(&good, &Ok(kind), true).is_some());
    // A downgrade, and an error that became an answer.
    let mut down = good.clone().unwrap();
    down.security =
        dnskit::dnssec::Security::Insecure(dnskit::dnssec::InsecureReason::NoTrustAnchor);
    assert!(judge(&good, &Ok(down), true).is_some());
    assert!(judge(&good, &Ok(forged.clone()), false).is_some());
    let err = Err(ValidationError::Bogus(
        dnskit::dnssec::BogusReason::CnameLoop,
    ));
    assert!(judge(&err, &good, true).is_some());
    // What does not change the answer passes: a TTL, the case of an owner.
    let mut same = good.clone().unwrap();
    same.records[0].ttl = dnskit::wire::Ttl::from_wire(1);
    same.records[0].name = common::name("CloudFlare.com");
    assert_eq!(judge(&good, &Ok(same), true), None);
}

#[test]
fn a_failing_case_replays_the_same_way() {
    // The generator and the mutations are deterministic: the same seed and iteration give the same mutated bytes.
    let net = Net::captured();
    let original = net.answer_for("cloudflare.com", Type::A);
    let make = || {
        let mut rng = Rng::new(7);
        let mut log = Vec::new();
        let mut out = Vec::new();
        for _ in 0..50 {
            out.push(mutate_response(&original, &mut rng, &mut log));
        }
        (out, log)
    };
    assert_eq!(make(), make());
    let (out, _) = make();
    assert!(out.iter().flatten().any(|b| *b != original));
}

// ---------------------------------------------------------------------------------------------------------------
// The saved corpus.
//
// A file of `tests/dnssec_corpus` is lines: `scenario <name>`, `expect <verdict>`, and one `response <name> <type> <hex>` for
// each response that replaces the captured one. `by-hand/` below it holds cases added by hand, which regeneration leaves
// alone. `MANIFEST` lists every case with its number of responses, so that a missing file or line fails the run.

fn corpus_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/dnssec_corpus")
}

/// The security or error of a result, with the reason's variant: `Secure`, `Insecure OptOut`, `Bogus Expired`. What
/// regeneration picks cases by.
fn outcome(r: &Result<Validated, ValidationError>) -> String {
    let debug = match r {
        Ok(v) => format!("{:?}", v.security),
        Err(e) => format!("{e:?}"),
    };
    let words: Vec<&str> = debug
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|w| !w.is_empty())
        .take(2)
        .collect();
    words.join(" ")
}

/// What a case records: for an answer its security, kind, number of records, how long it may be kept and the queries it
/// took; for an error all of it; and the distinct questions asked and messages sent.
fn verdict(run: &Run) -> String {
    let result = match run.result.as_ref().expect("the validation ends") {
        Ok(v) => format!(
            "{} {:?} records={} ttl={} queries={}",
            outcome(&Ok(v.clone())),
            v.kind,
            v.records.len(),
            v.ttl_cap,
            v.queries
        ),
        Err(e) => format!("{e:?}"),
    };
    format!("{result} asked={} sends={}", run.distinct, run.sends)
}

/// One saved case: a fresh validator, no junk, the captured network with these responses.
fn replay(scn: &Scenario, base: &Baseline, responses: &[(hostile::Key, Vec<u8>)]) -> Run {
    let mut net = base.net.clone();
    for (k, bytes) in responses {
        parse_records(bytes);
        net.put_for(k.clone(), bytes.clone());
    }
    let mut v = validator(scn.anchor.build());
    let run = ask(&net, &mut v, scn.qname, scn.qtype, 1);
    assert!(run.distinct <= 64, "{}: over the query budget", scn.name);
    run
}

/// The cases in the corpus, generated and hand-added, by their path below it.
fn cases(dir: &Path) -> Vec<(String, PathBuf)> {
    let mut out = Vec::new();
    for sub in ["", "by-hand/"] {
        let entries = match fs::read_dir(dir.join(sub)) {
            Ok(entries) => entries,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => panic!("corpus/{sub}: {e}"),
        };
        for path in entries.map(|e| e.unwrap().path()) {
            if path.extension().is_some_and(|e| e == "case") {
                let name = path.file_name().unwrap().to_string_lossy();
                out.push((format!("{sub}{name}"), path));
            }
        }
    }
    out.sort();
    out
}

/// The `MANIFEST` line of a case.
fn manifest_line(name: &str, text: &str) -> String {
    let responses = text.lines().filter(|l| l.starts_with("response ")).count();
    format!("{name} responses={responses}")
}

#[test]
fn the_saved_corpus_replays() {
    let scenarios = scenarios();
    let bases: Vec<Baseline> = scenarios.iter().map(baseline).collect();
    let manifest = fs::read_to_string(corpus_dir().join("MANIFEST")).expect("corpus/MANIFEST");
    let listed: BTreeSet<String> = manifest.lines().map(str::to_string).collect();
    let found: BTreeSet<String> = cases(&corpus_dir())
        .iter()
        .map(|(name, path)| manifest_line(name, &fs::read_to_string(path).unwrap()))
        .collect();
    let missing: Vec<_> = listed.difference(&found).collect();
    let unlisted: Vec<_> = found.difference(&listed).collect();
    assert!(
        missing.is_empty() && unlisted.is_empty(),
        "corpus/MANIFEST: listed and not there {missing:#?}, there and not listed {unlisted:#?}"
    );
    let mut covered = BTreeSet::new();
    let mut wrong = Vec::new();
    for (_, path) in &cases(&corpus_dir()) {
        let text = fs::read_to_string(path).unwrap();
        let (mut name, mut expect, mut responses) = ("", "", Vec::new());
        for line in text.lines() {
            match line.split_once(' ').unwrap_or((line, "")) {
                ("scenario", rest) => name = rest,
                ("expect", rest) => expect = rest,
                ("response", rest) => {
                    let f: Vec<&str> = rest.split(' ').collect();
                    let k = (f[0].to_string(), f[1].parse().unwrap());
                    responses.push((k, common::hex(f[2])));
                }
                _ => panic!("{}: {line}", path.display()),
            }
        }
        assert!(!responses.is_empty(), "{}: no response", path.display());
        let i = scenarios.iter().position(|s| s.name == name).unwrap();
        covered.insert(i);
        let run = replay(&scenarios[i], &bases[i], &responses);
        let got = verdict(&run);
        if got != expect {
            wrong.push(format!("{}: expected {expect}, got {got}", path.display()));
        }
        let result = run.result.expect("the validation ends");
        if let Some(why) = judge(&bases[i].result, &result, scenarios[i].anchor.anchored()) {
            wrong.push(format!("{}: {why}", path.display()));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    assert_eq!(covered.len(), scenarios.len(), "a scenario has no case");
}

/// Write the corpus into `DNSKIT_FUZZ_SAVE`: the first mutant that gives each scenario each verdict, and the first that
/// makes each kind of mutation. A mutant the oracle objects to is not saved. The `.case` files there are removed first,
/// those under `by-hand/` are kept, and `MANIFEST` lists both. Deterministic.
#[test]
#[ignore = "writes the corpus; run by hand with DNSKIT_FUZZ_SAVE"]
fn regenerate_corpus() {
    let dir = PathBuf::from(std::env::var("DNSKIT_FUZZ_SAVE").expect("DNSKIT_FUZZ_SAVE"));
    fs::create_dir_all(&dir).unwrap();
    for (name, path) in cases(&dir) {
        if !name.starts_with("by-hand/") {
            fs::remove_file(path).unwrap();
        }
    }
    let scenarios = scenarios();
    let bases: Vec<Baseline> = scenarios.iter().map(baseline).collect();
    let mut by_scenario = BTreeSet::new();
    let mut by_mutation = BTreeSet::new();
    let mut numbers = vec![0usize; scenarios.len()];
    for i in 0..60_000usize {
        let idx = i % scenarios.len();
        let (scn, base) = (&scenarios[idx], &bases[idx]);
        let mut rng = Rng::new(0x0C0F_F0C0 + i as u64);
        let (_, log, changed) = mutated_net(base, &mut rng);
        if changed.is_empty() || changed.iter().map(|c| c.1.len()).sum::<usize>() > 2048 {
            continue;
        }
        let run = replay(scn, base, &changed);
        // A mutant the oracle objects to counts for nothing: the next one with its outcome is still wanted.
        let got = run.result.as_ref().expect("the validation ends");
        if judge(&base.result, got, scn.anchor.anchored()).is_some() {
            continue;
        }
        let word = outcome(got);
        let kind: String = log
            .get(1)
            .map(|l| l.chars().filter(char::is_ascii_alphabetic).collect())
            .unwrap_or_default();
        let new_for_scenario = by_scenario.insert((idx, word));
        let new_for_mutation = by_mutation.insert(kind);
        if !(new_for_scenario || new_for_mutation) {
            continue;
        }
        let mut text = format!("scenario {}\nexpect {}\n", scn.name, verdict(&run));
        for ((name, qtype), bytes) in &changed {
            let _ = writeln!(text, "response {name} {qtype} {}", to_hex(bytes));
        }
        let slug: String = scn
            .name
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() {
                    c.to_ascii_lowercase()
                } else {
                    '-'
                }
            })
            .collect();
        let file = format!("{}-{:03}.case", slug.trim_end_matches('-'), numbers[idx]);
        fs::write(dir.join(file), text).unwrap();
        numbers[idx] += 1;
    }
    let mut manifest = String::new();
    for (name, path) in cases(&dir) {
        let text = fs::read_to_string(path).unwrap();
        let _ = writeln!(manifest, "{}", manifest_line(&name, &text));
    }
    fs::write(dir.join("MANIFEST"), manifest).unwrap();
}
