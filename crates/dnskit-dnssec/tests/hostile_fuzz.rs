//! A deterministic mutation fuzzer for the whole validator (stage 5 of `docs/dnssec-design.md`).
//!
//! Each scenario is a validation over the scripted network of the captured responses. An iteration copies the network,
//! mutates one or two of the responses the validation asked for (byte flips, truncation, duplicated, removed,
//! reordered and moved records, edited TTLs, RRSIG fields, NSEC and NSEC3 fields, stripped DNSSEC records), and runs
//! the validation. It must not panic, must end within the query budget and in bounded time, and must not be Secure
//! unless the answer is what the unmutated Secure answer was. See `tests/common/hostile.rs` for the oracle.
//!
//! The default run is a few hundred iterations. `DNSKIT_FUZZ_ITERS=50000 cargo test --release --test hostile_fuzz`
//! is a real pass. `DNSKIT_FUZZ_SEED` changes the run, and `DNSKIT_FUZZ_ONLY=<n>` replays iteration `n` with its mutations
//! printed.

#![allow(
    clippy::too_many_lines,
    clippy::similar_names,
    reason = "a scenario table and a fuzz iteration are long by nature"
)]

mod common;
#[path = "common/hostile.rs"]
mod hostile;

use std::collections::{BTreeMap, BTreeSet};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Mutex;
use std::time::Duration;

use common::capture::{CAPTURE_TIME, keys_of};
use common::name;
use dnskit::wire::{Rdata, Type};
use dnskit_dnssec::{TrustAnchors, Validated, ValidationError, root_anchors};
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
                    .find(dnskit_dnssec::Dnskey::is_sep)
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
            dnskit_dnssec::types::DNSKEY,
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
            dnskit_dnssec::types::DS,
            nothing,
        ),
        s(
            "google.com DS (Opt-Out)",
            Root,
            "google.com",
            dnskit_dnssec::types::DS,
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

/// One iteration. Returns what it saw, or a finding.
fn one(
    iteration: usize,
    seed: u64,
    scenarios: &[Scenario],
    bases: &[Baseline],
    verbose: bool,
    strict: bool,
) -> (Option<(usize, &'static str, Run)>, Vec<Finding>) {
    let idx = iteration % scenarios.len();
    let (scn, base) = (&scenarios[idx], &bases[idx]);
    let mut rng = Rng::new(seed.wrapping_add((iteration as u64).wrapping_mul(0x9E37_79B9)));
    let mut net = base.net.clone();
    let mut log = Vec::new();
    let mut changed: Vec<(hostile::Key, String)> = Vec::new();
    let targets = if rng.chance(20) { 2 } else { 1 };
    for _ in 0..targets {
        let k = rng.pick(&base.asked).clone();
        let original = net.get(&k).cloned().unwrap_or_default();
        log.push(format!("response to {} type {}:", k.0, k.1));
        if let Some(bytes) = mutate_response(&original, &mut rng, &mut log) {
            changed.push((k.clone(), to_hex(&bytes)));
            net.put_for(k, bytes);
        }
    }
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
        for (k, h) in &changed {
            eprintln!("{k:?}: {h}");
        }
    }
    // Warm caches first in one run in five; a poisoned cache is checked in another.
    let mode = rng.below(5);
    let outcome = catch_unwind(AssertUnwindSafe(|| {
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
                // Defect 1 (see `a_signer_above_the_anchor_is_bogus_not_insecure`): with an anchor below the root, a
                // signer or zone owner above it ends as Insecure(NoTrustAnchor). Left out of the default run so the rest
                // of the fuzzing is not drowned in it; `strict` puts it back.
                let known = matches!(
                    result,
                    Ok(v) if v.security
                        == dnskit_dnssec::Security::Insecure(dnskit_dnssec::InsecureReason::NoTrustAnchor)
                ) && !matches!(scn.anchor, Anchor::Root)
                    && why.starts_with("downgrade");
                if strict || !known {
                    report(why);
                }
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
    // Defect 2 (`a_duplicated_dnskey_poisons_the_zone_cache`): a duplicated record in a validly signed DNSKEY set is kept
    // in the cache and trips the key-tag limit of every later question. Left out of the default run unless strict.
    let duplicated = log.iter().any(|l| l.starts_with("duplicate record"));
    if let (Some(after), Ok(base_ok), true) = (&after, &base.result, strict || !duplicated) {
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
    changed: &[(hostile::Key, String)],
    problems: Vec<String>,
) -> Vec<Finding> {
    problems
        .into_iter()
        .map(|what| Finding {
            iteration,
            scenario: scn.name,
            what,
            mutations: log.to_vec(),
            responses: changed.to_vec(),
        })
        .collect()
}

#[test]
fn mutated_responses_never_validate_as_something_they_are_not() {
    let scenarios = scenarios();
    let bases: Vec<Baseline> = scenarios.iter().map(baseline).collect();
    let total = iterations(600);
    let seed = base_seed(0x00D5_5EC5);
    let stats = Mutex::new(Stats::default());
    let only = only_iteration();
    let strict = std::env::var("DNSKIT_FUZZ_STRICT").is_ok();
    let started = std::time::Instant::now();
    let threads = if only.is_some() { 1 } else { workers() };
    std::thread::scope(|scope| {
        for w in 0..threads {
            let (scenarios, bases, stats) = (&scenarios, &bases, &stats);
            scope.spawn(move || {
                let mut i = w;
                while i < total {
                    if only.is_none_or(|o| o == i) {
                        let (seen, findings) =
                            one(i, seed, scenarios, bases, only.is_some(), strict);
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
                    }
                    i += threads;
                }
            });
        }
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
        // A DS question answered at an insecure delegation is Bogus today (see hostile_limits.rs, the ignored BUG test).
        ("ao DS (insecure delegation)", vec!["secure", "bogus"]),
        ("google.com DS (Opt-Out)", vec!["insecure", "bogus"]),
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
    kind.kind = dnskit_dnssec::AnswerKind::NxDomain;
    assert!(judge(&good, &Ok(kind), true).is_some());
    // A downgrade, and an error that became an answer.
    let mut down = good.clone().unwrap();
    down.security = dnskit_dnssec::Security::Insecure(dnskit_dnssec::InsecureReason::NoTrustAnchor);
    assert!(judge(&good, &Ok(down), true).is_some());
    assert!(judge(&good, &Ok(forged.clone()), false).is_some());
    let err = Err(ValidationError::Bogus(
        dnskit_dnssec::BogusReason::CnameLoop,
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
