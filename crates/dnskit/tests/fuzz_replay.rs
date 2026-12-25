//! The saved corpus of `tests/corpus` and the long seeded run that mutates it (`docs/fuzzing.md`).
//!
//! `the_saved_corpus_replays` runs in every `cargo test`: each file goes through the invariants of
//! `examples/fuzz_stdin.rs` and must still get the verdict its name records. A file is `<mode>/<verdict>--<n>.bin`;
//! `by-hand/<mode>/` holds inputs added by hand, which regeneration leaves alone. `MANIFEST` lists every file, so that
//! one that goes missing fails the run.
//!
//! `long_seeded_run` is ignored by default. `regenerate_corpus` writes the corpus again.

mod common;
#[path = "../examples/fuzz_stdin.rs"]
#[allow(dead_code)] // the example's `main` and seed writer are only partly used here
mod harness;

use common::{XorShift, fixtures, mutate};
use dnskit::client::Response;
use dnskit::server::{Reply, RequestContext};
use dnskit::stream::Reassembler;
use dnskit::wire::{Class, Edns, EncodeOptions, Message, Name, Question, Type};
use dnskit::zone::text;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// The directories of the corpus.
const KINDS: &[&str] = &["wire", "stream", "responder", "client", "zone-text"];

/// What the long run drives, and the corpus directory each takes its inputs from.
const TARGETS: &[(&str, &str)] = &[
    ("wire", "wire"),
    ("stream", "stream"),
    ("responder-udp", "responder"),
    ("responder-tcp", "responder"),
    ("client", "client"),
    ("zone-text", "zone-text"),
];

fn corpus_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/corpus")
}

/// The directory of hand-added inputs, laid out like the corpus itself.
const BY_HAND: &str = "by-hand";

/// The files of one directory of the corpus, by name; none when the directory is not there.
fn files_in(dir: &Path) -> Vec<(String, Vec<u8>)> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Vec::new(),
        Err(e) => panic!("{}: {e}", dir.display()),
    };
    let mut out: Vec<_> = entries
        .map(|e| {
            let path = e.unwrap().path();
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            (name, fs::read(&path).unwrap())
        })
        .collect();
    out.sort();
    out
}

/// The inputs of one kind, generated and hand-added, by their path below the corpus.
fn load(root: &Path, kind: &str) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    for sub in [kind.to_owned(), format!("{BY_HAND}/{kind}")] {
        for (name, data) in files_in(&root.join(&sub)) {
            out.push((format!("{sub}/{name}"), data));
        }
    }
    out
}

/// The name of an enum variant, from its `Debug` form.
fn variant(x: &impl std::fmt::Debug) -> String {
    format!("{x:?}")
        .chars()
        .take_while(char::is_ascii_alphanumeric)
        .collect()
}

/// What the library says about an input, in a word: what regeneration picks mutants by.
fn outcome(kind: &str, data: &[u8]) -> String {
    match kind {
        "wire" => Message::decode(data).map_or_else(|e| variant(&e), |_| "ok".into()),
        "client" => Response::parse(data).map_or_else(|e| variant(&e), |_| "ok".into()),
        "zone-text" => text::parse(data).map_or_else(|e| variant(&e.kind), |_| "ok".into()),
        "stream" => {
            let Some((head, mut body)) = data.split_at_checked(5) else {
                return "short".into();
            };
            let mut re = Reassembler::new([64, 512, 65_535][usize::from(head[0]) % 3]);
            let mut messages = 0;
            loop {
                match re.next_message(&mut body) {
                    Ok(Some(_)) => messages += 1,
                    Ok(None) => break format!("ok{}", messages.min(3)),
                    Err(e) => break variant(&e),
                }
            }
        }
        _ => match harness::responder().handle(data, &RequestContext::udp()) {
            Reply::Drop(why) => format!("drop{}", variant(&why)),
            Reply::Send(b) => {
                let tc = if b[2] & 0x02 == 0 { "" } else { "tc" };
                format!("rcode{}{tc}", b[3] & 0x0f)
            }
        },
    }
}

/// The response code with the OPT record's bits, the AA and TC flags, and the records in each section.
fn shape(m: &Message) -> String {
    let flag = |set: bool, word: &'static str| if set { word } else { "" };
    format!(
        "rcode{}{}{}-qd{}an{}ns{}ar{}",
        m.rcode().0,
        flag(m.header.aa, "-aa"),
        flag(m.header.tc, "-tc"),
        m.questions.len(),
        m.answers.len(),
        m.authority.len(),
        m.additional.len()
    )
}

/// What the library says about an input, as recorded in its file name: [`outcome`] and what a success holds.
fn verdict(kind: &str, data: &[u8]) -> String {
    let word = outcome(kind, data);
    match kind {
        "wire" => Message::decode(data).map_or(word, |m| format!("ok-{}", shape(&m))),
        "client" => Response::parse(data).map_or(word, |r| {
            format!(
                "ok-{}-{}-cname{}addr{}",
                shape(&r.message),
                variant(&r.chain),
                r.cname_chain.len(),
                r.addresses.len()
            )
        }),
        "zone-text" => text::parse(data).map_or(word, |zone| {
            let records: usize = zone
                .nodes()
                .flat_map(dnskit::zone::Node::rrsets)
                .map(|set| set.rdata().len())
                .sum();
            format!("ok-nodes{}records{records}", zone.nodes().count())
        }),
        "stream" => {
            let Some((head, mut body)) = data.split_at_checked(5) else {
                return word;
            };
            let mut re = Reassembler::new([64, 512, 65_535][usize::from(head[0]) % 3]);
            let (mut messages, mut octets) = (0, 0);
            while let Ok(Some(m)) = re.next_message(&mut body) {
                messages += 1;
                octets += m.len();
            }
            format!("{word}-messages{messages}octets{octets}")
        }
        _ => {
            let r = harness::responder();
            let said = |ctx: RequestContext| match r.handle(data, &ctx) {
                Reply::Drop(why) => format!("drop{}", variant(&why)),
                Reply::Send(b) => shape(&Message::decode(&b).expect("a reply decodes")),
            };
            let udp = said(RequestContext::udp());
            let tcp = said(RequestContext::tcp());
            if tcp == udp {
                udp
            } else {
                format!("{udp}-tcp-{tcp}")
            }
        }
    }
}

fn run(target: &str, data: &[u8]) {
    harness::run_mode(target, data);
}

#[test]
fn the_saved_corpus_replays() {
    let started = Instant::now();
    let root = corpus_dir();
    let manifest = fs::read_to_string(root.join("MANIFEST")).expect("corpus/MANIFEST");
    let listed: BTreeSet<&str> = manifest.lines().collect();
    let found: BTreeSet<String> = KINDS
        .iter()
        .flat_map(|kind| load(&root, kind))
        .map(|f| f.0)
        .collect();
    let found: BTreeSet<&str> = found.iter().map(String::as_str).collect();
    let missing: Vec<_> = listed.difference(&found).collect();
    let unlisted: Vec<_> = found.difference(&listed).collect();
    assert!(
        missing.is_empty() && unlisted.is_empty(),
        "corpus/MANIFEST: listed and missing {missing:#?}, present and not listed {unlisted:#?}"
    );
    for &(target, kind) in TARGETS {
        let files = load(&root, kind);
        assert!(files.len() >= 8, "corpus/{kind} has {} files", files.len());
        for (path, data) in files {
            let name = path.rsplit('/').next().unwrap();
            let expected = name.split("--").next().unwrap();
            assert_eq!(verdict(kind, &data), expected, "corpus/{path}");
            let ran = catch_unwind(|| run(target, &data));
            assert!(ran.is_ok(), "corpus/{path} fails as {target}");
        }
    }
    let elapsed = started.elapsed();
    assert!(elapsed < Duration::from_secs(60), "took {elapsed:?}");
}

// --- regeneration --------------------------------------------------------------------------------------------

const SEED: u64 = 0x0c0f_f0c0_2026_1225;

/// Zone texts written to reach the loader's constructs and refusals; mutants of them fill in the rest.
const ZONES: &[&str] = &[
    "$ORIGIN x.test.\n$TTL 60\n@ SOA ns h ( 1 2 3 4 5 )\n@ NS ns\nns A 192.0.2.1\n",
    "$ORIGIN w.test.\n$TTL 1h\n@ IN SOA ns h (\n 1 ; serial\n 2h 3m 4w 5d )\n@ NS ns\n* TXT \"any\"\n*.sub 5 A 192.0.2.2\nsub.sub AAAA ::1\nns A 192.0.2.1\n",
    "$ORIGIN d.test.\n$TTL 60\n@ SOA ns h 1 2 3 4 5\n@ NS ns.child\nchild NS ns.child\nns.child A 192.0.2.3\ngrand.child NS elsewhere.\n",
    "$ORIGIN c.test.\n$TTL 60\n@ SOA ns h 1 2 3 4 5\n@ NS ns\nns A 192.0.2.1\na CNAME b\nb CNAME a\nc CNAME ns\n*.d CNAME c\ne CNAME x.d\n",
    "$ORIGIN e.test.\n$TTL 60\n@ SOA ns h 1 2 3 4 5\n@ NS ns\nns A 192.0.2.1\n\\000\\. A 192.0.2.4\na\\ b TXT a\\;b \"c\\\"d\" ; comment\nu TYPE65280 \\# 3 010203\n_s._tcp SRV 1 2 3 ns\n@ MX 0 .\n",
    "$ORIGIN bad.test.\n$TTL 60\n$INCLUDE other.zone\n",
    "$ORIGIN bad.test.\n$TTL 60\n@ SOA ns h ( 1 2 3 4 5\n",
    "$ORIGIN bad.test.\n$TTL 60\n@ SOA ns h 1 2 3 4 5\n@ NS ns\nd DNAME e.test.\n",
    "@ A 192.0.2.1\n",
];

/// Requests the harness's seeds do not make: zone transfers, which are refused, and an EDNS version that is not spoken.
fn extra_requests() -> Vec<Vec<u8>> {
    let name = Name::from_dotted("lab.test").unwrap();
    let ask = |qtype: Type, version: Option<u8>| {
        let additional = version
            .map(|version| {
                Edns {
                    udp_payload: 1232,
                    extended_rcode: 0,
                    version,
                    flags: 0,
                    options: Vec::new(),
                }
                .to_record()
            })
            .into_iter()
            .collect();
        let message = Message {
            questions: vec![Question {
                name: name.clone(),
                qtype,
                qclass: Class::IN,
            }],
            additional,
            ..Message::default()
        };
        message.encode(&EncodeOptions::default()).unwrap().bytes
    };
    vec![
        ask(Type::AXFR, None),
        ask(Type::IXFR, Some(0)),
        ask(Type::SOA, Some(1)),
    ]
}

/// Put the unmutated inputs, up to three for each verdict, then mutants until each outcome has two files.
fn select(dir: &Path, kind: &str, seeds: &[Vec<u8>]) {
    let dir = dir.join(kind);
    fs::create_dir_all(&dir).unwrap();
    for (name, _) in files_in(&dir) {
        if Path::new(&name).extension().is_some_and(|e| e == "bin") {
            fs::remove_file(dir.join(name)).unwrap();
        }
    }
    let mut outcomes: BTreeMap<String, usize> = BTreeMap::new();
    let mut verdicts: BTreeMap<String, usize> = BTreeMap::new();
    let mut add = |data: &[u8], seed: bool| {
        if data.len() > 4096 {
            return;
        }
        let kept = outcomes.entry(outcome(kind, data)).or_default();
        if !seed && *kept >= 2 {
            return;
        }
        let word = verdict(kind, data);
        let n = verdicts.entry(word.clone()).or_default();
        if seed && *n >= 3 {
            return;
        }
        fs::write(dir.join(format!("{word}--{n}.bin")), data).unwrap();
        *n += 1;
        *kept += 1;
    };
    for s in seeds {
        add(s, true);
    }
    let mut rng = XorShift::new(SEED);
    for i in 0..200_000 {
        let mut data = seeds[i % seeds.len()].clone();
        for _ in 0..=rng.below(3) {
            mutate_for(kind, &mut data, seeds, &mut rng);
        }
        add(&data, false);
    }
}

/// Write the corpus into `DNSKIT_FUZZ_SAVE` (`crates/dnskit/tests/corpus` to replace it): the generated files there
/// are removed first, those under `by-hand/` are kept, and `MANIFEST` lists both. Deterministic: the same library gives
/// the same files.
#[test]
#[ignore = "writes the corpus; run by hand with DNSKIT_FUZZ_SAVE"]
fn regenerate_corpus() {
    let dir = PathBuf::from(std::env::var("DNSKIT_FUZZ_SAVE").expect("DNSKIT_FUZZ_SAVE"));
    let tmp = dir.join("seed-tmp");
    fs::create_dir_all(&tmp).unwrap();
    harness::seed_corpus(&tmp).unwrap();
    let seeds =
        |sub: &str| -> Vec<Vec<u8>> { files_in(&tmp.join(sub)).into_iter().map(|f| f.1).collect() };
    for &kind in KINDS {
        let mut s = seeds(kind);
        match kind {
            "wire" | "client" => s.extend(fixtures()),
            "responder" => s.extend(extra_requests()),
            "zone-text" => s.extend(ZONES.iter().map(|z| z.as_bytes().to_vec())),
            _ => {}
        }
        select(&dir, kind, &s);
    }
    fs::remove_dir_all(&tmp).unwrap();
    let mut manifest: Vec<String> = KINDS
        .iter()
        .flat_map(|kind| load(&dir, kind))
        .map(|f| f.0 + "\n")
        .collect();
    manifest.sort();
    fs::write(dir.join("MANIFEST"), manifest.concat()).unwrap();
}

// --- the long run --------------------------------------------------------------------------------------------

/// Master-file fragments that a byte flip is unlikely to make.
const WORDS: &[&str] = &[
    "$ORIGIN",
    "$TTL",
    "$INCLUDE",
    "$GENERATE",
    "@",
    "*",
    "(",
    ")",
    "\"",
    "\\",
    "\\#",
    "\\255",
    "\\256",
    ";",
    ".",
    "..",
    "IN",
    "CH",
    "CLASS1",
    "CLASS65535",
    "TYPE1",
    "TYPE41",
    "TYPE65535",
    "A",
    "AAAA",
    "NS",
    "SOA",
    "CNAME",
    "DNAME",
    "MX",
    "TXT",
    "SRV",
    "TLSA",
    "PTR",
    "OPT",
    "0",
    "4294967295",
    "4294967296",
    "99999999w",
    "ffff::",
    "1.2.3",
    "_",
    "\r",
    "\t",
    "\n",
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.",
];

fn lines(data: &[u8]) -> Vec<Vec<u8>> {
    data.split_inclusive(|&b| b == b'\n')
        .map(<[u8]>::to_vec)
        .collect()
}

/// One mutation: an octet edit, a splice with another input, or for zone text a line or word edit.
fn mutate_for(kind: &str, data: &mut Vec<u8>, seeds: &[Vec<u8>], rng: &mut XorShift) {
    let other = &seeds[rng.below(seeds.len())];
    match rng.below(10) {
        0 => {
            let cut = rng.below(data.len() + 1);
            data.truncate(cut);
            data.extend_from_slice(&other[rng.below(other.len() + 1)..]);
        }
        1..=6 if kind == "zone-text" => {
            let mut l = lines(data);
            let at = rng.below(l.len() + 1);
            match rng.below(5) {
                0 if at < l.len() => {
                    l.remove(at);
                }
                1 if at < l.len() => {
                    let copy = l[at].clone();
                    for _ in 0..=rng.below(4) {
                        l.insert(at, copy.clone());
                    }
                }
                2 => {
                    let from = lines(other);
                    if !from.is_empty() {
                        l.insert(at, from[rng.below(from.len())].clone());
                    }
                }
                _ => {
                    if at < l.len() {
                        let i = rng.below(l[at].len() + 1);
                        let word = WORDS[rng.below(WORDS.len())];
                        l[at].splice(i..i, format!(" {word} ").into_bytes());
                    }
                }
            }
            *data = l.concat();
        }
        _ => mutate(data, rng),
    }
    data.truncate(1 << 16);
}

fn env(name: &str) -> Option<u64> {
    std::env::var(name).ok().and_then(|s| s.trim().parse().ok())
}

/// The input a worker is on: when it began, its target and its octets.
type Running = Mutex<Option<(Instant, usize, Vec<u8>)>>;

/// Mutants of the saved corpus through every target until `DNSKIT_FUZZ_SECS` (default 60) is spent, on
/// `DNSKIT_FUZZ_THREADS` threads (default at most 8), from `DNSKIT_FUZZ_SEED`. A panic or an input that takes over 30 s
/// is written to `DNSKIT_FUZZ_OUT` (default the temporary directory) and fails the run.
#[test]
#[ignore = "long; see docs/fuzzing.md"]
fn long_seeded_run() {
    let secs = env("DNSKIT_FUZZ_SECS").unwrap_or(60);
    let seed = env("DNSKIT_FUZZ_SEED").unwrap_or(SEED);
    let threads = env("DNSKIT_FUZZ_THREADS").map_or_else(
        || std::thread::available_parallelism().map_or(1, |n| n.get().min(8)),
        |n| usize::try_from(n).unwrap().max(1),
    );
    let out = std::env::var("DNSKIT_FUZZ_OUT").map_or_else(|_| std::env::temp_dir(), PathBuf::from);
    fs::create_dir_all(&out).unwrap();
    let seeds: Vec<Vec<Vec<u8>>> = TARGETS
        .iter()
        .map(|&(_, kind)| load(&corpus_dir(), kind).into_iter().map(|f| f.1).collect())
        .collect();
    let counts: Vec<AtomicU64> = TARGETS.iter().map(|_| AtomicU64::new(0)).collect();
    let slowest: Vec<AtomicU64> = TARGETS.iter().map(|_| AtomicU64::new(0)).collect();
    let failures = AtomicU64::new(0);
    let running: Vec<Running> = (0..threads).map(|_| Running::default()).collect();
    let done = AtomicBool::new(false);
    let started = Instant::now();
    let save = |what: &str, target: usize, data: &[u8]| {
        let n = failures.fetch_add(1, Ordering::Relaxed);
        let path = out.join(format!("{what}-{}-{seed}-{n}.bin", TARGETS[target].0));
        fs::write(&path, data).unwrap();
        eprintln!("{what}: {}", path.display());
    };
    std::thread::scope(|scope| {
        let workers: Vec<_> = (0..threads)
            .map(|w| {
                let (seeds, counts, slowest) = (&seeds, &counts, &slowest);
                let (failures, slot, save) = (&failures, &running[w], &save);
                scope.spawn(move || {
                    let mut rng = XorShift::new(seed ^ (w as u64 + 1).wrapping_mul(0x9e37_79b9));
                    let mut i = w;
                    while started.elapsed().as_secs() < secs
                        && failures.load(Ordering::Relaxed) < 20
                    {
                        let t = i % TARGETS.len();
                        i += 1;
                        let (target, kind) = TARGETS[t];
                        let mut data = seeds[t][rng.below(seeds[t].len())].clone();
                        for _ in 0..=rng.below(4) {
                            mutate_for(kind, &mut data, &seeds[t], &mut rng);
                        }
                        let began = Instant::now();
                        *slot.lock().unwrap() = Some((began, t, data.clone()));
                        if catch_unwind(AssertUnwindSafe(|| run(target, &data))).is_err() {
                            save("panic", t, &data);
                        }
                        let micros = u64::try_from(began.elapsed().as_micros()).unwrap_or(u64::MAX);
                        slowest[t].fetch_max(micros, Ordering::Relaxed);
                        counts[t].fetch_add(1, Ordering::Relaxed);
                    }
                    *slot.lock().unwrap() = None;
                })
            })
            .collect();
        // The watchdog: a worker stuck on one input cannot be stopped, so save it and end the process.
        scope.spawn(|| {
            while !done.load(Ordering::Relaxed) {
                for slot in &running {
                    if let Some((began, t, data)) = &*slot.lock().unwrap() {
                        if began.elapsed() > Duration::from_secs(30) {
                            save("hang", *t, data);
                            std::process::exit(3);
                        }
                    }
                }
                std::thread::sleep(Duration::from_millis(500));
            }
        });
        for w in workers {
            w.join().unwrap();
        }
        done.store(true, Ordering::Relaxed);
    });
    eprintln!(
        "long run: seed {seed}, {threads} threads, {:?}",
        started.elapsed()
    );
    for (t, (target, _)) in TARGETS.iter().enumerate() {
        eprintln!(
            "  {target:14} {:>12} inputs, slowest {} us",
            counts[t].load(Ordering::Relaxed),
            slowest[t].load(Ordering::Relaxed)
        );
    }
    let n = failures.load(Ordering::Relaxed);
    assert_eq!(n, 0, "{n} failing inputs in {}", out.display());
}
