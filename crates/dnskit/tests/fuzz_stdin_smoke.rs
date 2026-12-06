//! Smoke test for `examples/fuzz_stdin.rs`, the stdin harness for external fuzzers: the seed corpus it writes passes,
//! about 2000 deterministic mutants of it pass, and a deliberate failure makes the process exit non-zero (so the
//! harness can fail at all).
//!
//! The test asks cargo for the example's executable (building it if `cargo test` did not), the same way whatever the
//! target-directory layout is.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::OnceLock;

const MUTANTS: usize = 2000;
const BATCH: usize = 250;

/// xorshift64*, as in `tests/common`; a separate copy because this test needs nothing else from there.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(n.max(1)).unwrap_or(1)).unwrap_or(0)
    }

    fn byte(&mut self) -> u8 {
        u8::try_from(self.next() & 0xff).unwrap_or(0)
    }
}

/// The example binary, as cargo reports it. Where cargo puts test and example outputs depends on its layout version
/// (here the test binary is not even next to `examples/`), so the path is not derived from `current_exe`: the build
/// is asked for it, which is a no-op when `cargo test` has just built the example.
fn harness() -> &'static Path {
    static PATH: OnceLock<PathBuf> = OnceLock::new();
    PATH.get_or_init(|| {
        let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
        let mut build = Command::new(cargo);
        build.current_dir(env!("CARGO_MANIFEST_DIR")).args([
            "build",
            "--quiet",
            "--example",
            "fuzz_stdin",
            "--message-format=json",
        ]);
        if !cfg!(debug_assertions) {
            build.arg("--release");
        }
        let out = build.output().expect("run cargo build --example");
        assert!(
            out.status.success(),
            "building the fuzz_stdin example failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter(|l| l.contains("\"reason\":\"compiler-artifact\""))
            .filter(|l| l.contains("\"name\":\"fuzz_stdin\""))
            .filter_map(|l| {
                let rest = l.split("\"executable\":\"").nth(1)?;
                let raw = rest.split('"').next()?;
                // JSON escapes a backslash as two.
                Some(PathBuf::from(raw.replace("\\\\", "\\")))
            })
            .next_back()
            .expect("cargo did not report the fuzz_stdin executable")
    })
}

fn run(args: &[&str], files: &[PathBuf]) -> Output {
    Command::new(harness())
        .args(args)
        .args(files)
        .output()
        .expect("spawn fuzz_stdin")
}

fn scratch(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("dnskit-fuzz-smoke-{}-{tag}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create scratch dir");
    dir
}

fn files_in(dir: &Path) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = fs::read_dir(dir)
        .expect("read dir")
        .map(|e| e.expect("entry").path())
        .collect();
    v.sort();
    v
}

/// Which harness modes read which seed directory.
const MODE_DIRS: &[(&str, &str)] = &[
    ("wire", "wire"),
    ("stream", "stream"),
    ("responder-udp", "responder"),
    ("responder-tcp", "responder"),
    ("zone-text", "zone-text"),
    ("client", "client"),
];

fn mutate(rng: &mut Rng, seed: &[u8]) -> Vec<u8> {
    let mut b = seed.to_vec();
    for _ in 0..=rng.below(4) {
        let len = b.len();
        match rng.below(7) {
            0 if len > 0 => {
                let i = rng.below(len);
                b[i] ^= 1 << rng.below(8);
            }
            1 if len > 0 => {
                let i = rng.below(len);
                b[i] = rng.byte();
            }
            2 if len > 0 => b.truncate(rng.below(len)),
            3 => {
                let i = rng.below(len + 1);
                for _ in 0..=rng.below(8) {
                    b.insert(i, rng.byte());
                }
            }
            4 if len > 1 => {
                // A 16-bit field set to an extreme: a length, a count, a pointer.
                let i = rng.below(len - 1);
                let v: u16 = [0, 1, 0x00ff, 0x7fff, 0xc00c, 0xffff][rng.below(6)];
                b[i..i + 2].copy_from_slice(&v.to_be_bytes());
            }
            5 if len > 0 => {
                let (s, e) = (rng.below(len), rng.below(len));
                let (s, e) = (s.min(e), s.max(e));
                let chunk = b[s..e].to_vec();
                let at = rng.below(len + 1);
                b.splice(at..at, chunk);
            }
            _ if len > 0 => {
                let i = rng.below(len);
                b.remove(i);
            }
            _ => {}
        }
    }
    b.truncate(4096);
    b
}

fn stdout_count(out: &Output) -> usize {
    String::from_utf8_lossy(&out.stdout)
        .trim()
        .strip_prefix("ok ")
        .and_then(|n| n.parse().ok())
        .unwrap_or(usize::MAX)
}

#[test]
fn selftest_failure_exits_non_zero() {
    let out = run(&["--selftest-panic"], &[]);
    assert!(
        !out.status.success(),
        "the harness cannot fail: --selftest-panic exited 0"
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("selftest"),
        "the failure message is not on stderr"
    );
}

#[test]
fn usage_errors_are_not_silent_successes() {
    assert!(!run(&["no-such-mode"], &[]).status.success());
    assert!(
        !run(&["wire", "/no/such/file/anywhere"], &[])
            .status
            .success()
    );
    assert!(!run(&[], &[]).status.success());
}

#[test]
fn seed_corpus_refuses_missing_and_non_empty_directories() {
    let dir = scratch("refuse");
    let missing = dir.join("missing");
    let out = run(&["--seed-corpus", missing.to_str().unwrap()], &[]);
    assert!(
        !out.status.success(),
        "wrote into a directory that was not there"
    );
    assert!(!missing.exists());

    fs::write(dir.join("keep.txt"), b"mine").unwrap();
    let out = run(&["--seed-corpus", dir.to_str().unwrap()], &[]);
    assert!(!out.status.success(), "wrote into a non-empty directory");
    assert_eq!(fs::read(dir.join("keep.txt")).unwrap(), b"mine");
    assert_eq!(
        files_in(&dir).len(),
        1,
        "something was added next to keep.txt"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn stdin_input_is_accepted() {
    use std::io::Write as _;
    use std::process::Stdio;
    let mut child = Command::new(harness())
        .arg("all")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(&[0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1])
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    assert_eq!(stdout_count(&out), 1);
}

#[test]
fn seed_corpus_and_mutants_all_exit_zero() {
    let dir = scratch("corpus");
    let seeds = dir.join("seeds");
    fs::create_dir(&seeds).unwrap();
    let out = run(&["--seed-corpus", seeds.to_str().unwrap()], &[]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    // No overwriting: a second run into the now non-empty directory fails.
    assert!(
        !run(&["--seed-corpus", seeds.to_str().unwrap()], &[])
            .status
            .success()
    );

    let mut rng = Rng(0x5eed_f0ee_d5ee_d001);
    let per_mode = MUTANTS / MODE_DIRS.len() + 1;
    let mut total = 0usize;
    for (mode, sub) in MODE_DIRS {
        let seed_files = files_in(&seeds.join(sub));
        assert!(
            seed_files.len() >= 2,
            "seed directory {sub} is nearly empty"
        );
        let out = run(&[mode], &seed_files);
        assert!(
            out.status.success(),
            "{mode} failed on a seed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(stdout_count(&out), seed_files.len(), "{mode} skipped seeds");

        let blobs: Vec<Vec<u8>> = seed_files.iter().map(|f| fs::read(f).unwrap()).collect();
        let mut made = 0usize;
        while made < per_mode {
            let batch_dir = dir.join(format!("{mode}-{made}"));
            fs::create_dir(&batch_dir).unwrap();
            let n = BATCH.min(per_mode - made);
            let batch: Vec<PathBuf> = (0..n)
                .map(|i| {
                    let seed = &blobs[rng.below(blobs.len())];
                    let p = batch_dir.join(format!("m{i:04}"));
                    fs::write(&p, mutate(&mut rng, seed)).unwrap();
                    p
                })
                .collect();
            let out = run(&[mode], &batch);
            assert!(
                out.status.success(),
                "{mode} failed on a mutant (inputs kept in {}): {}",
                batch_dir.display(),
                String::from_utf8_lossy(&out.stderr)
            );
            assert_eq!(stdout_count(&out), n, "{mode} skipped inputs");
            made += n;
            total += n;
            let _ = fs::remove_dir_all(&batch_dir);
        }
    }
    assert!(total >= MUTANTS, "only {total} mutants ran");
    let _ = fs::remove_dir_all(&dir);
}
