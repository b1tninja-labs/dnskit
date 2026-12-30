//! A model check: random zones, their complete NSEC and NSEC3 chains, and every proof a name can need, compared with
//! what the zone's own contents say. Also hostile records, which must never panic or run on.

#![cfg(feature = "dnssec")]

#[path = "dnssec_denial_support/mod.rs"]
mod denial_support;

use std::collections::BTreeSet;

use denial_support::*;
use dnskit::dnssec::denial::{
    Denial, DenialConfig, DenialRecord, InvalidProof, ProofKind, base32hex_encode, nsec3_hash,
    prove_denial, prove_no_ds, prove_wildcard_answer,
};
use dnskit::wire::{Name, Type};

/// xorshift64*, enough for a test.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(n).expect("n")).expect("fits")
    }
}

const ZONE: &str = "z.";

fn name(labels: &[&str]) -> String {
    let mut s = labels.join(".");
    if !s.is_empty() {
        s.push('.');
    }
    s.push_str(ZONE);
    s
}

/// A random path of one to three labels, the leftmost possibly `*`.
fn random_path(rng: &mut Rng, wildcard_ok: bool) -> Vec<&'static str> {
    let alphabet = ["a", "b", "c"];
    let depth = 1 + rng.below(3);
    let mut labels: Vec<&'static str> = (0..depth).map(|_| alphabet[rng.below(3)]).collect();
    if wildcard_ok && rng.below(4) == 0 {
        labels[0] = "*";
    }
    labels
}

fn ancestors(labels: &[&'static str]) -> Vec<Vec<&'static str>> {
    (1..=labels.len()).map(|i| labels[i..].to_vec()).collect()
}

struct Zone {
    /// The names with records, as label paths (leftmost first), and the types at each.
    names: Vec<(Vec<&'static str>, Vec<u16>)>,
}

impl Zone {
    fn random(rng: &mut Rng) -> Self {
        let mut set: BTreeSet<Vec<&'static str>> = BTreeSet::new();
        for _ in 0..(2 + rng.below(8)) {
            set.insert(random_path(rng, true));
        }
        let mut names = vec![(vec![], vec![NS, SOA, MX])];
        for p in set {
            let types = match rng.below(3) {
                0 => vec![A],
                1 => vec![MX, TXT],
                _ => vec![A, AAAA],
            };
            names.push((p, types));
        }
        Zone { names }
    }

    fn has(&self, path: &[&str]) -> Option<&Vec<u16>> {
        self.names
            .iter()
            .find(|(p, _)| p.as_slice() == path)
            .map(|(_, t)| t)
    }

    /// Whether the name exists: it has records, or it is an ancestor of a name that has.
    fn exists(&self, path: &[&str]) -> bool {
        path.is_empty()
            || self
                .names
                .iter()
                .any(|(p, _)| p.len() >= path.len() && p[p.len() - path.len()..] == *path)
    }

    /// What the zone's contents make of a question: the answer the proof must give.
    fn expected(&self, path: &[&'static str], qtype: u16) -> Denial {
        if let Some(types) = self.has(path) {
            return if types.contains(&qtype) {
                Denial::Invalid(InvalidProof::TypePresent)
            } else {
                Denial::Proven(ProofKind::NoData)
            };
        }
        if self.exists(path) {
            return Denial::Proven(ProofKind::NoDataEmptyNonTerminal);
        }
        let mut ce = ancestors(path)
            .into_iter()
            .find(|a| self.exists(a))
            .expect("the apex exists");
        ce.insert(0, "*");
        match self.has(&ce) {
            Some(t) if t.contains(&qtype) => Denial::Invalid(InvalidProof::WildcardExists),
            Some(_) => Denial::Proven(ProofKind::WildcardNoData),
            None => Denial::Proven(ProofKind::NxDomain),
        }
    }

    fn nsec_chain(&self) -> Vec<DenialRecord> {
        let mut sorted: Vec<(Name, &Vec<u16>)> =
            self.names.iter().map(|(p, t)| (n(&name(p)), t)).collect();
        sorted.sort_by(|a, b| a.0.canonical_cmp(&b.0));
        (0..sorted.len())
            .map(|i| {
                let (owner, types) = &sorted[i];
                let next = &sorted[(i + 1) % sorted.len()].0;
                let mut t = (*types).clone();
                t.extend([RRSIG, NSEC]);
                nsec(&owner.to_string(), &next.to_string(), &t)
            })
            .collect()
    }

    fn nsec3_chain(&self, flags: u8, iterations: u16, salt: &[u8]) -> Vec<DenialRecord> {
        // Every name with records and every empty non-terminal has a record, in hash order.
        let mut all: Vec<(Vec<&'static str>, Vec<u16>)> = self.names.clone();
        for (p, _) in &self.names {
            for a in ancestors(p) {
                if all.iter().all(|(q, _)| *q != a) {
                    all.push((a, vec![]));
                }
            }
        }
        let mut hashed: Vec<([u8; 20], Vec<u16>)> = all
            .iter()
            .map(|(p, t)| {
                let mut t = t.clone();
                if !t.is_empty() {
                    t.push(RRSIG);
                }
                (
                    nsec3_hash(&n(&name(p)), 1, iterations, salt).expect("SHA-1"),
                    t,
                )
            })
            .collect();
        hashed.sort();
        (0..hashed.len())
            .map(|i| {
                nsec3(
                    &base32hex_encode(&hashed[i].0),
                    ZONE,
                    (1, flags, iterations),
                    salt,
                    &base32hex_encode(&hashed[(i + 1) % hashed.len()].0),
                    &hashed[i].1,
                )
            })
            .collect()
    }
}

fn big() -> DenialConfig {
    let mut c = DenialConfig::default();
    c.max_records = 64;
    c
}

#[test]
fn proofs_from_complete_chains_match_the_zone_contents() {
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let zone_name = n(ZONE);
    let mut kinds = BTreeSet::new();
    for round in 0..300 {
        let zone = Zone::random(&mut rng);
        let nsec_chain = zone.nsec_chain();
        let salt: Vec<u8> = (0..rng.below(4))
            .map(|_| u8::try_from(rng.below(256)).expect("byte"))
            .collect();
        let n3_chain = zone.nsec3_chain(0, u16::try_from(rng.below(4)).expect("it"), &salt);
        let opt_chain = zone.nsec3_chain(1, 0, &[]);
        for _ in 0..40 {
            let path = random_path(&mut rng, false);
            let qtype = [A, MX, TXT, AAAA][rng.below(4)];
            let expected = zone.expected(&path, qtype);
            let q = n(&name(&path));
            let ctx = format!("round {round} {q} {qtype}: {path:?} in {:?}", zone.names);
            assert_eq!(
                prove_denial(&zone_name, &q, Type(qtype), &nsec_chain, &big()),
                expected,
                "NSEC {ctx}"
            );
            assert_eq!(
                prove_denial(&zone_name, &q, Type(qtype), &n3_chain, &big()),
                expected,
                "NSEC3 {ctx}"
            );
            // With Opt-Out on every record a proof that rests on a covered next closer name is never Secure.
            let opt = prove_denial(&zone_name, &q, Type(qtype), &opt_chain, &big());
            match (&expected, &opt) {
                (
                    Denial::Proven(ProofKind::NxDomain | ProofKind::WildcardNoData),
                    Denial::OptOut(k),
                ) => {
                    assert_eq!(Denial::Proven(*k), expected, "opt-out {ctx}");
                }
                (e, o) => assert_eq!(e, o, "opt-out {ctx}"),
            }
            if let Denial::Proven(k) = expected {
                kinds.insert(format!("{k:?}"));
            }
        }
    }
    // The random zones exercised every kind of proof.
    for k in [
        "NxDomain",
        "NoData",
        "NoDataEmptyNonTerminal",
        "WildcardNoData",
    ] {
        assert!(kinds.contains(k), "never saw {k}");
    }
}

#[test]
fn a_ds_probe_from_a_complete_chain() {
    // Every name of the zone has a record, none is a delegation: the answer is no delegation, or a name error.
    let mut rng = Rng(0x1234_5678_9abc_def1);
    let zone_name = n(ZONE);
    for _ in 0..100 {
        let zone = Zone::random(&mut rng);
        let chains = [zone.nsec_chain(), zone.nsec3_chain(0, 1, &[7])];
        for chain in &chains {
            for _ in 0..20 {
                let path = random_path(&mut rng, false);
                let d = prove_no_ds(&zone_name, &n(&name(&path)), chain, &big());
                let expected = match zone.expected(&path, 43) {
                    Denial::Proven(ProofKind::NoData | ProofKind::NoDataEmptyNonTerminal) => {
                        Denial::Proven(ProofKind::NoDelegation)
                    }
                    other => other,
                };
                assert_eq!(d, expected, "{path:?}");
            }
        }
    }
}

#[test]
fn wildcard_answers_from_complete_chains() {
    // For a name that does not exist and has a wildcard at its closest encloser, the answer is the wildcard's and the
    // chain proves no closer name exists.
    let mut rng = Rng(0xdead_beef_cafe_f00d);
    let zone_name = n(ZONE);
    let mut proved = 0;
    for _ in 0..200 {
        let zone = Zone::random(&mut rng);
        let chains = [zone.nsec_chain(), zone.nsec3_chain(0, 2, &[1, 2])];
        for _ in 0..30 {
            let path = random_path(&mut rng, false);
            if zone.exists(&path) {
                continue;
            }
            let ce_len = ancestors(&path)
                .into_iter()
                .find(|a| zone.exists(a))
                .expect("apex")
                .len();
            let mut w = vec!["*"];
            w.extend(&path[path.len() - ce_len..]);
            if zone.has(&w).is_none() {
                continue;
            }
            // RRSIG Labels of the answer: the closest encloser's labels, plus the zone's own label.
            let labels = u8::try_from(ce_len + 1).expect("labels");
            for chain in &chains {
                let d = prove_wildcard_answer(&zone_name, &n(&name(&path)), labels, chain, &big());
                assert_eq!(
                    d,
                    Denial::Proven(ProofKind::WildcardAnswer),
                    "{path:?} in {:?}",
                    zone.names
                );
                proved += 1;
            }
            // The name one label longer than the closest encloser, which the proof is about, exists: refused.
            if ce_len + 1 < path.len() {
                let deeper = &path[path.len() - ce_len - 1..];
                assert!(!zone.exists(deeper));
            }
        }
    }
    assert!(
        proved > 100,
        "only {proved} wildcard answers were exercised"
    );
}

#[test]
fn hostile_records_never_panic_or_run_on() {
    let mut rng = Rng(0x0bad_5eed_0bad_5eed);
    let zone_name = n(ZONE);
    let mut cfg = DenialConfig::default();
    cfg.max_nsec3_iterations = 60;
    for _ in 0..3000 {
        let count = rng.below(12);
        let mut recs = Vec::new();
        for _ in 0..count {
            let owner = name(&random_path(&mut rng, true));
            let next = name(&random_path(&mut rng, true));
            let types: Vec<u16> = (0..rng.below(5))
                .map(|_| [A, NS, SOA, CNAME, DNAME, DS, MX, NXNAME][rng.below(8)])
                .collect();
            let labels = u8::try_from(rng.below(6)).expect("labels");
            if rng.below(2) == 0 {
                recs.push(nsec_l(&owner, &next, &types, labels));
            } else {
                let hash = |rng: &mut Rng| -> String {
                    let bytes: Vec<u8> = (0..20)
                        .map(|_| u8::try_from(rng.below(4) * 60).expect("b"))
                        .collect();
                    base32hex_encode(&bytes)
                };
                let (o, x) = (hash(&mut rng), hash(&mut rng));
                let params = (
                    u8::try_from(1 + rng.below(2) / 2).expect("alg"),
                    u8::try_from(rng.below(3)).expect("flags"),
                    u16::try_from(rng.below(70)).expect("iterations"),
                );
                recs.push(nsec3_l(&o, ZONE, params, &[1], &x, &types, 2));
            }
        }
        let q = n(&name(&random_path(&mut rng, false)));
        let qtype = [A, DS, MX, 255, NSEC][rng.below(5)];
        let _ = prove_denial(&zone_name, &q, Type(qtype), &recs, &cfg);
        let _ = prove_wildcard_answer(
            &zone_name,
            &q,
            u8::try_from(rng.below(6)).expect("l"),
            &recs,
            &cfg,
        );
    }
}

#[test]
fn the_most_a_hostile_response_can_cost_is_bounded() {
    // Sixteen NSEC3 records at the iteration limit and a 127-label name under a long zone: the proof runs to its budget
    // and stops with a typed refusal rather than hashing every suffix 51 times over.
    let zone = format!("{}z.", "l.".repeat(60));
    let q = format!("{}{}", "q.".repeat(60), zone);
    let hash = |i: u8| base32hex_encode(&[i; 20]);
    let recs: Vec<DenialRecord> = (1..=16)
        .map(|i| {
            nsec3(
                &hash(i),
                &zone,
                (1, 0, 50),
                &[0; 255],
                &hash(i + 1),
                &[NS, SOA],
            )
        })
        .collect();
    let mut cfg = DenialConfig::default();
    cfg.hash_budget = 51 * 30;
    let d = prove_denial(&n(&zone), &n(&q), Type(A), &recs, &cfg);
    assert_eq!(d, Denial::Invalid(InvalidProof::HashBudget));
    // With the default budget it finishes without a closest encloser: no name hashes to one of the records.
    let d = prove_denial(&n(&zone), &n(&q), Type(A), &recs, &DenialConfig::default());
    assert_eq!(d, Denial::Invalid(InvalidProof::NoClosestEncloser));
}
