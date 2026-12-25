//! Hostile NSEC and NSEC3 records fed to the denial functions directly (stage 5 of `docs/dnssec-design.md`).
//!
//! A mutation fuzzer over the verified records of the captured denials and the zones of RFC 4035 and RFC 5155: owner and
//! next names, bit maps, flags, iterations, salt and hash lengths, the Labels field, duplicated, dropped, reordered and
//! mixed records, and hostile names and types to ask about. The functions must not panic, must stop in bounded time, and
//! must not prove what the records contradict. The oracle only accepts what is certain whatever the records say:
//!
//! - a record that matches the name and has the type in its bit map contradicts every proof that the type is absent;
//! - a record that matches the name contradicts a name error;
//! - a name error needs a record that covers the name or an ancestor of it, below the zone.
//!
//! `DNSKIT_FUZZ_ITERS`, `DNSKIT_FUZZ_SEED` and `DNSKIT_FUZZ_ONLY` work as in `hostile_fuzz.rs`.

#![allow(
    clippy::too_many_lines,
    clippy::similar_names,
    clippy::many_single_char_names,
    reason = "a case table and a mutation table are long by nature"
)]

mod common;
mod denial_support;
#[path = "common/hostile.rs"]
mod hostile;

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use denial_support::{
    bitmap, dnskeys, labels_of, message, n, rfc4035_zone, rfc5155_zone, verified_denial,
};
use dnskit::wire::{Name, Type};
use dnskit_dnssec::denial::{
    Denial, DenialConfig, DenialRecord, InvalidProof, Nsec3Record, NsecRecord, ProofKind,
    base32hex_decode, base32hex_encode, nsec_covers, nsec3_covers, nsec3_hash, prove_denial,
    prove_no_ds, prove_wildcard_answer,
};
use dnskit_dnssec::{Nsec, Nsec3, types};
use hostile::Rng;

macro_rules! fixture {
    ($name:literal) => {
        include_str!(concat!("fixtures/denial_", $name, ".hex"))
    };
}

#[derive(Clone)]
struct Case {
    name: &'static str,
    zone: Name,
    qname: Name,
    qtype: Type,
    records: Vec<DenialRecord>,
}

fn from_fixture(
    name: &'static str,
    response: &str,
    keys: &str,
    zone: &str,
    qname: &str,
    qtype: Type,
) -> Case {
    let zone = n(zone);
    let msg = message(response);
    let records = verified_denial(&msg.authority, &zone, &dnskeys(keys));
    Case {
        name,
        zone,
        qname: n(qname),
        qtype,
        records,
    }
}

fn cases() -> Vec<Case> {
    let mut v = vec![
        from_fixture(
            "isc NXDOMAIN",
            fixture!("isc_nxdomain_nsec"),
            fixture!("isc_dnskey"),
            "isc.org.",
            "x7q9zz-nonexistent.isc.org.",
            Type::A,
        ),
        from_fixture(
            "isc NODATA",
            fixture!("isc_nodata_nsec"),
            fixture!("isc_dnskey"),
            "isc.org.",
            "isc.org.",
            Type::HINFO,
        ),
        from_fixture(
            "debian NODATA",
            fixture!("debian_nodata_nsec3"),
            fixture!("debian_dnskey"),
            "debian.org.",
            "debian.org.",
            Type::HINFO,
        ),
        from_fixture(
            "debian NXDOMAIN",
            fixture!("debian_nxdomain_nsec3"),
            fixture!("debian_dnskey"),
            "debian.org.",
            "x7q9zz-nonexistent.debian.org.",
            Type::A,
        ),
        from_fixture(
            "com Opt-Out NXDOMAIN",
            fixture!("com_nxdomain_nsec3_optout"),
            fixture!("com_dnskey"),
            "com.",
            "x7q9zz-nonexistent.com.",
            Type::A,
        ),
        from_fixture(
            "google.com DS",
            fixture!("google_ds_insecure"),
            fixture!("com_dnskey"),
            "com.",
            "google.com.",
            types::DS,
        ),
        from_fixture(
            "root NXDOMAIN",
            fixture!("root_nxdomain_nsec"),
            fixture!("root_dnskey"),
            ".",
            "x7q9zz-nonexistent.",
            Type::A,
        ),
        from_fixture(
            "ao DS",
            fixture!("ao_ds_insecure"),
            fixture!("root_dnskey"),
            ".",
            "ao.",
            types::DS,
        ),
        from_fixture(
            "dnsviz wildcard",
            fixture!("dnsviz_wildcard_cname"),
            fixture!("dnsviz_dnskey"),
            "dnsviz.net.",
            "x7q9zz-nonexistent.dnsviz.net.",
            Type::A,
        ),
    ];
    for (name, records) in [
        ("RFC 4035 zone", rfc4035_zone()),
        ("RFC 5155 zone", rfc5155_zone(0)),
        ("RFC 5155 zone, Opt-Out", rfc5155_zone(1)),
    ] {
        v.push(Case {
            name,
            zone: n("example."),
            qname: n("a.b.example."),
            qtype: Type::MX,
            records,
        });
    }
    v
}

// ---------------------------------------------------------------------------------------------------------------
// Mutation.

fn name_pool(case: &Case, records: &[DenialRecord], rng: &mut Rng) -> Name {
    let mut pool = vec![case.qname.clone(), case.zone.clone(), Name::root()];
    for r in records {
        pool.push(match r {
            DenialRecord::Nsec(r) => r.owner.clone(),
            DenialRecord::Nsec3(r) => r.owner.clone(),
            _ => continue,
        });
        if let DenialRecord::Nsec(r) = r {
            pool.push(r.rdata.next.clone());
        }
    }
    let base = rng.pick(&pool).clone();
    let labels: Vec<Vec<u8>> = base.labels().map(<[u8]>::to_vec).collect();
    match rng.below(7) {
        0 => base,
        1 => {
            // A parent.
            let skip = 1 + rng.below(labels.len().max(1));
            Name::from_labels(labels.iter().skip(skip).map(Vec::as_slice)).unwrap_or(base)
        }
        2 => {
            // A child.
            let mut l: Vec<Vec<u8>> = vec![b"x".to_vec()];
            l.extend(labels);
            Name::from_labels(l.iter().map(Vec::as_slice)).unwrap_or(base)
        }
        3 => {
            let mut l: Vec<Vec<u8>> = vec![b"*".to_vec()];
            l.extend(labels.into_iter().skip(1));
            Name::from_labels(l.iter().map(Vec::as_slice)).unwrap_or(base)
        }
        4 => {
            // A name of 127 labels under the zone (the deepest a name can be), or labels of 63 octets.
            let mut l: Vec<Vec<u8>> = if rng.chance(50) {
                (0..127)
                    .map(|i| vec![b'a' + u8::try_from(i % 26).unwrap()])
                    .collect()
            } else {
                vec![vec![b'q'; 63], vec![b'r'; 63]]
            };
            l.extend(case.zone.labels().map(<[u8]>::to_vec));
            Name::from_labels(l.iter().map(Vec::as_slice)).unwrap_or(base)
        }
        5 => Name::from_dotted("unrelated.invalid").unwrap(),
        _ => {
            let mut l: Vec<Vec<u8>> = vec![{
                let len = 1 + rng.below(20);
                rng.bytes(len)
            }];
            l.extend(case.zone.labels().map(<[u8]>::to_vec));
            Name::from_labels(l.iter().map(Vec::as_slice)).unwrap_or(base)
        }
    }
}

fn some_types(rng: &mut Rng, qtype: Type) -> Vec<u16> {
    let pool = [
        1u16, 2, 5, 6, 13, 15, 16, 28, 39, 43, 46, 47, 48, 50, 128, 255, qtype.0,
    ];
    let mut v: Vec<u16> = pool.iter().copied().filter(|_| rng.chance(35)).collect();
    if rng.chance(10) {
        v.clear();
    }
    v
}

fn mutate_one(
    r: &mut DenialRecord,
    case: &Case,
    pool: &[DenialRecord],
    rng: &mut Rng,
    log: &mut Vec<String>,
) {
    let all = [r.clone()];
    match r {
        DenialRecord::Nsec(rec) => match rng.below(5) {
            0 => {
                log.push("nsec owner".into());
                rec.owner = name_pool(case, &all, rng);
            }
            1 => {
                log.push("nsec next".into());
                rec.rdata.next = name_pool(case, &all, rng);
            }
            2 => {
                log.push("nsec bitmap".into());
                let t = some_types(rng, case.qtype);
                rec.rdata.types = bitmap(&t);
            }
            3 => {
                log.push("nsec labels".into());
                rec.rrsig_labels =
                    *rng.pick(&[0u8, 1, 2, 3, 4, 5, 127, 255, labels_of(&rec.owner)]);
            }
            _ => {
                log.push("nsec next := owner".into());
                rec.rdata.next = rec.owner.clone();
            }
        },
        DenialRecord::Nsec3(rec) => match rng.below(10) {
            0 => {
                log.push("nsec3 hash algorithm".into());
                rec.rdata.hash_algorithm = *rng.pick(&[0u8, 1, 2, 255]);
            }
            1 => {
                log.push("nsec3 flags".into());
                rec.rdata.flags = *rng.pick(&[0u8, 1, 2, 255]);
            }
            2 => {
                log.push("nsec3 iterations".into());
                rec.rdata.iterations =
                    *rng.pick(&[0u16, 1, 2, 12, 50, 51, 150, 2500, 0x7fff, 0xffff]);
            }
            3 => {
                log.push("nsec3 salt".into());
                let n = *rng.pick(&[0usize, 1, 4, 64, 255]);
                rec.rdata.salt = rng.bytes(n);
            }
            4 => {
                log.push("nsec3 next hash".into());
                let n = *rng.pick(&[0usize, 1, 19, 20, 21, 255]);
                rec.rdata.next_hashed = if n == 20 && rng.chance(50) {
                    let mut h = rec.rdata.next_hashed.clone();
                    if let Some(b) = h.first_mut() {
                        *b ^= 1 << rng.below(8);
                    }
                    h
                } else {
                    rng.bytes(n)
                };
            }
            5 => {
                log.push("nsec3 owner hash".into());
                let n = *rng.pick(&[20usize, 20, 20, 1, 19, 32]);
                let label = base32hex_encode(&rng.bytes(n));
                let mut l: Vec<Vec<u8>> = vec![label.into_bytes()];
                l.extend(case.zone.labels().map(<[u8]>::to_vec));
                if let Ok(o) = Name::from_labels(l.iter().map(Vec::as_slice)) {
                    rec.owner = o;
                }
            }
            6 => {
                log.push("nsec3 owner name".into());
                rec.owner = name_pool(case, &all, rng);
            }
            7 => {
                log.push("nsec3 bitmap".into());
                let t = some_types(rng, case.qtype);
                rec.rdata.types = bitmap(&t);
            }
            8 => {
                log.push("nsec3 labels".into());
                rec.rrsig_labels = *rng.pick(&[0u8, 1, 2, 3, 255, labels_of(&rec.owner)]);
            }
            _ => {
                log.push("nsec3 next := owner hash".into());
                if let Some(h) = base32hex_decode(rec.owner.labels().next().unwrap_or(b"")) {
                    rec.rdata.next_hashed = h;
                }
            }
        },
        _ => {
            let _ = pool;
        }
    }
}

fn mutate_set(
    records: &mut Vec<DenialRecord>,
    case: &Case,
    pool: &[DenialRecord],
    rng: &mut Rng,
    log: &mut Vec<String>,
) {
    for _ in 0..rng.below(4) {
        match rng.below(9) {
            0 if !records.is_empty() => {
                let i = rng.below(records.len());
                let copies = if rng.chance(15) {
                    1 + rng.below(40)
                } else {
                    1 + rng.below(3)
                };
                log.push(format!("duplicate {i} x{copies}"));
                for _ in 0..copies {
                    records.push(records[i].clone());
                }
            }
            1 if !records.is_empty() => {
                let i = rng.below(records.len());
                log.push(format!("remove {i}"));
                records.remove(i);
            }
            2 if records.len() > 1 => {
                log.push("shuffle".into());
                for i in (1..records.len()).rev() {
                    let j = rng.below(i + 1);
                    records.swap(i, j);
                }
            }
            3 if !pool.is_empty() => {
                log.push("add a record of another case".into());
                records.push(rng.pick(pool).clone());
            }
            _ if !records.is_empty() => {
                let i = rng.below(records.len());
                mutate_one(&mut records[i], case, pool, rng, log);
            }
            _ => {}
        }
    }
}

const QTYPES: &[u16] = &[
    1, 2, 5, 6, 12, 13, 15, 16, 28, 33, 39, 43, 46, 47, 48, 50, 51, 52, 128, 129, 250, 251, 252,
    255, 0, 65535,
];

fn random_config(rng: &mut Rng) -> DenialConfig {
    let mut cfg = DenialConfig::default();
    if rng.chance(35) {
        cfg.max_nsec3_iterations = *rng.pick(&[0u16, 12, 150, 2500, 65535]);
        cfg.hash_budget = *rng.pick(&[0u32, 1, 13, 100, 1000, 16_384, 100_000]);
        cfg.max_records = *rng.pick(&[0usize, 1, 2, 16, 100]);
    }
    cfg
}

// ---------------------------------------------------------------------------------------------------------------
// The oracle.

fn same_name(a: &Name, b: &Name) -> bool {
    a == b
}

/// The records that count: those whose Labels field is their owner's label count and that are usable as a link of
/// a chain, by the rules `denial` documents (an NSEC in the zone whose owner sorts before its next name or whose next name
/// is the apex; an NSEC3 one label below the zone, with a hash of the length of its next hashed owner name). A record
/// that is not one of these is ignored by the proofs, so it cannot contradict them.
fn counting<'a>(zone: &Name, records: &'a [DenialRecord]) -> Vec<&'a DenialRecord> {
    let inside = |name: &Name| {
        let z = zone.labels().count();
        let nl: Vec<&[u8]> = name.labels().collect();
        nl.len() >= z
            && nl[nl.len() - z..]
                .iter()
                .zip(zone.labels())
                .all(|(a, b)| a.eq_ignore_ascii_case(b))
    };
    records
        .iter()
        .filter(|r| match r {
            DenialRecord::Nsec(r) => {
                r.rrsig_labels == labels_of(&r.owner)
                    && inside(&r.owner)
                    && inside(&r.rdata.next)
                    && (r.owner.canonical_cmp(&r.rdata.next) == std::cmp::Ordering::Less
                        || r.rdata.next == *zone)
            }
            DenialRecord::Nsec3(r) => {
                // A flags value other than 0 and 1 is ignored (RFC 5155 section 8.2).
                r.rdata.flags <= 1
                    && r.rrsig_labels == labels_of(&r.owner)
                    && hash_label_of(&r.owner, zone)
                        .is_some_and(|h| h.len() == r.rdata.next_hashed.len())
                    && inside(&r.owner)
            }
            _ => false,
        })
        .collect()
}

fn hash_label_of(owner: &Name, zone: &Name) -> Option<Vec<u8>> {
    if owner.labels().count() != zone.labels().count() + 1 {
        return None;
    }
    base32hex_decode(owner.labels().next()?)
}

/// The record at `name`, when there is one that counts: an NSEC at it, or an NSEC3 whose owner is its hash.
fn match_at<'a>(
    records: &[&'a DenialRecord],
    zone: &Name,
    name: &Name,
) -> Option<&'a DenialRecord> {
    records.iter().copied().find(|r| match r {
        DenialRecord::Nsec(r) => same_name(&r.owner, name),
        DenialRecord::Nsec3(r) => nsec3_hash(
            name,
            r.rdata.hash_algorithm,
            r.rdata.iterations,
            &r.rdata.salt,
        )
        .zip(hash_label_of(&r.owner, zone))
        .is_some_and(|(h, o)| h.as_slice() == o.as_slice()),
        _ => false,
    })
}

fn bitmap_has(r: &DenialRecord, t: Type) -> bool {
    match r {
        DenialRecord::Nsec(r) => r.rdata.types.contains(t),
        DenialRecord::Nsec3(r) => r.rdata.types.contains(t),
        _ => false,
    }
}

/// Whether some counting record covers `name`.
fn covered(records: &[&DenialRecord], zone: &Name, name: &Name) -> bool {
    records.iter().any(|r| match r {
        DenialRecord::Nsec(r) => nsec_covers(&r.owner, &r.rdata.next, name),
        DenialRecord::Nsec3(r) => nsec3_hash(
            name,
            r.rdata.hash_algorithm,
            r.rdata.iterations,
            &r.rdata.salt,
        )
        .zip(hash_label_of(&r.owner, zone))
        .is_some_and(|(h, o)| nsec3_covers(&o, &r.rdata.next_hashed, &h)),
        _ => false,
    })
}

/// The name and its ancestors below the zone, longest first.
fn chain_below(name: &Name, zone: &Name) -> Vec<Name> {
    let labels: Vec<Vec<u8>> = name.labels().map(<[u8]>::to_vec).collect();
    let keep = labels.len().saturating_sub(zone.labels().count());
    (0..keep)
        .filter_map(|skip| Name::from_labels(labels.iter().skip(skip).map(Vec::as_slice)).ok())
        .collect()
}

/// What is wrong with `verdict`, if the records make it impossible.
fn contradiction(
    zone: &Name,
    qname: &Name,
    qtype: Type,
    records: &[DenialRecord],
    cfg: &DenialConfig,
    verdict: Denial,
) -> Option<String> {
    let (Denial::Proven(kind) | Denial::OptOut(kind)) = verdict else {
        return None;
    };
    let live = counting(zone, records);
    // Two records at one owner that say different things are not an RRset: the validator verifies the records of an
    // owner as one set under one signature, so no response can hold such a pair, and what a function does with one is
    // not a claim the oracle can make.
    let mut seen: Vec<(&Name, Vec<u8>)> = Vec::new();
    for r in &live {
        let (owner, rdata) = match r {
            DenialRecord::Nsec(r) => (&r.owner, format!("{:?}", r.rdata).into_bytes()),
            DenialRecord::Nsec3(r) => (&r.owner, format!("{:?}", r.rdata).into_bytes()),
            _ => continue,
        };
        if seen.iter().any(|(o, d)| *o == owner && *d != rdata) {
            return None;
        }
        seen.push((owner, rdata));
    }
    // Over the iteration limit the proofs check the records all the same and answer `IterationsTooHigh`. Only a DS
    // question whose name is shown to be no delegation is still Proven there, so the records count whatever their count.
    let over_limit = live.iter().any(|r| {
        matches!(r, DenialRecord::Nsec3(r) if r.rdata.hash_algorithm == 1
            && r.rdata.next_hashed.len() == 20
            && r.rdata.iterations > cfg.max_nsec3_iterations)
    });
    let no_delegation = matches!(
        verdict,
        Denial::Proven(
            ProofKind::NoDelegation
                | ProofKind::NxDomain
                | ProofKind::NoDataEmptyNonTerminal
                | ProofKind::WildcardNoData
        )
    );
    if over_limit && !(qtype == types::DS && no_delegation) {
        return Some(format!("{kind:?}, over the iteration limit"));
    }
    if let Some(at) = match_at(&live, zone, qname) {
        if kind == ProofKind::NxDomain || kind == ProofKind::WildcardNoData {
            return Some(format!("{kind:?}, though a record matches the name"));
        }
        if kind != ProofKind::CompactNxName
            && qtype != Type::ANY
            && bitmap_has(at, qtype)
            && kind != ProofKind::WildcardAnswer
        {
            return Some(format!(
                "{kind:?}, though the record at the name lists type {}",
                qtype.0
            ));
        }
    }
    if kind == ProofKind::NxDomain
        && !chain_below(qname, zone)
            .iter()
            .any(|a| covered(&live, zone, a))
    {
        return Some("NxDomain, though no record covers the name or an ancestor".to_string());
    }
    None
}

// ---------------------------------------------------------------------------------------------------------------

struct Finding {
    iteration: usize,
    case: &'static str,
    what: String,
    log: Vec<String>,
}

#[derive(Default)]
struct Stats {
    iterations: usize,
    calls: usize,
    outcomes: std::collections::BTreeMap<String, usize>,
    slowest: Duration,
    findings: Vec<Finding>,
}

fn kind_word(d: Denial) -> String {
    match d {
        Denial::Proven(k) => format!("Proven({k:?})"),
        Denial::OptOut(k) => format!("OptOut({k:?})"),
        Denial::IterationsTooHigh { .. } => "IterationsTooHigh".into(),
        Denial::Invalid(i) => format!("Invalid({i:?})"),
        _ => "other".into(),
    }
}

fn iteration(
    i: usize,
    seed: u64,
    cases: &[Case],
    strict: bool,
) -> (Vec<String>, Vec<String>, Duration, usize) {
    let case = &cases[i % cases.len()];
    let mut rng = Rng::new(seed.wrapping_add((i as u64).wrapping_mul(0x9E37_79B9)));
    let mut records = case.records.clone();
    let pool: Vec<DenialRecord> = cases
        .iter()
        .flat_map(|c| c.records.iter().cloned())
        .collect();
    let mut log = Vec::new();
    mutate_set(&mut records, case, &pool, &mut rng, &mut log);
    let (qname, qtype) = if rng.chance(55) {
        (case.qname.clone(), case.qtype)
    } else {
        (name_pool(case, &records, &mut rng), Type(*rng.pick(QTYPES)))
    };
    let cfg = random_config(&mut rng);
    log.push(format!("ask {qname} type {} with {cfg:?}", qtype.0));
    if hostile::only_iteration().is_some() {
        eprintln!("zone {} case {}", case.zone, case.name);
        for r in &records {
            match r {
                DenialRecord::Nsec(r) => eprintln!(
                    "  NSEC {} -> {} {:?} labels {}",
                    r.owner,
                    r.rdata.next,
                    r.rdata
                        .types
                        .types()
                        .iter()
                        .map(|t| t.0)
                        .collect::<Vec<_>>(),
                    r.rrsig_labels
                ),
                DenialRecord::Nsec3(r) => eprintln!(
                    "  NSEC3 {} -> {} flags {} it {} {:?}",
                    r.owner,
                    base32hex_encode(&r.rdata.next_hashed),
                    r.rdata.flags,
                    r.rdata.iterations,
                    r.rdata
                        .types
                        .types()
                        .iter()
                        .map(|t| t.0)
                        .collect::<Vec<_>>()
                ),
                _ => {}
            }
        }
    }
    let mut problems = Vec::new();
    let mut words = Vec::new();
    let mut slowest = Duration::ZERO;
    let mut calls = 0;
    let mut timed = |f: &dyn Fn() -> Denial| {
        let t = Instant::now();
        let d = f();
        slowest = slowest.max(t.elapsed());
        calls += 1;
        d
    };
    let a = timed(&|| prove_denial(&case.zone, &qname, qtype, &records, &cfg));
    let b = timed(&|| prove_denial(&case.zone, &qname, qtype, &records, &cfg));
    words.push(kind_word(a));
    if a != b {
        problems.push(format!("not deterministic: {a:?} then {b:?}"));
    }
    if let Some(why) = contradiction(&case.zone, &qname, qtype, &records, &cfg, a) {
        problems.push(format!("{why} ({a:?})"));
    }
    if qtype == types::DS {
        let ds = timed(&|| prove_no_ds(&case.zone, &qname, &records, &cfg));
        if ds != a {
            problems.push(format!(
                "prove_no_ds {ds:?} differs from prove_denial {a:?}"
            ));
        }
    }
    // The order of the records does not matter.
    // Records that were only repeated, dropped or reordered still make a chain that does not overlap itself, and what a
    // chain proves does not depend on the order it arrived in. Once a field is edited a chain can overlap itself (a stale
    // NSEC next to a current one is the real case), two records cover the name, and the first is the one used; that is
    // `the_order_of_covering_records_does_not_decide_opt_out`, and `DNSKIT_FUZZ_STRICT` checks it everywhere.
    let consistent = log.iter().all(|l| {
        l.starts_with("duplicate")
            || l.starts_with("remove")
            || l == "shuffle"
            || l.starts_with("ask")
    });
    if records.len() > 1 && (strict || consistent) {
        let mut shuffled = records.clone();
        for k in (1..shuffled.len()).rev() {
            let j = rng.below(k + 1);
            shuffled.swap(k, j);
        }
        let c = timed(&|| prove_denial(&case.zone, &qname, qtype, &shuffled, &cfg));
        // Known: two covering records that disagree on Opt-Out give Proven or OptOut by their order (see
        // `the_order_of_covering_records_does_not_decide_opt_out`); left out of the default run unless strict.
        let opt_out_pair = matches!((a, c), (Denial::Proven(x), Denial::OptOut(y)) | (Denial::OptOut(x), Denial::Proven(y)) if x == y);
        if c != a && (strict || !opt_out_pair) {
            problems.push(format!(
                "the order of the records changes the result: {a:?} and {c:?}"
            ));
        }
    }
    // A bigger hash budget never turns an answer into another one: either the first ran out, or both agree. The
    // exception is an iteration count over the limit that the small budget cannot afford to check: that is
    // `IterationsTooHigh` (Insecure) and a budget that can check it decides the records on their merits.
    if cfg.hash_budget < 1_000_000 {
        let mut roomy = cfg.clone();
        roomy.hash_budget = cfg.hash_budget.saturating_mul(4).saturating_add(100_000);
        let d = timed(&|| prove_denial(&case.zone, &qname, qtype, &records, &roomy));
        let unaffordable = matches!(
            a,
            Denial::IterationsTooHigh { .. } | Denial::Invalid(InvalidProof::UnaffordableBelowApex)
        );
        if a != d && a != Denial::Invalid(InvalidProof::HashBudget) && !unaffordable {
            problems.push(format!("a bigger hash budget changed {a:?} to {d:?}"));
        }
        if let Some(why) = contradiction(&case.zone, &qname, qtype, &records, &roomy, d) {
            problems.push(format!("{why} ({d:?}, roomy budget)"));
        }
    }
    // The wildcard proof for the same owner, with a Labels field of the RRSIG that is anything.
    let labels = *rng.pick(&[0u8, 1, 2, 3, 4, 127, 255, labels_of(&qname).wrapping_sub(1)]);
    let w = timed(&|| prove_wildcard_answer(&case.zone, &qname, labels, &records, &cfg));
    words.push(format!("wildcard: {}", kind_word(w)));
    if matches!(w, Denial::Proven(_) | Denial::OptOut(_))
        && usize::from(labels) >= qname.labels().count()
    {
        problems.push(format!(
            "a wildcard proof of {w:?} for Labels {labels} of a name of {} labels",
            qname.labels().count()
        ));
    }
    (
        words,
        problems
            .into_iter()
            .map(|p| format!("{p}\n  {}", log.join("\n  ")))
            .collect(),
        slowest,
        calls,
    )
}

#[test]
fn hostile_records_never_prove_what_they_contradict() {
    let cases = cases();
    let total = hostile::iterations(4000);
    let seed = hostile::base_seed(0x00DE_17A1);
    let only = hostile::only_iteration();
    let strict = std::env::var("DNSKIT_FUZZ_STRICT").is_ok();
    let stats = Mutex::new(Stats::default());
    let threads = if only.is_some() {
        1
    } else {
        hostile::workers()
    };
    let started = Instant::now();
    std::thread::scope(|scope| {
        for w in 0..threads {
            let (cases, stats) = (&cases, &stats);
            scope.spawn(move || {
                let mut i = w;
                while i < total {
                    if only.is_none_or(|o| o == i) {
                        let outcome =
                            catch_unwind(AssertUnwindSafe(|| iteration(i, seed, cases, strict)));
                        let mut st = stats.lock().unwrap();
                        st.iterations += 1;
                        let name = cases[i % cases.len()].name;
                        match outcome {
                            Ok((words, problems, slowest, calls)) => {
                                st.calls += calls;
                                st.slowest = st.slowest.max(slowest);
                                for w in words {
                                    *st.outcomes.entry(w).or_default() += 1;
                                }
                                for p in problems {
                                    st.findings.push(Finding {
                                        iteration: i,
                                        case: name,
                                        what: p,
                                        log: Vec::new(),
                                    });
                                }
                                if slowest > Duration::from_secs(5) {
                                    st.findings.push(Finding {
                                        iteration: i,
                                        case: name,
                                        what: format!("a call took {slowest:?}"),
                                        log: Vec::new(),
                                    });
                                }
                            }
                            Err(payload) => {
                                let msg = payload
                                    .downcast_ref::<String>()
                                    .cloned()
                                    .or_else(|| {
                                        payload.downcast_ref::<&str>().map(|s| (*s).to_string())
                                    })
                                    .unwrap_or_default();
                                st.findings.push(Finding {
                                    iteration: i,
                                    case: name,
                                    what: format!("PANIC: {msg}"),
                                    log: Vec::new(),
                                });
                            }
                        }
                    }
                    i += threads;
                }
            });
        }
    });
    let st = stats.into_inner().unwrap();
    eprintln!(
        "denial fuzz: {} iterations, {} calls, seed {seed}, {:?}, slowest call {:?}",
        st.iterations,
        st.calls,
        started.elapsed(),
        st.slowest
    );
    if std::env::var("DNSKIT_FUZZ_DETAIL").is_ok() {
        for (k, v) in &st.outcomes {
            eprintln!("  {k:60} {v}");
        }
    }
    if !st.findings.is_empty() {
        let mut groups: std::collections::BTreeMap<String, Vec<&Finding>> =
            std::collections::BTreeMap::new();
        for f in &st.findings {
            let head: String = f
                .what
                .lines()
                .next()
                .unwrap_or("")
                .chars()
                .take(70)
                .collect();
            groups.entry(head).or_default().push(f);
        }
        for (g, fs) in &groups {
            let f = fs[0];
            eprintln!(
                "\nFINDING class [{g}] x{}; first at iteration {} ({}):\n{}",
                fs.len(),
                f.iteration,
                f.case,
                f.what
            );
            let _ = &f.log;
        }
        panic!(
            "{} findings in {} classes; replay with DNSKIT_FUZZ_SEED={seed} DNSKIT_FUZZ_ONLY=<iteration>",
            st.findings.len(),
            groups.len()
        );
    }
    if total >= 1000 && only.is_none() {
        let proven = st
            .outcomes
            .keys()
            .filter(|k| k.starts_with("Proven"))
            .count();
        let invalid = st
            .outcomes
            .keys()
            .filter(|k| k.starts_with("Invalid"))
            .count();
        assert!(proven >= 3 && invalid >= 3, "{:?}", st.outcomes);
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Targeted floods.

fn nsec3_records(count: usize, iterations: u16, salt_len: usize, zone: &str) -> Vec<DenialRecord> {
    let mut sorted: Vec<[u8; 20]> = (0..count)
        .map(|i| {
            let mut h = [0u8; 20];
            h[0] = u8::try_from(i * 255 / count.max(1)).unwrap();
            h[19] = u8::try_from(i).unwrap();
            h
        })
        .collect();
    sorted.sort_unstable();
    (0..count)
        .map(|i| {
            let next = sorted[(i + 1) % count];
            DenialRecord::Nsec3(Nsec3Record {
                owner: n(&format!("{}.{zone}", base32hex_encode(&sorted[i]))),
                rdata: Nsec3 {
                    hash_algorithm: 1,
                    flags: 0,
                    iterations,
                    salt: vec![0xab; salt_len],
                    next_hashed: next.to_vec(),
                    types: bitmap(&[1, 46]),
                },
                rrsig_labels: labels_of(&n(zone)) + 1,
            })
        })
        .collect()
}

fn deep(zone: &str, labels: usize) -> Name {
    let mut l: Vec<Vec<u8>> = (0..labels)
        .map(|i| vec![b'a' + u8::try_from(i % 26).unwrap()])
        .collect();
    l.extend(n(zone).labels().map(<[u8]>::to_vec));
    Name::from_labels(l.iter().map(Vec::as_slice)).unwrap()
}

#[test]
fn a_hash_flood_is_refused_before_any_hashing_at_the_default_limits() {
    let records = nsec3_records(16, 65535, 255, "example.");
    let zone = n("example.");
    let qname = deep("example.", 120);
    let started = Instant::now();
    let d = prove_denial(&zone, &qname, Type::A, &records, &DenialConfig::default());
    // Below the apex nothing can be tied to the name without hashing: refused, not Insecure.
    assert_eq!(d, Denial::Invalid(InvalidProof::UnaffordableBelowApex));
    let w = prove_wildcard_answer(&zone, &qname, 2, &records, &DenialConfig::default());
    assert_eq!(w, Denial::Invalid(InvalidProof::UnaffordableBelowApex));
    // At the apex no other zone can hold the name, and the answer is Insecure at once.
    let at_apex = prove_denial(&zone, &zone, Type::A, &records, &DenialConfig::default());
    assert_eq!(
        at_apex,
        Denial::IterationsTooHigh {
            iterations: 65535,
            limit: 50
        }
    );
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "{:?}",
        started.elapsed()
    );
}

#[test]
fn a_hash_flood_past_the_iteration_limit_stops_at_the_hash_budget() {
    // The caller raised the iteration limit to the whole range and left the budget: one name costs 65536 hashes, the budget
    // is 16384, so nothing can be hashed and the proof is refused at once.
    let records = nsec3_records(16, 65535, 255, "example.");
    let zone = n("example.");
    let mut cfg = DenialConfig::default();
    cfg.max_nsec3_iterations = 65535;
    let one_hash = (0..3)
        .map(|_| {
            let t = Instant::now();
            let _ = nsec3_hash(&n("a.example."), 1, 65535, &[0xab; 255]);
            t.elapsed()
        })
        .min()
        .unwrap();
    for qname in [n("a.b.example."), deep("example.", 120)] {
        let started = Instant::now();
        let d = prove_denial(&zone, &qname, Type::A, &records, &cfg);
        assert_eq!(d, Denial::Invalid(InvalidProof::HashBudget));
        let took = started.elapsed();
        // At most one full hash of a name is paid for, whatever the name has for labels; and the budget has none to give.
        assert!(
            took < one_hash * 8 + Duration::from_millis(250),
            "{took:?} against {one_hash:?}"
        );
        let d = prove_wildcard_answer(&zone, &qname, 1, &records, &cfg);
        assert!(matches!(d, Denial::Invalid(_)), "{d:?}");
    }
    // Room for exactly one name still cannot prove a name error, which needs at least the closest encloser, the next
    // closer name and the wildcard.
    cfg.hash_budget = 65536;
    let started = Instant::now();
    let d = prove_denial(&zone, &n("a.b.example."), Type::A, &records, &cfg);
    assert_eq!(d, Denial::Invalid(InvalidProof::HashBudget));
    assert!(
        started.elapsed() < one_hash * 8 + Duration::from_millis(250),
        "{:?} against {one_hash:?}",
        started.elapsed()
    );
}

#[test]
fn the_deepest_name_at_the_default_limits_costs_a_bounded_number_of_hashes() {
    // 127 labels, 50 iterations, 255-octet salts on every record: under the default limits this is the worst case the
    // design admits, and it ends in a typed answer in a bounded time.
    let records = nsec3_records(16, 50, 255, "example.");
    let zone = n("example.");
    let qname = deep("example.", 120);
    let started = Instant::now();
    let d = prove_denial(&zone, &qname, Type::A, &records, &DenialConfig::default());
    assert!(matches!(d, Denial::Invalid(_)), "{d:?}");
    let took = started.elapsed();
    // 16384 hashes of at most a few blocks each.
    assert!(took < Duration::from_secs(5), "{took:?}");
    // The same with a budget of 100 hashes stops at the budget.
    let mut cfg = DenialConfig::default();
    cfg.hash_budget = 100;
    assert_eq!(
        prove_denial(&zone, &qname, Type::A, &records, &cfg),
        Denial::Invalid(InvalidProof::HashBudget)
    );
}

#[test]
fn more_than_the_record_limit_is_refused_before_anything_is_read() {
    let zone = n("example.");
    let q = n("a.example.");
    for count in [17usize, 100, 3000] {
        let mut records = nsec3_records(16, 65535, 255, "example.");
        records.extend(std::iter::repeat_n(records[0].clone(), count - 16));
        let started = Instant::now();
        assert_eq!(
            prove_denial(&zone, &q, Type::A, &records, &DenialConfig::default()),
            Denial::Invalid(InvalidProof::TooManyRecords)
        );
        assert!(started.elapsed() < Duration::from_secs(1));
    }
    // Mixed families are refused too, and cheaply.
    let mut mixed = nsec3_records(4, 65535, 255, "example.");
    mixed.extend(rfc4035_zone());
    assert_eq!(
        prove_denial(&zone, &q, Type::A, &mixed, &DenialConfig::default()),
        Denial::Invalid(InvalidProof::MixedFamilies)
    );
}

#[test]
fn maximum_size_names_in_an_nsec_chain_are_bounded_work() {
    // NSEC records whose owner and next names are 255 octets, sixteen of them, asked about a name just as long.
    let zone = n("example.");
    let big = |c: char| {
        let l = c.to_string().repeat(60);
        n(&format!("{l}.{l}.{l}.{l}.example."))
    };
    let records: Vec<DenialRecord> = (0..16u8)
        .map(|i| {
            let c = (b'a' + i) as char;
            DenialRecord::Nsec(NsecRecord {
                owner: big(c),
                rdata: Nsec {
                    next: big((b'a' + i + 1) as char),
                    types: bitmap(&[1, 46, 47]),
                },
                rrsig_labels: 5,
            })
        })
        .collect();
    let started = Instant::now();
    for q in [big('a'), big('b'), big('z')] {
        let d = prove_denial(&zone, &q, Type::AAAA, &records, &DenialConfig::default());
        let _ = d;
    }
    assert!(started.elapsed() < Duration::from_secs(1));
}

#[test]
fn the_order_of_covering_records_does_not_decide_opt_out() {
    // Both records cover the next closer name; one has the Opt-Out flag. The first covering record is the one used, so the
    // same records are Secure or Insecure by the order they came in. The conservative reading is the weaker verdict
    // whichever comes first.
    let plain = rfc5155_zone(0);
    let opt = rfc5155_zone(1);
    let zone = n("example.");
    let cfg = DenialConfig::default();
    let q = n("a.b.example.");
    let mut one = plain.clone();
    one.extend(opt.iter().cloned());
    let mut two = opt;
    two.extend(plain);
    let mut cfg = cfg;
    cfg.max_records = 100;
    let a = prove_denial(&zone, &q, Type::MX, &one, &cfg);
    let b = prove_denial(&zone, &q, Type::MX, &two, &cfg);
    assert_eq!(a, b);
}

#[test]
fn the_oracle_counts_a_record_over_the_iteration_limit_for_a_ds() {
    // A zone of one name: its NSEC3 is a ring of one, the next hashed owner name being its own (RFC 5155 section 7.1
    // step 7), so it covers every hash but the apex's. Over the iteration limit the proof that a DS question's name does
    // not exist is still checked and stands (`denial`'s documentation), so the oracle must count the record too.
    let apex = "0p9mhaveqvm6t7vbl5lop2u3t2rp3tom";
    let zone = n("example.");
    let records = vec![denial_support::nsec3(
        apex,
        "example.",
        (1, 0, 12),
        &denial_support::SALT_5155,
        apex,
        &[denial_support::NS, denial_support::SOA],
    )];
    let q = n("x.example.");
    let mut cfg = DenialConfig::default();
    cfg.max_nsec3_iterations = 0;
    let real = prove_denial(&zone, &q, types::DS, &records, &cfg);
    assert_eq!(real, Denial::Proven(ProofKind::NxDomain));
    assert_eq!(
        contradiction(&zone, &q, types::DS, &records, &cfg, real),
        None
    );
    // Any other question over the limit is Insecure at best, never Proven.
    assert!(
        contradiction(&zone, &q, Type::A, &records, &cfg, real).is_some(),
        "a proof over the limit"
    );
}

#[test]
fn the_oracle_can_fail() {
    // A fuzzer whose oracle accepts everything is not one: hand it verdicts the records contradict.
    let zone = n("example.");
    let records = rfc4035_zone();
    let cfg = DenialConfig::default();
    // ai.example. has an A record in its bit map: no data for A is false, and so is a name error.
    let ai = n("ai.example.");
    assert!(
        contradiction(
            &zone,
            &ai,
            Type::A,
            &records,
            &cfg,
            Denial::Proven(ProofKind::NoData)
        )
        .is_some()
    );
    assert!(
        contradiction(
            &zone,
            &ai,
            Type::A,
            &records,
            &cfg,
            Denial::Proven(ProofKind::NxDomain)
        )
        .is_some()
    );
    // A type it does not list is no data, and what the real function says about it passes.
    assert!(
        contradiction(
            &zone,
            &ai,
            Type::MX,
            &records,
            &cfg,
            Denial::Proven(ProofKind::NoData)
        )
        .is_none()
    );
    let real = prove_denial(&zone, &ai, Type::MX, &records, &cfg);
    assert!(contradiction(&zone, &ai, Type::MX, &records, &cfg, real).is_none());
    // A name error for a name nothing covers.
    let one = vec![records[0].clone()];
    assert!(
        contradiction(
            &zone,
            &n("zzz.example."),
            Type::A,
            &one,
            &cfg,
            Denial::Proven(ProofKind::NxDomain)
        )
        .is_some()
    );
    // Anything that is not a proof is not contradicted.
    assert!(
        contradiction(
            &zone,
            &ai,
            Type::A,
            &records,
            &cfg,
            Denial::Invalid(InvalidProof::TypePresent)
        )
        .is_none()
    );
}
