//! Support for the hostile-input tests (stage 5 of `docs/dnssec-design.md`): a deterministic generator, a scripted
//! network that reports the work a validation did, and the mutations that the fuzzers apply to captured responses.
//!
//! Include it from a test file with `#[path = "dnssec_common/hostile.rs"] mod hostile;` after `mod common;`.
#![allow(dead_code)]
#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_lossless,
    reason = "a generator folds 64-bit words into small ranges on purpose"
)]
#![allow(
    clippy::too_many_lines,
    clippy::many_single_char_names,
    clippy::similar_names,
    reason = "a mutation table is one long match, and (section, index) pairs are named s and i"
)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::time::{Duration, Instant};

use dnskit::client::stub::{Policy, StubResolver};
use dnskit::dnssec::{
    TrustAnchors, ValStep, Validated, ValidationError, Validator, ValidatorConfig, canonical_rdata,
    types,
};
use dnskit::wire::{Class, EncodeOptions, Message, Name, Rdata, Record, Ttl, Type};

use crate::common::capture::{self, CAPTURE_TIME};

// ---------------------------------------------------------------------------------------------------------------
// The generator.

/// xorshift64*: small, fixed, and the same on every platform, so a seed names one run.
#[derive(Debug, Clone)]
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        // splitmix64 step, so that nearby seeds (iteration numbers) are far apart and the state is never zero.
        let mut z = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^= z >> 31;
        Self(z | 1)
    }

    pub fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    /// 0 to `n - 1`; 0 when `n` is 0.
    pub fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next() >> 11) as usize % n
        }
    }

    pub fn chance(&mut self, percent: u64) -> bool {
        self.next() % 100 < percent
    }

    pub fn byte(&mut self) -> u8 {
        (self.next() >> 24) as u8
    }

    pub fn u16(&mut self) -> u16 {
        (self.next() >> 20) as u16
    }

    pub fn u32(&mut self) -> u32 {
        (self.next() >> 16) as u32
    }

    pub fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len())]
    }

    pub fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.byte()).collect()
    }
}

/// `DNSKIT_FUZZ_ITERS` when set, else `default`.
pub fn iterations(default: usize) -> usize {
    std::env::var("DNSKIT_FUZZ_ITERS")
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(default)
}

/// `DNSKIT_FUZZ_SEED` when set, else `default`.
pub fn base_seed(default: u64) -> u64 {
    std::env::var("DNSKIT_FUZZ_SEED")
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(default)
}

/// `DNSKIT_FUZZ_ONLY`: replay the one iteration with this number, whatever the others are.
pub fn only_iteration() -> Option<usize> {
    std::env::var("DNSKIT_FUZZ_ONLY")
        .ok()
        .and_then(|s| s.trim().parse().ok())
}

/// How many worker threads a fuzz run uses.
pub fn workers() -> usize {
    std::env::var("DNSKIT_FUZZ_THREADS")
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or_else(|| {
            std::thread::available_parallelism()
                .map_or(1, std::num::NonZero::get)
                .min(8)
        })
}

// ---------------------------------------------------------------------------------------------------------------
// The scripted network.

/// A question as the network keys it: the lowercase name and the type.
pub type Key = (String, u16);

pub fn key(name: &Name, qtype: Type) -> Key {
    (name.to_string().to_ascii_lowercase(), qtype.0)
}

pub fn key_of(name: &str, qtype: Type) -> Key {
    (format!("{name}.").to_ascii_lowercase(), qtype.0)
}

/// What a validation did.
#[derive(Debug)]
pub struct Run {
    /// `None` when the driver gave up: the validation did not end within the bound on sends.
    pub result: Option<Result<Validated, ValidationError>>,
    /// Every query the validator sent, retries included.
    pub sends: usize,
    /// The distinct questions among them.
    pub distinct: usize,
    /// Every question asked, in order.
    pub asked: Vec<Key>,
    /// Replies the stub refused, and queries nothing answered.
    pub refused: usize,
    pub unanswered: usize,
    pub elapsed: Duration,
}

/// The most queries a driver sends before it calls a validation unbounded. The budget is 64 questions, each sent at
/// most twice over UDP and twice over TCP, and the policy deadline cuts it earlier.
pub const MAX_SENDS: usize = 1024;

#[derive(Clone, Default)]
pub struct Net {
    answers: BTreeMap<Key, Vec<u8>>,
    /// Answered to a question nothing else answers.
    pub fallback: Option<Vec<u8>>,
    /// Junk datagrams delivered before each reply: wrong IDs and wrong questions, which a stub must drop.
    pub flood: usize,
}

impl Net {
    pub fn new() -> Self {
        Self::default()
    }

    /// Every captured response of `tests/dnssec_fixtures`, by its question, in file-name order.
    pub fn captured() -> Self {
        let dir = capture::path("x");
        let dir = dir.parent().unwrap().to_path_buf();
        let mut paths: Vec<_> = fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.extension().is_some_and(|e| e == "hex"))
            .collect();
        paths.sort();
        let mut net = Self::new();
        for path in paths {
            let text = fs::read_to_string(&path).unwrap();
            net.put_bytes(crate::common::hex(text.trim()));
        }
        net
    }

    pub fn put_bytes(&mut self, bytes: Vec<u8>) {
        let m = Message::decode(&bytes).unwrap();
        let q = &m.questions[0];
        self.answers.insert(key(&q.name, q.qtype), bytes);
    }

    pub fn put(&mut self, message: &Message) {
        self.put_bytes(message.encode(&EncodeOptions::default()).unwrap().bytes);
    }

    /// Answer `k` with `bytes`, whatever the question inside them.
    pub fn put_for(&mut self, k: Key, bytes: Vec<u8>) {
        self.answers.insert(k, bytes);
    }

    pub fn get(&self, k: &Key) -> Option<&Vec<u8>> {
        self.answers.get(k)
    }

    pub fn answer_for(&self, name: &str, qtype: Type) -> Vec<u8> {
        self.answers[&key_of(name, qtype)].clone()
    }

    pub fn message_for(&self, name: &str, qtype: Type) -> Message {
        Message::decode(&self.answer_for(name, qtype)).unwrap()
    }

    pub fn remove(&mut self, name: &str, qtype: Type) {
        self.answers.remove(&key_of(name, qtype));
    }

    /// Run `validation` to its end on virtual time, answering from the script, and measure it.
    pub fn drive(
        &self,
        v: &mut Validator,
        validation: &mut dnskit::dnssec::Validation,
        start: Duration,
        junk: &mut Rng,
    ) -> Run {
        let began = Instant::now();
        let mut now = start;
        let mut run = Run {
            result: None,
            sends: 0,
            distinct: 0,
            asked: Vec::new(),
            refused: 0,
            unanswered: 0,
            elapsed: Duration::ZERO,
        };
        let mut id: u16 = 0x1234;
        loop {
            id = id.wrapping_add(7919);
            match validation.step(v, now, id) {
                ValStep::Done(result) => {
                    run.result = Some(result);
                    break;
                }
                ValStep::Send {
                    message, timeout, ..
                } => {
                    run.sends += 1;
                    if run.sends > MAX_SENDS {
                        break;
                    }
                    let query = Message::decode(&message).unwrap();
                    let q = &query.questions[0];
                    let k = key(&q.name, q.qtype);
                    run.asked.push(k.clone());
                    let reply = self.answers.get(&k).or(self.fallback.as_ref());
                    let Some(bytes) = reply else {
                        run.unanswered += 1;
                        now += timeout;
                        continue;
                    };
                    for _ in 0..self.flood {
                        let datagram = junk_datagram(junk, bytes, query.header.id);
                        let _ = validation.receive(v, now, &datagram);
                    }
                    let mut reply = bytes.clone();
                    if reply.len() >= 2 {
                        reply[..2].copy_from_slice(&query.header.id.to_be_bytes());
                    }
                    if validation.receive(v, now, &reply).is_some() {
                        // The stub did not take it: as good as a lost packet.
                        run.refused += 1;
                        now += timeout;
                    }
                }
            }
        }
        run.distinct = run.asked.iter().collect::<BTreeSet<_>>().len();
        run.elapsed = began.elapsed();
        run
    }
}

/// A datagram a stub must refuse: random octets, a real reply under another ID, or a real reply cut short.
fn junk_datagram(rng: &mut Rng, real: &[u8], id: u16) -> Vec<u8> {
    match rng.below(4) {
        0 => {
            let n = rng.below(600);
            rng.bytes(n)
        }
        1 => {
            let mut d = real.to_vec();
            let other = id ^ (1 + rng.u16() % 0xfffe);
            if d.len() >= 2 {
                d[..2].copy_from_slice(&other.to_be_bytes());
            }
            d
        }
        2 => {
            let mut d = real.to_vec();
            if d.len() >= 2 {
                d[..2].copy_from_slice(&id.to_be_bytes());
            }
            d.truncate(rng.below(d.len().max(1)));
            // A truncated reply under the right ID is a malformed message: refused or ignored.
            d
        }
        _ => {
            // The right ID with a question of another name: the stub compares the question.
            let mut m = Message::decode(real).unwrap_or_else(|_| empty_message());
            if let Some(q) = m.questions.first_mut() {
                q.name = Name::from_dotted("unrelated.invalid").unwrap();
            }
            m.header.id = id;
            m.encode(&EncodeOptions::default())
                .map_or_else(|_| rng.bytes(40), |e| e.bytes)
        }
    }
}

fn empty_message() -> Message {
    Message {
        header: dnskit::wire::Header::default(),
        questions: Vec::new(),
        answers: Vec::new(),
        authority: Vec::new(),
        additional: Vec::new(),
    }
}

pub fn validator(anchors: TrustAnchors) -> Validator {
    validator_with(anchors, ValidatorConfig::default())
}

pub fn validator_with(anchors: TrustAnchors, config: ValidatorConfig) -> Validator {
    let stub = StubResolver::new(Policy::default(), 1).unwrap();
    Validator::new(stub, anchors, config).unwrap()
}

/// Ask one question of a fresh validation on `net` at the capture time.
pub fn ask(net: &Net, v: &mut Validator, qname: &str, qtype: Type, seed: u64) -> Run {
    let name = Name::from_dotted(qname).unwrap();
    let mut validation = v
        .validate(name, qtype, Duration::ZERO, CAPTURE_TIME)
        .unwrap();
    net.drive(v, &mut validation, Duration::ZERO, &mut Rng::new(seed))
}

/// An unsigned response of the kind a resolver gives for a name in an unsigned zone, with one record.
pub fn unsigned_answer(owner: &str, rdata: Rdata, qtype: Type) -> Message {
    use dnskit::wire::{Header, Question};
    Message {
        header: Header {
            qr: true,
            rd: true,
            ra: true,
            ..Header::default()
        },
        questions: vec![Question {
            name: Name::from_dotted(owner).unwrap(),
            qtype,
            qclass: Class::IN,
        }],
        answers: vec![Record {
            name: Name::from_dotted(owner).unwrap(),
            class: Class::IN,
            ttl: Ttl::from_wire(300),
            rdata,
        }],
        authority: Vec::new(),
        additional: Vec::new(),
    }
}

/// A response whose answer section is the CNAME chain `c0 -> c1 -> ... -> c<links>`, with an A record at the end when
/// `end` is given.
pub fn cname_chain(links: usize, end: Option<&str>, qname: &str) -> Message {
    let names: Vec<String> = (0..=links).map(|i| format!("c{i}.example.test")).collect();
    let mut m = unsigned_answer(qname, Rdata::A([192, 0, 2, 9].into()), Type::A);
    m.answers.clear();
    let mut owner = Name::from_dotted(qname).unwrap();
    for next in names.iter().skip(1).take(links) {
        let target = Name::from_dotted(next).unwrap();
        m.answers.push(Record {
            name: owner,
            class: Class::IN,
            ttl: Ttl::from_wire(300),
            rdata: Rdata::Cname(target.clone()),
        });
        owner = target;
    }
    if let Some(end) = end {
        m.answers.push(Record {
            name: Name::from_dotted(end).unwrap(),
            class: Class::IN,
            ttl: Ttl::from_wire(300),
            rdata: Rdata::A([192, 0, 2, 9].into()),
        });
    }
    m
}

// ---------------------------------------------------------------------------------------------------------------
// What a result says, for the oracle.

/// The part of a [`Validated`] that an application would use, in a form that survives changes which cannot matter:
/// owner names lowercase, TTLs left out, RDATA in canonical form, the records as a set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Content {
    pub kind: String,
    pub final_name: String,
    pub records: BTreeSet<(String, u16, u16, Vec<u8>)>,
}

pub fn content(v: &Validated) -> Content {
    Content {
        kind: format!("{:?}", v.kind),
        final_name: v.final_name.to_string().to_ascii_lowercase(),
        records: v
            .records
            .iter()
            .map(|r| {
                (
                    r.name.to_string().to_ascii_lowercase(),
                    r.rtype().0,
                    r.class.0,
                    canonical_rdata(&r.rdata).unwrap_or_else(|e| format!("{e:?}").into_bytes()),
                )
            })
            .collect(),
    }
}

/// The outcome of a validation as a word, for counts.
pub fn outcome_word(r: &Result<Validated, ValidationError>) -> &'static str {
    match r {
        Ok(v) => match v.security {
            dnskit::dnssec::Security::Secure => "secure",
            _ => "insecure",
        },
        Err(ValidationError::Bogus(_)) => "bogus",
        Err(_) => "indeterminate",
    }
}

/// What a mutated run may be, given the unmutated one. `None` when it is acceptable, else what is wrong.
///
/// The oracle is conservative in the direction of security: a mutated response may validate as Secure only when what
/// it says is what the unmutated Secure answer said (same kind, same final name, same records as a set). Anything else
/// that is Secure is a record or a proof that a signature did not cover. A mutated run of a chain that was Secure or
/// Bogus (it has a trust anchor and the data is signed) must also not come out Insecure: that is a downgrade.
pub fn judge(
    baseline: &Result<Validated, ValidationError>,
    mutated: &Result<Validated, ValidationError>,
    anchored: bool,
) -> Option<String> {
    let Ok(got) = mutated else { return None };
    let secure = matches!(got.security, dnskit::dnssec::Security::Secure);
    match baseline {
        Ok(base) if matches!(base.security, dnskit::dnssec::Security::Secure) => {
            if secure {
                let (a, b) = (content(base), content(got));
                (a != b).then(|| format!("Secure with other content:\n  was {a:?}\n  now {b:?}"))
            } else if anchored {
                Some(format!("downgrade: Secure became {:?}", got.security))
            } else {
                None
            }
        }
        Ok(base) => {
            // Insecure before. Secure now is a forgery, unless it is the same answer the other way: not possible,
            // an unauthenticated answer does not become authenticated by being edited.
            if secure {
                Some(format!(
                    "Secure where the unmutated answer was {:?}",
                    base.security
                ))
            } else {
                None
            }
        }
        Err(_) => {
            if secure {
                Some("Secure where the unmutated answer was an error".to_string())
            } else if anchored {
                Some(format!("downgrade: an error became {:?}", got.security))
            } else {
                None
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Mutation.

/// Names to put in a field: the zone cuts and unrelated names, besides those already in the message.
const STOCK_NAMES: &[&str] = &[
    "com",
    "org",
    "net",
    "example.com",
    "isc.org",
    "www.example.com",
    "a.b.c.d.e.f.g.h.example.com",
    "nonexistent.invalid",
    "x7q9zz-nonexistent.isc.org",
];

fn candidate_names(m: &Message, rng: &mut Rng) -> Name {
    if rng.chance(20) {
        return Name::root();
    }
    let mut owners: Vec<Name> = m
        .questions
        .iter()
        .map(|q| q.name.clone())
        .chain(
            m.answers
                .iter()
                .chain(&m.authority)
                .chain(&m.additional)
                .map(|r| r.name.clone()),
        )
        .collect();
    if rng.chance(30) || owners.is_empty() {
        let stock: &&str = rng.pick(STOCK_NAMES);
        owners.push(Name::from_dotted(stock).unwrap());
    }
    // An ancestor of one of them, sometimes.
    let n = rng.pick(&owners).clone();
    if rng.chance(40) {
        let labels: Vec<&[u8]> = n.labels().collect();
        let skip = rng.below(labels.len() + 1);
        Name::from_labels(labels[skip.min(labels.len())..].iter().copied()).unwrap_or(n)
    } else {
        n
    }
}

fn flip_case(name: &Name, rng: &mut Rng) -> Name {
    let labels: Vec<Vec<u8>> = name
        .labels()
        .map(|l| {
            l.iter()
                .map(|&b| {
                    if rng.chance(50) {
                        b.to_ascii_uppercase()
                    } else {
                        b
                    }
                })
                .collect()
        })
        .collect();
    Name::from_labels(labels.iter().map(Vec::as_slice)).unwrap_or_else(|_| name.clone())
}

fn append_label(name: &Name, label: &[u8]) -> Option<Name> {
    let mut labels: Vec<&[u8]> = vec![label];
    labels.extend(name.labels());
    Name::from_labels(labels).ok()
}

/// The length of the uncompressed name that starts at `at` in `data`.
fn wire_name_len(data: &[u8], at: usize) -> Option<usize> {
    let mut i = at;
    loop {
        let l = usize::from(*data.get(i)?);
        if l & 0xc0 != 0 {
            return None;
        }
        i += 1 + l;
        if l == 0 {
            return (i <= data.len()).then_some(i - at);
        }
    }
}

fn special_u32(rng: &mut Rng, old: u32) -> u32 {
    match rng.below(8) {
        0 => 0,
        1 => u32::MAX,
        2 => old.wrapping_add(1),
        3 => old.wrapping_sub(1),
        4 => 0x8000_0000,
        5 => old ^ (1 << rng.below(32)),
        _ => rng.u32(),
    }
}

fn special_u16(rng: &mut Rng, old: u16) -> u16 {
    match rng.below(6) {
        0 => 0,
        1 => u16::MAX,
        2 => old.wrapping_add(1),
        3 => old.wrapping_sub(1),
        _ => rng.u16(),
    }
}

fn put_u16(data: &mut [u8], at: usize, v: u16) {
    if let Some(s) = data.get_mut(at..at + 2) {
        s.copy_from_slice(&v.to_be_bytes());
    }
}

fn put_u32(data: &mut [u8], at: usize, v: u32) {
    if let Some(s) = data.get_mut(at..at + 4) {
        s.copy_from_slice(&v.to_be_bytes());
    }
}

fn get_u16(data: &[u8], at: usize) -> u16 {
    data.get(at..at + 2)
        .map_or(0, |s| u16::from_be_bytes([s[0], s[1]]))
}

fn get_u32(data: &[u8], at: usize) -> u32 {
    data.get(at..at + 4)
        .map_or(0, |s| u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

fn flip_some_bits(data: &mut Vec<u8>, rng: &mut Rng) {
    if data.is_empty() {
        data.push(rng.byte());
        return;
    }
    match rng.below(6) {
        0 => data.truncate(rng.below(data.len())),
        1 => {
            let extra = rng.below(40);
            data.extend(rng.bytes(extra));
        }
        2 => {
            let at = rng.below(data.len());
            data.remove(at);
        }
        3 => {
            let at = rng.below(data.len() + 1);
            data.insert(at, rng.byte());
        }
        _ => {
            for _ in 0..=rng.below(3) {
                let at = rng.below(data.len());
                data[at] ^= 1 << rng.below(8);
            }
        }
    }
}

/// Edit the RDATA of an RRSIG: one field at a time, the fields of RFC 4034 3.1.
fn mutate_rrsig(data: &mut Vec<u8>, m: &Message, rng: &mut Rng, log: &mut Vec<String>) {
    let field = rng.below(10);
    log.push(format!("rrsig field {field}"));
    match field {
        0 => {
            let t = *rng.pick(&[1u16, 2, 5, 6, 15, 16, 28, 43, 47, 48, 50, 99, 255]);
            put_u16(data, 0, t);
        }
        1 => {
            if let Some(b) = data.get_mut(2) {
                *b = *rng.pick(&[
                    0u8, 1, 3, 5, 7, 8, 10, 12, 13, 14, 15, 16, 17, 23, 253, 254, 255,
                ]);
            }
        }
        2 => {
            if let Some(b) = data.get_mut(3) {
                *b = match rng.below(4) {
                    0 => 0,
                    1 => b.wrapping_add(1),
                    2 => b.wrapping_sub(1),
                    _ => rng.byte(),
                };
            }
        }
        3 => {
            let v = special_u32(rng, get_u32(data, 4));
            put_u32(data, 4, v);
        }
        4 => {
            let v = special_u32(rng, get_u32(data, 8));
            put_u32(data, 8, v);
        }
        5 => {
            let v = special_u32(rng, get_u32(data, 12));
            put_u32(data, 12, v);
        }
        6 => {
            let v = special_u16(rng, get_u16(data, 16));
            put_u16(data, 16, v);
        }
        7 => {
            // The signer: another name, upper case, or the same name with a label more.
            if let Some(len) = wire_name_len(data, 18) {
                let old = Name::decode(data, 18, data.len()).ok().map(|(n, _)| n);
                let new = match (rng.below(3), old) {
                    (0, Some(old)) => flip_case(&old, rng),
                    (1, Some(old)) => append_label(&old, b"sub").unwrap_or(old),
                    _ => candidate_names(m, rng),
                };
                let mut out = data[..18].to_vec();
                out.extend_from_slice(new.as_wire());
                out.extend_from_slice(&data[18 + len..]);
                *data = out;
            }
        }
        8 => {
            // The signature.
            let start = wire_name_len(data, 18).map_or(data.len(), |l| 18 + l);
            if start < data.len() {
                let at = start + rng.below(data.len() - start);
                data[at] ^= 1 << rng.below(8);
            }
        }
        _ => flip_some_bits(data, rng),
    }
}

fn mutate_nsec(data: &mut Vec<u8>, m: &Message, rng: &mut Rng, log: &mut Vec<String>) {
    let Some(len) = wire_name_len(data, 0) else {
        flip_some_bits(data, rng);
        return;
    };
    match rng.below(5) {
        0 => {
            log.push("nsec next name".into());
            let new = candidate_names(m, rng);
            let mut out = new.as_wire().to_vec();
            out.extend_from_slice(&data[len..]);
            *data = out;
        }
        1 => {
            log.push("nsec next name, a label more".into());
            if let Ok((old, _)) = Name::decode(data, 0, data.len()) {
                if let Some(new) = append_label(&old, b"~") {
                    let mut out = new.as_wire().to_vec();
                    out.extend_from_slice(&data[len..]);
                    *data = out;
                }
            }
        }
        2 => {
            log.push("nsec bitmap bit".into());
            if data.len() > len + 2 {
                let at = len + 2 + rng.below(data.len() - len - 2);
                data[at] ^= 1 << rng.below(8);
            }
        }
        3 => {
            log.push("nsec bitmap replaced".into());
            let mut out = data[..len].to_vec();
            let picks = [1u16, 2, 5, 6, 43, 46, 47, 48, 128, 257];
            out.extend_from_slice(&bitmap_bytes(&mut picks.to_vec(), rng));
            *data = out;
        }
        _ => {
            log.push("nsec raw".into());
            flip_some_bits(data, rng);
        }
    }
}

/// A type bit map holding a random subset of `pool` (RFC 4034 4.1.2).
fn bitmap_bytes(pool: &mut Vec<u16>, rng: &mut Rng) -> Vec<u8> {
    pool.retain(|_| rng.chance(50));
    pool.sort_unstable();
    pool.dedup();
    let mut out = Vec::new();
    let mut idx = 0;
    while idx < pool.len() {
        let w = pool[idx] >> 8;
        let mut map = [0u8; 32];
        let mut used = 0;
        while idx < pool.len() && pool[idx] >> 8 == w {
            let bit = usize::from(pool[idx] & 0xff);
            map[bit / 8] |= 0x80 >> (bit % 8);
            used = used.max(bit / 8 + 1);
            idx += 1;
        }
        out.push(w as u8);
        out.push(used as u8);
        out.extend_from_slice(&map[..used]);
    }
    out
}

fn mutate_nsec3(data: &mut Vec<u8>, rng: &mut Rng, log: &mut Vec<String>) {
    if data.len() < 5 {
        flip_some_bits(data, rng);
        return;
    }
    let salt_len = usize::from(data[4]);
    let hash_at = 5 + salt_len;
    match rng.below(9) {
        0 => {
            log.push("nsec3 hash algorithm".into());
            data[0] = *rng.pick(&[0u8, 1, 2, 3, 255]);
        }
        1 => {
            log.push("nsec3 flags".into());
            data[1] = *rng.pick(&[0u8, 1, 2, 3, 0x80, 0xff]);
        }
        2 => {
            log.push("nsec3 iterations".into());
            let v = *rng.pick(&[0u16, 1, 2, 10, 50, 51, 100, 150, 500, 2500, 0x7fff, 0xffff]);
            put_u16(data, 2, v);
        }
        3 => {
            log.push("nsec3 salt length byte".into());
            data[4] = match rng.below(4) {
                0 => 0,
                1 => 255,
                2 => data[4].wrapping_add(1),
                _ => rng.byte(),
            };
        }
        4 => {
            log.push("nsec3 salt replaced, length kept consistent".into());
            let n = *rng.pick(&[0usize, 1, 8, 64, 255]);
            let mut out = data[..4].to_vec();
            out.push(n as u8);
            out.extend(rng.bytes(n));
            if let Some(rest) = data.get(hash_at..) {
                out.extend_from_slice(rest);
            }
            *data = out;
        }
        5 => {
            log.push("nsec3 hash length byte".into());
            if let Some(b) = data.get_mut(hash_at) {
                *b = match rng.below(4) {
                    0 => 0,
                    1 => 255,
                    2 => b.wrapping_add(1),
                    _ => b.wrapping_sub(1),
                };
            }
        }
        6 => {
            log.push("nsec3 next hash bit".into());
            if data.len() > hash_at + 1 {
                let at = hash_at + 1 + rng.below(data.len() - hash_at - 1);
                data[at] ^= 1 << rng.below(8);
            }
        }
        7 => {
            log.push("nsec3 bitmap bit".into());
            let after = hash_at + 1 + data.get(hash_at).map_or(0, |&l| usize::from(l));
            if data.len() > after + 2 {
                let at = after + 2 + rng.below(data.len() - after - 2);
                data[at] ^= 1 << rng.below(8);
            }
        }
        _ => {
            log.push("nsec3 raw".into());
            flip_some_bits(data, rng);
        }
    }
}

fn mutate_key_or_ds(data: &mut Vec<u8>, is_key: bool, rng: &mut Rng, log: &mut Vec<String>) {
    log.push(if is_key { "dnskey rdata" } else { "ds rdata" }.into());
    match rng.below(4) {
        0 => {
            // Flags (DNSKEY) or key tag (DS).
            let v = special_u16(rng, get_u16(data, 0));
            put_u16(data, 0, v);
        }
        1 => {
            // Protocol / algorithm (DNSKEY: byte 2 protocol, 3 algorithm; DS: 2 algorithm, 3 digest type).
            let at = 2 + rng.below(2);
            if let Some(b) = data.get_mut(at) {
                *b = *rng.pick(&[0u8, 1, 2, 3, 4, 5, 7, 8, 10, 13, 14, 15, 16, 255]);
            }
        }
        _ => flip_some_bits(data, rng),
    }
}

fn mutate_rdata(r: &mut Record, m: &Message, rng: &mut Rng, log: &mut Vec<String>) {
    match &mut r.rdata {
        Rdata::Unknown { rtype, data } => match *rtype {
            t if t == types::RRSIG => mutate_rrsig(data, m, rng, log),
            t if t == types::NSEC => mutate_nsec(data, m, rng, log),
            t if t == types::NSEC3 => mutate_nsec3(data, rng, log),
            t if t == types::DNSKEY => mutate_key_or_ds(data, true, rng, log),
            t if t == types::DS => mutate_key_or_ds(data, false, rng, log),
            _ => {
                log.push(format!("unknown rdata type {}", rtype.0));
                flip_some_bits(data, rng);
            }
        },
        Rdata::A(a) => {
            log.push("A address".into());
            let mut o = a.octets();
            o[rng.below(4)] ^= 1 << rng.below(8);
            *a = o.into();
        }
        Rdata::Aaaa(a) => {
            log.push("AAAA address".into());
            let mut o = a.octets();
            o[rng.below(16)] ^= 1 << rng.below(8);
            *a = o.into();
        }
        Rdata::Cname(n) | Rdata::Ns(n) | Rdata::Ptr(n) => {
            log.push("name rdata".into());
            let new = candidate_names(m, rng);
            *n = if rng.chance(30) {
                flip_case(&new, rng)
            } else {
                new
            };
        }
        Rdata::Mx { preference, .. } => {
            log.push("MX preference".into());
            *preference = special_u16(rng, *preference);
        }
        Rdata::Soa(s) => {
            log.push("SOA serial".into());
            s.serial = special_u32(rng, s.serial);
        }
        Rdata::Txt(t) => {
            log.push("TXT".into());
            let n = rng.below(40);
            t.push(rng.bytes(n));
        }
        _ => log.push("rdata untouched".into()),
    }
}

/// The three record sections of a message, by number.
fn section(m: &mut Message, which: usize) -> &mut Vec<Record> {
    match which {
        0 => &mut m.answers,
        1 => &mut m.authority,
        _ => &mut m.additional,
    }
}

fn pick_record(m: &mut Message, rng: &mut Rng) -> Option<(usize, usize)> {
    let sizes = [m.answers.len(), m.authority.len(), m.additional.len()];
    let total: usize = sizes.iter().sum();
    if total == 0 {
        return None;
    }
    let mut n = rng.below(total);
    for (s, size) in sizes.iter().enumerate() {
        if n < *size {
            return Some((s, n));
        }
        n -= size;
    }
    None
}

/// One structural or field mutation of a decoded message. Returns false when it found nothing to act on.
pub fn mutate_message_once(m: &mut Message, rng: &mut Rng, log: &mut Vec<String>) -> bool {
    let op = rng.below(24);
    match op {
        0 | 1 => {
            // Duplicate a record, sometimes many times.
            let Some((s, i)) = pick_record(m, rng) else {
                return false;
            };
            let copies = if rng.chance(15) {
                1 + rng.below(300)
            } else {
                1 + rng.below(3)
            };
            log.push(format!("duplicate record {s}:{i} x{copies}"));
            let r = section(m, s)[i].clone();
            for _ in 0..copies {
                let at = rng.below(section(m, s).len() + 1);
                section(m, s).insert(at, r.clone());
            }
        }
        2 | 3 => {
            let Some((s, i)) = pick_record(m, rng) else {
                return false;
            };
            log.push(format!("remove record {s}:{i}"));
            section(m, s).remove(i);
        }
        4 => {
            // Reorder a section.
            let s = rng.below(3);
            let len = section(m, s).len();
            if len < 2 {
                return false;
            }
            log.push(format!("shuffle section {s}"));
            for i in (1..len).rev() {
                let j = rng.below(i + 1);
                section(m, s).swap(i, j);
            }
        }
        5 => {
            let Some((s, i)) = pick_record(m, rng) else {
                return false;
            };
            let to = rng.below(3);
            log.push(format!("move record {s}:{i} to section {to}"));
            let r = section(m, s).remove(i);
            let at = rng.below(section(m, to).len() + 1);
            section(m, to).insert(at, r);
        }
        6 => {
            let (a, b) = *rng.pick(&[(0usize, 1usize), (0, 2), (1, 2)]);
            log.push(format!("swap sections {a} and {b}"));
            let first = std::mem::take(section(m, a));
            let second = std::mem::take(section(m, b));
            *section(m, a) = second;
            *section(m, b) = first;
        }
        7 | 8 => {
            let Some((s, i)) = pick_record(m, rng) else {
                return false;
            };
            let old = section(m, s)[i].ttl.get();
            let new = special_u32(rng, old);
            log.push(format!("ttl of {s}:{i} to {new}"));
            section(m, s)[i].ttl = Ttl::from_wire(new);
        }
        9..=14 => {
            // Edit the RDATA, preferring DNSSEC records: pick several candidates and take the first that is one.
            let mut chosen = None;
            for _ in 0..4 {
                let Some((s, i)) = pick_record(m, rng) else {
                    return false;
                };
                let t = section(m, s)[i].rtype();
                chosen = Some((s, i));
                if [
                    types::RRSIG,
                    types::NSEC,
                    types::NSEC3,
                    types::DNSKEY,
                    types::DS,
                ]
                .contains(&t)
                {
                    break;
                }
            }
            let (s, i) = chosen.unwrap();
            log.push(format!("rdata of {s}:{i}"));
            let mut r = section(m, s)[i].clone();
            let ctx = m.clone();
            mutate_rdata(&mut r, &ctx, rng, log);
            section(m, s)[i] = r;
        }
        15 => {
            let Some((s, i)) = pick_record(m, rng) else {
                return false;
            };
            let new = candidate_names(m, rng);
            log.push(format!("owner of {s}:{i} to {new}"));
            let r = &mut section(m, s)[i];
            r.name = match rng.below(3) {
                0 => flip_case(&r.name, rng),
                _ => new,
            };
        }
        16 => {
            let Some((s, i)) = pick_record(m, rng) else {
                return false;
            };
            log.push(format!("class of {s}:{i}"));
            section(m, s)[i].class =
                *rng.pick(&[Class::IN, Class(3), Class(4), Class(254), Class(255)]);
        }
        17 => {
            // Change the type of an opaque record.
            let Some((s, i)) = pick_record(m, rng) else {
                return false;
            };
            let new = *rng.pick(&[
                types::RRSIG,
                types::NSEC,
                types::NSEC3,
                types::DNSKEY,
                types::DS,
                Type(99),
                Type(1),
            ]);
            if let Rdata::Unknown { rtype, .. } = &mut section(m, s)[i].rdata {
                log.push(format!("type of {s}:{i} to {}", new.0));
                *rtype = new;
            } else {
                return false;
            }
        }
        18 => {
            // Put the rdata of one record on another (a signature on the wrong RRset, a key on a DS).
            let Some((s, i)) = pick_record(m, rng) else {
                return false;
            };
            let Some((t, j)) = pick_record(m, rng) else {
                return false;
            };
            log.push(format!("rdata of {s}:{i} onto {t}:{j}"));
            let rd = section(m, s)[i].rdata.clone();
            section(m, t)[j].rdata = rd;
        }
        19 => {
            log.push("header flags".into());
            let h = &mut m.header;
            match rng.below(6) {
                0 => h.aa = !h.aa,
                1 => h.tc = !h.tc,
                2 => h.ad = !h.ad,
                3 => h.cd = !h.cd,
                4 => h.ra = !h.ra,
                _ => h.rd = !h.rd,
            }
        }
        20 => {
            let rc = *rng.pick(&[
                dnskit::wire::Rcode::NOERROR,
                dnskit::wire::Rcode::NXDOMAIN,
                dnskit::wire::Rcode::SERVFAIL,
                dnskit::wire::Rcode::REFUSED,
                dnskit::wire::Rcode::FORMERR,
            ]);
            log.push(format!("rcode {rc:?}"));
            m.header.rcode = rc;
        }
        21 => {
            // An unrelated unsigned record, or a signature or proof record from nowhere.
            let s = rng.below(3);
            let owner = candidate_names(m, rng);
            let rdata = match rng.below(4) {
                0 => Rdata::A([203, 0, 113, rng.byte()].into()),
                1 => Rdata::Unknown {
                    rtype: types::NSEC,
                    data: {
                        let mut d = candidate_names(m, rng).as_wire().to_vec();
                        d.extend_from_slice(&bitmap_bytes(&mut vec![1, 46, 47], rng));
                        d
                    },
                },
                2 => {
                    let n = 18 + rng.below(80);
                    Rdata::Unknown {
                        rtype: types::RRSIG,
                        data: rng.bytes(n),
                    }
                }
                _ => {
                    let mut d = vec![1u8, 1, 0, 3, 0, 10];
                    d.extend(rng.bytes(8));
                    d.push(0);
                    d.extend(rng.bytes(21));
                    Rdata::Unknown {
                        rtype: types::NSEC3,
                        data: d,
                    }
                }
            };
            log.push(format!("extra record in section {s}"));
            section(m, s).push(Record {
                name: owner,
                class: Class::IN,
                ttl: Ttl::from_wire(300),
                rdata,
            });
        }
        22 => {
            // Remove all the signatures, or all the denial records: the resolver strips DNSSEC data.
            let strip_nsec = rng.chance(50);
            log.push(
                if strip_nsec {
                    "strip NSEC/NSEC3"
                } else {
                    "strip RRSIG"
                }
                .into(),
            );
            let sigs = [types::RRSIG];
            let denial = [types::NSEC, types::NSEC3, types::RRSIG];
            let kill: &[Type] = if strip_nsec { &denial } else { &sigs };
            for s in 0..3 {
                section(m, s).retain(|r| !kill.contains(&r.rtype()));
            }
        }
        _ => {
            let Some((s, i)) = pick_record(m, rng) else {
                return false;
            };
            log.push(format!("set TTL of section {s}:{i} to 0 and mixed class"));
            section(m, s)[i].ttl = Ttl::from_wire(0);
        }
    }
    true
}

/// One byte-level mutation of an encoded message.
pub fn mutate_bytes(bytes: &mut Vec<u8>, rng: &mut Rng, log: &mut Vec<String>) {
    match rng.below(6) {
        0 => {
            let at = rng.below(bytes.len().max(1));
            log.push(format!("truncate at {at}"));
            bytes.truncate(at);
        }
        1 => {
            // The counts of the header.
            if bytes.len() >= 12 {
                let which = 4 + 2 * rng.below(4);
                let v = special_u16(rng, get_u16(bytes, which));
                log.push(format!("header count at {which} to {v}"));
                put_u16(bytes, which, v);
            }
        }
        2 => {
            let at = rng.below(bytes.len().max(1));
            let extra = rng.below(64);
            log.push(format!("insert {extra} octets at {at}"));
            let junk = rng.bytes(extra);
            bytes.splice(at..at, junk);
        }
        3 => {
            if bytes.len() > 1 {
                let from = rng.below(bytes.len());
                let len = rng.below(bytes.len() - from).min(200);
                let at = rng.below(bytes.len());
                log.push(format!("copy {len} octets from {from} to {at}"));
                let piece = bytes[from..from + len].to_vec();
                bytes.splice(at..at.min(bytes.len()), piece);
            }
        }
        _ => {
            let n = 1 + rng.below(4);
            log.push(format!("{n} bit flips"));
            for _ in 0..n {
                if !bytes.is_empty() {
                    let at = rng.below(bytes.len());
                    bytes[at] ^= 1 << rng.below(8);
                }
            }
        }
    }
}

/// A mutation of one encoded response: byte-level 25 times in 100, else one to three message-level edits that are
/// encoded again. `None` when the result could not be encoded (the edit made something no message can hold).
pub fn mutate_response(original: &[u8], rng: &mut Rng, log: &mut Vec<String>) -> Option<Vec<u8>> {
    if rng.chance(25) {
        let mut bytes = original.to_vec();
        for _ in 0..=rng.below(2) {
            mutate_bytes(&mut bytes, rng, log);
        }
        return Some(bytes);
    }
    let mut m = Message::decode(original).ok()?;
    let mut done = 0;
    for _ in 0..=rng.below(3) {
        if mutate_message_once(&mut m, rng, log) {
            done += 1;
        }
    }
    if done == 0 {
        return None;
    }
    let opts = EncodeOptions {
        compress: rng.chance(50),
        ..EncodeOptions::default()
    };
    m.encode(&opts).ok().map(|e| e.bytes)
}

/// The hex of a message, for a failing case that someone will replay.
pub fn to_hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}
