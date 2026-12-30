//! A scripted network for the validator: answers each query with a captured or built response, by question, and
//! drives a [`Validation`] to its end on virtual time.
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::fs;
use std::time::Duration;

use dnskit::client::stub::{Policy, StubResolver};
use dnskit::dnssec::{
    TrustAnchors, ValStep, Validated, Validation, ValidationError, Validator, ValidatorConfig,
};
use dnskit::wire::{EncodeOptions, Message, Name, Type};

/// A question as the network keys it: the lowercase name and the type.
pub type Key = (String, u16);

pub fn key(name: &Name, qtype: Type) -> Key {
    (name.to_string().to_ascii_lowercase(), qtype.0)
}

#[derive(Default)]
pub struct Net {
    answers: BTreeMap<Key, Vec<u8>>,
    /// Every query sent, in order.
    pub asked: Vec<Key>,
    /// The queries nothing answered.
    pub unanswered: Vec<Key>,
    next_id: u16,
}

impl Net {
    pub fn new() -> Self {
        Self::default()
    }

    /// Every captured response in `tests/dnssec_fixtures`, by its question. The header ID is patched to the query's.
    pub fn captured() -> Self {
        let dir = super::capture::path("x");
        let dir = dir.parent().unwrap();
        let mut net = Self::new();
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().is_some_and(|e| e == "hex") {
                let text = fs::read_to_string(&path).unwrap();
                net.put_bytes(super::hex(text.trim()));
            }
        }
        net
    }

    fn put_bytes(&mut self, bytes: Vec<u8>) {
        let m = Message::decode(&bytes).unwrap();
        let q = &m.questions[0];
        self.answers.insert(key(&q.name, q.qtype), bytes);
    }

    /// Answer the question of `message` with it.
    pub fn put(&mut self, message: &Message) {
        self.put_bytes(message.encode(&EncodeOptions::default()).unwrap().bytes);
    }

    /// The answer kept for `name` and `qtype`.
    pub fn answer_for(&self, name: &str, qtype: Type) -> Vec<u8> {
        self.answers[&(format!("{name}.").to_ascii_lowercase(), qtype.0)].clone()
    }

    /// Stop answering `name` and `qtype`.
    pub fn remove(&mut self, name: &str, qtype: Type) {
        self.answers
            .remove(&(format!("{name}.").to_ascii_lowercase(), qtype.0));
    }

    /// The number of queries sent for `qtype`.
    pub fn asked_for(&self, qtype: Type) -> usize {
        self.asked.iter().filter(|k| k.1 == qtype.0).count()
    }

    /// [`Net::run`] with each answer taking `delay` to arrive: the reply is received `delay` after the query was sent,
    /// so what a validation measured early in its run is older by the time it ends.
    pub fn run_paced(
        &mut self,
        v: &mut Validator,
        validation: &mut Validation,
        start: Duration,
        delay: Duration,
    ) -> (Result<Validated, ValidationError>, Duration) {
        let mut now = start;
        for _ in 0..400 {
            self.next_id = self.next_id.wrapping_add(7919);
            match validation.step(v, now, self.next_id) {
                ValStep::Done(result) => return (result, now),
                ValStep::Send {
                    message, timeout, ..
                } => {
                    let query = Message::decode(&message).unwrap();
                    let q = &query.questions[0];
                    let k = key(&q.name, q.qtype);
                    self.asked.push(k.clone());
                    if let Some(bytes) = self.answers.get(&k) {
                        now += delay;
                        let mut reply = bytes.clone();
                        reply[..2].copy_from_slice(&query.header.id.to_be_bytes());
                        assert_eq!(validation.receive(v, now, &reply), None, "{k:?}");
                    } else {
                        self.unanswered.push(k);
                        now += timeout;
                    }
                }
            }
        }
        panic!("the validation did not end");
    }

    /// Run `validation` until it is done, answering from the script. A query nothing answers is left to time out.
    /// Returns the result and the virtual time at the end.
    pub fn run(
        &mut self,
        v: &mut Validator,
        validation: &mut Validation,
        start: Duration,
    ) -> (Result<Validated, ValidationError>, Duration) {
        let mut now = start;
        for _ in 0..400 {
            self.next_id = self.next_id.wrapping_add(7919);
            match validation.step(v, now, self.next_id) {
                ValStep::Done(result) => return (result, now),
                ValStep::Send {
                    message, timeout, ..
                } => {
                    let query = Message::decode(&message).unwrap();
                    let q = &query.questions[0];
                    let k = key(&q.name, q.qtype);
                    self.asked.push(k.clone());
                    if let Some(bytes) = self.answers.get(&k) {
                        let mut reply = bytes.clone();
                        reply[..2].copy_from_slice(&query.header.id.to_be_bytes());
                        assert_eq!(validation.receive(v, now, &reply), None, "{k:?}");
                    } else {
                        self.unanswered.push(k);
                        now += timeout;
                    }
                }
            }
        }
        panic!("the validation did not end");
    }
}

/// A validator over a one-server stub with the default policy.
pub fn validator(anchors: TrustAnchors) -> Validator {
    validator_with(anchors, ValidatorConfig::default())
}

pub fn validator_with(anchors: TrustAnchors, config: ValidatorConfig) -> Validator {
    let stub = StubResolver::new(Policy::default(), 1).unwrap();
    Validator::new(stub, anchors, config).unwrap()
}

pub fn secs(s: u64) -> Duration {
    Duration::from_secs(s)
}
