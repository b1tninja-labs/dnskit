//! Shared test support: a deterministic mutation corpus.
//!
//! No randomness crate and no clock-seeded generator: the PRNG is xorshift64* with a seed the caller states, so a
//! failing input is reproducible from `(seed, index)`. Include with `mod common;` and call [`run_corpus`] with a closure
//! that exercises whatever parser is under test; the server tests reuse it the same way.
#![allow(dead_code)] // each test crate uses a different part of this module

use dnskit::wire::{
    Class, Edns, EdnsOption, EncodeOptions, Header, Message, Name, OptionCode, Question, Rcode,
    Rdata, Record, Soa, Ttl, Type,
};
use std::net::{Ipv4Addr, Ipv6Addr};

/// xorshift64* (Vigna 2016): small, fast, deterministic.
#[derive(Debug, Clone)]
pub struct XorShift(u64);

impl XorShift {
    /// A generator for `seed`. Zero is a fixed point of xorshift, so it is replaced.
    pub fn new(seed: u64) -> Self {
        Self(if seed == 0 {
            0x9e37_79b9_7f4a_7c15
        } else {
            seed
        })
    }

    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    /// A value in `0..n` (`n` must be nonzero; the bias is irrelevant for fuzzing).
    pub fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next_u64() % (n.max(1) as u64)).unwrap_or(0)
    }

    pub fn byte(&mut self) -> u8 {
        u8::try_from(self.next_u64() & 0xff).unwrap_or(0)
    }
}

fn n(s: &str) -> Name {
    Name::from_dotted(s).unwrap()
}

fn rec(owner: &str, ttl: u32, rdata: Rdata) -> Record {
    Record {
        name: n(owner),
        class: Class::IN,
        ttl: Ttl::from_wire(ttl),
        rdata,
    }
}

fn base(id: u16, qr: bool, name: &str, qtype: Type) -> Message {
    Message {
        header: Header {
            id,
            qr,
            rd: true,
            ra: qr,
            ..Header::default()
        },
        questions: vec![Question {
            name: n(name),
            qtype,
            qclass: Class::IN,
        }],
        ..Message::default()
    }
}

fn edns(payload: u16, options: Vec<EdnsOption>) -> Record {
    Edns {
        udp_payload: payload,
        extended_rcode: 0,
        version: 0,
        flags: 0,
        options,
    }
    .to_record()
}

/// Valid messages: queries, responses with compression, EDNS, and every typed RDATA the codec knows.
#[allow(clippy::too_many_lines)] // a table of fixtures reads best in one place
pub fn fixtures() -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut push = |m: &Message, compress: bool| {
        let opts = EncodeOptions {
            compress,
            max_size: None,
        };
        out.push(m.encode(&opts).unwrap().bytes);
    };

    push(&base(1, false, "www.example.test", Type::A), true);

    let mut q = base(2, false, "example.test", Type::AAAA);
    q.additional.push(edns(1232, Vec::new()));
    push(&q, true);

    let mut r = base(3, true, "www.example.test", Type::A);
    r.answers = vec![
        rec(
            "www.example.test",
            300,
            Rdata::Cname(n("edge.cdn.example.test")),
        ),
        rec(
            "edge.cdn.example.test",
            60,
            Rdata::A(Ipv4Addr::new(192, 0, 2, 1)),
        ),
        rec(
            "edge.cdn.example.test",
            60,
            Rdata::Aaaa(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
        ),
    ];
    r.authority = vec![
        rec("example.test", 3600, Rdata::Ns(n("ns1.example.test"))),
        rec("example.test", 3600, Rdata::Ns(n("ns2.example.test"))),
    ];
    r.additional = vec![
        rec(
            "ns1.example.test",
            3600,
            Rdata::A(Ipv4Addr::new(192, 0, 2, 53)),
        ),
        edns(
            1232,
            vec![
                EdnsOption {
                    code: OptionCode::NSID,
                    data: b"ns1".to_vec(),
                },
                EdnsOption {
                    code: OptionCode::PADDING,
                    data: vec![0; 8],
                },
            ],
        ),
    ];
    push(&r, true);
    push(&r, false);

    let mut m = base(4, true, "example.test", Type::ANY);
    m.answers = vec![
        rec(
            "example.test",
            3600,
            Rdata::Soa(Soa {
                mname: n("ns1.example.test"),
                rname: n("hostmaster.example.test"),
                serial: 2026_1205,
                refresh: 7200,
                retry: 900,
                expire: 1_209_600,
                minimum: 300,
            }),
        ),
        rec(
            "example.test",
            3600,
            Rdata::Mx {
                preference: 10,
                exchange: n("mail.example.test"),
            },
        ),
        rec(
            "example.test",
            3600,
            Rdata::Txt(vec![b"v=spf1 -all".to_vec(), b"second".to_vec()]),
        ),
        rec(
            "4.2.0.192.in-addr.arpa",
            3600,
            Rdata::Ptr(n("host.example.test")),
        ),
        rec(
            "example.test",
            3600,
            Rdata::Unknown {
                rtype: Type(65),
                data: vec![0, 1, 0xc0, 12, 0xff],
            },
        ),
    ];
    push(&m, true);

    let mut nx = base(5, true, "nope.example.test", Type::A);
    nx.header.rcode = Rcode::NXDOMAIN;
    nx.header.aa = true;
    nx.authority = vec![rec(
        "example.test",
        300,
        Rdata::Soa(Soa {
            mname: n("ns1.example.test"),
            rname: n("hostmaster.example.test"),
            serial: 1,
            refresh: 2,
            retry: 3,
            expire: 4,
            minimum: 5,
        }),
    )];
    push(&nx, true);

    out.push(compressed_rdata(true));
    out.push(compressed_rdata(false));

    out
}

/// The types whose RDATA names are decompressed on receipt (RFC 3597 4), and the typed SRV and TLSA.
pub const NAMED_RDATA_TYPES: [u16; 9] = [17, 18, 21, 24, 26, 30, 33, 35, 52];

/// One record of each of [`NAMED_RDATA_TYPES`], written by hand because the encoder never compresses these names: each
/// name is a pointer to the question, or a label and then that pointer. A response carries them as answers, a query as
/// additional records.
fn compressed_rdata(response: bool) -> Vec<u8> {
    const PTR: &[u8] = &[0xC0, 0x0C];
    const FOO: &[u8] = b"\x03foo\xC0\x0C";
    let sig: &[u8] = &[0, 1, 5, 2, 0, 0, 0, 60, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10];
    let records: [(u16, Vec<u8>); 9] = [
        (17, [PTR, FOO].concat()),
        (18, [&[0, 1], FOO].concat()),
        (21, [&[0, 2], PTR].concat()),
        (24, [sig, PTR, &[0xC0, 0x0C, 0xFF]].concat()),
        (26, [&[0, 10], PTR, FOO].concat()),
        (30, [FOO, &[0x40, 0x01]].concat()),
        (33, [&[0, 1, 0, 2, 0, 3], FOO].concat()),
        (
            35,
            [b"\x00\x64\x00\x0a\x01s\x07SIP+D2U\x00".as_slice(), PTR].concat(),
        ),
        (52, vec![3, 1, 1, 0xAB, 0xCD, 0xEF]),
    ];
    let count = u8::try_from(records.len()).unwrap();
    let (flags, an, ar) = if response {
        (0x80, count, 0)
    } else {
        (0x01, 0, count)
    };
    let mut m = vec![0, 6, flags, 0, 0, 1, 0, an, 0, 0, 0, ar];
    m.extend_from_slice(b"\x07example\x04test\x00\x00\x01\x00\x01");
    for (rtype, rdata) in records {
        m.extend_from_slice(PTR);
        m.extend_from_slice(&rtype.to_be_bytes());
        m.extend_from_slice(&[0, 1, 0, 0, 0, 60]);
        m.extend_from_slice(&u16::try_from(rdata.len()).unwrap().to_be_bytes());
        m.extend_from_slice(&rdata);
    }
    m
}

/// One mutation of `buf`, chosen and parameterised by `rng`.
pub fn mutate(buf: &mut Vec<u8>, rng: &mut XorShift) {
    let len = buf.len();
    match rng.below(8) {
        // Flip one bit.
        0 if len > 0 => {
            let i = rng.below(len);
            buf[i] ^= 1 << rng.below(8);
        }
        // Replace one byte.
        1 if len > 0 => {
            let i = rng.below(len);
            buf[i] = rng.byte();
        }
        // Length edit: overwrite a 16-bit field-sized window with an edge value (RDLENGTH, label lengths, ...).
        2 if len >= 2 => {
            let i = rng.below(len - 1);
            let v: u16 = [0, 1, 0xff, 0x100, 0x3f, 0x40, 0x7fff, 0x8000, 0xffff][rng.below(9)];
            buf[i..i + 2].copy_from_slice(&v.to_be_bytes());
        }
        // Label-length edit: set a byte to a boundary label length or type.
        3 if len > 0 => {
            let i = rng.below(len);
            buf[i] = [0, 1, 62, 63, 64, 0x7f, 0x80, 0xbf, 0xc0, 0xff][rng.below(10)];
        }
        // Pointer edit: write 0xC0|hi, lo anywhere, aimed at the header, itself, a later offset, or anywhere.
        4 if len >= 2 => {
            let i = rng.below(len - 1);
            let target = match rng.below(5) {
                0 => 0,
                1 => 12,
                2 => i,
                3 => i + 1 + rng.below(64),
                _ => rng.below(len + 8),
            } & 0x3fff;
            let [hi, lo] = u16::try_from(target).unwrap_or(0).to_be_bytes();
            buf[i] = 0xc0 | hi;
            buf[i + 1] = lo;
        }
        // Count edit: rewrite one of QDCOUNT, ANCOUNT, NSCOUNT, ARCOUNT.
        5 if len >= 12 => {
            let i = 4 + 2 * rng.below(4);
            let v: u16 = [0, 1, 2, 3, 255, 0x1000, 0xffff][rng.below(7)];
            buf[i..i + 2].copy_from_slice(&v.to_be_bytes());
        }
        // Truncate.
        6 if len > 0 => buf.truncate(rng.below(len)),
        // Extend with trailing bytes.
        7 => {
            for _ in 0..=rng.below(16) {
                buf.push(rng.byte());
            }
        }
        _ => {
            // The chosen mutation did not apply to this length: still change something.
            buf.push(rng.byte());
        }
    }
}

/// Run `mutations` deterministic mutants of [`fixtures`] through `f`, after the unmutated fixtures themselves.
///
/// Each mutant starts from a fixture picked in turn and takes one to three stacked mutations. The sequence depends
/// only on `seed` and `mutations`.
pub fn run_corpus(seed: u64, mutations: usize, f: impl FnMut(&[u8])) {
    run_corpus_over(&fixtures(), seed, mutations, f);
}

/// As [`run_corpus`] over caller-supplied fixtures (for example the same messages with a TCP length prefix).
pub fn run_corpus_over(base: &[Vec<u8>], seed: u64, mutations: usize, mut f: impl FnMut(&[u8])) {
    for fixture in base {
        f(fixture);
    }
    let mut rng = XorShift::new(seed);
    for i in 0..mutations {
        let mut buf = base[i % base.len()].clone();
        for _ in 0..=rng.below(3) {
            mutate(&mut buf, &mut rng);
        }
        f(&buf);
    }
}
