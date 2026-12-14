//! Shared fixtures for the zone and responder tests: a lab zone under `.test` and a raw request builder that does not
//! go through the library's encoder, so a bug in the encoder cannot hide a bug in the responder.
#![allow(dead_code)]

use dnskit::server::{Config, Reply, RequestContext, Responder};
use dnskit::wire::{Message, Name, Rdata, Soa, Type};
use dnskit::zone::{Zone, ZoneSet};
use std::net::{Ipv4Addr, Ipv6Addr};

pub fn n(s: &str) -> Name {
    Name::from_dotted(s).unwrap()
}

pub fn soa(minimum: u32) -> Rdata {
    Rdata::Soa(Soa {
        mname: n("ns.lab.test"),
        rname: n("hostmaster.lab.test"),
        serial: 2_026_120_501,
        refresh: 7200,
        retry: 900,
        expire: 1_209_600,
        minimum,
    })
}

fn a(o: u8) -> Rdata {
    Rdata::A(Ipv4Addr::new(192, 0, 2, o))
}

fn aaaa(s: &str) -> Rdata {
    Rdata::Aaaa(s.parse::<Ipv6Addr>().unwrap())
}

/// The lab zone: SOA ttl 3600 / minimum 300, an A-only host, a multi-A host, an AAAA-only host, CNAMEs, MX, an
/// empty non-terminal chain under `a.b.c`, and TXT sets of two sizes.
pub fn lab_zone() -> Zone {
    let mut z = Zone::builder(n("lab.test"))
        .add(n("lab.test"), 3600, soa(300))
        .add(n("lab.test"), 3600, Rdata::Ns(n("ns.lab.test")))
        .add(n("ns.lab.test"), 3600, a(53))
        .add(n("a-only.lab.test"), 3600, a(10))
        .add(n("multi.lab.test"), 120, a(11))
        .add(n("multi.lab.test"), 120, a(12))
        .add(n("multi.lab.test"), 120, a(13))
        .add(n("v6.lab.test"), 3600, aaaa("2001:db8::1"))
        .add(n("alias.lab.test"), 600, Rdata::Cname(n("a-only.lab.test")))
        .add(n("alias2.lab.test"), 600, Rdata::Cname(n("alias.lab.test")))
        .add(n("loop1.lab.test"), 60, Rdata::Cname(n("loop2.lab.test")))
        .add(n("loop2.lab.test"), 60, Rdata::Cname(n("loop1.lab.test")))
        .add(
            n("gone.lab.test"),
            60,
            Rdata::Cname(n("nothing-here.lab.test")),
        )
        .add(
            n("away.lab.test"),
            60,
            Rdata::Cname(n("www.elsewhere.test")),
        )
        .add(
            n("mail.lab.test"),
            3600,
            Rdata::Mx {
                preference: 10,
                exchange: n("mx.lab.test"),
            },
        )
        .add(
            n("mail.lab.test"),
            3600,
            Rdata::Mx {
                preference: 20,
                exchange: n("mx.lab.test"),
            },
        )
        .add(n("mx.lab.test"), 3600, a(25))
        .add(n("mx.lab.test"), 3600, aaaa("2001:db8::25"))
        .add(n("leaf.a.b.c.lab.test"), 3600, a(99))
        .add(n("MixedCase.lab.test"), 3600, a(77));
    for (name, count, len) in [
        ("mid.lab.test", 3u8, 80),
        ("mid2.lab.test", 6, 80),
        ("big.lab.test", 14, 100),
    ] {
        for i in 0..count {
            z = z.add(n(name), 3600, Rdata::Txt(vec![vec![b'a' + i; len]]));
        }
    }
    z = z.add(n("bigalias.lab.test"), 60, Rdata::Cname(n("big.lab.test")));
    z = z
        .add(
            n("_sip._udp.lab.test"),
            3600,
            Rdata::Srv {
                priority: 0,
                weight: 1,
                port: 5060,
                target: n("mx.lab.test"),
            },
        )
        .add(
            n("_443._tcp.lab.test"),
            3600,
            Rdata::Tlsa {
                usage: 3,
                selector: 1,
                matching: 1,
                data: vec![0xAB; 32],
            },
        )
        .add(
            n("rp.lab.test"),
            3600,
            Rdata::Unknown {
                rtype: Type(17),
                data: b"\x02ns\x03lab\x04test\x00\x00".to_vec(),
            },
        );
    z.build().unwrap()
}

pub fn responder_with(config: Config) -> Responder {
    let mut set = ZoneSet::new();
    set.insert(lab_zone()).unwrap();
    Responder::new(set, config)
}

pub fn responder() -> Responder {
    responder_with(Config::default())
}

/// An OPT record to put in a request.
#[derive(Clone, Default)]
pub struct Opt {
    pub payload: u16,
    pub version: u8,
    pub flags: u16,
    pub options: Vec<(u16, Vec<u8>)>,
}

/// A request, assembled octet by octet.
#[derive(Clone)]
pub struct Req {
    pub id: u16,
    /// The 16 bits after the ID: QR, OPCODE, AA, TC, RD, RA, Z, AD, CD, RCODE.
    pub flags: u16,
    pub name: String,
    pub qtype: u16,
    pub qclass: u16,
    pub opt: Option<Opt>,
}

pub const RD: u16 = 0x0100;
pub const Z: u16 = 0x0040;
pub const AD: u16 = 0x0020;
pub const CD: u16 = 0x0010;
pub const DO: u16 = 0x8000;

impl Req {
    pub fn new(name: &str, qtype: Type) -> Self {
        Self {
            id: 0x1234,
            flags: 0,
            name: name.into(),
            qtype: qtype.0,
            qclass: 1,
            opt: None,
        }
    }
    pub fn rd(self) -> Self {
        self.flag(RD)
    }
    pub fn flag(mut self, f: u16) -> Self {
        self.flags |= f;
        self
    }
    pub fn opcode(mut self, op: u16) -> Self {
        self.flags |= op << 11;
        self
    }
    pub fn edns(self, payload: u16) -> Self {
        self.opt(Opt {
            payload,
            ..Opt::default()
        })
    }
    pub fn opt(mut self, o: Opt) -> Self {
        self.opt = Some(o);
        self
    }
    pub fn class(mut self, c: u16) -> Self {
        self.qclass = c;
        self
    }

    pub fn qname_wire(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for label in self
            .name
            .trim_end_matches('.')
            .split('.')
            .filter(|l| !l.is_empty())
        {
            out.push(u8::try_from(label.len()).unwrap());
            out.extend_from_slice(label.as_bytes());
        }
        out.push(0);
        out
    }

    pub fn bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&self.id.to_be_bytes());
        out.extend_from_slice(&self.flags.to_be_bytes());
        out.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, u8::from(self.opt.is_some())]);
        out.extend_from_slice(&self.qname_wire());
        out.extend_from_slice(&self.qtype.to_be_bytes());
        out.extend_from_slice(&self.qclass.to_be_bytes());
        if let Some(o) = &self.opt {
            out.push(0);
            out.extend_from_slice(&41u16.to_be_bytes());
            out.extend_from_slice(&o.payload.to_be_bytes());
            out.extend_from_slice(&[0, o.version]);
            out.extend_from_slice(&o.flags.to_be_bytes());
            let mut rdata = Vec::new();
            for (code, data) in &o.options {
                rdata.extend_from_slice(&code.to_be_bytes());
                rdata.extend_from_slice(&u16::try_from(data.len()).unwrap().to_be_bytes());
                rdata.extend_from_slice(data);
            }
            out.extend_from_slice(&u16::try_from(rdata.len()).unwrap().to_be_bytes());
            out.extend_from_slice(&rdata);
        }
        out
    }
}

pub fn send(r: &Responder, req: &[u8], ctx: RequestContext) -> Vec<u8> {
    match r.handle(req, &ctx) {
        Reply::Send(b) => b,
        Reply::Drop(d) => panic!("unexpected drop: {d:?}"),
    }
}

pub fn udp(r: &Responder, req: &Req) -> Vec<u8> {
    send(r, &req.bytes(), RequestContext::udp())
}

pub fn tcp(r: &Responder, req: &Req) -> Vec<u8> {
    send(r, &req.bytes(), RequestContext::tcp())
}

pub fn parse(bytes: &[u8]) -> Message {
    Message::decode(bytes).unwrap_or_else(|e| panic!("reply does not decode ({e:?}): {bytes:02x?}"))
}

/// Decode a hex string with whitespace.
pub fn hex(s: &str) -> Vec<u8> {
    let clean: String = s.split_whitespace().collect();
    (0..clean.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&clean[i..i + 2], 16).unwrap())
        .collect()
}
