use std::net::IpAddr;

use super::Error;
use crate::wire::{Class, Edns, Message, Name, Rcode, Rdata, Ttl, Type};

/// The longest message a response may be: a 16-bit TCP length cannot say more (RFC 1035 4.2.2).
pub const MAX_RESPONSE_LEN: usize = 65_535;

/// The most CNAME hops followed inside one response. A chain longer than this is reported, not followed.
pub const MAX_CNAME_CHAIN: usize = 8;

/// The default cap on a received TTL, in seconds: one week, the figure RFC 8767 4 recommends.
pub const DEFAULT_TTL_CAP: u32 = 604_800;

/// How the walk down CNAME records ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainStatus {
    /// The last name has no CNAME record in the answer section.
    Complete,
    /// More than [`MAX_CNAME_CHAIN`] hops; the walk stopped at the cap.
    TooLong,
    /// A CNAME pointed back at a name already on the chain.
    Loop,
}

/// A response that answers with nothing (RFC 2308 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Negative {
    /// The name does not exist.
    NxDomain {
        /// How long this may be cached: the smaller of the SOA's TTL and MINIMUM (RFC 2308 5), capped at
        /// [`DEFAULT_TTL_CAP`], or at the cap given to [`Response::parse_with_ttl_cap`]; `None` without an SOA, when it must not be cached.
        ttl: Option<u32>,
    },
    /// The name exists with no record of the type asked.
    NoData {
        /// As for [`Negative::NxDomain`].
        ttl: Option<u32>,
    },
    /// NS records and no SOA: the server points elsewhere and says nothing about the name (RFC 2308 2.2).
    Referral,
}

/// An address found in the answer section, owned by the question name or a name reached by CNAMEs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedAddress {
    /// The record owner.
    pub owner: Name,
    /// The A or AAAA address.
    pub addr: IpAddr,
    /// The TTL as received, clamped to the cap. A wire value with the top bit set is read as the large positive
    /// number it is and then clamped (RFC 8767 4, 6), not treated as zero.
    pub ttl: Ttl,
}

/// A parsed response with the addresses it carries.
///
/// Only the answer section of this one message is read. Nothing is fetched, cached or trusted beyond it: a CNAME
/// whose target has no address in the same answer section yields no address (RFC 2181 9 is for the caller to apply).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    /// The whole message: header, question, answer, authority and additional records.
    pub message: Message,
    /// The TC flag. Whether to retry over TCP is the matcher's call: see [`super::Outcome::RetryOverTcp`].
    pub truncated: bool,
    /// The full RCODE: the header's four bits plus the OPT record's upper eight when an OPT is present.
    pub rcode: Rcode,
    /// The OPT record, when present.
    pub edns: Option<Edns>,
    /// The CNAME targets followed, in order, starting from the name after the question name.
    pub cname_chain: Vec<Name>,
    /// How the CNAME walk ended.
    pub chain: ChainStatus,
    /// A and AAAA addresses owned by the question name or a chain name, in answer order.
    pub addresses: Vec<ResolvedAddress>,
    /// The cap this response was read with; [`Response::negative`] applies it to the TTL it reports.
    ttl_cap: u32,
}

/// Whether `name` is `zone` or below it.
fn at_or_under(name: &Name, zone: &Name) -> bool {
    let name: Vec<&[u8]> = name.labels().collect();
    let zone: Vec<&[u8]> = zone.labels().collect();
    name.len() >= zone.len()
        && name[name.len() - zone.len()..]
            .iter()
            .zip(&zone)
            .all(|(a, b)| a.eq_ignore_ascii_case(b))
}

/// The CNAME targets from the question name on, at most `limit` of them, and how the walk ended. A target that `last`
/// accepts ends it: nothing the message says beyond that name is read.
pub(super) fn walk_cnames(
    message: &Message,
    limit: usize,
    last: impl Fn(&Name) -> bool,
) -> (Vec<Name>, ChainStatus) {
    let Some(question) = message.questions.first() else {
        return (Vec::new(), ChainStatus::Complete);
    };
    let mut names: Vec<&Name> = vec![&question.name];
    let mut status = ChainStatus::Complete;
    while let Some(&cur) = names.last() {
        let next = message.answers.iter().find_map(|r| match &r.rdata {
            Rdata::Cname(t) if r.class == Class::IN && r.name == *cur => Some(t),
            _ => None,
        });
        let Some(target) = next else { break };
        if names.contains(&target) {
            status = ChainStatus::Loop;
            break;
        }
        if names.len() > limit {
            status = ChainStatus::TooLong;
            break;
        }
        names.push(target);
        if last(target) {
            break;
        }
    }
    (names.into_iter().skip(1).cloned().collect(), status)
}

impl Response {
    /// Decode `bytes` and read the addresses, clamping TTLs to [`DEFAULT_TTL_CAP`].
    ///
    /// # Errors
    /// [`Error::TooLarge`], [`Error::Wire`] for anything the wire codec refuses, [`Error::NotAResponse`] when QR is
    /// clear.
    pub fn parse(bytes: &[u8]) -> Result<Self, Error> {
        Self::parse_with_ttl_cap(bytes, DEFAULT_TTL_CAP)
    }

    /// As [`Response::parse`] with a caller-chosen TTL cap.
    ///
    /// # Errors
    /// As [`Response::parse`].
    pub fn parse_with_ttl_cap(bytes: &[u8], ttl_cap: u32) -> Result<Self, Error> {
        if bytes.len() > MAX_RESPONSE_LEN {
            return Err(Error::TooLarge(bytes.len()));
        }
        Self::from_message_with_ttl_cap(Message::decode(bytes)?, ttl_cap)
    }

    /// Read an already decoded message, clamping TTLs to [`DEFAULT_TTL_CAP`].
    ///
    /// # Errors
    /// [`Error::NotAResponse`] when QR is clear, [`Error::Wire`] for a malformed OPT record.
    pub fn from_message(message: Message) -> Result<Self, Error> {
        Self::from_message_with_ttl_cap(message, DEFAULT_TTL_CAP)
    }

    /// As [`Response::from_message`] with a caller-chosen TTL cap.
    ///
    /// # Errors
    /// As [`Response::from_message`].
    pub fn from_message_with_ttl_cap(message: Message, ttl_cap: u32) -> Result<Self, Error> {
        if !message.header.qr {
            return Err(Error::NotAResponse);
        }
        let edns = message.edns()?;
        let rcode = message.rcode();
        let truncated = message.header.tc;

        let (cname_chain, chain_status) = walk_cnames(&message, MAX_CNAME_CHAIN, |_| false);
        let names: Vec<&Name> = message
            .questions
            .first()
            .map(|q| &q.name)
            .into_iter()
            .chain(&cname_chain)
            .collect();

        let addresses = message
            .answers
            .iter()
            .filter(|r| r.class == Class::IN && names.contains(&&r.name))
            .filter_map(|r| {
                let addr = match &r.rdata {
                    Rdata::A(a) => IpAddr::V4(*a),
                    Rdata::Aaaa(a) => IpAddr::V6(*a),
                    _ => return None,
                };
                Some(ResolvedAddress {
                    owner: r.name.clone(),
                    addr,
                    ttl: r.ttl.capped(ttl_cap),
                })
            })
            .collect();
        drop(names);

        Ok(Self {
            message,
            truncated,
            rcode,
            edns,
            cname_chain,
            chain: chain_status,
            addresses,
            ttl_cap,
        })
    }

    /// What kind of negative answer this is, if it is one: NXDOMAIN, or NOERROR with no record of the question's type
    /// at the end of the CNAME chain. The TTL reported is capped like the addresses' TTLs are.
    #[must_use]
    pub fn negative(&self) -> Option<Negative> {
        self.negative_capped(self.ttl_cap)
    }

    /// [`Response::negative`] with the TTL cap of the caller, whatever cap the response was read with.
    pub(crate) fn negative_capped(&self, ttl_cap: u32) -> Option<Negative> {
        let question = self.message.questions.first()?;
        // A question for CNAME or ANY is about the name itself.
        let end = match question.qtype {
            Type::CNAME | Type::ANY => &question.name,
            _ => self.cname_chain.last().unwrap_or(&question.name),
        };
        let has_data = self.message.answers.iter().any(|r| {
            r.class == question.qclass
                && r.name == *end
                && (question.qtype == Type::ANY || r.rdata.rtype() == question.qtype)
        });
        let ttl = self.message.authority.iter().find_map(|r| match &r.rdata {
            Rdata::Soa(soa) if at_or_under(end, &r.name) => {
                Some(r.ttl.get().min(soa.minimum).min(ttl_cap))
            }
            _ => None,
        });
        if self.rcode == Rcode::NXDOMAIN {
            return Some(Negative::NxDomain { ttl });
        }
        if self.rcode != Rcode::NOERROR || has_data {
            return None;
        }
        let referral =
            ttl.is_none() && self.message.authority.iter().any(|r| r.rtype() == Type::NS);
        Some(if referral {
            Negative::Referral
        } else {
            Negative::NoData { ttl }
        })
    }
}
