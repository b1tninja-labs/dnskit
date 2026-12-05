use std::net::IpAddr;

use super::Error;
use crate::wire::{Class, Edns, Message, Name, Rcode, Rdata, Ttl};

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

        let mut names: Vec<&Name> = Vec::new();
        let mut chain_status = ChainStatus::Complete;
        if let Some(q) = message.questions.first() {
            names.push(&q.name);
            while let Some(&cur) = names.last() {
                let next = message.answers.iter().find_map(|r| match &r.rdata {
                    Rdata::Cname(t) if r.class == Class::IN && r.name == *cur => Some(t),
                    _ => None,
                });
                let Some(target) = next else { break };
                if names.contains(&target) {
                    chain_status = ChainStatus::Loop;
                    break;
                }
                if names.len() > MAX_CNAME_CHAIN {
                    chain_status = ChainStatus::TooLong;
                    break;
                }
                names.push(target);
            }
        }
        let cname_chain = names.iter().skip(1).map(|&n| n.clone()).collect();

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

        Ok(Self {
            message,
            truncated,
            rcode,
            edns,
            cname_chain,
            chain: chain_status,
            addresses,
        })
    }
}
