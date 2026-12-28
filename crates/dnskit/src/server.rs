//! The static-zone authoritative responder (rows `resp.*`, `edns.*`, `size.*`, `hostile.reflect`, `hostile.amplify`).
//!
//! [`Responder::handle`] is a pure function of the loaded zones, the [`Config`], the request octets and the
//! [`RequestContext`]: no clock, no randomness, no sockets, no recursion. The caller owns the sockets and passes
//! each request (for TCP, one message with the two-octet length already removed by [`crate::stream`]) and sends back
//! whatever [`Reply`] says.
//!
//! # Defaults taken for the owner decisions in `ROADMAP.md`
//!
//! - **D5, UDP cap:** [`Config::udp_cap`] defaults to 1232 and is also the payload size the responder advertises in
//!   its OPT. The effective UDP limit is the smallest of 512 (no OPT), the requestor's payload size (floor 512)
//!   and the cap. The cap itself is floored at 512 (RFC 1035 4.2.1) and limited to [`MAX_UDP_PAYLOAD`].
//! - **D4, amplification:** [`Config::amplification_multiple`] defaults to 4. It is a design cap, not an RFC rule,
//!   and applies to UDP only: a reply longer than `request_len * multiple + minimal_len` is replaced by the minimal
//!   reply with TC set, so the client retries over TCP. TCP is not bounded this way (the peer proved its address).
//! - **D11, QDCOUNT 0 with OPCODE 0:** FORMERR (as is QDCOUNT above 1, RFC 9619 4).
//! - **D12, ANY:** one synthesised HINFO (RFC 8482 4.2) by default, or a single `RRset` with
//!   [`AnyPolicy::SingleRrset`]; the same on UDP and TCP. An owner with a CNAME is answered with that CNAME under
//!   either policy, and the chain is not followed: 4.2 permits synthesis only without one, and the standard algorithm
//!   (RFC 8482 4; RFC 1034 3.6.2, 4.3.2) then applies. TC is never set to mark the answer as partial (RFC 8482 7);
//!   an `RRset` answer is still subject to the size and amplification limits below.
//! - **D9, TTL:** only 0 to 2147483647 is ever emitted (the zone loader refuses anything else).
//! - **D10, wildcards:** opt-in per zone (see [`crate::zone`]); off by default. **D13:** zones come from the Rust API
//!   or from [`crate::zone::text`].
//! - **D21, delegation:** opt-in per zone (see [`crate::zone`]); off by default.
//!
//! # Referrals
//!
//! A name at or below a zone cut gets the cut's NS `RRset` in the authority section, AA clear and no answer, whatever
//! the type, ANY included (RFC 1034 4.3.2 step 3b; RFC 2181 6.1). DS at the cut is the parent's and is answered with AA
//! (RFC 4035 3.1.4.1). After a CNAME the reply keeps the CNAMEs and AA, which speaks for the first owner (RFC 9499 4).
//! No DS is put in a referral: that is for security-aware servers (RFC 4035 3.1.4), and this one signs nothing.
//!
//! The additional section holds the name servers' A and AAAA records, each set from the authoritative data of a loaded
//! zone where there is one and otherwise from the delegating zone. Glue for a name server at or below the cut is required
//! (RFC 9471 3.1): if all of it does not fit, TC is set. Over UDP that includes the amplification cap, so a large
//! delegation is a minimal reply with TC and the client retries over TCP. Glue for other name servers is optional
//! (3.2): what does not fit is dropped with TC clear. Glue appears in no other reply.
//!
//! # Other rules recorded here
//!
//! - A QCLASS other than IN is REFUSED, as is a name below no loaded zone, and AXFR and IXFR. REFUSED never says
//!   which zones exist.
//! - A name in `.onion` or `.invalid` is NXDOMAIN, and a name in `.localhost` is the loopback address for A and AAAA
//!   and no data for any other type, loaded zones notwithstanding (RFC 7686 2; RFC 6761 6.3, 6.4). AA is clear, there is
//!   no SOA and the TTL is 0. A CNAME, NS, MX or SRV target under one of the three is not looked up.
//! - The OPT record is judged first: a malformed or second OPT is FORMERR and a higher EDNS version is BADVERS,
//!   whatever the opcode and question count (RFC 6891 6.1.1, 6.1.3).
//! - OPCODE other than 0 is otherwise NOTIMP with the question echoed when it is one parseable question, whatever
//!   the body (RFC 8906 7). A query type the zone does not hold is NODATA (or NXDOMAIN for a missing name). The query-only
//!   and meta types OPT, TKEY, TSIG, MAILB and MAILA are NOTIMP once the name is inside a loaded zone.
//! - A request of one or two octets is dropped (there is no flags octet to tell a query from a response, and a
//!   12-octet reply to two octets would be an amplifier); a request of 3 to 11 octets that is not a response gets a
//!   header-only FORMERR.
//! - A malformed message that is a query gets the minimal FORMERR (header, a re-encoded question if it parses, and
//!   an OPT if one can be found). The offending bytes are never echoed.
//! - A CNAME chain is followed inside the loaded zones for at most [`MAX_CNAME_HOPS`] CNAME records and stops at a
//!   repeat. When the cap or a repeat ends the walk the reply is NOERROR with the CNAMEs collected so far and no terminal
//!   record: RFC 1034 4.3.2 sets no limit and defines no error for a long chain, and a resolver is expected to follow
//!   the chain itself and signal a loop (RFC 1034 3.6.2), so SERVFAIL would discard data that is correct.
//! - Flags: ID, OPCODE and RD are copied; QR set; AA set for answers from a loaded zone; RA, the reserved bit, AD and
//!   CD are always clear.

use crate::client::SpecialUse;
use crate::wire::{
    Class, Counts, Edns, EncodeOptions, Header, Message, Name, Opcode, Question, Rcode, Rdata,
    Record, Ttl, Type, peek_question,
};
use crate::zone::{Lookup, Node, RrSet, Zone, ZoneSet};
use std::collections::BTreeSet;
use std::net::{Ipv4Addr, Ipv6Addr};

/// The most CNAME records one answer carries for one question.
pub const MAX_CNAME_HOPS: usize = 8;

/// TKEY, a meta type (RFC 6895 3.1; IANA registry).
const TKEY: Type = Type(249);
/// The smallest legal UDP limit (RFC 1035 2.3.4, 4.2.1; RFC 6891 6.2.3).
const MIN_UDP: usize = 512;
/// The largest UDP payload an IPv4 datagram can carry: 65535 less the 8-octet UDP header and the 20-octet IP header.
pub const MAX_UDP_PAYLOAD: u16 = 65_507;
/// The largest DNS message over TCP (a two-octet length, RFC 1035 4.2.2).
const MAX_TCP: usize = 65535;

/// How QTYPE ANY is answered (RFC 8482 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AnyPolicy {
    /// A synthesised HINFO with CPU `RFC8482` and an empty OS (RFC 8482 4.2), except at an owner with a CNAME,
    /// which is answered with the CNAME. The default.
    #[default]
    Hinfo,
    /// One `RRset` of the node: the CNAME if there is one, else the lowest type number.
    SingleRrset,
}

/// Responder settings. See the module documentation for the defaults.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Config {
    /// The UDP size cap, also advertised in the reply's OPT. Values under 512 act as 512, and values over
    /// [`MAX_UDP_PAYLOAD`] (65507, the largest payload of an IPv4 UDP datagram: 65535 less 8 octets of UDP header and 20 of
    /// IP header) act as that. Default 1232.
    pub udp_cap: u16,
    /// Reply size over UDP is limited to `request_len * multiple` plus the minimal reply. Values under 1 act as 1.
    /// Default 4.
    pub amplification_multiple: usize,
    /// How ANY is answered.
    pub any: AnyPolicy,
    /// The TTL of the HINFO record synthesised for ANY (RFC 8482 4.2, which has the operator choose it and make it
    /// configurable). `None`, the default, is the zone's negative TTL: the smaller of the SOA's TTL and its MINIMUM. A value
    /// over 2147483647 acts as that (RFC 2181 8).
    pub any_hinfo_ttl: Option<Ttl>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            udp_cap: 1232,
            amplification_multiple: 4,
            any: AnyPolicy::Hinfo,
            any_hinfo_ttl: None,
        }
    }
}

/// The transport a request arrived on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    /// A datagram: the size rules and the amplification cap apply.
    Udp,
    /// A stream: the reply may be up to 65535 octets.
    Tcp,
}

/// What the caller knows about a request besides its octets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RequestContext {
    /// How the request arrived and how the reply will leave.
    pub transport: Transport,
    /// Whether the peer address is unicast. A reply to anything else is a [`Reply::Drop`] (`hostile.reflect`).
    pub peer_is_unicast: bool,
}

impl RequestContext {
    /// A UDP request from a unicast peer.
    #[must_use]
    pub const fn udp() -> Self {
        Self {
            transport: Transport::Udp,
            peer_is_unicast: true,
        }
    }

    /// A TCP request from a unicast peer.
    #[must_use]
    pub const fn tcp() -> Self {
        Self {
            transport: Transport::Tcp,
            peer_is_unicast: true,
        }
    }
}

/// Why nothing is sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DropReason {
    /// The peer address is not unicast.
    NonUnicastPeer,
    /// Fewer than three octets: no flags octet, so a query cannot be told from a response.
    TooShort,
    /// QR is set: a reply to a response is never sent.
    IsResponse,
}

/// What to do with a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reply {
    /// Send these octets back to the peer, on the transport the request came on, unframed.
    Send(Vec<u8>),
    /// Send nothing.
    Drop(DropReason),
}

/// The authoritative responder.
#[derive(Debug, Clone)]
pub struct Responder {
    zones: ZoneSet,
    config: Config,
}

/// What a reply is built around.
struct Frame {
    id: u16,
    opcode: Opcode,
    rd: bool,
    question: Option<Question>,
    /// Whether the reply carries an OPT (the request had one).
    opt: bool,
    /// The requestor's payload size when its OPT parsed, else 0.
    requestor_payload: u16,
}

/// The records of a reply, grouped by `RRset` so a cut never splits one.
#[derive(Default)]
struct Body {
    rcode: u16,
    aa: bool,
    answers: Vec<Vec<Record>>,
    authority: Vec<Vec<Record>>,
    /// Additional `RRsets` without which the reply is incomplete (RFC 9471 3.1).
    glue: Vec<Vec<Record>>,
    additional: Vec<Vec<Record>>,
}

impl Body {
    fn rcode(rcode: Rcode) -> Self {
        Self {
            rcode: rcode.0,
            ..Self::default()
        }
    }
}

impl Responder {
    /// A responder for `zones`. The config is normalised (cap from 512 to [`MAX_UDP_PAYLOAD`], multiple at least 1).
    #[must_use]
    pub fn new(zones: ZoneSet, config: Config) -> Self {
        let config = Config {
            udp_cap: config.udp_cap.clamp(512, MAX_UDP_PAYLOAD),
            amplification_multiple: config.amplification_multiple.max(1),
            ..config
        };
        Self { zones, config }
    }

    /// The zones served.
    #[must_use]
    pub const fn zones(&self) -> &ZoneSet {
        &self.zones
    }

    /// The zones, to add, replace or remove one. A responder shared between threads is not changed in place: clone it
    /// (the zones are shared, not copied), change the clone, and swap it in.
    pub const fn zones_mut(&mut self) -> &mut ZoneSet {
        &mut self.zones
    }

    /// The effective configuration.
    #[must_use]
    pub const fn config(&self) -> &Config {
        &self.config
    }

    /// Answer one request.
    #[must_use]
    pub fn handle(&self, request: &[u8], ctx: &RequestContext) -> Reply {
        if !ctx.peer_is_unicast {
            return Reply::Drop(DropReason::NonUnicastPeer);
        }
        let Some(&flags) = request.get(2) else {
            return Reply::Drop(DropReason::TooShort);
        };
        if flags & 0x80 != 0 {
            return Reply::Drop(DropReason::IsResponse);
        }
        let bytes = match Message::decode(request) {
            Ok(msg) => self.answer(&msg, request.len(), *ctx),
            Err(_) => self.malformed(request, flags, *ctx),
        };
        Reply::Send(bytes)
    }

    /// A message that does not decode: NOTIMP for an unknown opcode, else FORMERR, never echoing the bytes.
    fn malformed(&self, request: &[u8], flags: u8, ctx: RequestContext) -> Vec<u8> {
        let id = u16::from_be_bytes([
            request.first().copied().unwrap_or(0),
            request.get(1).copied().unwrap_or(0),
        ]);
        let opcode = Opcode((flags >> 3) & 0x0f);
        let frame = Frame {
            id,
            opcode,
            rd: flags & 1 != 0,
            question: peek_question(request),
            opt: scan_for_opt(request),
            requestor_payload: 0,
        };
        let rcode = if opcode == Opcode::QUERY {
            Rcode::FORMERR
        } else {
            Rcode::NOTIMP
        };
        self.render(&frame, Body::rcode(rcode), ctx, request.len())
    }

    fn answer(&self, msg: &Message, req_len: usize, ctx: RequestContext) -> Vec<u8> {
        let h = &msg.header;
        let edns = msg.edns();
        let opt = msg
            .additional
            .iter()
            .any(|r| matches!(r.rdata, Rdata::Opt(_)));
        let mut frame = Frame {
            id: h.id,
            opcode: h.opcode,
            rd: h.rd,
            question: match msg.questions.as_slice() {
                [q] => Some(q.clone()),
                _ => None,
            },
            opt,
            requestor_payload: edns
                .as_ref()
                .ok()
                .and_then(Option::as_ref)
                .map_or(0, |e| e.udp_payload),
        };
        // RFC 6891 comes before the opcode and question count: a problem inside the OPT, a second OPT included, is
        // FORMERR with an OPT (6.1.1, 7), and a version this server does not implement MUST be BADVERS (6.1.3).
        match edns {
            Err(_) => {
                frame.opt = true;
                return self.render(&frame, Body::rcode(Rcode::FORMERR), ctx, req_len);
            }
            Ok(Some(e)) if e.version > 0 => {
                return self.render(&frame, Body::rcode(Rcode::BADVERS), ctx, req_len);
            }
            Ok(_) => {}
        }
        // RFC 8906 7: an opcode this server does not implement is NOTIMP, body unprocessed.
        if h.opcode != Opcode::QUERY {
            return self.render(&frame, Body::rcode(Rcode::NOTIMP), ctx, req_len);
        }
        // RFC 9619 4 (QDCOUNT above one) and decision D11 (zero).
        let Some(q) = frame.question.clone() else {
            return self.render(&frame, Body::rcode(Rcode::FORMERR), ctx, req_len);
        };
        let body = self.resolve(&q);
        self.render(&frame, body, ctx, req_len)
    }

    /// Everything after the message is known to be a well-formed standard query for `q`.
    fn resolve(&self, q: &Question) -> Body {
        let refused = || Body::rcode(Rcode::REFUSED);
        if matches!(q.qtype, Type::AXFR | Type::IXFR) || q.qclass != Class::IN {
            return refused();
        }
        // RFC 7686 2 (MUST for `.onion`) and RFC 6761 6.3, 6.4 items 5 and 6 (SHOULD): the answer is fixed by the
        // protocol, whatever zones are loaded. No zone here is its authority, so AA is clear and there is no SOA.
        match SpecialUse::of(&q.name) {
            Some(SpecialUse::Onion | SpecialUse::Invalid) => return Body::rcode(Rcode::NXDOMAIN),
            Some(SpecialUse::Localhost) => return localhost_body(q),
            Some(SpecialUse::Local) | None => {}
        }
        let Some(zone) = self.zones.find_zone(&q.name) else {
            return refused();
        };
        if matches!(
            q.qtype,
            Type::OPT | Type::TSIG | Type::MAILA | Type::MAILB | TKEY
        ) {
            return Body::rcode(Rcode::NOTIMP);
        }
        if q.qtype == Type::ANY && zone.delegation_for(&q.name).is_none() {
            return self.any_body(zone, &q.name);
        }
        self.chase(q)
    }

    /// RFC 8482: a single `RRset` or HINFO instead of the node's contents.
    fn any_body(&self, zone: &Zone, qname: &Name) -> Body {
        let mut body = Body {
            aa: true,
            ..Body::default()
        };
        let Some(node) = zone.node(qname).or_else(|| zone.source_of_synthesis(qname)) else {
            body.rcode = Rcode::NXDOMAIN.0;
            body.authority.push(vec![soa_record(zone)]);
            return body;
        };
        // RFC 8482 4.2: synthesis only when the owner has no CNAME.
        let group = match self.config.any {
            AnyPolicy::Hinfo if node.rrset(Type::CNAME).is_none() => {
                node.rrsets().next().map(|_| {
                    vec![Record {
                        name: qname.clone(),
                        class: Class::IN,
                        ttl: self
                            .config
                            .any_hinfo_ttl
                            .map_or_else(|| zone.negative_ttl(), |t| t.capped(Ttl::MAX)),
                        rdata: hinfo_rfc8482(),
                    }]
                })
            }
            _ => single_rrset(node).map(|s| records(qname, s)),
        };
        match group {
            Some(g) => body.answers.push(g),
            None => body.authority.push(vec![soa_record(zone)]),
        }
        body
    }

    /// RFC 1034 4.3.2 steps 3a and 3c for an ordinary type, following CNAMEs inside the loaded zones.
    fn chase(&self, q: &Question) -> Body {
        let mut body = Body {
            aa: true,
            ..Body::default()
        };
        // The first owner is written in the case of the query; later owners as the zone stores them. A synthesised
        // answer is owned by the name asked for, never by the wildcard node (RFC 4592 3.3.3).
        let mut owner = q.name.clone();
        let mut seen: Vec<Name> = vec![q.name.clone()];
        for _ in 0..MAX_CNAME_HOPS {
            match self.zones.lookup(&owner, q.qtype, Class::IN) {
                Lookup::Answer { rrset, .. } => {
                    body.answers.push(records(&owner, rrset));
                    self.additional_for(rrset, &mut body);
                    return body;
                }
                Lookup::Cname { rrset, .. } => {
                    body.answers.push(records(&owner, rrset));
                    let Some(Rdata::Cname(target)) = rrset.rdata().first() else {
                        return body;
                    };
                    if seen.contains(target)
                        || answered_by_rule(target)
                        || self.zones.find_zone(target).is_none()
                    {
                        return body;
                    }
                    seen.push(target.clone());
                    owner = target.clone();
                }
                Lookup::Referral { zone, cut } => {
                    // AA is about the first owner name (RFC 1035 4.1.1), which a CNAME before this was.
                    body.aa = !body.answers.is_empty();
                    self.referral(zone, cut, &mut body);
                    return body;
                }
                Lookup::NoData(zone) => {
                    body.authority.push(vec![soa_record(zone)]);
                    return body;
                }
                Lookup::NxDomain(zone) => {
                    body.rcode = Rcode::NXDOMAIN.0;
                    body.authority.push(vec![soa_record(zone)]);
                    return body;
                }
                Lookup::OutOfZone => return body,
            }
        }
        body
    }

    /// RFC 1034 4.3.2 step 3b: the delegation's NS `RRset` and whatever addresses are available for its name servers,
    /// authoritative ones before glue. Those at or below the cut are required (RFC 9471 3.1).
    fn referral(&self, zone: &Zone, cut: &Node, body: &mut Body) {
        let Some(ns) = cut.rrset(Type::NS) else {
            return;
        };
        body.authority.push(records(cut.name(), ns));
        let mut done: BTreeSet<&Name> = BTreeSet::new();
        for rd in ns.rdata() {
            let Rdata::Ns(target) = rd else {
                continue;
            };
            if !done.insert(target) || answered_by_rule(target) {
                continue;
            }
            let authoritative = self.authoritative_node(target);
            let held = zone.node(target);
            // Below the cut, `delegation_for` finds this cut: it is the topmost on the way down.
            let in_domain = zone
                .delegation_for(target)
                .is_some_and(|c| c.name() == cut.name());
            let group = if in_domain {
                &mut body.glue
            } else {
                &mut body.additional
            };
            for t in [Type::A, Type::AAAA] {
                // Type by type, so that no glue is left out for want of an authoritative set of its type.
                let set = authoritative
                    .and_then(|n| n.rrset(t))
                    .or_else(|| held.and_then(|n| n.rrset(t)));
                if let Some(set) = set {
                    group.push(records(target, set));
                }
            }
        }
    }

    /// The node of `name` in the loaded zone that is authoritative for it: none for glue.
    fn authoritative_node(&self, name: &Name) -> Option<&Node> {
        let zone = self.zones.find_zone(name)?;
        match zone.delegation_for(name) {
            Some(_) => None,
            None => zone.node(name),
        }
    }

    /// RFC 1034 4.3.2 step 6: A and AAAA of the targets of NS and MX answers, when they are loaded, and of SRV answers
    /// (RFC 2782, "Target"). Glue is not used: it is for referrals only (RFC 1034 4.2.1).
    fn additional_for(&self, rrset: &RrSet, body: &mut Body) {
        if !matches!(rrset.rtype(), Type::NS | Type::MX | Type::SRV) {
            return;
        }
        let mut done: BTreeSet<&Name> = BTreeSet::new();
        for rd in rrset.rdata() {
            let target = match rd {
                Rdata::Ns(target)
                | Rdata::Mx {
                    exchange: target, ..
                } => target,
                // The target "." says there is no such service (RFC 2782): there is no host to give addresses for.
                Rdata::Srv { target, .. } if !target.is_root() => target,
                _ => continue,
            };
            if !done.insert(target) || answered_by_rule(target) {
                continue;
            }
            let Some(node) = self.authoritative_node(target) else {
                continue;
            };
            for t in [Type::A, Type::AAAA] {
                if let Some(set) = node.rrset(t) {
                    body.additional.push(records(target, set));
                }
            }
        }
    }

    /// The effective size limit for a reply.
    fn limit(&self, frame: &Frame, ctx: RequestContext) -> usize {
        match ctx.transport {
            Transport::Tcp => MAX_TCP,
            Transport::Udp => {
                let requested = if frame.opt {
                    usize::from(frame.requestor_payload).max(MIN_UDP)
                } else {
                    MIN_UDP
                };
                requested.min(usize::from(self.config.udp_cap))
            }
        }
    }

    /// Append to the additional section the longest prefix of `groups` with which the message still encodes within
    /// `opts`, and give that encoding, or `None` when not even the first group fits.
    ///
    /// The sizes of prefixes only grow (compression refers backwards), so the prefix is found by bisection: O(log n)
    /// encodes rather than one per group.
    fn append_fitting(
        &self,
        frame: &Frame,
        body: &mut Body,
        mut groups: Vec<Vec<Record>>,
        tc: bool,
        opts: &EncodeOptions,
    ) -> Option<Vec<u8>> {
        let base = body.additional.len();
        let mut bytes = None;
        let mut fitting = 0usize;
        let mut hi = groups.len();
        while fitting < hi {
            let mid = fitting + (hi - fitting).div_ceil(2);
            body.additional.truncate(base);
            body.additional.extend(groups.iter().take(mid).cloned());
            match self.message(frame, body, tc).encode(opts) {
                Ok(e) if e.complete => {
                    fitting = mid;
                    bytes = Some(e.bytes);
                }
                _ => hi = mid - 1,
            }
        }
        body.additional.truncate(base);
        groups.truncate(fitting);
        body.additional.append(&mut groups);
        bytes
    }

    fn message(&self, frame: &Frame, body: &Body, tc: bool) -> Message {
        let mut additional: Vec<Record> = body.additional.iter().flatten().cloned().collect();
        if frame.opt {
            additional.push(self.opt_record(body.rcode));
        }
        Message {
            header: header_for(frame, body, tc),
            questions: frame.question.iter().cloned().collect(),
            answers: body.answers.iter().flatten().cloned().collect(),
            authority: body.authority.iter().flatten().cloned().collect(),
            additional,
        }
    }

    fn opt_record(&self, rcode: u16) -> Record {
        Edns {
            udp_payload: self.config.udp_cap,
            extended_rcode: u8::try_from(rcode >> 4).unwrap_or(0),
            version: 0,
            flags: 0,
            options: Vec::new(),
        }
        .to_record()
    }

    /// Encode `body` within the size rules: whole `RRsets` only, TC when a required `RRset` was cut (RFC 2181 9; RFC
    /// 9471 3.1 for glue), an optional additional `RRset` that does not fit dropped without TC, and on UDP the
    /// amplification cap.
    fn render(
        &self,
        frame: &Frame,
        mut body: Body,
        ctx: RequestContext,
        req_len: usize,
    ) -> Vec<u8> {
        let limit = self.limit(frame, ctx);
        let opts = EncodeOptions {
            compress: true,
            max_size: Some(limit),
        };
        let additional = std::mem::take(&mut body.additional);
        let glue = std::mem::take(&mut body.glue);
        let mut tc = false;
        // Required part: answer, authority and the OPT. Shed whole RRsets from the end until it fits.
        let mut kept = loop {
            let enc = self.message(frame, &body, tc).encode(&opts);
            match enc {
                Ok(e) if e.complete => break e.bytes,
                _ => {
                    tc = true;
                    if body.authority.pop().is_none() && body.answers.pop().is_none() {
                        break Self::bare(frame, &body);
                    }
                }
            }
        };
        // Required glue, after what it serves. A reply already cut is to be asked again, so it goes without.
        if !tc && !glue.is_empty() {
            let wanted = glue.len();
            if let Some(bytes) = self.append_fitting(frame, &mut body, glue, false, &opts) {
                kept = bytes;
            }
            if body.additional.len() < wanted {
                tc = true;
                if let Ok(e) = self.message(frame, &body, tc).encode(&opts) {
                    kept = e.bytes;
                }
            }
        }
        // On UDP the amplification cap: so many times the request, on top of the smallest reply.
        let allowed = (ctx.transport == Transport::Udp).then(|| {
            req_len
                .saturating_mul(self.config.amplification_multiple)
                .saturating_add(self.minimal(frame, &body, false).len())
        });
        // Optional part: additional RRsets, each whole or not at all, TC unaffected. They give way to the size limit
        // and to the cap alike, so that they never cost the client the answer.
        if !tc {
            let opts = EncodeOptions {
                max_size: Some(allowed.map_or(limit, |a| a.min(limit))),
                ..opts
            };
            if let Some(bytes) = self.append_fitting(frame, &mut body, additional, false, &opts) {
                kept = bytes;
            }
        }
        if allowed.is_some_and(|allowed| kept.len() > allowed) {
            return self.minimal(frame, &body, true);
        }
        kept
    }

    /// The smallest legal reply: header, question and the OPT if the request had one (`size.minimal`).
    fn minimal(&self, frame: &Frame, body: &Body, tc: bool) -> Vec<u8> {
        let empty = Body {
            rcode: body.rcode,
            aa: body.aa,
            ..Body::default()
        };
        match self
            .message(frame, &empty, tc)
            .encode(&EncodeOptions::default())
        {
            Ok(e) => e.bytes,
            Err(_) => Self::bare(frame, body),
        }
    }

    /// A bare 12-octet header: the last resort when even the minimal reply cannot be encoded.
    fn bare(frame: &Frame, body: &Body) -> Vec<u8> {
        let rcode = if body.rcode > 0x0f {
            Rcode::SERVFAIL.0
        } else {
            body.rcode
        };
        let body = Body {
            rcode,
            aa: false,
            ..Body::default()
        };
        header_for(frame, &body, false)
            .encode(Counts {
                qd: 0,
                an: 0,
                ns: 0,
                ar: 0,
            })
            .to_vec()
    }
}

/// Whether `name` is answered by a fixed rule, so that no zone data is served for it.
fn answered_by_rule(name: &Name) -> bool {
    matches!(
        SpecialUse::of(name),
        Some(SpecialUse::Onion | SpecialUse::Localhost | SpecialUse::Invalid)
    )
}

/// RFC 6761 6.3 item 4: the loopback address for an address query, an immediate negative response for any other type.
fn localhost_body(q: &Question) -> Body {
    let rdata = match q.qtype {
        Type::A => Rdata::A(Ipv4Addr::LOCALHOST),
        Type::AAAA => Rdata::Aaaa(Ipv6Addr::LOCALHOST),
        _ => return Body::default(),
    };
    Body {
        answers: vec![vec![Record {
            name: q.name.clone(),
            class: Class::IN,
            ttl: Ttl::from_wire(0),
            rdata,
        }]],
        ..Body::default()
    }
}

fn header_for(frame: &Frame, body: &Body, tc: bool) -> Header {
    Header {
        id: frame.id,
        qr: true,
        opcode: frame.opcode,
        aa: body.aa,
        tc,
        rd: frame.rd,
        ra: false,
        z: false,
        ad: false,
        cd: false,
        rcode: Rcode(body.rcode & 0x0f),
    }
}

/// The SOA for the authority section of a negative answer, at the smaller of its TTL and MINIMUM (RFC 2308 3, 5).
fn soa_record(zone: &Zone) -> Record {
    let (soa, _) = zone.soa();
    Record {
        name: zone.origin().clone(),
        class: Class::IN,
        ttl: zone.negative_ttl(),
        rdata: Rdata::Soa(soa.clone()),
    }
}

/// The records of `set` at `owner`, each with the set's one TTL.
fn records(owner: &Name, set: &RrSet) -> Vec<Record> {
    set.rdata()
        .iter()
        .map(|rd| Record {
            name: owner.clone(),
            class: Class::IN,
            ttl: Ttl::from_wire(set.ttl().get()),
            rdata: rd.clone(),
        })
        .collect()
}

fn single_rrset(node: &Node) -> Option<&RrSet> {
    node.rrset(Type::CNAME).or_else(|| node.rrsets().next())
}

/// HINFO with CPU `RFC8482` and an empty OS (RFC 8482 4.2).
fn hinfo_rfc8482() -> Rdata {
    let mut data = vec![7];
    data.extend_from_slice(b"RFC8482");
    data.push(0);
    Rdata::Unknown {
        rtype: Type::HINFO,
        data,
    }
}

fn be16(buf: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*buf.get(at)?, *buf.get(at + 1)?]))
}

/// Whether a message that failed to decode still shows an OPT record in its additional section, found by walking
/// the record framing only (names, fixed fields, RDLENGTH).
fn scan_for_opt(req: &[u8]) -> bool {
    let (Some(qd), Some(an), Some(ns), Some(ar)) =
        (be16(req, 4), be16(req, 6), be16(req, 8), be16(req, 10))
    else {
        return false;
    };
    let mut pos = 12usize;
    for _ in 0..qd {
        let Ok((_, end)) = Name::decode(req, pos, req.len()) else {
            return false;
        };
        pos = end + 4;
        if pos > req.len() {
            return false;
        }
    }
    let before_additional = usize::from(an) + usize::from(ns);
    for i in 0..before_additional + usize::from(ar) {
        let Ok((_, fixed)) = Name::decode(req, pos, req.len()) else {
            return false;
        };
        let (Some(rtype), Some(rdlen)) = (be16(req, fixed), be16(req, fixed + 8)) else {
            return false;
        };
        if i >= before_additional && Type(rtype) == Type::OPT {
            return true;
        }
        pos = fixed + 10 + usize::from(rdlen);
        if pos > req.len() {
            return false;
        }
    }
    false
}
