//! A sans-I/O stub resolver: the policy of asking recursive resolvers, with every choice in [`Policy`] (row
//! `client.stub`).
//!
//! [`StubResolver`] holds the policy and the cache of failures. [`Resolution`] is one question in progress. The caller
//! owns the sockets, the clock and the randomness, and runs this loop:
//!
//! 1. [`Resolution::step`] with the time and a fresh unpredictable ID gives either [`Step::Done`] or [`Step::Send`].
//! 2. For a send, write the message to that server over that transport (framed with [`crate::stream::frame`] on TCP)
//!    and wait at most the stated time.
//! 3. Pass each message received **from that server** to [`Resolution::receive`]. While it says the message is not the
//!    answer, keep waiting.
//! 4. Go to 1. Calling [`Resolution::step`] again is also how a timeout or a broken connection is reported: it gives up
//!    on the send in flight.
//!
//! Servers are numbers from 0: the caller keeps their addresses. Time is a [`Duration`] since any fixed point the
//! caller likes. A new socket, so a new source port, for each UDP send is the caller's part of RFC 5452 9.2.
//!
//! # Defaults and departures
//!
//! [`Policy::default`] follows the RFCs cited on each field. Any field may be set otherwise, for research or for a
//! server that needs it: nothing is silently corrected, and [`Policy::departures`] lists what a policy does that an RFC
//! says it must not or should not.
//!
//! # What it does not do
//!
//! No positive or negative cache (the recursive resolver has one; [`Answer::negative_ttl`] is there for a caller that
//! keeps its own), no DNSSEC validation, no search list, no server ranking by round-trip time.

use std::collections::BTreeMap;
use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use super::parse::walk_cnames;
use super::{
    ChainStatus, DEFAULT_TTL_CAP, Error, IgnoreReason, MIN_EDNS_PAYLOAD, Negative, Outcome,
    Pending, Query, Response, SpecialUse, Transport,
};
use crate::wire::{Class, Name, Rcode, Rdata, Record, Ttl, Type};

/// When TCP is used.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TcpUse {
    /// UDP first, then TCP when the reply has TC set. The default (RFC 7766 5).
    #[default]
    OnTruncation,
    /// TCP for every query.
    Always,
    /// UDP only: a truncated reply is returned as it is, with [`Answer::truncated`] set.
    Never,
}

/// When a query is sent again without its OPT record. Never while [`Policy::dnssec_ok`] or [`Policy::padding`] is set,
/// whatever this says: DO and padding travel only in an OPT, so a query without one would not be the one asked for
/// (RFC 6891 6.2.2). A server that needs the fallback is then passed over. A FORMERR with no question section does not
/// match the query (RFC 5452 9.1), so a server that answers that way needs [`EdnsFallback::OnFormErrOrTimeout`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EdnsFallback {
    /// When the server answers FORMERR with no OPT, as one without EDNS does (RFC 6891 7). The default.
    #[default]
    OnFormErr,
    /// Also when a send over UDP is not answered at all. RFC 6891 6.2.2 allows a query without OPT once the requestor
    /// "detects that the remote end does not support EDNS(0)"; it does not say that silence is such a detection, so
    /// this is the stub's choice, made for servers that drop what they cannot parse. Silence over TCP or TLS never
    /// counts: the connection was made, so something answered at the transport, and a lost stream is not an EDNS fault.
    OnFormErrOrTimeout,
    /// Never.
    Never,
}

/// How failed resolutions are remembered (RFC 9520 3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FailureCaching {
    /// How long the first failure of a question is remembered. Default 5 seconds; at least 1 second is required.
    pub first: Duration,
    /// Each further failure doubles the time, up to this; a lookup begun more than this long after the last one ran out
    /// starts again at [`FailureCaching::first`]. Default 5 minutes, which is the most allowed. Under `first`, `first`
    /// is used.
    pub max: Duration,
    /// The most questions remembered; the one that expires first makes room. Default 1024.
    pub capacity: usize,
}

impl Default for FailureCaching {
    fn default() -> Self {
        Self {
            first: Duration::from_secs(5),
            max: Duration::from_secs(300),
            capacity: 1024,
        }
    }
}

/// Which special-use names are answered here instead of being sent. All `true` by default.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)] // four independent switches, one per name
pub struct LocalNames {
    /// `.onion` is NXDOMAIN (RFC 7686 2, MUST).
    pub onion: bool,
    /// `.local` fails as [`Failure::MulticastName`]: it belongs to multicast DNS (RFC 6762 3, MUST).
    pub local: bool,
    /// `localhost` is the loopback address, and no data for other types (RFC 6761 6.3, SHOULD).
    pub localhost: bool,
    /// `.invalid` is NXDOMAIN (RFC 6761 6.4, SHOULD).
    pub invalid: bool,
}

impl Default for LocalNames {
    fn default() -> Self {
        Self {
            onion: true,
            local: true,
            localhost: true,
            invalid: true,
        }
    }
}

/// Every choice the stub makes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    /// Sends of one query to one server over one transport. Default 2; more than 3 is forbidden (RFC 9520 3.1).
    pub attempts: u32,
    /// The wait for the first pass over the servers. Default 5 seconds (RFC 1123 6.1.3.3).
    pub timeout: Duration,
    /// The wait is multiplied by this on each further pass; 1 is no backoff. Default 2 (RFC 1123 6.1.3.3).
    pub backoff: u32,
    /// The longest single wait. Default 10 seconds.
    pub max_timeout: Duration,
    /// The longest a whole resolution may take, CNAME queries included. Default 30 seconds, in which the default
    /// waits reach about six servers.
    pub deadline: Duration,
    /// The UDP payload size stated with EDNS(0), or no OPT at all. Default 1232.
    pub edns_payload: Option<u16>,
    /// When to drop the OPT.
    pub edns_fallback: EdnsFallback,
    /// When to use TCP.
    pub tcp: TcpUse,
    /// Pad queries to a multiple of this many octets (RFC 7830), 1 to 1024. For encrypted transports, where
    /// RFC 8467 4.1 recommends 128; the stub cannot tell what the caller sends over, so the default is `None`. While
    /// set, no query goes without its OPT record: see [`EdnsFallback`].
    pub padding: Option<u16>,
    /// Set RD. Default true: a stub asks a recursive resolver.
    pub recursion_desired: bool,
    /// Set AD in queries, asking to be told whether the resolver validated (RFC 6840 5.7). Default false.
    pub authentic_data: bool,
    /// Set DO, asking for DNSSEC records (RFC 3225). Default false.
    pub dnssec_ok: bool,
    /// The most CNAME records followed for one question. Default 8.
    pub max_cnames: usize,
    /// Special-use names answered locally.
    pub local_names: LocalNames,
    /// Failure caching, or `None` for none. Default on.
    pub failures: Option<FailureCaching>,
    /// The longest TTL, in seconds, an [`Answer`] reports, for its records and its negative TTL alike. A TTL with the
    /// top bit set is read as the large number it is and then capped (RFC 8767 4, 6). Default [`DEFAULT_TTL_CAP`], one
    /// week.
    pub ttl_cap: u32,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            attempts: 2,
            timeout: Duration::from_secs(5),
            backoff: 2,
            max_timeout: Duration::from_secs(10),
            deadline: Duration::from_secs(30),
            edns_payload: Some(1232),
            edns_fallback: EdnsFallback::OnFormErr,
            tcp: TcpUse::OnTruncation,
            padding: None,
            recursion_desired: true,
            authentic_data: false,
            dnssec_ok: false,
            max_cnames: 8,
            local_names: LocalNames::default(),
            failures: Some(FailureCaching::default()),
            ttl_cap: DEFAULT_TTL_CAP,
        }
    }
}

/// Something a [`Policy`] does against an RFC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Departure {
    /// More than three sends per server and transport (RFC 9520 3.1, MUST NOT).
    TooManyAttempts,
    /// Failures are not cached (RFC 9520 3.2, MUST).
    NoFailureCache,
    /// A failure is remembered for under 1 second or over 5 minutes (RFC 9520 3.2, MUST).
    FailureTime,
    /// `.onion` names are sent to DNS (RFC 7686 2, MUST).
    OnionSent,
    /// `.local` names are sent to unicast DNS (RFC 6762 3, MUST).
    LocalSent,
    /// TCP is never used (RFC 7766 5, MUST).
    NoTcp,
    /// `localhost` names are sent (RFC 6761 6.3, SHOULD NOT).
    LocalhostSent,
    /// `.invalid` names are sent (RFC 6761 6.4, SHOULD NOT).
    InvalidSent,
    /// Retries do not back off (RFC 1123 6.1.3.3, SHOULD).
    NoBackoff,
}

impl Departure {
    /// Whether the rule departed from is a MUST or MUST NOT, rather than a SHOULD.
    #[must_use]
    pub const fn is_must(self) -> bool {
        !matches!(
            self,
            Self::LocalhostSent | Self::InvalidSent | Self::NoBackoff
        )
    }
}

impl Policy {
    /// Whether a query may ever be sent again without its OPT record.
    fn may_drop_opt(&self) -> bool {
        self.edns_fallback != EdnsFallback::Never && !self.dnssec_ok && self.padding.is_none()
    }

    /// What this policy does against an RFC; empty for the default.
    #[must_use]
    pub fn departures(&self) -> Vec<Departure> {
        let failure_time = self.failures.is_some_and(|f| {
            f.first < Duration::from_secs(1) || f.first.max(f.max) > Duration::from_secs(300)
        });
        [
            (self.attempts > 3, Departure::TooManyAttempts),
            (
                self.failures.is_none_or(|f| f.capacity == 0),
                Departure::NoFailureCache,
            ),
            (failure_time, Departure::FailureTime),
            (!self.local_names.onion, Departure::OnionSent),
            (!self.local_names.local, Departure::LocalSent),
            (self.tcp == TcpUse::Never, Departure::NoTcp),
            (!self.local_names.localhost, Departure::LocalhostSent),
            (!self.local_names.invalid, Departure::InvalidSent),
            (
                self.attempts > 1 && (self.backoff < 2 || self.max_timeout <= self.timeout),
                Departure::NoBackoff,
            ),
        ]
        .into_iter()
        .filter_map(|(departs, what)| departs.then_some(what))
        .collect()
    }
}

/// A policy or server count that cannot be used at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyError {
    /// There is no server to ask.
    NoServers,
    /// `attempts`, `timeout`, `max_timeout`, `deadline` or `backoff` is zero.
    Zero,
    /// `edns_payload` is under 512.
    PayloadTooSmall(u16),
    /// `padding` is not 1 to 1024.
    PaddingBlock(u16),
}

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoServers => f.write_str("no DNS server is configured"),
            Self::Zero => {
                f.write_str("attempts, backoff, timeouts and the deadline must not be zero")
            }
            Self::PayloadTooSmall(n) => write!(f, "EDNS payload size {n} is under 512"),
            Self::PaddingBlock(n) => write!(f, "padding block {n} is not 1 to 1024"),
        }
    }
}

impl std::error::Error for PolicyError {}

/// Where an [`Answer`] came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    /// The server with this number.
    Server(usize),
    /// The stub itself: a special-use name.
    Local,
}

/// What the servers say about a question. NXDOMAIN and no data are answers, not failures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    /// The name at the end of the CNAME chain.
    pub name: Name,
    /// The CNAME targets followed, in order.
    pub cname_chain: Vec<Name>,
    /// NOERROR or NXDOMAIN.
    pub rcode: Rcode,
    /// The records of the type asked at [`Answer::name`]; empty for no data and NXDOMAIN. Their TTLs are capped at
    /// [`Policy::ttl_cap`]: a wire value with the top bit set is not passed on as it came.
    pub records: Vec<Record>,
    /// How long a negative answer may be cached (RFC 2308 5), at most [`Policy::ttl_cap`]; `None` for a positive one or
    /// one without an SOA.
    pub negative_ttl: Option<u32>,
    /// Every reply used had AD set. This is the server's claim: see RFC 4035 4.9.3 before relying on it.
    pub authentic_data: bool,
    /// The records may be incomplete (only with [`TcpUse::Never`]).
    pub truncated: bool,
    /// Where it came from.
    pub source: Source,
}

/// Why there is no answer. All are temporary: asking again later may work.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    /// Every attempt on every server went unanswered or was unusable. `rcode` is the last refusal seen, if any.
    NoAnswer {
        /// SERVFAIL, REFUSED or another code from the last server that replied.
        rcode: Option<Rcode>,
    },
    /// [`Policy::deadline`] passed.
    Deadline,
    /// The CNAME records form a loop.
    CnameLoop,
    /// More than [`Policy::max_cnames`] CNAME records.
    ChainTooLong,
    /// This question failed recently and is not asked again yet.
    Cached,
    /// A `.local` name: ask over multicast DNS.
    MulticastName,
}

/// What to do next.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// Send `message` to server number `server` over `transport` and wait at most `timeout`.
    Send {
        /// The server's number.
        server: usize,
        /// UDP or TCP.
        transport: Transport,
        /// The query, unframed.
        message: Vec<u8>,
        /// How long to wait.
        timeout: Duration,
    },
    /// The resolution is over.
    Done(Result<Answer, Failure>),
}

#[derive(Debug, Clone, Copy)]
struct Remembered {
    expires: Duration,
    held: Duration,
}

/// The policy, the number of servers and the remembered failures.
#[derive(Debug, Clone)]
pub struct StubResolver {
    policy: Policy,
    servers: usize,
    failed: BTreeMap<(Name, u16), Remembered>,
}

impl StubResolver {
    /// A stub asking `servers` servers under `policy`. A policy with departures is accepted: see
    /// [`Policy::departures`].
    ///
    /// # Errors
    /// See [`PolicyError`].
    pub fn new(policy: Policy, servers: usize) -> Result<Self, PolicyError> {
        if servers == 0 {
            return Err(PolicyError::NoServers);
        }
        if policy.attempts == 0
            || policy.backoff == 0
            || policy.timeout.is_zero()
            || policy.max_timeout.is_zero()
            || policy.deadline.is_zero()
        {
            return Err(PolicyError::Zero);
        }
        if let Some(n) = policy.edns_payload.filter(|&n| n < MIN_EDNS_PAYLOAD) {
            return Err(PolicyError::PayloadTooSmall(n));
        }
        if let Some(n) = policy.padding.filter(|n| !(1..=1024).contains(n)) {
            return Err(PolicyError::PaddingBlock(n));
        }
        Ok(Self {
            policy,
            servers,
            failed: BTreeMap::new(),
        })
    }

    /// The policy in force.
    #[must_use]
    pub const fn policy(&self) -> &Policy {
        &self.policy
    }

    /// Forget all remembered failures.
    pub fn forget_failures(&mut self) {
        self.failed.clear();
    }

    /// Start on a question in class IN.
    ///
    /// # Errors
    /// [`Error::InvalidQtype`] for a type that cannot be asked.
    pub fn resolve(&self, name: Name, qtype: Type, now: Duration) -> Result<Resolution, Error> {
        Query::new(0, name.clone(), qtype)?;
        let done = self
            .failed
            .get(&(name.clone(), qtype.0))
            .filter(|f| now < f.expires)
            .map(|_| Err(Failure::Cached));
        Ok(Resolution {
            qtype,
            chain: vec![name],
            started: now,
            pass: 0,
            server: 0,
            over_tcp: false,
            sent: vec![[0; 2]; self.servers],
            no_edns: vec![false; self.servers],
            authentic_data: true,
            asked: false,
            last_rcode: None,
            flight: None,
            done,
        })
    }

    /// Remember a failure of a resolution that began at `started`.
    fn remember(&mut self, key: (Name, u16), started: Duration, now: Duration) {
        let Some(caching) = self.policy.failures else {
            return;
        };
        if caching.capacity == 0 {
            return;
        }
        let max = caching.max.max(caching.first);
        let held = match self.failed.get(&key) {
            // Another lookup that was already under way: the same outage, so remembered from now but no longer.
            Some(f) if started < f.expires => f.held,
            Some(f) if started.saturating_sub(f.expires) <= max => f.held.saturating_mul(2),
            _ => caching.first,
        }
        .min(max);
        if !self.failed.contains_key(&key) && self.failed.len() >= caching.capacity {
            let oldest = self
                .failed
                .iter()
                .min_by_key(|(_, f)| f.expires)
                .map(|(k, _)| k.clone());
            if let Some(oldest) = oldest {
                self.failed.remove(&oldest);
            }
        }
        let expires = now.saturating_add(held);
        self.failed.insert(key, Remembered { expires, held });
    }
}

#[derive(Debug, Clone)]
struct Flight {
    pending: Pending<usize>,
    edns: bool,
    transport: Transport,
}

/// The special use of `name`, when the policy keeps it off the wire.
fn kept_local(name: &Name, names: LocalNames) -> Option<SpecialUse> {
    SpecialUse::of(name).filter(|special| match special {
        SpecialUse::Onion => names.onion,
        SpecialUse::Local => names.local,
        SpecialUse::Localhost => names.localhost,
        SpecialUse::Invalid => names.invalid,
    })
}

/// One question in progress.
#[derive(Debug, Clone)]
pub struct Resolution {
    qtype: Type,
    /// The question name, then each CNAME target followed.
    chain: Vec<Name>,
    started: Duration,
    /// Position: which pass over the servers, which server, and whether this server is now being asked over TCP.
    pass: u32,
    server: usize,
    over_tcp: bool,
    /// Sends of the current query per server, over UDP and over TCP.
    sent: Vec<[u32; 2]>,
    no_edns: Vec<bool>,
    authentic_data: bool,
    /// Something was sent: only then does a failure say anything about the servers.
    asked: bool,
    last_rcode: Option<Rcode>,
    flight: Option<Flight>,
    done: Option<Result<Answer, Failure>>,
}

impl Resolution {
    /// The name being asked about: the question's, or the last CNAME target followed. After
    /// [`Failure::MulticastName`] it is the one to ask over multicast DNS.
    #[must_use]
    pub fn name(&self) -> &Name {
        // The chain starts with the question and only grows.
        &self.chain[self.chain.len() - 1]
    }

    /// What to do now. `id` is used only for a send and must be unpredictable (RFC 5452 9.2). A send still in flight
    /// is given up.
    pub fn step(&mut self, stub: &mut StubResolver, now: Duration, id: u16) -> Step {
        if let Some(flight) = self.flight.take() {
            if stub.policy.edns_fallback == EdnsFallback::OnFormErrOrTimeout
                && stub.policy.may_drop_opt()
                && flight.edns
                && flight.transport == Transport::Udp
            {
                if let Some(no_edns) = self.no_edns.get_mut(self.server) {
                    *no_edns = true;
                }
            }
            self.advance(stub);
        }
        loop {
            if let Some(done) = &self.done {
                return Step::Done(done.clone());
            }
            if let Some(answer) = self.local(stub.policy.local_names) {
                self.settle(stub, answer);
                continue;
            }
            let elapsed = now.saturating_sub(self.started);
            let Some(left) = stub
                .policy
                .deadline
                .checked_sub(elapsed)
                .filter(|left| !left.is_zero())
            else {
                self.fail(stub, now, Failure::Deadline);
                continue;
            };
            if self.pass >= stub.policy.attempts {
                let rcode = self.last_rcode;
                self.fail(stub, now, Failure::NoAnswer { rcode });
                continue;
            }
            let transport = if self.over_tcp || stub.policy.tcp == TcpUse::Always {
                Transport::Tcp
            } else {
                Transport::Udp
            };
            // The retry without EDNS is one send more; the count keeps a server at three or fewer under a compliant
            // policy (RFC 9520 3.1).
            let limit = stub.policy.attempts.max(3);
            let Some(count) = self
                .sent
                .get_mut(self.server)
                .and_then(|c| c.get_mut(usize::from(transport == Transport::Tcp)))
                .filter(|count| **count < limit)
            else {
                self.advance(stub);
                continue;
            };
            *count += 1;
            self.asked = true;
            let edns = !self.no_edns.get(self.server).copied().unwrap_or(false);
            let Some((query, message)) = self.query(&stub.policy, id, edns) else {
                self.fail(stub, now, Failure::NoAnswer { rcode: None });
                continue;
            };
            self.flight = Some(Flight {
                pending: Pending::from_query(self.server, transport, &query),
                edns: query.edns_payload().is_some(),
                transport,
            });
            let timeout = stub
                .policy
                .timeout
                .saturating_mul(stub.policy.backoff.saturating_pow(self.pass))
                .min(stub.policy.max_timeout)
                .min(left);
            return Step::Send {
                server: self.server,
                transport,
                message,
                timeout,
            };
        }
    }

    /// Judge a message received from the server of the send in flight, over its transport. `None` means it was taken:
    /// call [`Resolution::step`]. `Some` says why it is not the answer: keep waiting.
    pub fn receive(
        &mut self,
        stub: &mut StubResolver,
        now: Duration,
        bytes: &[u8],
    ) -> Option<IgnoreReason> {
        let Some(flight) = &self.flight else {
            return Some(IgnoreReason::NoMatch);
        };
        let transport = flight.pending.transport();
        let edns = flight.edns;
        let response = match flight.pending.check(&self.server, transport, bytes) {
            Outcome::Ignore(reason) => return Some(reason),
            Outcome::RetryOverTcp(response) => {
                if stub.policy.tcp != TcpUse::Never {
                    self.flight = None;
                    self.over_tcp = true;
                    return None;
                }
                // Nothing to make do with, and nowhere to get it from this server. An error code is still read below.
                if response.message.answers.is_empty() && response.rcode == Rcode::NOERROR {
                    self.flight = None;
                    self.advance(stub);
                    return None;
                }
                response
            }
            Outcome::Response(response) => response,
        };
        self.flight = None;
        if response.rcode == Rcode::FORMERR
            && response.edns.is_none()
            && edns
            && stub.policy.may_drop_opt()
        {
            if let Some(no_edns) = self.no_edns.get_mut(self.server) {
                *no_edns = true;
                return None;
            }
        }
        let unusable = !matches!(response.rcode, Rcode::NOERROR | Rcode::NXDOMAIN)
            || (response.truncated && transport == Transport::Tcp);
        if unusable {
            if response.rcode != Rcode::NOERROR {
                self.last_rcode = Some(response.rcode);
            }
            self.advance(stub);
            return None;
        }
        self.read(stub, now, *response);
        None
    }

    /// The query for the end of the chain.
    fn query(&self, policy: &Policy, id: u16, edns: bool) -> Option<(Query, Vec<u8>)> {
        let name = self.chain.last()?.clone();
        let mut query = Query::new(id, name, self.qtype)
            .ok()?
            .recursion_desired(policy.recursion_desired)
            .authentic_data(policy.authentic_data);
        if edns {
            if let Some(payload) = policy.edns_payload {
                query = query.edns(payload).ok()?;
            }
            // DO travels in the OPT, so asking for it brings one even with no payload size set.
            query = query.dnssec_ok(policy.dnssec_ok);
            if let Some(block) = policy.padding {
                query = query.padding(block);
            }
        }
        let message = query.encode().ok()?;
        Some((query, message))
    }

    /// The next server, or the next pass.
    fn advance(&mut self, stub: &StubResolver) {
        self.over_tcp = false;
        self.server += 1;
        if self.server >= stub.servers {
            self.server = 0;
            self.pass += 1;
        }
    }

    fn fail(&mut self, stub: &mut StubResolver, now: Duration, failure: Failure) {
        if let Some(name) = self.chain.first().filter(|_| self.asked) {
            stub.remember((name.clone(), self.qtype.0), self.started, now);
        }
        self.done = Some(Err(failure));
    }

    /// End with `outcome`. An answer clears what was remembered against the question, and so does a chain into a
    /// `.local` name: the server answered, and the rest is for multicast DNS.
    fn settle(&mut self, stub: &mut StubResolver, outcome: Result<Answer, Failure>) {
        let answered = matches!(outcome, Ok(_) | Err(Failure::MulticastName));
        if let Some(name) = self.chain.first().filter(|_| answered) {
            stub.failed.remove(&(name.clone(), self.qtype.0));
        }
        self.done = Some(outcome);
    }

    /// The answer for a special-use name the policy keeps local.
    fn local(&self, names: LocalNames) -> Option<Result<Answer, Failure>> {
        let name = self.chain.last()?;
        let (rcode, address) = match kept_local(name, names)? {
            SpecialUse::Onion | SpecialUse::Invalid => (Rcode::NXDOMAIN, None),
            SpecialUse::Local => return Some(Err(Failure::MulticastName)),
            SpecialUse::Localhost => {
                let address = match self.qtype {
                    Type::A => Some(Rdata::A(Ipv4Addr::LOCALHOST)),
                    Type::AAAA => Some(Rdata::Aaaa(Ipv6Addr::LOCALHOST)),
                    _ => None,
                };
                (Rcode::NOERROR, address)
            }
        };
        let records = address
            .map(|rdata| Record {
                name: name.clone(),
                class: Class::IN,
                ttl: Ttl::from_wire(0),
                rdata,
            })
            .into_iter()
            .collect();
        Some(Ok(Answer {
            name: name.clone(),
            cname_chain: self.chain.iter().skip(1).cloned().collect(),
            rcode,
            records,
            negative_ttl: None,
            authentic_data: false,
            truncated: false,
            source: Source::Local,
        }))
    }

    /// Take a usable response: an answer, a referral, or a CNAME chain to carry on with.
    fn read(&mut self, stub: &mut StubResolver, now: Duration, mut response: Response) {
        // CNAME and ANY are asked about the name itself, so nothing is followed.
        let follow = !matches!(self.qtype, Type::CNAME | Type::ANY);
        if follow {
            let names = stub.policy.local_names;
            (response.cname_chain, response.chain) =
                walk_cnames(&response.message, stub.policy.max_cnames, |name| {
                    kept_local(name, names).is_some()
                });
            let failure = match response.chain {
                ChainStatus::Complete => None,
                ChainStatus::Loop => Some(Failure::CnameLoop),
                ChainStatus::TooLong => Some(Failure::ChainTooLong),
            };
            if let Some(failure) = failure {
                return self.fail(stub, now, failure);
            }
            for target in &response.cname_chain {
                if self.chain.contains(target) {
                    return self.fail(stub, now, Failure::CnameLoop);
                }
                if self.chain.len() > stub.policy.max_cnames {
                    return self.fail(stub, now, Failure::ChainTooLong);
                }
                self.chain.push(target.clone());
                // Whatever the server says about a name kept local is not taken.
                if let Some(answer) = self.local(stub.policy.local_names) {
                    return self.settle(stub, answer);
                }
            }
        }
        let Some(owner) = self.chain.last().cloned() else {
            return;
        };
        let records: Vec<Record> = response
            .message
            .answers
            .iter()
            .filter(|r| {
                r.class == Class::IN
                    && r.name == owner
                    && (self.qtype == Type::ANY || r.rdata.rtype() == self.qtype)
            })
            .cloned()
            .map(|r| Record {
                ttl: r.ttl.capped(stub.policy.ttl_cap),
                ..r
            })
            .collect();
        // With a chain, the response code is about its last name (RFC 6604 3).
        let nxdomain = response.rcode == Rcode::NXDOMAIN;
        let negative = if nxdomain || records.is_empty() {
            response.negative()
        } else {
            None
        };
        let moved = follow && !response.cname_chain.is_empty();
        // Asked to recurse, a server that offers no recursion, claims no authority and says nothing about the name
        // has not answered (RFC 1034 4.3.1, RFC 9520 2). For a `localhost.` name asked for anything but an address,
        // such a reply is the immediate negative answer a server owes (RFC 6761 6.3 item 4).
        let header = &response.message.header;
        let silent = stub.policy.recursion_desired
            && !header.ra
            && !header.aa
            && (matches!(self.qtype, Type::A | Type::AAAA)
                || SpecialUse::of(&owner) != Some(SpecialUse::Localhost))
            && matches!(negative, Some(Negative::NoData { ttl: None }));
        if (silent || negative == Some(Negative::Referral)) && !moved {
            self.advance(stub);
            return;
        }
        // AD on a truncated reply says nothing about what was cut off.
        self.authentic_data &= response.message.header.ad && !response.truncated;
        let negative_ttl = match negative {
            Some(Negative::NxDomain { ttl } | Negative::NoData { ttl }) => {
                ttl.map(|t| t.min(stub.policy.ttl_cap))
            }
            _ => None,
        };
        // The reply stopped part way down the chain with nothing to say about its end: ask about that name.
        let partial = !nxdomain && records.is_empty() && negative_ttl.is_none() && moved;
        if partial {
            self.pass = 0;
            self.server = 0;
            self.over_tcp = false;
            self.sent.fill([0; 2]);
            return;
        }
        let answer = Answer {
            name: owner,
            cname_chain: self.chain.iter().skip(1).cloned().collect(),
            rcode: response.rcode,
            records: if nxdomain { Vec::new() } else { records },
            negative_ttl,
            authentic_data: self.authentic_data,
            truncated: response.truncated,
            source: Source::Server(self.server),
        };
        self.settle(stub, Ok(answer));
    }
}
