use super::parse::Response;
use super::query::Query;
use crate::wire::{Header, Message, Opcode, Question, peek_question};

/// The transport a query went out on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    /// A datagram.
    Udp,
    /// A TCP connection; the peer key then names the connection, not only the address.
    Tcp,
}

/// Why a datagram or message was not accepted. Always data, never an error (RFC 5452 9.1: a mismatch means the
/// response "MUST be considered invalid").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IgnoreReason {
    /// It did not come from the peer (address, port, and for TCP the connection) the query went to.
    WrongPeer,
    /// It arrived on the other transport.
    WrongTransport,
    /// Fewer than 12 octets.
    ShortHeader,
    /// The ID differs.
    WrongId,
    /// QR is clear: it is a query.
    NotAResponse,
    /// The OPCODE is not QUERY.
    WrongOpcode,
    /// It does not decode, or its OPT record is malformed.
    Malformed,
    /// QDCOUNT is not one.
    QuestionCount,
    /// QNAME (ASCII case-insensitively), QTYPE or QCLASS differs.
    WrongQuestion,
    /// No outstanding query in a [`PendingSet`] matches.
    NoMatch,
}

impl IgnoreReason {
    /// True when the message got past the peer, transport and ID checks, so it was aimed at this query.
    const fn past_id(self) -> bool {
        !matches!(
            self,
            Self::WrongPeer | Self::WrongTransport | Self::ShortHeader | Self::WrongId
        )
    }
}

/// The verdict on one received message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Not ours; keep waiting. The query stays outstanding.
    Ignore(IgnoreReason),
    /// The answer.
    Response(Box<Response>),
    /// A matching UDP response with TC set: send the same question again over TCP. The truncated response is kept
    /// because its header and any records it holds are still data. When the message or its OPT record does not
    /// decode (a cut inside a record), it holds the header and question only, and its RCODE is the header's.
    RetryOverTcp(Box<Response>),
}

/// One outstanding query: where it went, how, and what it asked.
///
/// `K` is an opaque peer key chosen by the caller: a [`std::net::SocketAddr`] for UDP, a connection handle for TCP.
/// The library only compares keys for equality. Matching the response's destination address and port against the
/// query's source (RFC 5452 9.1) is the socket layer's job: it knows which socket the datagram arrived on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pending<K> {
    peer: K,
    transport: Transport,
    id: u16,
    question: Question,
}

impl<K: Eq> Pending<K> {
    /// Remember a query sent to `peer` over `transport`.
    #[must_use]
    pub const fn new(peer: K, transport: Transport, id: u16, question: Question) -> Self {
        Self {
            peer,
            transport,
            id,
            question,
        }
    }

    /// Remember `query` as sent to `peer`.
    #[must_use]
    pub fn from_query(peer: K, transport: Transport, query: &Query) -> Self {
        Self::new(peer, transport, query.id(), query.question().clone())
    }

    /// The peer key.
    #[must_use]
    pub const fn peer(&self) -> &K {
        &self.peer
    }

    /// The transport.
    #[must_use]
    pub const fn transport(&self) -> Transport {
        self.transport
    }

    /// The query ID.
    #[must_use]
    pub const fn id(&self) -> u16 {
        self.id
    }

    /// The question.
    #[must_use]
    pub const fn question(&self) -> &Question {
        &self.question
    }

    fn same_question(&self, q: &Question) -> bool {
        // `Name` equality folds ASCII case only (RFC 4343 3).
        q.name == self.question.name
            && q.qtype == self.question.qtype
            && q.qclass == self.question.qclass
    }

    /// Judge a received message. A mismatch in peer, transport, ID, QR, QNAME, QCLASS or QTYPE is
    /// [`Outcome::Ignore`], never an error. QNAME is compared with ASCII case folded.
    #[must_use]
    pub fn check(&self, peer: &K, transport: Transport, bytes: &[u8]) -> Outcome {
        if *peer != self.peer {
            return Outcome::Ignore(IgnoreReason::WrongPeer);
        }
        if transport != self.transport {
            return Outcome::Ignore(IgnoreReason::WrongTransport);
        }
        // Header first, so a forged datagram with the wrong ID costs no full decode.
        let Ok((header, _)) = Header::decode(bytes) else {
            return Outcome::Ignore(IgnoreReason::ShortHeader);
        };
        if header.id != self.id {
            return Outcome::Ignore(IgnoreReason::WrongId);
        }
        if !header.qr {
            return Outcome::Ignore(IgnoreReason::NotAResponse);
        }
        if header.opcode != Opcode::QUERY {
            return Outcome::Ignore(IgnoreReason::WrongOpcode);
        }
        let Ok(msg) = Message::decode(bytes) else {
            return self.unreadable(header, bytes);
        };
        let [q] = msg.questions.as_slice() else {
            return Outcome::Ignore(IgnoreReason::QuestionCount);
        };
        if !self.same_question(q) {
            return Outcome::Ignore(IgnoreReason::WrongQuestion);
        }
        let truncated = msg.header.tc;
        match Response::from_message(msg) {
            Err(_) => self.unreadable(header, bytes),
            Ok(r) if truncated && self.transport == Transport::Udp => {
                Outcome::RetryOverTcp(Box::new(r))
            }
            Ok(r) => Outcome::Response(Box::new(r)),
        }
    }

    /// A response whose records or OPT do not decode. Over UDP with TC set the client is to ignore it and ask again
    /// over TCP (RFC 2181 9), so a readable, matching question is enough; anything else is [`IgnoreReason::Malformed`].
    fn unreadable(&self, header: Header, bytes: &[u8]) -> Outcome {
        let malformed = Outcome::Ignore(IgnoreReason::Malformed);
        if !header.tc || self.transport != Transport::Udp {
            return malformed;
        }
        let Some(q) = peek_question(bytes) else {
            return malformed;
        };
        if !self.same_question(&q) {
            return Outcome::Ignore(IgnoreReason::WrongQuestion);
        }
        let message = Message {
            header,
            questions: vec![q],
            answers: Vec::new(),
            authority: Vec::new(),
            additional: Vec::new(),
        };
        Response::from_message(message).map_or(malformed, |r| Outcome::RetryOverTcp(Box::new(r)))
    }
}

/// Why [`PendingSet::insert`] refused a query.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetFull {
    /// The set already holds its maximum.
    Full,
    /// Over UDP, a query with the same peer, ID and question is already outstanding; over TCP, one with the same
    /// connection and ID, whatever its question (RFC 7766 6.2.1).
    Duplicate,
}

/// Outstanding queries, for a TCP connection that pipelines (RFC 7766 7) or a socket shared by several queries.
///
/// A response is matched by peer, transport, ID and question, whatever the order of arrival, and the matching entry
/// is removed when it is accepted. The set is bounded by the cap given at construction.
#[derive(Debug, Clone)]
pub struct PendingSet<K> {
    max: usize,
    entries: Vec<Pending<K>>,
}

impl<K: Eq> PendingSet<K> {
    /// An empty set holding at most `max` outstanding queries.
    #[must_use]
    pub const fn new(max: usize) -> Self {
        Self {
            max,
            entries: Vec::new(),
        }
    }

    /// Number outstanding.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// True when nothing is outstanding.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Add a query.
    ///
    /// # Errors
    /// [`SetFull::Duplicate`] for a query indistinguishable from one outstanding, or for an ID already in flight on the
    /// same TCP connection, which a client MUST NOT reuse (RFC 7766 6.2.1); choose another ID and encode again.
    /// [`SetFull::Full`] at the cap.
    pub fn insert(&mut self, p: Pending<K>) -> Result<(), SetFull> {
        if self.entries.iter().any(|e| {
            e.peer == p.peer
                && e.transport == p.transport
                && e.id == p.id
                && (p.transport == Transport::Tcp || e.same_question(&p.question))
        }) {
            return Err(SetFull::Duplicate);
        }
        if self.entries.len() >= self.max {
            return Err(SetFull::Full);
        }
        self.entries.push(p);
        Ok(())
    }

    /// Forget queries without an answer (a timeout, a closed connection). Returns whether any was removed.
    pub fn cancel(&mut self, peer: &K, transport: Transport, id: u16) -> bool {
        let before = self.entries.len();
        self.entries
            .retain(|e| !(e.peer == *peer && e.transport == transport && e.id == id));
        self.entries.len() != before
    }

    /// Judge a received message against every outstanding query. The first that accepts it is removed (also on
    /// [`Outcome::RetryOverTcp`], since that UDP query is finished). When none accepts, the result is
    /// [`Outcome::Ignore`] and the set is unchanged.
    pub fn accept(&mut self, peer: &K, transport: Transport, bytes: &[u8]) -> Outcome {
        let mut verdict = Outcome::Ignore(IgnoreReason::NoMatch);
        let mut hit = None;
        for (i, e) in self.entries.iter().enumerate() {
            match e.check(peer, transport, bytes) {
                Outcome::Ignore(r) if r.past_id() => verdict = Outcome::Ignore(r),
                Outcome::Ignore(_) => {}
                done => {
                    hit = Some((i, done));
                    break;
                }
            }
        }
        match hit {
            Some((i, done)) => {
                self.entries.remove(i);
                done
            }
            None => verdict,
        }
    }
}
