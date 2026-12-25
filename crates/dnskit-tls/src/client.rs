//! What the two transports share: one server, the connection kept to it, and the stub resolver that drives both.

use std::borrow::Cow;
use std::io::ErrorKind;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use dnskit::client::stub::{Answer, Failure, Policy, Step, StubResolver, TcpUse};
use dnskit::wire::{Header, Name, Rcode, Type};
use tlskit::tls::{self, Config};
use tlskit_io::DriveError;

use crate::pin::{Pin, Pinned, Refusal};
use crate::session::Session;

/// The octets of a DNS message header (RFC 1035 4.1.1).
const HEADER: usize = 12;

/// The block queries are padded to (RFC 8467 4.1).
const PADDING: u16 = 128;

/// The longest one send waits, whatever the policy says: the clock cannot add every [`Duration`] to the time now.
pub(crate) const LONGEST_WAIT: Duration = Duration::from_secs(24 * 60 * 60);

/// Why a lookup could not be made. A negative answer or a server that fails is not one of these: it is the stub's
/// [`Failure`] or [`Answer`].
#[derive(Debug)]
pub enum Error {
    /// The server did not authenticate. Nothing was sent to it, and no other way is tried.
    Refused(Refusal),
    /// The configuration cannot be used.
    Config(String),
    /// The operating system gave no randomness.
    Random,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Refused(refusal) => write!(f, "{refusal}"),
            Self::Config(why) => f.write_str(why),
            Self::Random => f.write_str("no randomness from the operating system"),
        }
    }
}

impl std::error::Error for Error {}

/// Why a query sent by the exchange methods got no reply.
#[derive(Debug)]
pub enum ExchangeError {
    /// The server did not authenticate. Nothing was sent to it, and no other way is tried.
    Refused(Refusal),
    /// The query is not a DNS message, or no reply came in time, or what came is not acceptable. The text is what the
    /// transport or HTTP reported; the client's `last_error` holds it too.
    Failed(String),
}

impl std::fmt::Display for ExchangeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Refused(refusal) => write!(f, "{refusal}"),
            Self::Failed(why) => f.write_str(why),
        }
    }
}

impl std::error::Error for ExchangeError {}

/// What a server answered, as it came.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reply {
    /// The DNS message, byte for byte as received, except that its ID is the query's. Its TTLs are as the server
    /// sent them: not reduced by [`Reply::age`].
    pub message: Vec<u8>,
    /// The seconds an HTTP cache held the response, from its `Age` field (RFC 8484 5.1); always 0 over TLS.
    pub age: u32,
}

impl Reply {
    /// Take [`Reply::age`] from every TTL in the message, as `DohClient::resolve` does for its answers (RFC 8484 5.1),
    /// and set it to zero. A reply that is not aged is left alone. `false`, and nothing changed, when the records of
    /// an aged message cannot be walked.
    pub fn reduce_ttls(&mut self) -> bool {
        if self.age == 0 {
            return true;
        }
        let mut reduced = self.message.clone();
        if crate::age::reduce_ttls(&mut reduced, self.age).is_none() {
            return false;
        }
        self.message = reduced;
        self.age = 0;
        true
    }
}

/// What went wrong with one send.
pub(crate) enum Broken {
    /// The server did not authenticate.
    Refused(Refusal),
    /// The connection failed or ended. A connection used before is replaced and the query sent again.
    Lost(String),
    /// The time ran out, or what the server did is not acceptable: the send is over.
    Failed(String),
}

impl From<DriveError> for Broken {
    fn from(error: DriveError) -> Self {
        let text = format!("{error:?}");
        match error {
            DriveError::Timeout => Self::Failed(text),
            _ => Self::Lost(text),
        }
    }
}

/// The error for octets that cannot be framed.
pub(crate) fn invalid_data() -> Broken {
    DriveError::Io(ErrorKind::InvalidData.into()).into()
}

/// How queries travel over an authenticated TLS connection.
pub(crate) trait Protocol {
    /// What a connection carries beside its TLS session.
    type State;

    /// The ID of the next query.
    fn query_id(&self) -> Result<u16, Error>;

    /// The query as it goes on the wire when the caller made it: DNS over HTTPS has its ID zeroed (RFC 8484 4.1).
    fn wire_query<'q>(&self, query: &'q [u8]) -> Cow<'q, [u8]> {
        Cow::Borrowed(query)
    }

    /// Whether a reply is the answer to a query by its ID, as over TLS. Over HTTP the response itself says so, and
    /// its ID is whatever the server made of the zero it was sent.
    fn pairs_by_id(&self) -> bool {
        true
    }

    /// Accept a connection whose handshake is complete, before anything is sent on it.
    fn open(&self, session: &Session) -> Result<Self::State, Broken>;

    /// Whether the query can be sent by this protocol at all, checked before any connection is taken or opened.
    fn check(&self, _message: &[u8]) -> Result<(), Broken> {
        Ok(())
    }

    /// Whether a connection kept from the last query may carry the next.
    fn usable(&self, _session: &mut Session) -> bool {
        true
    }

    /// Send one query and hand what comes back to `take`, with its age in seconds. `true` when the connection can
    /// carry another.
    fn converse(
        &self,
        session: &mut Session,
        state: &mut Self::State,
        message: &[u8],
        end: Instant,
        take: &mut dyn FnMut(&[u8], u32) -> bool,
    ) -> Result<bool, Broken>;
}

/// One open connection.
struct Connection<S> {
    session: Session,
    state: S,
}

/// The server and the connection to it.
struct Link<P: Protocol> {
    server: SocketAddr,
    config: tls::Config,
    pins: Vec<Pin>,
    protocol: P,
    open: Option<Connection<P::State>>,
    opened: u32,
    last_error: Option<String>,
}

impl<P: Protocol> Link<P> {
    fn connect(&self, end: Instant) -> Result<Connection<P::State>, Broken> {
        let auth = Pinned::new(self.pins.clone());
        let session = Session::connect(self.server, self.config.clone(), auth, end)
            .map_err(|(error, refusal)| refusal.map_or_else(|| error.into(), Broken::Refused))?;
        let state = self.protocol.open(&session)?;
        Ok(Connection { session, state })
    }

    /// Send one query and hand what comes back to `take`, within `timeout`. A connection the server has closed since
    /// the last query is opened again, once.
    fn exchange(
        &mut self,
        message: &[u8],
        timeout: Duration,
        mut take: impl FnMut(&[u8], u32) -> bool,
    ) -> Result<(), Broken> {
        // Before the connection is taken: a query that cannot be sent must not cost the healthy one kept.
        self.protocol.check(message)?;
        let end = Instant::now() + timeout.min(LONGEST_WAIT);
        loop {
            if Instant::now() >= end {
                return Err(DriveError::Timeout.into());
            }
            let kept = match self.open.take() {
                Some(mut kept) => self.protocol.usable(&mut kept.session).then_some(kept),
                None => None,
            };
            let reused = kept.is_some();
            let mut connection = if let Some(connection) = kept {
                connection
            } else {
                let connection = self.connect(end)?;
                self.opened += 1;
                connection
            };
            match self.protocol.converse(
                &mut connection.session,
                &mut connection.state,
                message,
                end,
                &mut take,
            ) {
                Ok(reusable) => {
                    self.open = reusable.then_some(connection);
                    return Ok(());
                }
                Err(Broken::Lost(_)) if reused => {}
                Err(broken) => return Err(broken),
            }
        }
    }
}

/// The one question of a message, as its name and the octets of its type and class, when there is exactly one and it
/// can be read.
fn question_of(message: &[u8]) -> Option<(Name, [u8; 4])> {
    let (_, counts) = Header::decode(message).ok()?;
    if counts.qd != 1 {
        return None;
    }
    let (name, at) = Name::decode(message, 12, message.len()).ok()?;
    let tail = message.get(at..at.checked_add(4)?)?;
    Some((name, tail.try_into().ok()?))
}

/// Whether `message` is a response to the question `asked` (none when the query had no single readable question, in
/// which case only the QR bit is judged). The name is compared with ASCII case folded.
///
/// A response with no question section and an RCODE other than NOERROR is one too: a server that refuses or cannot
/// read a query may send no question back, and RFC 7858 3.3 has the question matched "if the response contains a
/// Question Section". It says only that the query failed, over a connection to the pinned server with the ID matched
/// (TLS) or in the response to the request (HTTP), and the caller's own matching (RFC 5452 9.1) takes no data from it.
///
/// Nothing else is looked at: the validator that makes the query judges the rest.
fn answers(message: &[u8], asked: Option<&(Name, [u8; 4])>) -> bool {
    let Ok((header, counts)) = Header::decode(message) else {
        return false;
    };
    header.qr
        && asked.is_none_or(|q| {
            question_of(message).as_ref() == Some(q)
                || (counts.qd == 0 && header.rcode != Rcode::NOERROR)
        })
}

/// Refuse a server name that is neither a host name nor an address. TLS takes a name with a colon for an address and
/// sends no SNI, so a port in it would pass unnoticed.
pub(crate) fn check_server_name(name: Option<&str>) -> Result<(), String> {
    match name {
        Some(name) if name.contains(':') && name.parse::<IpAddr>().is_err() => Err(format!(
            "the server name {name:?} is neither a host name nor an address"
        )),
        _ => Ok(()),
    }
}

/// A stub resolver that reaches one server by the protocol `P`.
pub(crate) struct Client<P: Protocol> {
    stub: StubResolver,
    link: Link<P>,
    started: Instant,
}

impl<P: Protocol> Client<P> {
    pub(crate) fn new(
        server: SocketAddr,
        server_name: Option<String>,
        alpn: &[&[u8]],
        pins: Vec<Pin>,
        mut policy: Policy,
        protocol: P,
    ) -> Result<Self, Error> {
        if pins.is_empty() {
            return Err(Error::Config("at least one pin is needed".into()));
        }
        check_server_name(server_name.as_deref()).map_err(Error::Config)?;
        let mut config = Config::builder();
        config.server_name = server_name;
        config.alpn = alpn.iter().map(|p| p.to_vec()).collect();
        let config = config
            .build()
            .map_err(|e| Error::Config(format!("the TLS configuration: {e:?}")))?;
        policy.tcp = TcpUse::Always;
        policy.padding.get_or_insert(PADDING);
        Ok(Self {
            stub: StubResolver::new(policy, 1).map_err(|e| Error::Config(e.to_string()))?,
            link: Link {
                server,
                config,
                pins,
                protocol,
                open: None,
                opened: 0,
                last_error: None,
            },
            started: Instant::now(),
        })
    }

    pub(crate) fn resolve(
        &mut self,
        name: Name,
        qtype: Type,
    ) -> Result<Result<Answer, Failure>, Error> {
        self.link.last_error = None;
        let started = self.started;
        let mut question = self
            .stub
            .resolve(name, qtype, started.elapsed())
            .map_err(|e| Error::Config(e.to_string()))?;
        loop {
            let id = self.link.protocol.query_id()?;
            match question.step(&mut self.stub, started.elapsed(), id) {
                Step::Send {
                    message, timeout, ..
                } => {
                    let stub = &mut self.stub;
                    let outcome = self.link.exchange(&message, timeout, |bytes, age| {
                        let mut reply = Reply {
                            message: bytes.to_vec(),
                            age,
                        };
                        // An aged response that cannot be walked is not one to believe.
                        reply.reduce_ttls()
                            && question
                                .receive(stub, started.elapsed(), &reply.message)
                                .is_none()
                    });
                    match outcome {
                        Ok(()) => {}
                        Err(Broken::Refused(refusal)) => return Err(Error::Refused(refusal)),
                        // The next step counts this send as unanswered.
                        Err(Broken::Lost(why) | Broken::Failed(why)) => {
                            self.link.last_error = Some(why);
                        }
                    }
                }
                Step::Done(done) => return Ok(done),
            }
        }
    }

    /// Send `query` as it is and return the first reply to it, within `timeout`: the connection, pins, timeout and
    /// reuse are those of [`Client::resolve`].
    pub(crate) fn exchange(
        &mut self,
        query: &[u8],
        timeout: Duration,
    ) -> Result<Reply, ExchangeError> {
        self.link.last_error = None;
        // Judged here for both transports, before any connection is taken or opened.
        let long = query.len() > usize::from(u16::MAX);
        let Some(&[first, second, ..]) = query.first_chunk::<HEADER>().filter(|_| !long) else {
            let why = if long {
                "a query longer than a DNS message can be"
            } else {
                "a query shorter than a DNS header"
            };
            self.link.last_error = Some(why.into());
            return Err(ExchangeError::Failed(why.into()));
        };
        let id = [first, second];
        let asked = question_of(query);
        let by_id = self.link.protocol.pairs_by_id();
        let wire = self.link.protocol.wire_query(query);
        let mut got = None;
        let outcome = self.link.exchange(&wire, timeout, |bytes, age| {
            if by_id && bytes.first_chunk() != Some(&id) {
                return false;
            }
            if !answers(bytes, asked.as_ref()) {
                return false;
            }
            let mut message = bytes.to_vec();
            let Some(head) = message.first_chunk_mut() else {
                return false;
            };
            *head = id;
            got = Some(Reply { message, age });
            true
        });
        match outcome {
            Ok(()) => got.ok_or_else(|| ExchangeError::Failed("no reply".into())),
            Err(Broken::Refused(refusal)) => Err(ExchangeError::Refused(refusal)),
            Err(Broken::Lost(why) | Broken::Failed(why)) => {
                self.link.last_error = Some(why.clone());
                Err(ExchangeError::Failed(why))
            }
        }
    }

    pub(crate) fn connections(&self) -> u32 {
        self.link.opened
    }

    pub(crate) fn last_error(&self) -> Option<&str> {
        self.link.last_error.as_deref()
    }
}
