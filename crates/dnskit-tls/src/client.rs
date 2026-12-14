//! What the two transports share: one server, the connection kept to it, and the stub resolver that drives both.

use std::io::ErrorKind;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use dnskit::client::stub::{Answer, Failure, Policy, Step, StubResolver, TcpUse};
use dnskit::wire::{Name, Type};
use tlskit::tls::{self, Config};
use tlskit_io::DriveError;

use crate::pin::{Pin, Pinned, Refusal};
use crate::session::Session;

/// The block queries are padded to (RFC 8467 4.1).
const PADDING: u16 = 128;

/// The longest one send waits, whatever the policy says: the clock cannot add every [`Duration`] to the time now.
const LONGEST_WAIT: Duration = Duration::from_secs(24 * 60 * 60);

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

    /// Accept a connection whose handshake is complete, before anything is sent on it.
    fn open(&self, session: &Session) -> Result<Self::State, Broken>;

    /// Whether a connection kept from the last query may carry the next.
    fn usable(&self, _session: &mut Session) -> bool {
        true
    }

    /// Send one query and hand what comes back to `take`. `true` when the connection can carry another.
    fn converse(
        &self,
        session: &mut Session,
        state: &mut Self::State,
        message: &[u8],
        end: Instant,
        take: &mut dyn FnMut(&[u8]) -> bool,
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
        mut take: impl FnMut(&[u8]) -> bool,
    ) -> Result<(), Broken> {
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
        // TLS takes a name with a colon for an address and sends no SNI, so a port here would pass unnoticed.
        if let Some(name) = &server_name {
            if name.contains(':') && name.parse::<IpAddr>().is_err() {
                return Err(Error::Config(format!(
                    "the server name {name:?} is neither a host name nor an address"
                )));
            }
        }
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
                    let outcome = self.link.exchange(&message, timeout, |bytes| {
                        question.receive(stub, started.elapsed(), bytes).is_none()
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

    pub(crate) fn connections(&self) -> u32 {
        self.link.opened
    }

    pub(crate) fn last_error(&self) -> Option<&str> {
        self.link.last_error.as_deref()
    }
}
