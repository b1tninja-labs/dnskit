//! DNS over TLS (RFC 7858) for [`dnskit::client::stub`], on `tlskit`.
//!
//! [`DotClient`] is the Strict profile of RFC 8310 5 with a pinned key: the connection is encrypted and the server
//! authenticated, or nothing is sent. It never opens a UDP socket or speaks DNS in the clear, keeps one connection
//! for as long as the server does (RFC 7858 3.4), and pads queries (RFC 8467 4.1).
//!
//! What it does not do: check a certificate chain, a server name or revocation. A server that changes its key needs
//! a new pin, so give the backup pin too when the operator publishes one.

mod pin;

use std::io::ErrorKind;
use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use dnskit::client::stub::{Answer, Failure, Policy, Step, StubResolver, TcpUse};
use dnskit::stream::{self, Reassembler};
use dnskit::wire::{Name, Type};
use tlskit::tls::{self, Config, Random};
use tlskit_io::DriveError;
use tlskit_io::clock::MonotonicClock;
use tlskit_io::random::{self, OsRandom};
use tlskit_io::tcp::TcpDriver;

pub use pin::{Pin, Refusal};

use pin::Pinned;

/// The port of DNS over TLS (RFC 7858 3.1).
pub const PORT: u16 = 853;

/// The block queries are padded to (RFC 8467 4.1).
const PADDING: u16 = 128;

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

/// One open connection and the octets of an unfinished message on it.
struct Connection {
    driver: TcpDriver<tls::Client<Pinned>>,
    messages: Reassembler,
}

/// The server and the connection to it.
struct Link {
    server: SocketAddr,
    server_name: Option<String>,
    pins: Vec<Pin>,
    open: Option<Connection>,
    opened: u32,
    last_error: Option<String>,
}

/// What went wrong with one send.
enum Broken {
    Refused(Refusal),
    Transport(DriveError),
}

impl Link {
    fn connect(&self, timeout: Duration) -> Result<Connection, Broken> {
        let io = |e: std::io::Error| Broken::Transport(DriveError::Io(e));
        let started = Instant::now();
        let stream = TcpStream::connect_timeout(&self.server, timeout).map_err(io)?;
        let mut config = Config::builder();
        config.server_name.clone_from(&self.server_name);
        let tls = |e| Broken::Transport(DriveError::Tls(e));
        let config = config
            .build()
            .map_err(|_| Broken::Transport(DriveError::Closed))?;
        let client = tls::Client::new(config, random::boxed(), Pinned::new(self.pins.clone()))
            .map_err(tls)?;
        let mut driver = TcpDriver::new(client, stream, MonotonicClock::new()).map_err(io)?;
        if let Err(error) = driver.handshake(timeout.saturating_sub(started.elapsed())) {
            let refusal = driver
                .engine()
                .authenticator()
                .and_then(|a| a.refusal.clone());
            return Err(refusal.map_or(Broken::Transport(error), Broken::Refused));
        }
        Ok(Connection {
            driver,
            messages: Reassembler::default(),
        })
    }

    /// Send one query and hand what comes back to `take` until it accepts or the time runs out. A connection the
    /// server has closed since the last query is opened again, once.
    fn exchange(
        &mut self,
        message: &[u8],
        timeout: Duration,
        mut take: impl FnMut(&[u8]) -> bool,
    ) -> Result<(), Broken> {
        let end = Instant::now() + timeout;
        loop {
            let left = end.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(Broken::Transport(DriveError::Timeout));
            }
            let reused = self.open.is_some();
            let mut connection = if let Some(connection) = self.open.take() {
                connection
            } else {
                let connection = self.connect(left)?;
                self.opened += 1;
                connection
            };
            match converse(&mut connection, message, end, &mut take) {
                Ok(()) => {
                    self.open = Some(connection);
                    return Ok(());
                }
                Err(DriveError::Timeout) => return Err(Broken::Transport(DriveError::Timeout)),
                Err(error) if !reused => return Err(Broken::Transport(error)),
                Err(_) => {}
            }
        }
    }
}

/// One query on an open connection, framed with its length in a single write (RFC 7858 3.3).
fn converse(
    connection: &mut Connection,
    message: &[u8],
    end: Instant,
    take: &mut impl FnMut(&[u8]) -> bool,
) -> Result<(), DriveError> {
    let invalid = || DriveError::Io(ErrorKind::InvalidData.into());
    let framed = stream::frame(message).map_err(|_| invalid())?;
    connection.driver.send(&framed)?;
    loop {
        let left = end.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(DriveError::Timeout);
        }
        let Some(data) = connection.driver.recv(left)? else {
            return Err(DriveError::Closed);
        };
        let mut input = data.as_slice();
        let mut accepted = false;
        while let Some(message) = connection
            .messages
            .next_message(&mut input)
            .map_err(|_| invalid())?
        {
            accepted = accepted || take(&message);
        }
        if accepted {
            return Ok(());
        }
    }
}

/// A stub resolver that reaches one server over TLS.
pub struct DotClient {
    stub: StubResolver,
    link: Link,
    started: Instant,
}

impl DotClient {
    /// A client for `server`, trusting only the keys in `pins`. `server_name` is sent as SNI. The `policy` is the
    /// stub's; its transport is set to TCP and its queries are padded to 128 octets if it sets no padding.
    ///
    /// # Errors
    ///
    /// [`Error::Config`] with no pin, or when the stub refuses the policy.
    pub fn new(
        server: SocketAddr,
        server_name: Option<String>,
        pins: Vec<Pin>,
        mut policy: Policy,
    ) -> Result<Self, Error> {
        if pins.is_empty() {
            return Err(Error::Config("at least one pin is needed".into()));
        }
        policy.tcp = TcpUse::Always;
        policy.padding.get_or_insert(PADDING);
        Ok(Self {
            stub: StubResolver::new(policy, 1).map_err(|e| Error::Config(e.to_string()))?,
            link: Link {
                server,
                server_name,
                pins,
                open: None,
                opened: 0,
                last_error: None,
            },
            started: Instant::now(),
        })
    }

    /// Resolve `name`, reusing the connection from the last call.
    ///
    /// # Errors
    ///
    /// The outer error when the server is not the pinned one or no query could be made; the inner [`Failure`] is the
    /// stub's, and [`DotClient::last_error`] says what the transport reported.
    pub fn resolve(&mut self, name: Name, qtype: Type) -> Result<Result<Answer, Failure>, Error> {
        self.link.last_error = None;
        let started = self.started;
        let mut question = self
            .stub
            .resolve(name, qtype, started.elapsed())
            .map_err(|e| Error::Config(e.to_string()))?;
        loop {
            let id = query_id()?;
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
                        Err(Broken::Transport(error)) => {
                            self.link.last_error = Some(format!("{error:?}"));
                        }
                    }
                }
                Step::Done(done) => return Ok(done),
            }
        }
    }

    /// How many connections have been opened.
    #[must_use]
    pub fn connections(&self) -> u32 {
        self.link.opened
    }

    /// What the transport last reported during the latest lookup, if anything went wrong.
    #[must_use]
    pub fn last_error(&self) -> Option<&str> {
        self.link.last_error.as_deref()
    }
}

/// An unpredictable query ID.
fn query_id() -> Result<u16, Error> {
    let mut id = [0; 2];
    OsRandom.fill(&mut id).map_err(|_| Error::Random)?;
    Ok(u16::from_be_bytes(id))
}
