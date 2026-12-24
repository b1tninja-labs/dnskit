//! DNS over TLS (RFC 7858): each message behind its two-octet length.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use dnskit::client::stub::{Answer, Failure, Policy};
use dnskit::stream::{self, Reassembler};
use dnskit::wire::{Name, Type};
use tlskit::tls::Random;
use tlskit_io::DriveError;
use tlskit_io::random::OsRandom;

use crate::client::{Broken, Client, Error, ExchangeError, Protocol, Reply, invalid_data};
use crate::pin::Pin;
use crate::session::Session;

/// The port of DNS over TLS (RFC 7858 3.1).
pub const PORT: u16 = 853;

struct Dot;

impl Protocol for Dot {
    /// The octets of an unfinished message.
    type State = Reassembler;

    /// An unpredictable query ID.
    fn query_id(&self) -> Result<u16, Error> {
        let mut id = [0; 2];
        OsRandom.fill(&mut id).map_err(|_| Error::Random)?;
        Ok(u16::from_be_bytes(id))
    }

    fn open(&self, _session: &Session) -> Result<Reassembler, Broken> {
        Ok(Reassembler::default())
    }

    /// A message cannot be framed when its length does not fit the two octets of the prefix.
    fn check(&self, message: &[u8]) -> Result<(), Broken> {
        stream::frame(message).map(drop).map_err(|_| invalid_data())
    }

    /// Anything that arrived while the connection was idle (a close, an alert, an octet nobody asked for) would be
    /// read with the next answer.
    fn usable(&self, session: &mut Session) -> bool {
        session.is_quiet()
    }

    /// The query is framed with its length in a single write (RFC 7858 3.3), and messages are read until `take`
    /// accepts one.
    fn converse(
        &self,
        session: &mut Session,
        messages: &mut Reassembler,
        message: &[u8],
        end: Instant,
        take: &mut dyn FnMut(&[u8], u32) -> bool,
    ) -> Result<bool, Broken> {
        self.check(message)?;
        let framed = stream::frame(message).map_err(|_| invalid_data())?;
        session.send(&framed, end)?;
        loop {
            let data = session.recv(end)?.ok_or(DriveError::Closed)?;
            let mut input = data.as_slice();
            let mut accepted = false;
            loop {
                match messages.next_message(&mut input) {
                    Ok(Some(message)) => accepted = accepted || take(&message, 0),
                    Ok(None) => break,
                    // The answer came first: it stands, and only the connection is lost.
                    Err(_) if accepted => return Ok(false),
                    Err(_) => return Err(invalid_data()),
                }
            }
            if accepted {
                // Octets of a frame that has not finished would be the start of the next answer: the connection
                // is not kept.
                return Ok(messages.is_idle());
            }
        }
    }
}

/// A stub resolver that reaches one server over TLS.
pub struct DotClient {
    inner: Client<Dot>,
}

impl DotClient {
    /// A client for `server`, trusting only the keys in `pins`. `server_name` is sent as SNI. The `policy` is the
    /// stub's; its transport is set to TCP and its queries are padded to 128 octets if it sets no padding.
    ///
    /// # Errors
    ///
    /// [`Error::Config`] with no pin, a `server_name` that cannot be sent, or when the stub refuses the policy.
    pub fn new(
        server: SocketAddr,
        server_name: Option<String>,
        pins: Vec<Pin>,
        policy: Policy,
    ) -> Result<Self, Error> {
        Ok(Self {
            inner: Client::new(server, server_name, &[], pins, policy, Dot)?,
        })
    }

    /// Resolve `name`, reusing the connection from the last call.
    ///
    /// # Errors
    ///
    /// The outer error when the server is not the pinned one or no query could be made; the inner [`Failure`] is the
    /// stub's, and [`DotClient::last_error`] says what the transport reported.
    pub fn resolve(&mut self, name: Name, qtype: Type) -> Result<Result<Answer, Failure>, Error> {
        self.inner.resolve(name, qtype)
    }

    /// Send `query`, a whole DNS message the caller made, and return the reply to it, within `timeout`. Nothing is
    /// added, padded or changed: the bytes go behind their length as they are, so a caller that wants padding
    /// (RFC 8467) puts it in the query. This is what a validator needs, which makes its own queries and checks the
    /// replies itself. The connection, the pin check, the deadline and the reuse of the connection are those of
    /// [`DotClient::resolve`].
    ///
    /// A message that has the ID of the query, has QR set and repeats its one question (the name with ASCII case
    /// folded) is the reply (RFC 7858 3.3 allows replies out of order); so is one with no question section and an RCODE
    /// other than NOERROR, an error from a server that sends none back. Any other is passed over, so a server cannot
    /// have the query echoed back or a reply to another question taken. When the query has no single readable question,
    /// only the ID and QR are judged. The reply is not checked further: read its RCODE before its records. A
    /// connection left holding part of a frame, or with anything unread, is not kept for the next query, and a query
    /// shorter than a header or longer than 65535 octets is refused before the connection kept is touched.
    ///
    /// # Errors
    ///
    /// [`ExchangeError::Refused`] when the server is not the pinned one; [`ExchangeError::Failed`] with a query
    /// shorter than a header or longer than 65535 octets, no reply in time, or a connection that failed twice or sent what is not framed.
    pub fn exchange(&mut self, query: &[u8], timeout: Duration) -> Result<Reply, ExchangeError> {
        self.inner.exchange(query, timeout)
    }

    /// How many connections have been opened.
    #[must_use]
    pub fn connections(&self) -> u32 {
        self.inner.connections()
    }

    /// What the transport last reported during the latest lookup, if anything went wrong.
    #[must_use]
    pub fn last_error(&self) -> Option<&str> {
        self.inner.last_error()
    }
}
