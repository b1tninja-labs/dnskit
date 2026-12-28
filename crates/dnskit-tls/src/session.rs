//! A TLS connection on a socket, every read and write of it bounded by the caller's deadline.
//!
//! The loop is this crate's own, not `tlskit_io::tcp::TcpDriver`: a kept connection needs to know whether part of a
//! record has arrived (see `Records`), which takes seeing the octets as they are read from the socket.

use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use tlskit::tls::{self, Event};
use tlskit_io::{DriveError, random};

use crate::pin::{Pinned, Refusal};

pub(crate) struct Session {
    tls: tls::Client<Pinned>,
    socket: TcpStream,
    buffer: Vec<u8>,
    records: Records,
}

/// Where the octets read so far end among TLS records. `tlskit` 0.2.0 keeps the start of a record to itself, and does
/// not say that it has one.
#[derive(Default)]
struct Records {
    header: [u8; 5],
    /// Octets of the next header read so far.
    have: usize,
    /// Octets of the current record still to come.
    body: usize,
}

impl Records {
    fn take(&mut self, data: &[u8]) {
        for &octet in data {
            if self.body > 0 {
                self.body -= 1;
                continue;
            }
            if let Some(slot) = self.header.get_mut(self.have) {
                *slot = octet;
                self.have += 1;
            }
            if self.have == self.header.len() {
                let [.., high, low] = self.header;
                self.body = usize::from(u16::from_be_bytes([high, low]));
                self.have = 0;
            }
        }
    }

    fn at_boundary(&self) -> bool {
        self.have == 0 && self.body == 0
    }
}

/// The time to `end`, which a socket call may take.
fn left(end: Instant) -> Result<Duration, DriveError> {
    let left = end.saturating_duration_since(Instant::now());
    if left.is_zero() {
        Err(DriveError::Timeout)
    } else {
        Ok(left)
    }
}

/// A socket error, or the timeout it stands for: Unix says `WouldBlock` and Windows `TimedOut`.
fn socket_error(e: std::io::Error) -> DriveError {
    if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) {
        DriveError::Timeout
    } else {
        DriveError::Io(e)
    }
}

impl Session {
    pub(crate) fn connect(
        server: SocketAddr,
        config: tls::Config,
        auth: Pinned,
        end: Instant,
    ) -> Result<Self, (DriveError, Option<Refusal>)> {
        let socket = TcpStream::connect_timeout(&server, left(end).map_err(|e| (e, None))?)
            .map_err(|e| (socket_error(e), None))?;
        let _ = socket.set_nodelay(true);
        let tls = tls::Client::new(config, random::boxed(), auth)
            .map_err(|e| (DriveError::Tls(e), None))?;
        let mut session = Self {
            tls,
            socket,
            buffer: vec![0; 16 * 1024 + 512],
            records: Records::default(),
        };
        loop {
            match session.next_event(end) {
                Ok(Event::HandshakeComplete) => return Ok(session),
                // No certificate status is asked for, so `tlskit` has none to report.
                Ok(
                    Event::ApplicationData(_)
                    | Event::AlertSent(_)
                    | Event::LegacyProtocol(_)
                    | Event::CertificateStatus { .. },
                ) => {}
                Ok(Event::PeerClosed) => break Err(DriveError::Closed),
                Ok(Event::AlertReceived(a)) => break Err(DriveError::AlertReceived(a)),
                Ok(Event::TruncatedClose) => break Err(DriveError::Truncated),
                Ok(Event::AuthenticationNeeded) => break Err(DriveError::AuthenticationNeeded),
                Err(error) => break Err(error),
            }
        }
        .map_err(|error| {
            let refusal = session.tls.authenticator().and_then(|a| a.refusal.clone());
            (error, refusal)
        })
    }

    /// Write whatever TLS has queued.
    fn flush(&mut self, end: Instant) -> Result<(), DriveError> {
        let out = self.tls.take_output();
        let mut rest = out.as_slice();
        while !rest.is_empty() {
            self.socket.set_write_timeout(Some(left(end)?))?;
            match self.socket.write(rest) {
                Ok(0) => return Err(DriveError::Closed),
                Ok(n) => rest = rest.get(n..).unwrap_or_default(),
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) => return Err(socket_error(e)),
            }
        }
        Ok(())
    }

    fn next_event(&mut self, end: Instant) -> Result<Event, DriveError> {
        loop {
            self.flush(end)?;
            if let Some(event) = self.tls.poll_event() {
                return Ok(event);
            }
            self.socket.set_read_timeout(Some(left(end)?))?;
            match self.socket.read(&mut self.buffer) {
                Ok(0) => {
                    self.tls.transport_closed();
                    return self.tls.poll_event().ok_or(DriveError::Closed);
                }
                Ok(n) => {
                    let data = self.buffer.get(..n).unwrap_or_default();
                    self.records.take(data);
                    if let Err(error) = self.tls.handle_input(data) {
                        // The alert TLS queued goes out first; a dead socket does not hide the cause.
                        let _ = self.flush(end);
                        return Err(DriveError::Tls(error));
                    }
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) => return Err(socket_error(e)),
            }
        }
    }

    /// Queue `data` and write it.
    pub(crate) fn send(&mut self, data: &[u8], end: Instant) -> Result<(), DriveError> {
        self.tls.send_application_data(data)?;
        self.flush(end)
    }

    /// The next application data, or `None` once the server has closed with `close_notify`. That is the only way the
    /// data ends: a connection that stops without it is an error, since anything read may have been cut short.
    pub(crate) fn recv(&mut self, end: Instant) -> Result<Option<Vec<u8>>, DriveError> {
        loop {
            match self.next_event(end)? {
                Event::ApplicationData(data) => return Ok(Some(data)),
                Event::PeerClosed => return Ok(None),
                Event::AlertReceived(a) => return Err(DriveError::AlertReceived(a)),
                Event::TruncatedClose => return Err(DriveError::Truncated),
                Event::AuthenticationNeeded => return Err(DriveError::AuthenticationNeeded),
                Event::HandshakeComplete
                | Event::AlertSent(_)
                | Event::LegacyProtocol(_)
                | Event::CertificateStatus { .. } => {}
            }
        }
    }

    /// The pin of the key the server showed.
    pub(crate) fn seen_pin(&self) -> Option<crate::pin::Pin> {
        self.tls.authenticator().and_then(|a| a.seen.clone())
    }

    /// The protocol the server chose by ALPN. `tlskit` refuses one that was not offered during the handshake.
    pub(crate) fn alpn(&self) -> Option<Vec<u8>> {
        self.tls.alpn_protocol()
    }

    /// Whether an idle connection has nothing waiting on it: no octet, no part of a record, no close and no event. Does
    /// not block.
    pub(crate) fn is_quiet(&mut self) -> bool {
        if self.tls.poll_event().is_some()
            || !self.records.at_boundary()
            || self.socket.set_nonblocking(true).is_err()
        {
            return false;
        }
        let seen = self.socket.peek(&mut [0]);
        self.socket.set_nonblocking(false).is_ok()
            && matches!(seen, Err(e) if e.kind() == ErrorKind::WouldBlock)
    }
}

#[cfg(test)]
mod tests {
    use std::io::{ErrorKind, Write};
    use std::net::TcpListener;
    use std::sync::mpsc;
    use std::thread;
    use std::time::{Duration, Instant};

    use tlskit::signer::EcdsaSigner;
    use tlskit::tls::Config;
    use tlskit::tls13_server::{Server, ServerConfig};
    use tlskit_io::clock::MonotonicClock;
    use tlskit_io::tcp::TcpDriver;
    use tlskit_io::{DriveError, random};
    use tlskit_pki::{key, pem};

    use super::Session;
    use crate::pin::{Pin, Pinned};

    const PATIENT: Duration = Duration::from_secs(60);

    /// How much a socket holds differs from system to system (megabytes on Linux), and so does how long it takes to
    /// make that much TLS. So the socket is filled directly, until it takes no more, and only then does the client
    /// write. A write with no time limit never returns.
    #[test]
    fn a_write_to_a_peer_that_reads_nothing_ends_at_the_deadline() {
        let certificate = pem::parse_one(include_str!("../tests/data/server.pem"))
            .unwrap()
            .data
            .clone();
        let pin = Pin::of_certificate(&certificate).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let (ready, handshaken) = mpsc::channel::<()>();
        let (done, finished) = mpsc::channel::<()>();
        let server = thread::spawn(move || {
            let key = key::from_pem(include_str!("../tests/data/server.key")).unwrap();
            let key::PrivateKey::P256(key) = key else {
                panic!("a P-256 key");
            };
            let config = ServerConfig {
                certificate_chain: vec![certificate],
                ..ServerConfig::default()
            };
            let inputs = random::server_inputs(&config.groups).unwrap();
            let server = Server::new(config, inputs, EcdsaSigner::p256(key)).unwrap();
            let (stream, _) = listener.accept().unwrap();
            let mut driver = TcpDriver::new(server, stream, MonotonicClock::new()).unwrap();
            driver.handshake(PATIENT).unwrap();
            ready.send(()).unwrap();
            // The connection stays open, unread, until the client is done.
            let _ = finished.recv();
        });
        let (ended, end) = mpsc::channel();
        let client = thread::spawn(move || {
            let config = Config::builder().build().unwrap();
            let connected = Instant::now() + PATIENT;
            let auth = Pinned::new(vec![pin]);
            let Ok(mut session) = Session::connect(address, config, auth, connected) else {
                panic!("a handshake");
            };

            // Not before: the server would read the filling along with the end of the handshake and refuse it.
            handshaken.recv_timeout(PATIENT).unwrap();
            let junk = vec![0; 64 * 1024];
            session.socket.set_nonblocking(true).unwrap();
            let mut taken = Instant::now();
            while taken.elapsed() < Duration::from_millis(500) {
                match session.socket.write(&junk) {
                    Ok(_) => taken = Instant::now(),
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(e) => panic!("filling the socket: {e}"),
                }
            }
            session.socket.set_nonblocking(false).unwrap();

            let started = Instant::now();
            let sent = session.send(&junk, started + Duration::from_secs(1));
            ended.send((sent, started.elapsed())).unwrap();
        });
        let (sent, took) = end.recv_timeout(PATIENT).expect("the write gives up");
        done.send(()).unwrap();
        server.join().unwrap();
        client.join().unwrap();
        assert!(matches!(sent, Err(DriveError::Timeout)), "{sent:?}");
        assert!(took < Duration::from_secs(10), "took {took:?}");
    }
}
