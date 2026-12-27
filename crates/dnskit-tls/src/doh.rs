//! DNS over HTTPS (RFC 8484): each query a `POST` on an HTTP/1.1 connection, framed by `httpkit`.

use std::borrow::Cow;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use dnskit::client::stub::{Answer, Failure, Policy};
use dnskit::wire::{Name, Type};
use httpkit::client::{ClientConnection, ClientError, ClientLimits, RequestSpec, Response};

use crate::client::{Broken, Client, Error, ExchangeError, Protocol, Reply};
use crate::pin::Pin;
use crate::session::Session;

/// The port of `https`.
pub const DOH_PORT: u16 = 443;

/// The path most servers give their URI template (RFC 8484 3 leaves it to configuration).
pub const DOH_PATH: &str = "/dns-query";

/// The media type of queries and answers (RFC 8484 6).
const MEDIA: &str = "application/dns-message";

/// The one protocol offered by ALPN.
const HTTP_1_1: &[u8] = b"http/1.1";

/// The largest answer taken: no DNS message is longer.
const MAX_MESSAGE: usize = 65535;

struct Doh {
    /// The `Host` field.
    host: String,
    /// The request target.
    path: String,
}

fn connection() -> ClientConnection {
    ClientConnection::new(ClientLimits {
        max_body: MAX_MESSAGE,
        ..ClientLimits::default()
    })
}

/// The authority the request names: the server name when there is one, else its address.
fn host_field(server: SocketAddr, server_name: Option<&str>) -> String {
    let ip = match server_name {
        Some(name) => name.parse::<IpAddr>().ok(),
        None => Some(server.ip()),
    };
    let mut host = match ip {
        Some(IpAddr::V6(ip)) => format!("[{ip}]"),
        Some(IpAddr::V4(ip)) => ip.to_string(),
        None => server_name.unwrap_or_default().to_owned(),
    };
    if server.port() != DOH_PORT {
        host = format!("{host}:{}", server.port());
    }
    host
}

/// Why `httpkit` turned a response away. A connection that ended is worth replacing; anything else is not.
fn refused(error: ClientError) -> Broken {
    let text = format!("HTTP: {error}");
    match error {
        ClientError::NoResponse | ClientError::Truncated => Broken::Lost(text),
        _ => Broken::Failed(text),
    }
}

/// The age of a response in seconds. Of a list the first member counts, and a value that is not a number is ignored
/// (RFC 9111 5.1); one too large is 2^31 (RFC 9111 1.2.2).
fn age_of(response: &Response) -> u32 {
    let digits = response
        .header("age")
        .and_then(|v| v.split(',').next())
        .map(|v| v.trim_matches([' ', '\t']))
        .filter(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()));
    digits.map_or(0, |d| {
        d.parse::<u32>().map_or(1 << 31, |age| age.min(1 << 31))
    })
}

/// The DNS message of a response and its age in seconds, or why it is not one.
fn dns_message(response: Response) -> Result<(Vec<u8>, u32), String> {
    // Only a 2xx response answers the query (RFC 8484 4.2.1), and 200 is the one that carries all of it. A redirect
    // is not followed: the URI is the configured one (RFC 8484 3).
    if response.status != 200 {
        return Err(format!("HTTP status {}", response.status));
    }
    let values = |name: &'static str| {
        response
            .headers
            .iter()
            .filter(move |(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    };
    let types: Vec<&str> = values("content-type").collect();
    let is_dns = matches!(types.as_slice(), [one] if one
        .split(';')
        .next()
        .is_some_and(|t| t.trim_matches([' ', '\t']).eq_ignore_ascii_case(MEDIA)));
    if !is_dns {
        return Err(format!("content type {types:?}, not {MEDIA}"));
    }
    // None was asked for. Transfer codings other than `chunked` are refused by `httpkit`.
    if values("content-encoding").any(|v| !v.eq_ignore_ascii_case("identity")) {
        return Err("a content coding that was not asked for".into());
    }
    let age = age_of(&response);
    Ok((response.body, age))
}

impl Protocol for Doh {
    type State = ClientConnection;

    /// Zero, so that equal queries are equal to an HTTP cache (RFC 8484 4.1): HTTP pairs the answer with the query.
    fn query_id(&self) -> Result<u16, Error> {
        Ok(0)
    }

    fn wire_query<'q>(&self, query: &'q [u8]) -> Cow<'q, [u8]> {
        let mut query = query.to_vec();
        if let Some(head) = query.first_chunk_mut() {
            *head = [0, 0];
        }
        Cow::Owned(query)
    }

    fn pairs_by_id(&self) -> bool {
        false
    }

    fn open(&self, session: &Session) -> Result<ClientConnection, Broken> {
        // A server that answers no ALPN speaks HTTP/1.1; one that names anything else is not talked to. `tlskit`
        // already ends the handshake on a name that was not offered, so this is reached only if the offer is ever
        // widened past what is spoken here.
        match session.alpn() {
            Some(chosen) if chosen != HTTP_1_1 => Err(Broken::Failed(format!(
                "the server chose the ALPN protocol {:?}, which this client does not speak",
                String::from_utf8_lossy(&chosen)
            ))),
            _ => Ok(connection()),
        }
    }

    /// HTTP/1.1 pairs answers with queries by order alone, so anything that arrived while the connection was idle
    /// would be read as the next answer (RFC 9112 9.2).
    fn usable(&self, session: &mut Session) -> bool {
        session.is_quiet()
    }

    fn converse(
        &self,
        session: &mut Session,
        http: &mut ClientConnection,
        message: &[u8],
        end: Instant,
        take: &mut dyn FnMut(&[u8], u32) -> bool,
    ) -> Result<bool, Broken> {
        http.send_request(&RequestSpec {
            method: "POST",
            target: &self.path,
            host: &self.host,
            headers: &[("accept", MEDIA), ("content-type", MEDIA)],
            body: message,
        })
        .map_err(refused)?;
        // One write, so that the head and the query share a TLS record, whose length then shows only the padded size.
        let request = http.pending_transmit();
        session.send(request, end)?;
        let sent = request.len();
        http.advance_transmit(sent);
        let response = loop {
            // Only `close_notify` finishes a response that the close delimits (RFC 9112 9.8).
            match session.recv(end)? {
                Some(data) => http.feed(&data).map(drop),
                None => http.finish(),
            }
            .map_err(refused)?;
            if let Some(response) = http.poll_response() {
                break response;
            }
        };
        let reusable = http.is_reusable();
        let (message, age) = dns_message(response).map_err(Broken::Failed)?;
        if !take(&message, age) {
            return Err(Broken::Failed(
                "the response does not answer the query".into(),
            ));
        }
        Ok(reusable)
    }
}

/// A stub resolver that reaches one server over HTTPS.
pub struct DohClient {
    inner: Client<Doh>,
}

impl DohClient {
    /// A client that posts to `path` on `server`, trusting only the keys in `pins`. `server_name` is sent as SNI and
    /// in `Host`; without one `Host` holds the address. The `policy` is the stub's; its transport is set to TCP and
    /// its queries are padded to 128 octets if it sets no padding.
    ///
    /// # Errors
    ///
    /// [`Error::Config`] with no pin, a `server_name` or `path` that cannot be sent (a URI template is not a path:
    /// give it without its `{?dns}`), or when the stub refuses the policy.
    pub fn new(
        server: SocketAddr,
        server_name: Option<String>,
        path: &str,
        pins: Vec<Pin>,
        policy: Policy,
    ) -> Result<Self, Error> {
        let host = host_field(server, server_name.as_deref());
        RequestSpec {
            method: "POST",
            target: path,
            host: &host,
            headers: &[],
            body: b"",
        }
        .validate()
        .map_err(|e| Error::Config(format!("{host} {path}: {e}")))?;
        let doh = Doh {
            host,
            path: path.to_owned(),
        };
        Ok(Self {
            inner: Client::new(server, server_name, &[HTTP_1_1], pins, policy, doh)?,
        })
    }

    /// Resolve `name`, reusing the connection from the last call.
    ///
    /// # Errors
    ///
    /// The outer error when the server is not the pinned one or no query could be made; the inner [`Failure`] is the
    /// stub's, and [`DohClient::last_error`] says what the transport or HTTP reported.
    pub fn resolve(&mut self, name: Name, qtype: Type) -> Result<Result<Answer, Failure>, Error> {
        self.inner.resolve(name, qtype)
    }

    /// Post `query`, a whole DNS message the caller made, and return the response to it, within `timeout`. This is
    /// what a validator needs, which makes its own queries and checks the replies itself. The connection, the pin
    /// check, the deadline, the checks of the response and the reuse of the connection are those of
    /// [`DohClient::resolve`]; the query is not padded, so a caller that wants padding (RFC 8467) puts it in.
    ///
    /// The one change to the query is its ID, which goes as 0 (RFC 8484 4.1: equal queries are then equal to an HTTP
    /// cache). HTTP pairs the response with the query, and servers answer with the ID they were sent or another, so
    /// the reply has the ID of `query` put back: it can be handed straight to a validator. Nothing else in it is
    /// touched, the TTLs included. A response that an HTTP cache held says so in `Age`, which comes back as
    /// [`Reply::age`] for the caller to take from the TTLs (RFC 8484 5.1), by [`Reply::reduce_ttls`] or by its own
    /// means; a validator checks signatures against the TTLs the signer gave, so it should be handed the message as
    /// it is and subtract the age from the lifetime it keeps the result for.
    ///
    /// A response that does not have QR set, or does not repeat the one question of the query (the name with ASCII
    /// case folded), is refused as one that is not acceptable. One with no question section and an RCODE other than
    /// NOERROR is taken, as an error from a server that sends none back: read the RCODE before the records. When the
    /// query has no single readable question, only QR is judged.
    ///
    /// # Errors
    ///
    /// [`ExchangeError::Refused`] when the server is not the pinned one; [`ExchangeError::Failed`] with a query
    /// shorter than a header or longer than 65535 octets, no response in time, or a response that is not an acceptable one (see the crate's
    /// README).
    pub fn exchange(&mut self, query: &[u8], timeout: Duration) -> Result<Reply, ExchangeError> {
        self.inner.exchange(query, timeout)
    }

    /// How many connections have been opened.
    #[must_use]
    pub fn connections(&self) -> u32 {
        self.inner.connections()
    }

    /// What the transport or HTTP last reported during the latest lookup, if anything went wrong.
    #[must_use]
    pub fn last_error(&self) -> Option<&str> {
        self.inner.last_error()
    }
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;
    use std::thread;
    use std::time::{Duration, Instant};

    use tlskit::signer::EcdsaSigner;
    use tlskit::tls::Config;
    use tlskit::tls13_server::{Server, ServerConfig};
    use tlskit_io::clock::MonotonicClock;
    use tlskit_io::random;
    use tlskit_io::tcp::TcpDriver;
    use tlskit_pki::{key, pem};

    use super::{Doh, host_field};
    use crate::client::{Broken, Protocol};
    use crate::pin::{Pin, Pinned};
    use crate::session::Session;

    /// `tlskit`'s server chooses only what it was offered, so the client here offers `h2` as well, which the one in
    /// [`super::DohClient`] never does: what is under test is that a choice other than `http/1.1` is turned away.
    #[test]
    fn a_protocol_other_than_http_1_1_is_turned_away() {
        let certificate = pem::parse_one(include_str!("../tests/data/server.pem"))
            .unwrap()
            .data
            .clone();
        let pin = Pin::of_certificate(&certificate).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let key = key::from_pem(include_str!("../tests/data/server.key")).unwrap();
            let key::PrivateKey::P256(key) = key else {
                panic!("a P-256 key");
            };
            let config = ServerConfig {
                certificate_chain: vec![certificate],
                alpn: vec![b"h2".to_vec()],
                ..ServerConfig::default()
            };
            let inputs = random::server_inputs(&config.groups).unwrap();
            let server = Server::new(config, inputs, EcdsaSigner::p256(key)).unwrap();
            let stream = listener.accept().unwrap().0;
            let mut driver = TcpDriver::new(server, stream, MonotonicClock::new()).unwrap();
            driver.handshake(Duration::from_secs(10)).unwrap();
        });
        let mut config = Config::builder();
        config.alpn = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let end = Instant::now() + Duration::from_secs(10);
        let auth = Pinned::new(vec![pin]);
        let Ok(session) = Session::connect(address, config.build().unwrap(), auth, end) else {
            panic!("no connection");
        };
        let doh = Doh {
            host: "dnskit.test".into(),
            path: "/dns-query".into(),
        };
        let opened = doh.open(&session);
        assert!(matches!(opened, Err(Broken::Failed(why)) if why.contains("\"h2\"")));
        server.join().unwrap();
    }

    #[test]
    fn host_names_the_server_and_any_port_but_443() {
        let v4 = "192.0.2.1:443".parse().unwrap();
        let v6 = "[2001:db8::1]:8443".parse().unwrap();
        assert_eq!(host_field(v4, Some("dns.example")), "dns.example");
        assert_eq!(host_field(v4, None), "192.0.2.1");
        assert_eq!(host_field(v6, None), "[2001:db8::1]:8443");
        assert_eq!(host_field(v6, Some("dns.example")), "dns.example:8443");
        assert_eq!(host_field(v4, Some("2001:db8::2")), "[2001:db8::2]");
    }
}
