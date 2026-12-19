//! DNS over HTTPS carrying the validator's queries, for the `validate` example and the live interoperability test.
//!
//! The validator hands out whole messages (`ValStep::Send`) and wants whole messages back, so this is a byte
//! transport: one POST per query (RFC 8484 4.1), the reply with its ID set to the query's, since RFC 8484 4.1 asks
//! for ID 0 on the wire and a resolver may answer with either. `dnskit-tls` is not used because it hands out only the
//! stub resolver's answers.
//!
//! The server is authenticated by the pin of its public key (as `dnskit-tls` does), or, with no pin given, trusted on
//! first use: the pin seen is kept in [`Doh::seen_pin`] for the caller to print. The signature of the handshake is
//! checked either way.
#![allow(
    dead_code,
    missing_docs,
    reason = "each user of this module takes a part of it"
)]

use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use dnskit_dnssec::{ValStep, Validated, Validation, ValidationError, Validator};
use httpkit::client::{ClientConnection, ClientLimits, RequestSpec};
use tlskit::auth::{Authenticator, ServerAuth, Verdict};
use tlskit::tls::{self, Config};
use tlskit::{Alert, sigverify};
use tlskit_io::clock::MonotonicClock;
use tlskit_io::random;
use tlskit_io::tcp::TcpDriver;
use tlskit_pki::spki;

const MEDIA: &str = "application/dns-message";

/// Accepts the key with the pin given, or any key when there is none, and remembers the pin it saw.
struct Pinned {
    wanted: Vec<String>,
    seen: Arc<Mutex<Option<String>>>,
}

impl Authenticator for Pinned {
    fn authenticate_server(&mut self, auth: &ServerAuth<'_>) -> Verdict {
        let bad = Verdict::Reject(Alert::BadCertificate);
        let Some(leaf) = auth.certificates.first() else {
            return bad;
        };
        let Ok(digest) = spki::spki_fingerprint_of_certificate(leaf) else {
            return bad;
        };
        let pin = spki::pin_text(&digest);
        *self.seen.lock().unwrap() = Some(pin.clone());
        if !self.wanted.is_empty() && !self.wanted.contains(&pin) {
            return bad;
        }
        let Ok(key) = spki::public_key_of_certificate(leaf) else {
            return bad;
        };
        match sigverify::verify(
            auth.scheme,
            &key.material(),
            auth.signed_content,
            auth.signature,
            auth.version,
        ) {
            Ok(()) => Verdict::Accept,
            Err(_) => Verdict::Reject(Alert::DecryptError),
        }
    }
}

struct Conn {
    driver: TcpDriver<tls::Client<Pinned>>,
    http: ClientConnection,
}

/// A DNS over HTTPS server and the connection kept to it.
pub struct Doh {
    server: SocketAddr,
    sni: Option<String>,
    host: String,
    path: String,
    wanted: Vec<String>,
    seen: Arc<Mutex<Option<String>>>,
    conn: Option<Conn>,
    /// How many TLS connections were opened.
    pub connections: u32,
    /// What the last failed exchange reported.
    pub last_error: Option<String>,
    /// Every query and the reply it was given, when [`Doh::record`] is set: the wire data of a finding.
    pub tape: Vec<(Vec<u8>, Vec<u8>)>,
    /// Keep the messages of every exchange in [`Doh::tape`].
    pub record: bool,
}

impl Doh {
    /// `https://HOST[:PORT][/PATH]`. A `HOST` that is an address is connected to as it is and sends no SNI; a name
    /// is resolved by the system and sent as SNI. `pins` are base64 SHA-256 pins of the server's public key; with
    /// none the first key seen is trusted.
    ///
    /// # Errors
    ///
    /// A message when the URL cannot be used.
    pub fn from_url(url: &str, pins: Vec<String>) -> Result<Self, String> {
        let rest = url
            .strip_prefix("https://")
            .ok_or_else(|| format!("{url}: only https URLs"))?;
        let (authority, path) = rest
            .find('/')
            .map_or((rest, "/dns-query"), |i| rest.split_at(i));
        let (host, port) = match authority.rsplit_once(':') {
            Some((h, p)) if !h.ends_with(':') && p.parse::<u16>().is_ok() => {
                (h, p.parse::<u16>().unwrap_or(443))
            }
            _ => (authority, 443),
        };
        let host = host.trim_matches(['[', ']']);
        let (server, sni) = if let Ok(ip) = host.parse() {
            (SocketAddr::new(ip, port), None)
        } else {
            let addr = (host, port)
                .to_socket_addrs()
                .map_err(|e| format!("{host}: {e}"))?
                .next()
                .ok_or_else(|| format!("{host}: no address"))?;
            (addr, Some(host.to_owned()))
        };
        let host_field = if port == 443 {
            authority.to_owned()
        } else {
            format!("{host}:{port}")
        };
        Ok(Self {
            server,
            sni,
            host: host_field,
            path: path.to_owned(),
            wanted: pins,
            seen: Arc::default(),
            conn: None,
            connections: 0,
            last_error: None,
            tape: Vec::new(),
            record: false,
        })
    }

    /// The pin of the server's key as last seen.
    pub fn seen_pin(&self) -> Option<String> {
        self.seen.lock().unwrap().clone()
    }

    fn connect(&mut self, end: Instant) -> Result<Conn, String> {
        let left = end.saturating_duration_since(Instant::now());
        let stream =
            TcpStream::connect_timeout(&self.server, left).map_err(|e| format!("connect: {e}"))?;
        let mut config = Config::builder();
        config.server_name.clone_from(&self.sni);
        config.alpn = vec![b"http/1.1".to_vec()];
        let config = config.build().map_err(|e| format!("TLS config: {e:?}"))?;
        let auth = Pinned {
            wanted: self.wanted.clone(),
            seen: Arc::clone(&self.seen),
        };
        let client = tls::Client::new(config, random::boxed(), auth)
            .map_err(|e| format!("TLS client: {e:?}"))?;
        let mut driver = TcpDriver::new(client, stream, MonotonicClock::new())
            .map_err(|e| format!("socket: {e}"))?;
        driver
            .handshake(end.saturating_duration_since(Instant::now()))
            .map_err(|e| format!("TLS handshake: {e:?}"))?;
        self.connections += 1;
        Ok(Conn {
            driver,
            http: ClientConnection::new(ClientLimits {
                max_body: 65535,
                ..ClientLimits::default()
            }),
        })
    }

    fn converse(
        &self,
        conn: &mut Conn,
        message: &[u8],
        end: Instant,
    ) -> Result<(Vec<u8>, bool), String> {
        conn.http
            .send_request(&RequestSpec {
                method: "POST",
                target: &self.path,
                host: &self.host,
                headers: &[("accept", MEDIA), ("content-type", MEDIA)],
                body: message,
            })
            .map_err(|e| format!("HTTP: {e}"))?;
        let request = conn.http.pending_transmit().to_vec();
        conn.driver
            .send(&request)
            .map_err(|e| format!("send: {e:?}"))?;
        conn.http.advance_transmit(request.len());
        let response = loop {
            let wait = end.saturating_duration_since(Instant::now());
            if wait.is_zero() {
                return Err("timed out".into());
            }
            match conn.driver.recv(wait).map_err(|e| format!("recv: {e:?}"))? {
                Some(data) => conn.http.feed(&data).map(drop),
                None => conn.http.finish(),
            }
            .map_err(|e| format!("HTTP: {e}"))?;
            if let Some(response) = conn.http.poll_response() {
                break response;
            }
        };
        let reusable = conn.http.is_reusable();
        if response.status != 200 {
            return Err(format!("HTTP status {}", response.status));
        }
        Ok((response.body, reusable))
    }

    /// Post `message` and hand the reply, with the ID of `message`, to `take`.
    ///
    /// # Errors
    ///
    /// A message when no reply was had, or `take` turned it away.
    pub fn exchange(
        &mut self,
        message: &[u8],
        timeout: Duration,
        take: &mut dyn FnMut(&[u8]) -> bool,
    ) -> Result<(), String> {
        let end = Instant::now() + timeout;
        for attempt in 0..2 {
            let reused = self.conn.is_some();
            let mut conn = match self.conn.take() {
                Some(c) => c,
                None => self.connect(end)?,
            };
            match self.converse(&mut conn, message, end) {
                Ok((mut body, reusable)) => {
                    if reusable {
                        self.conn = Some(conn);
                    }
                    if body.len() < 2 || message.len() < 2 {
                        return Err("a reply too short to be a DNS message".into());
                    }
                    body[..2].copy_from_slice(&message[..2]);
                    if self.record {
                        self.tape.push((message.to_vec(), body.clone()));
                    }
                    return if take(&body) {
                        Ok(())
                    } else {
                        Err("the reply was not accepted as the answer".into())
                    };
                }
                Err(e) if reused && attempt == 0 => {
                    self.last_error = Some(e);
                }
                Err(e) => return Err(e),
            }
        }
        Err("no reply".into())
    }
}

/// The Unix time now.
pub fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// A query ID from the operating system's seeding of the standard library's hasher.
pub fn query_id() -> u16 {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    let [a, b, ..] = RandomState::new().build_hasher().finish().to_be_bytes();
    u16::from_be_bytes([a, b])
}

/// Run `validation` to its end over `doh`, `unix` being the Unix time at `start`. Returns the verdict and how many
/// messages were sent. With `log`, each send is printed.
pub fn drive(
    validator: &mut Validator,
    validation: &mut Validation,
    doh: &mut Doh,
    start: Instant,
    log: bool,
) -> (Result<Validated, ValidationError>, usize) {
    let mut sends = 0;
    loop {
        match validation.step(validator, start.elapsed(), query_id()) {
            ValStep::Send {
                message, timeout, ..
            } => {
                sends += 1;
                if log {
                    println!(
                        ";; send {sends}: {} octets, wait {timeout:?}",
                        message.len()
                    );
                }
                let mut take = |bytes: &[u8]| {
                    validation
                        .receive(validator, start.elapsed(), bytes)
                        .is_none()
                };
                if let Err(e) = doh.exchange(&message, timeout, &mut take) {
                    doh.last_error = Some(e.clone());
                    if log {
                        println!(";; nothing usable: {e}");
                    }
                }
            }
            ValStep::Done(result) => return (result, sends),
        }
    }
}
